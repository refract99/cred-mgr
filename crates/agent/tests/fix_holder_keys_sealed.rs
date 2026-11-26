use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use axum::routing::post;
use axum::{Json, Router};
use cred_mgr_agent::cache::SealedCache;
use cred_mgr_agent::config::{AgentConfig, AgentError, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::wrap::{self, DEFAULT_CREDS_BIN};
use cred_mgr_crypto::aead::{DataKey, open};
use cred_mgr_crypto::file_signer::{FileSigner, create_key_file};
use cred_mgr_crypto::keyed_hash::keyed_hash;
use cred_mgr_crypto::sign::{KeyAlg, Signer};
use cred_mgr_protocol::api::{
    BundleEntry, DeliveryMode, EnrollRequest, EnrollResponse, EnrollStatus, EntryKind, HolderBundle,
};
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;

mod common;

use common::fake_creds;

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn bundle() -> HolderBundle {
    HolderBundle {
        version: 3,
        entries: vec![BundleEntry {
            name: "FIXTURE_ONE".to_string(),
            kind: EntryKind::Secret,
            value: "fixture-value-1".to_string(),
        }],
        env: BTreeMap::new(),
    }
}

fn holder_config(dir: &Path) -> HolderConfig {
    HolderConfig {
        name: HolderName::parse("h1").expect("name"),
        key_dir: dir.to_path_buf(),
        env_path: dir.join(".env"),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        health_listen: None,
    }
}

#[test]
fn wrap_cred_is_private_sealed_and_stable() {
    let tmp = TempDir::new().expect("tmp");
    let fake = fake_creds(tmp.path());
    let first = wrap::load_or_create(tmp.path(), Some(&fake)).expect("create");
    let cred = tmp.path().join("wrap.cred");
    assert_eq!(mode(&cred), 0o600);
    assert_ne!(std::fs::read(&cred).expect("read").len(), 32);
    let second = wrap::load_or_create(tmp.path(), Some(&fake)).expect("again");
    assert_eq!(first.expose(), second.expose());
    assert_eq!(wrap::loaded(tmp.path()).expect("loaded").expose(), first.expose());
    assert_eq!(DEFAULT_CREDS_BIN, "/usr/bin/systemd-creds");
}

#[test]
fn copied_wrap_cred_decrypts_to_same_key() {
    let tmp = TempDir::new().expect("tmp");
    let fake = fake_creds(tmp.path());
    let key = wrap::load_or_create(tmp.path(), Some(&fake)).expect("create");
    let other = TempDir::new().expect("other");
    std::fs::copy(tmp.path().join("wrap.cred"), other.path().join("wrap.cred")).expect("copy");
    let copied = wrap::load_or_create(other.path(), Some(&fake)).expect("decrypt");
    assert_eq!(key.expose(), copied.expose());
}

#[test]
fn failing_creds_tool_is_config_error_and_writes_nothing() {
    let tmp = TempDir::new().expect("tmp");
    let tool_dir = TempDir::new().expect("tool dir");
    let fake = fake_creds(tool_dir.path());
    let failing = tool_dir.path().join("failing");
    std::fs::write(&failing, "#!/bin/sh\nexit 1\n").expect("write");
    std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let err = wrap::load_or_create(tmp.path(), Some(&failing)).expect_err("fails");
    assert!(matches!(err, AgentError::Config(_)));
    assert!(!tmp.path().join("wrap.cred").exists());
    assert!(fake.exists());
}

#[test]
fn cache_open_without_wrap_is_not_enrolled() {
    let tmp = TempDir::new().expect("tmp");
    assert!(matches!(
        SealedCache::open(tmp.path()),
        Err(AgentError::NotEnrolled)
    ));
}

#[test]
fn cache_is_sealed_under_derived_wrap_key() {
    let tmp = TempDir::new().expect("tmp");
    let wrap_key = wrap::load_or_create(tmp.path(), Some(&fake_creds(tmp.path()))).expect("wrap");
    let cache = SealedCache::open(tmp.path()).expect("open");
    cache.store(&bundle()).expect("store");
    assert_eq!(cache.load().expect("load"), Some(bundle()));
    assert!(!tmp.path().join("cache.key").exists());
    let sealed = std::fs::read(tmp.path().join("cache.bin")).expect("cache.bin");
    let derived = DataKey::from_bytes(keyed_hash(&wrap_key, b"cmgr-cache-v1"));
    assert!(open(&derived, &sealed, b"cmgr-cache-v1").is_ok());
}

#[test]
fn plain_key_migrates_and_old_cache_files_are_removed() {
    let tmp = TempDir::new().expect("tmp");
    let dir = tmp.path();
    let fake = fake_creds(dir);
    let plain = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let principal = PrincipalId::new(PrincipalKind::Holder);
    std::fs::write(dir.join("principal"), format!("{}\n", principal.as_str())).expect("principal");
    std::fs::write(dir.join("cache.key"), [7u8; 32]).expect("cache.key");
    std::fs::write(dir.join("cache.bin"), b"junk").expect("cache.bin");
    let id = HolderIdentity::open_with_creds(&holder_config(dir), Some(&fake)).expect("open");
    assert_eq!(id.signer.public_jwk(), plain.public_jwk());
    let text = std::fs::read_to_string(dir.join("key.json")).expect("key.json");
    assert!(text.contains("\"kek\":\"external\"") || text.contains("\"kek\": \"external\""));
    assert!(!text.contains("pkcs8"));
    SealedCache::open(dir).expect("cache");
    assert!(!dir.join("cache.key").exists());
    assert!(!dir.join("cache.bin").exists());
}

#[tokio::test]
async fn enroll_writes_kek_sealed_key() {
    let app = Router::new().route(
        "/v1/enroll",
        post(|Json(_req): Json<EnrollRequest>| async {
            Json(EnrollResponse {
                principal_id: PrincipalId::new(PrincipalKind::Holder),
                fingerprint: "fp-fixture".to_string(),
                status: EnrollStatus::Pending,
            })
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let tmp = TempDir::new().expect("tmp");
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None)
        .expect("client")
        .with_creds_bin(Some(fake_creds(tmp.path())));
    let dir = tmp.path().join("h1");
    client
        .enroll(
            "fixture-code",
            &HolderName::parse("h1").expect("name"),
            &dir,
            "fixture-host",
        )
        .await
        .expect("enroll");
    let text = std::fs::read_to_string(dir.join("key.json")).expect("key.json");
    assert!(text.contains("external"));
    assert!(!text.contains("pkcs8"));
    assert!(matches!(
        FileSigner::open(&dir.join("key.json"), None),
        Err(cred_mgr_crypto::file_signer::FileSignerError::Format)
    ));
    assert!(dir.join("wrap.cred").exists());
}

#[test]
fn holder_context_opens_with_configured_creds_bin() {
    let tmp = TempDir::new().expect("tmp");
    let dir = tmp.path().join("h1");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let fake = fake_creds(tmp.path());
    let wrap_key = wrap::load_or_create(&dir, Some(&fake)).expect("wrap");
    cred_mgr_crypto::file_signer::create_key_file_with_kek(&dir.join("key.json"), KeyAlg::EdDsa, &wrap_key)
        .expect("key");
    std::fs::write(
        dir.join("principal"),
        format!("{}\n", PrincipalId::new(PrincipalKind::Holder).as_str()),
    )
    .expect("principal");
    let agent = AgentConfig {
        vault_url: "http://127.0.0.1:1".to_string(),
        ca_pem: None,
        systemd_creds: Some(fake),
        notify: None,
        holders: vec![holder_config(&dir)],
        scan_roots: Vec::new(),
    };
    assert!(HolderContext::open(&agent, "h1").is_ok());
}
