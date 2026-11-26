use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cache::SealedCache;
use cred_mgr_agent::cmd::exec::run_exec;
use cred_mgr_agent::cmd::render::{RenderOutcome, run_render};
use cred_mgr_agent::config::{AgentConfig, AgentError, HolderConfig};
use cred_mgr_agent::envfile::{format_env, parse_env_file, write_env_file};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::wrap;
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{BundleEntry, DeliveryMode, EntryKind, HolderBundle, TokenResponse};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;

mod common;

use common::fake_creds;

const DB_URL: &str = "postgres://u:fixture-secret-1@db/app";
const API_TOKEN: &str = "fixture tok\"1$x";
const MULTI: &str = "a\\b\nc";

fn entry(name: &str, kind: EntryKind, value: &str) -> BundleEntry {
    BundleEntry {
        name: name.to_string(),
        kind,
        value: value.to_string(),
    }
}

fn fixture() -> HolderBundle {
    let mut env = BTreeMap::new();
    env.insert("PORT".to_string(), "8080".to_string());
    env.insert("DB_URL".to_string(), "ignored".to_string());
    HolderBundle {
        version: 7,
        entries: vec![
            entry("DB_URL", EntryKind::Secret, DB_URL),
            entry("API_TOKEN", EntryKind::Secret, API_TOKEN),
            entry("EMPTY", EntryKind::Setting, ""),
            entry("MULTI", EntryKind::Setting, MULTI),
        ],
        env,
    }
}

async fn token_route() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-1".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    })
}

async fn bundle_route(State(down): State<Arc<AtomicBool>>) -> Response {
    if down.load(Ordering::SeqCst) {
        let body = ErrorBody {
            code: "sealed".to_string(),
            message: "sealed".to_string(),
        };
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
    }
    Json(fixture()).into_response()
}

async fn start(down: bool) -> (Arc<AtomicBool>, String) {
    let flag = Arc::new(AtomicBool::new(down));
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route("/v1/holders/h1/bundle", get(bundle_route))
        .with_state(flag.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (flag, format!("http://{addr}"))
}

fn context(dir: &Path, base: &str) -> HolderContext {
    wrap::load_or_create(dir, Some(&fake_creds(dir))).expect("wrap");
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h1").expect("name");
    std::fs::create_dir_all(dir.join("app")).expect("app dir");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join("app/.env"),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        health_listen: None,
    };
    HolderContext {
        agent: AgentConfig {
            vault_url: base.to_string(),
            ca_pem: None,
            systemd_creds: None,
            notify: None,
            holders: vec![holder.clone()],
            scan_roots: Vec::new(),
        },
        holder,
        identity: HolderIdentity {
            holder: name,
            principal: PrincipalId::new(PrincipalKind::Holder),
            signer,
        },
        client: VaultClient::with_base_url(base, None).expect("client"),
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn pairs() -> Vec<(String, String)> {
    [
        ("DB_URL", DB_URL),
        ("API_TOKEN", API_TOKEN),
        ("EMPTY", ""),
        ("MULTI", MULTI),
        ("PORT", "8080"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

#[test]
fn format_and_parse_round_trip() {
    let text = format_env(&fixture());
    assert_eq!(
        text,
        "# managed by cred-mgr\nDB_URL=postgres://u:fixture-secret-1@db/app\nAPI_TOKEN=\"fixture tok\\\"1\\$x\"\nEMPTY=\nMULTI=\"a\\\\b\\nc\"\nPORT=8080\n"
    );
    assert_eq!(parse_env_file(&text), pairs());
    assert_eq!(
        parse_env_file("# c\n\nA=1\nnoequals\nB=\"x\\$y\"\n"),
        vec![
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "x$y".to_string())
        ]
    );
}

#[test]
fn write_env_file_is_private_and_atomic() {
    let dir = TempDir::new().expect("tmp");
    let path = dir.path().join(".env");
    write_env_file(&path, &fixture()).expect("write");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format_env(&fixture())
    );
    assert_eq!(mode(&path), 0o600);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    write_env_file(&path, &fixture()).expect("rewrite");
    assert_eq!(mode(&path), 0o600);
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .expect("dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from(".env")]);
}

#[tokio::test]
async fn render_fresh_then_stale() {
    let dir = TempDir::new().expect("tmp");
    let (down, base) = start(false).await;
    let ctx = context(dir.path(), &base);

    assert!(matches!(run_render(&ctx).await, Ok(RenderOutcome::Fresh(_))));
    let before = std::fs::read(&ctx.holder.env_path).expect("env");
    assert_eq!(
        String::from_utf8(before.clone()).expect("utf8"),
        format_env(&fixture())
    );

    let cache_bytes = std::fs::read(dir.path().join("cache.bin")).expect("cache.bin");
    assert!(!cache_bytes.windows(14).any(|w| w == b"fixture-secret"));
    assert_eq!(
        SealedCache::open(dir.path()).expect("open").load().expect("load"),
        Some(fixture())
    );
    assert!(!dir.path().join("cache.key").exists());
    assert!(!dir.path().join("cache.key").exists());

    down.store(true, Ordering::SeqCst);
    assert!(matches!(run_render(&ctx).await, Ok(RenderOutcome::Stale)));
    assert_eq!(std::fs::read(&ctx.holder.env_path).expect("env"), before);
}

#[test]
fn tampered_cache_is_a_crypto_error() {
    let dir = TempDir::new().expect("tmp");
    wrap::load_or_create(dir.path(), Some(&fake_creds(dir.path()))).expect("wrap");
    let cache = SealedCache::open(dir.path()).expect("open");
    assert!(matches!(cache.load(), Ok(None)));
    cache.store(&fixture()).expect("store");
    let path = dir.path().join("cache.bin");
    let mut bytes = std::fs::read(&path).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&path, bytes).expect("write");
    assert!(matches!(cache.load(), Err(AgentError::Crypto(_))));
}

#[tokio::test]
async fn exec_injects_env_and_falls_back_to_cache() {
    let dir = TempDir::new().expect("tmp");
    let (down, base) = start(false).await;
    let ctx = context(dir.path(), &base);
    let out = dir.path().join("out");
    let script = format!(
        "printf %s \"$DB_URL\" > {p}; printf %s \"$PORT\" >> {p}",
        p = out.display()
    );
    let argv = ["/bin/sh".to_string(), "-c".to_string(), script];
    let want = "postgres://u:fixture-secret-1@db/app8080";

    assert!(matches!(run_exec(&ctx, &argv).await, Ok(0)));
    assert_eq!(std::fs::read_to_string(&out).expect("out"), want);

    let exit = ["/bin/sh".to_string(), "-c".to_string(), "exit 7".to_string()];
    assert!(matches!(run_exec(&ctx, &exit).await, Ok(7)));

    down.store(true, Ordering::SeqCst);
    std::fs::remove_file(&out).expect("rm out");
    assert!(matches!(run_exec(&ctx, &argv).await, Ok(0)));
    assert_eq!(std::fs::read_to_string(&out).expect("out"), want);

    assert!(matches!(run_exec(&ctx, &[]).await, Err(AgentError::Config(_))));
}

#[tokio::test]
async fn exec_without_cache_when_vault_down() {
    let dir = TempDir::new().expect("tmp");
    let (_down, base) = start(true).await;
    let ctx = context(dir.path(), &base);
    let argv = ["/bin/true".to_string()];
    assert!(matches!(run_exec(&ctx, &argv).await, Err(AgentError::NoCache)));
}
