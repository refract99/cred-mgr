use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cache::SealedCache;
use cred_mgr_agent::cmd::render::{RenderOutcome, run_render};
use cred_mgr_agent::cmd::watch::run_watch;
use cred_mgr_agent::config::{AgentConfig, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::wrap;
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{
    BundleEntry, ChangeNotice, ChangeNotices, DeliveryMode, EntryKind, HolderBundle, HolderKind,
    HolderRecord, HolderStatus, StepResult, TokenResponse,
};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;

#[derive(Default)]
struct Vault {
    named: String,
    sealed: bool,
    queries: Vec<String>,
    statuses: Vec<HolderStatus>,
}

type Shared = Arc<Mutex<Vault>>;

mod common;

use common::fake_creds;

fn lock(shared: &Shared) -> std::sync::MutexGuard<'_, Vault> {
    shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn token_route() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-1".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    })
}

async fn changes_route(State(shared): State<Shared>, RawQuery(query): RawQuery) -> Response {
    let mut vault = lock(&shared);
    vault.queries.push(query.unwrap_or_default());
    if vault.sealed {
        let body = ErrorBody {
            code: "sealed".to_string(),
            message: "sealed".to_string(),
        };
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response();
    }
    let notices = ChangeNotices {
        cursor: 5,
        notices: vec![ChangeNotice {
            credential: CredentialName::parse("db").expect("credential"),
            version: 2,
            holders: vec![HolderName::parse(&vault.named).expect("holder")],
        }],
    };
    Json(notices).into_response()
}

async fn bundle_route() -> Json<HolderBundle> {
    Json(HolderBundle {
        version: 9,
        entries: vec![BundleEntry {
            name: "DB_PASSWORD".to_string(),
            kind: EntryKind::Secret,
            value: "fixture-secret-1".to_string(),
        }],
        env: BTreeMap::new(),
    })
}

async fn status_route(State(shared): State<Shared>, Json(status): Json<HolderStatus>) -> StatusCode {
    lock(&shared).statuses.push(status);
    StatusCode::NO_CONTENT
}

async fn record_route() -> Json<HolderRecord> {
    Json(HolderRecord {
        name: HolderName::parse("h1").expect("holder"),
        host: "fixture-host".to_string(),
        kind: HolderKind::Service,
        env_path: "/tmp/fixture.env".to_string(),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        principal_id: None,
    })
}

async fn start(named: &str, sealed: bool) -> (Shared, String) {
    let shared: Shared = Arc::new(Mutex::new(Vault {
        named: named.to_string(),
        sealed,
        ..Vault::default()
    }));
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route("/v1/changes", get(changes_route))
        .route("/v1/holders/h1/bundle", get(bundle_route))
        .route("/v1/holders/h1/record", get(record_route))
        .route("/v1/holders/h1/status", post(status_route))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (shared, format!("http://{addr}"))
}

fn context(dir: &Path, base: &str, mode: DeliveryMode, reload: &str, health: &str) -> HolderContext {
    wrap::load_or_create(dir, Some(&fake_creds(dir))).expect("wrap");
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h1").expect("name");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join(".env"),
        mode,
        reload_cmd: Some(reload.to_string()),
        health_cmd: Some(health.to_string()),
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

fn touch_ctx(dir: &Path, base: &str, mode: DeliveryMode) -> HolderContext {
    let d = dir.display();
    context(
        dir,
        base,
        mode,
        &format!("touch {d}/reloaded"),
        &format!("touch {d}/healthy"),
    )
}

fn assert_cached(dir: &Path) {
    let cached = SealedCache::open(dir)
        .expect("open")
        .load()
        .expect("load")
        .expect("cache present");
    assert_eq!(cached.version, 9);
    assert_eq!(cached.entries[0].value, "fixture-secret-1");
}

fn files_under(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files_under(&path, found);
        } else if path.is_file() {
            found.push(path);
        }
    }
}

#[tokio::test]
async fn exec_render_refreshes_only_the_cache() {
    let (_shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base, DeliveryMode::Exec);
    assert!(matches!(
        run_render(&ctx).await.expect("render"),
        RenderOutcome::Fresh(_)
    ));
    assert!(!dir.path().join(".env").exists());
    assert_cached(dir.path());
}

#[tokio::test]
async fn exec_watch_writes_no_env_file() {
    let (shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base, DeliveryMode::Exec);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert!(!dir.path().join(".env").exists());
    assert_cached(dir.path());
    assert!(dir.path().join("reloaded").exists());
    assert!(dir.path().join("healthy").exists());
    assert_eq!(
        lock(&shared).statuses,
        vec![HolderStatus {
            version: 9,
            reload: StepResult::Ok,
            health: StepResult::Ok,
        }]
    );
}

#[tokio::test]
async fn exec_render_leaves_an_existing_file_alone() {
    let (_shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base, DeliveryMode::Exec);
    std::fs::write(dir.path().join(".env"), "OLD=1\n").expect("write");
    assert!(matches!(
        run_render(&ctx).await.expect("render"),
        RenderOutcome::Fresh(_)
    ));
    assert_eq!(std::fs::read(dir.path().join(".env")).expect("read"), b"OLD=1\n");
}

#[tokio::test]
async fn exec_stale_render_writes_nothing() {
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), "http://127.0.0.1:1", DeliveryMode::Exec);
    assert_eq!(run_render(&ctx).await.expect("render"), RenderOutcome::Stale);
    assert!(!dir.path().join(".env").exists());
}

#[tokio::test]
async fn render_holder_still_writes_its_env_file() {
    let (_shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base, DeliveryMode::Render);
    assert!(matches!(
        run_render(&ctx).await.expect("render"),
        RenderOutcome::Fresh(_)
    ));
    let env = std::fs::read_to_string(dir.path().join(".env")).expect("env");
    assert!(env.lines().any(|l| l == "DB_PASSWORD=fixture-secret-1"));
    assert_cached(dir.path());
}

#[tokio::test]
async fn exec_value_is_in_no_plain_file() {
    let (_shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base, DeliveryMode::Exec);
    assert!(matches!(
        run_render(&ctx).await.expect("render"),
        RenderOutcome::Fresh(_)
    ));
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    let mut files = Vec::new();
    files_under(dir.path(), &mut files);
    assert!(!files.is_empty());
    let needle = b"fixture-secret-1";
    for file in files {
        let bytes = std::fs::read(&file).expect("read");
        assert!(!bytes.windows(needle.len()).any(|w| w == needle));
    }
}
