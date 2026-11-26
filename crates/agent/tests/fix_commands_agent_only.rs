use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{OriginalUri, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cmd::watch::run_watch;
use cred_mgr_agent::config::{AgentConfig, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::wrap;
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{
    BundleEntry, ChangeNotice, ChangeNotices, DeliveryMode, EntryKind, HolderBundle, HolderStatus,
    StepResult, TokenResponse,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;

#[derive(Default)]
struct Vault {
    statuses: Vec<HolderStatus>,
    unmatched: Vec<String>,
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

async fn changes_route() -> Json<ChangeNotices> {
    Json(ChangeNotices {
        cursor: 5,
        notices: vec![ChangeNotice {
            credential: CredentialName::parse("db").expect("credential"),
            version: 2,
            holders: vec![HolderName::parse("h1").expect("holder")],
        }],
    })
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

async fn fallback_route(State(shared): State<Shared>, OriginalUri(uri): OriginalUri) -> StatusCode {
    lock(&shared).unmatched.push(uri.path().to_string());
    StatusCode::NOT_FOUND
}

async fn start() -> (Shared, String) {
    let shared: Shared = Arc::new(Mutex::new(Vault::default()));
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route("/v1/changes", get(changes_route))
        .route("/v1/holders/h1/bundle", get(bundle_route))
        .route("/v1/holders/h1/status", post(status_route))
        .fallback(fallback_route)
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (shared, format!("http://{addr}"))
}

fn context(dir: &Path, base: &str, reload: Option<String>, health: Option<String>) -> HolderContext {
    wrap::load_or_create(dir, Some(&fake_creds(dir))).expect("wrap");
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h1").expect("name");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join(".env"),
        mode: DeliveryMode::Render,
        reload_cmd: reload,
        health_cmd: health,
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

#[tokio::test]
async fn local_commands_run() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("dir");
    let d = dir.path().display();
    let ctx = context(
        dir.path(),
        &base,
        Some(format!("touch {d}/reloaded")),
        Some(format!("touch {d}/healthy")),
    );
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert!(dir.path().join("reloaded").exists());
    assert!(dir.path().join("healthy").exists());
    let vault = lock(&shared);
    assert_eq!(vault.statuses.len(), 1);
    assert_eq!(vault.statuses[0].reload, StepResult::Ok);
    assert_eq!(vault.statuses[0].health, StepResult::Ok);
    assert!(vault.unmatched.is_empty());
}

#[tokio::test]
async fn no_local_commands_skip() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("dir");
    let ctx = context(dir.path(), &base, None, None);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    let vault = lock(&shared);
    assert_eq!(vault.statuses.len(), 1);
    assert_eq!(vault.statuses[0].reload, StepResult::Skipped);
    assert_eq!(vault.statuses[0].health, StepResult::Skipped);
    assert!(vault.unmatched.is_empty());
}
