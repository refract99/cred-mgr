use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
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

struct FakeVault {
    named: String,
    bundle_failures: u32,
    status_failures: u32,
    queries: Vec<String>,
    statuses: Vec<HolderStatus>,
}

type Shared = Arc<Mutex<FakeVault>>;

mod common;

use common::fake_creds;

fn state(shared: &Shared) -> MutexGuard<'_, FakeVault> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unavailable() -> Response {
    let body = ErrorBody {
        code: "unavailable".to_string(),
        message: "unavailable".to_string(),
    };
    (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
}

async fn token() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-2".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    })
}

async fn changes(State(shared): State<Shared>, RawQuery(query): RawQuery) -> Json<ChangeNotices> {
    let mut vault = state(&shared);
    let query = query.unwrap_or_default();
    let caught_up = query.contains("cursor=7");
    vault.queries.push(query);
    let notices = if caught_up {
        Vec::new()
    } else {
        vec![ChangeNotice {
            credential: CredentialName::parse("api").expect("credential"),
            version: 3,
            holders: vec![HolderName::parse(&vault.named).expect("holder")],
        }]
    };
    Json(ChangeNotices { cursor: 7, notices })
}

async fn bundle(State(shared): State<Shared>) -> Response {
    let mut vault = state(&shared);
    if vault.bundle_failures > 0 {
        vault.bundle_failures -= 1;
        return unavailable();
    }
    Json(HolderBundle {
        version: 4,
        entries: vec![BundleEntry {
            name: "API_KEY".to_string(),
            kind: EntryKind::Secret,
            value: "fixture-secret-2".to_string(),
        }],
        env: Default::default(),
    })
    .into_response()
}

async fn status(State(shared): State<Shared>, Json(posted): Json<HolderStatus>) -> Response {
    let mut vault = state(&shared);
    if vault.status_failures > 0 {
        vault.status_failures -= 1;
        return unavailable();
    }
    vault.statuses.push(posted);
    StatusCode::NO_CONTENT.into_response()
}

async fn record_route() -> Json<HolderRecord> {
    Json(HolderRecord {
        name: HolderName::parse("h2").expect("holder"),
        host: "fixture-host".to_string(),
        kind: HolderKind::Service,
        env_path: "/tmp/fixture.env".to_string(),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        principal_id: None,
    })
}

async fn spawn_vault(named: &str, bundle_failures: u32, status_failures: u32) -> (Shared, String) {
    let shared: Shared = Arc::new(Mutex::new(FakeVault {
        named: named.to_string(),
        bundle_failures,
        status_failures,
        queries: Vec::new(),
        statuses: Vec::new(),
    }));
    let app = Router::new()
        .route("/v1/token", post(token))
        .route("/v1/changes", get(changes))
        .route("/v1/holders/h2/bundle", get(bundle))
        .route("/v1/holders/h2/record", get(record_route))
        .route("/v1/holders/h2/status", post(status))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (shared, format!("http://{addr}"))
}

fn holder_context(dir: &TempDir, base: &str) -> HolderContext {
    let root = dir.path();
    wrap::load_or_create(root, Some(&fake_creds(root))).expect("wrap");
    let signer = create_key_file(&root.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h2").expect("name");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: root.to_path_buf(),
        env_path: root.join(".env"),
        mode: DeliveryMode::Render,
        reload_cmd: Some(format!("echo x >> {}/reloads", root.display())),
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

fn reload_runs(dir: &TempDir) -> usize {
    std::fs::read_to_string(dir.path().join("reloads")).map_or(0, |text| text.lines().count())
}

fn applied() -> HolderStatus {
    HolderStatus {
        version: 4,
        reload: StepResult::Ok,
        health: StepResult::Skipped,
    }
}

fn cursors(shared: &Shared) -> Vec<String> {
    state(shared)
        .queries
        .iter()
        .map(|query| query.split('&').next().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn failed_status_post_is_retried_at_same_cursor() {
    let (shared, base) = spawn_vault("h2", 0, 1).await;
    let dir = TempDir::new().expect("dir");
    let ctx = holder_context(&dir, &base);
    assert!(run_watch(&ctx, Some(3)).await.is_ok());
    assert_eq!(cursors(&shared), ["cursor=0", "cursor=0", "cursor=7"]);
    assert_eq!(state(&shared).statuses, vec![applied()]);
    assert_eq!(reload_runs(&dir), 2);
}

#[tokio::test]
async fn stale_bundle_is_retried_at_same_cursor() {
    let (shared, base) = spawn_vault("h2", 1, 0).await;
    let dir = TempDir::new().expect("dir");
    let ctx = holder_context(&dir, &base);
    assert!(run_watch(&ctx, Some(3)).await.is_ok());
    assert_eq!(cursors(&shared), ["cursor=0", "cursor=0", "cursor=7"]);
    assert_eq!(state(&shared).statuses, vec![applied()]);
    let env = std::fs::read_to_string(dir.path().join(".env")).expect("env");
    assert!(env.lines().any(|line| line == "API_KEY=fixture-secret-2"));
}

#[tokio::test]
async fn notice_for_other_holder_advances_cursor() {
    let (shared, base) = spawn_vault("other", 1, 1).await;
    let dir = TempDir::new().expect("dir");
    let ctx = holder_context(&dir, &base);
    assert!(run_watch(&ctx, Some(2)).await.is_ok());
    assert_eq!(cursors(&shared), ["cursor=0", "cursor=7"]);
    assert!(state(&shared).statuses.is_empty());
    assert!(!dir.path().join(".env").exists());
}
