use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cmd::watch::{backoff_delay, run_watch};
use cred_mgr_agent::config::{AgentConfig, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::reload::{STEP_TIMEOUT, run_health_check, run_reload, run_step};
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
    bundle_down: bool,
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

async fn bundle_route(State(shared): State<Shared>) -> Response {
    if lock(&shared).bundle_down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(HolderBundle {
        version: 9,
        entries: vec![BundleEntry {
            name: "DB_PASSWORD".to_string(),
            kind: EntryKind::Secret,
            value: "fixture-secret-1".to_string(),
        }],
        env: BTreeMap::new(),
    })
    .into_response()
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

fn context(dir: &Path, base: &str, reload: &str, health: &str) -> HolderContext {
    wrap::load_or_create(dir, Some(&fake_creds(dir))).expect("wrap");
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h1").expect("name");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join(".env"),
        mode: DeliveryMode::Render,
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

fn touch_ctx(dir: &Path, base: &str) -> HolderContext {
    let d = dir.display();
    context(
        dir,
        base,
        &format!("touch {d}/reloaded"),
        &format!("touch {d}/healthy"),
    )
}

fn failed(message: &str) -> StepResult {
    StepResult::Failed {
        message: message.to_string(),
    }
}

#[tokio::test]
async fn run_step_outcomes() {
    assert_eq!(
        run_step(Some("exit 3"), STEP_TIMEOUT).await,
        failed("exit status 3")
    );
    assert_eq!(run_step(Some("true"), STEP_TIMEOUT).await, StepResult::Ok);
    assert_eq!(run_step(None, STEP_TIMEOUT).await, StepResult::Skipped);
    assert_eq!(
        run_step(Some("echo fixture-secret-1; exit 2"), STEP_TIMEOUT).await,
        failed("exit status 2")
    );
    assert_eq!(run_reload(None).await, StepResult::Skipped);
    assert_eq!(run_health_check(None).await, StepResult::Skipped);
}

#[tokio::test]
async fn run_step_times_out() {
    let start = Instant::now();
    let result = run_step(Some("sleep 5"), Duration::from_millis(100)).await;
    assert_eq!(result, failed("timed out"));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn run_step_reports_signal() {
    assert_eq!(
        run_step(Some("kill -9 $$"), STEP_TIMEOUT).await,
        failed("killed by signal")
    );
}

#[test]
fn backoff_grows_and_caps() {
    let secs = |n| backoff_delay(n).as_secs();
    assert_eq!(backoff_delay(0), Duration::ZERO);
    assert_eq!(secs(1), 1);
    assert_eq!(secs(2), 2);
    assert_eq!(secs(3), 4);
    assert_eq!(secs(5), 16);
    assert_eq!(secs(6), 30);
    assert_eq!(secs(40), 30);
    assert_eq!(secs(u32::MAX), 30);
}

#[tokio::test]
async fn watch_renders_reloads_and_reports() {
    let (shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    let vault = lock(&shared);
    assert!(vault.queries[0].contains("cursor=0"));
    assert!(vault.queries[0].contains("wait=30"));
    let env = std::fs::read_to_string(dir.path().join(".env")).expect("env");
    assert!(env.starts_with("# managed by cred-mgr\n"));
    assert!(env.lines().any(|l| l == "DB_PASSWORD=fixture-secret-1"));
    assert!(dir.path().join("reloaded").exists());
    assert!(dir.path().join("healthy").exists());
    assert_eq!(
        vault.statuses,
        vec![HolderStatus {
            version: 9,
            reload: StepResult::Ok,
            health: StepResult::Ok,
        }]
    );
}

#[tokio::test]
async fn watch_advances_cursor() {
    let (shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base);
    assert!(run_watch(&ctx, Some(2)).await.is_ok());
    let vault = lock(&shared);
    assert_eq!(vault.queries.len(), 2);
    assert!(vault.queries[1].contains("cursor=5"));
}

#[tokio::test]
async fn watch_reports_failed_health() {
    let (shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let d = dir.path().display();
    let ctx = context(dir.path(), &base, &format!("touch {d}/reloaded"), "exit 3");
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert_eq!(
        lock(&shared).statuses,
        vec![HolderStatus {
            version: 9,
            reload: StepResult::Ok,
            health: failed("exit status 3"),
        }]
    );
}

#[tokio::test]
async fn watch_skips_health_after_failed_reload() {
    let (shared, base) = start("h1", false).await;
    let dir = TempDir::new().expect("dir");
    let d = dir.path().display();
    let ctx = context(dir.path(), &base, "exit 4", &format!("touch {d}/healthy"));
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert_eq!(
        lock(&shared).statuses,
        vec![HolderStatus {
            version: 9,
            reload: failed("exit status 4"),
            health: StepResult::Skipped,
        }]
    );
    assert!(!dir.path().join("healthy").exists());
}

#[tokio::test]
async fn watch_ignores_other_holders() {
    let (shared, base) = start("other", false).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert!(!dir.path().join(".env").exists());
    assert!(!dir.path().join("reloaded").exists());
    assert!(lock(&shared).statuses.is_empty());
}

#[tokio::test]
async fn watch_survives_sealed_vault() {
    let (shared, base) = start("h1", true).await;
    let dir = TempDir::new().expect("dir");
    let ctx = touch_ctx(dir.path(), &base);
    let start = Instant::now();
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(lock(&shared).statuses.is_empty());
}

fn free_addr() -> std::net::SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe");
    probe.local_addr().expect("addr")
}

async fn fetch(addr: std::net::SocketAddr, path: &str) -> (u16, String, String) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let response = reqwest::get(format!("http://{addr}{path}")).await.expect("get");
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    (status, content_type, response.text().await.expect("body"))
}

/// Runs `iterations` watch attempts against a fixture vault with the health listener on.
async fn watched(sealed: bool, bundle_down: bool, reachable: bool, iterations: u32) -> std::net::SocketAddr {
    let (shared, base) = start("h1", sealed).await;
    lock(&shared).bundle_down = bundle_down;
    let base = if reachable {
        base
    } else {
        "http://127.0.0.1:1".to_string()
    };
    let dir = TempDir::new().expect("dir");
    let mut ctx = touch_ctx(dir.path(), &base);
    let addr = free_addr();
    ctx.holder.health_listen = Some(addr);
    assert!(run_watch(&ctx, Some(iterations)).await.is_ok());
    addr
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn d2_1_health_listen_serves_healthz_and_metrics_or_logs_once() {
    // (case, health_listen set, "not set" log lines)
    let cases = [("set", true, 0), ("unset", false, 1)];
    for (case, set, logged) in cases {
        let (_shared, base) = start("h1", false).await;
        let dir = TempDir::new().expect("dir");
        let mut ctx = touch_ctx(dir.path(), &base);
        let addr = free_addr();
        ctx.holder.health_listen = set.then_some(addr);
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        assert!(run_watch(&ctx, Some(1)).await.is_ok(), "{case}");
        drop(guard);
        let log = String::from_utf8_lossy(&capture.0.lock().expect("log")).to_string();
        assert_eq!(log.matches("health_listen not set").count(), logged, "{case}");
        if set {
            assert_eq!(fetch(addr, "/healthz").await.0, 200, "{case}");
            assert_eq!(fetch(addr, "/metrics").await.0, 200, "{case}");
        } else {
            assert!(tokio::net::TcpStream::connect(addr).await.is_err(), "{case}");
        }
    }
}

#[tokio::test]
async fn d2_2_healthz_reports_sync_staleness_and_reachability() {
    // (case, sealed, bundle down, vault reachable, status, stale, vault_reachable, synced)
    let cases = [
        ("synced", false, false, true, 200, false, true, true),
        ("stale render", false, true, true, 503, true, true, false),
        ("sealed", true, false, true, 503, true, true, false),
        ("unreachable", false, false, false, 503, true, false, false),
    ];
    for (case, sealed, bundle_down, reachable, status, stale, vault_reachable, synced) in cases {
        let addr = watched(sealed, bundle_down, reachable, 1).await;
        let (code, _, body) = fetch(addr, "/healthz").await;
        assert_eq!(code, status, "{case}");
        let json: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(json["stale"], stale, "{case}");
        assert_eq!(json["vault_reachable"], vault_reachable, "{case}");
        let last_sync = json["last_sync"].as_str();
        assert_eq!(last_sync.is_some(), synced, "{case}");
        if let Some(text) = last_sync {
            time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                .expect("rfc3339");
        }
    }
}

#[tokio::test]
async fn d2_3_metrics_count_renders_failures_stale_runs_and_cursor() {
    // (case, sealed, bundle down, iterations, renders, failed syncs, stale runs, cursor)
    let cases = [
        ("synced twice", false, false, 2, 2, 0, 0, 5),
        ("stale render", false, true, 1, 0, 1, 1, 0),
        ("sealed", true, false, 1, 0, 1, 0, 0),
    ];
    for (case, sealed, bundle_down, iterations, renders, failed, stale, cursor) in cases {
        let addr = watched(sealed, bundle_down, true, iterations).await;
        let (code, content_type, body) = fetch(addr, "/metrics").await;
        assert_eq!(code, 200, "{case}");
        assert!(content_type.starts_with("application/openmetrics-text"), "{case}");
        assert!(body.ends_with("# EOF\n"), "{case}");
        for line in [
            format!("cmgr_agent_renders_total {renders}"),
            format!("cmgr_agent_failed_syncs_total {failed}"),
            format!("cmgr_agent_stale_runs_total {stale}"),
            format!("cmgr_agent_rotation_cursor {cursor}"),
        ] {
            assert!(body.lines().any(|l| l == line), "{case}: {line}");
        }
        for secret in ["DB_PASSWORD", "fixture-secret-1", "db"] {
            assert!(!body.contains(secret), "{case}");
        }
    }
}
