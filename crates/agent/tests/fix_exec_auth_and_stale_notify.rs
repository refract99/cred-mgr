use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cmd::exec::run_exec;
use cred_mgr_agent::cmd::render::{RenderOutcome, run_render};
use cred_mgr_agent::config::{AgentConfig, AgentError, HolderConfig, NotifyConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::notify::{STALE_NOTICE_EVERY, StaleNotice, notify_stale_at};
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{DeliveryMode, TokenResponse};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;
use time::OffsetDateTime;

type Posts = Arc<Mutex<Vec<(String, String)>>>;

async fn token_route() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-1".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    })
}

async fn failing_route(State(status): State<u16>) -> Response {
    let body = ErrorBody {
        code: "fixture".to_string(),
        message: "fixture".to_string(),
    };
    (StatusCode::from_u16(status).expect("status"), Json(body)).into_response()
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{addr}")
}

async fn vault(holder: &str, status: u16) -> String {
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route(&format!("/v1/holders/{holder}/bundle"), get(failing_route))
        .with_state(status);
    serve(app).await
}

async fn record(State((posts, status)): State<(Posts, u16)>, uri: Uri, body: String) -> StatusCode {
    posts.lock().expect("posts").push((uri.path().to_string(), body));
    StatusCode::from_u16(status).expect("status")
}

async fn ntfy(status: u16) -> (Posts, String) {
    let posts: Posts = Arc::default();
    let app = Router::new()
        .fallback(post(record))
        .with_state((posts.clone(), status));
    (posts, serve(app).await)
}

fn config(base: &str, ntfy_url: Option<&str>, holder: &HolderConfig) -> AgentConfig {
    AgentConfig {
        vault_url: base.to_string(),
        ca_pem: None,
        systemd_creds: None,
        notify: ntfy_url.map(|u| NotifyConfig {
            ntfy_url: u.to_string(),
            topic: "fixture-topic".into(),
        }),
        holders: vec![holder.clone()],
        scan_roots: Vec::new(),
    }
}

fn holder_config(dir: &Path, name: &HolderName) -> HolderConfig {
    HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join("app/.env"),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        health_listen: None,
    }
}

fn context(dir: &Path, base: &str, ntfy_url: Option<&str>, holder_name: &str) -> HolderContext {
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse(holder_name).expect("name");
    std::fs::create_dir_all(dir.join("app")).expect("app dir");
    let holder = holder_config(dir, &name);
    HolderContext {
        agent: config(base, ntfy_url, &holder),
        holder,
        identity: HolderIdentity {
            holder: name,
            principal: PrincipalId::new(PrincipalKind::Holder),
            signer,
        },
        client: VaultClient::with_base_url(base, None).expect("client"),
    }
}

fn touch_argv(dir: &Path) -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        format!("touch {}/ran", dir.display()),
    ]
}

async fn exec_refused(holder: &str, status: u16) {
    let dir = TempDir::new().expect("tmp");
    let (posts, ntfy_url) = ntfy(200).await;
    let base = vault(holder, status).await;
    let ctx = context(dir.path(), &base, Some(&ntfy_url), holder);
    let result = run_exec(&ctx, &touch_argv(dir.path())).await;
    assert!(matches!(result, Err(AgentError::Api { status: s, .. }) if s == status));
    assert!(!dir.path().join("ran").exists());
    assert!(posts.lock().expect("posts").is_empty());
}

#[tokio::test]
async fn exec_401_does_not_run_or_notify() {
    exec_refused("g7-exec-401", 401).await;
}

#[tokio::test]
async fn exec_403_does_not_run_or_notify() {
    exec_refused("g7-exec-403", 403).await;
}

#[tokio::test]
async fn exec_503_without_cache_notifies_once() {
    let holder = "g7-exec-503";
    let dir = TempDir::new().expect("tmp");
    let (posts, ntfy_url) = ntfy(200).await;
    let base = vault(holder, 503).await;
    let ctx = context(dir.path(), &base, Some(&ntfy_url), holder);
    let result = run_exec(&ctx, &touch_argv(dir.path())).await;
    assert!(result.is_err());
    assert!(!dir.path().join("ran").exists());
    let posts = posts.lock().expect("posts");
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].0, "/fixture-topic");
    let id = posts[0]
        .1
        .strip_prefix("cred-mgr: stale_render (warn) evt ")
        .expect("prefix");
    assert_eq!(id.len(), 8);
    assert!(id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    assert!(!posts[0].1.contains(holder));
}

#[tokio::test]
async fn render_503_notifies_once_then_rate_limits() {
    let holder = "g7-render-503";
    let dir = TempDir::new().expect("tmp");
    let (posts, ntfy_url) = ntfy(200).await;
    let base = vault(holder, 503).await;
    let ctx = context(dir.path(), &base, Some(&ntfy_url), holder);
    assert_eq!(run_render(&ctx).await.expect("render"), RenderOutcome::Stale);
    assert_eq!(posts.lock().expect("posts").len(), 1);
    assert_eq!(run_render(&ctx).await.expect("render"), RenderOutcome::Stale);
    assert_eq!(posts.lock().expect("posts").len(), 1);
}

fn bare(url: Option<&str>, name: &str) -> (AgentConfig, HolderName) {
    let name = HolderName::parse(name).expect("name");
    let holder = holder_config(Path::new("/nonexistent"), &name);
    (config("http://127.0.0.1:1", url, &holder), name)
}

#[tokio::test]
async fn notify_off_without_config() {
    let (cfg, name) = bare(None, "g7-off");
    let got = notify_stale_at(&cfg, &name, OffsetDateTime::now_utc()).await;
    assert_eq!(got, StaleNotice::Off);
}

#[tokio::test]
async fn notify_rate_limit_window() {
    let (posts, ntfy_url) = ntfy(200).await;
    let (cfg, name) = bare(Some(&ntfy_url), "g7-window-a");
    let (_, other) = bare(Some(&ntfy_url), "g7-window-b");
    let t0 = OffsetDateTime::now_utc();
    assert_eq!(notify_stale_at(&cfg, &name, t0).await, StaleNotice::Sent);
    let t9 = t0 + time::Duration::minutes(9);
    assert_eq!(notify_stale_at(&cfg, &name, t9).await, StaleNotice::RateLimited);
    let t10 = t0 + STALE_NOTICE_EVERY;
    assert_eq!(notify_stale_at(&cfg, &name, t10).await, StaleNotice::Sent);
    assert_eq!(notify_stale_at(&cfg, &other, t0).await, StaleNotice::Sent);
    assert_eq!(posts.lock().expect("posts").len(), 3);
}

#[tokio::test]
async fn notify_failed_on_server_error() {
    let (_posts, ntfy_url) = ntfy(500).await;
    let (cfg, name) = bare(Some(&ntfy_url), "g7-fail-500");
    let got = notify_stale_at(&cfg, &name, OffsetDateTime::now_utc()).await;
    assert_eq!(got, StaleNotice::Failed);
}

#[tokio::test]
async fn notify_failed_on_closed_port() {
    let (cfg, name) = bare(Some("http://127.0.0.1:1"), "g7-fail-closed");
    let got = notify_stale_at(&cfg, &name, OffsetDateTime::now_utc()).await;
    assert_eq!(got, StaleNotice::Failed);
}
