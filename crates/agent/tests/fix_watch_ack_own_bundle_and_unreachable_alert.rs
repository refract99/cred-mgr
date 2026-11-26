use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cmd::render::{RenderOutcome, run_render};
use cred_mgr_agent::cmd::watch::run_watch;
use cred_mgr_agent::config::{AgentConfig, HolderConfig, NotifyConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::notify::{STALE_NOTICE_EVERY, StaleNotice, notify_stale_at, notify_unreachable_at};
use cred_mgr_agent::wrap;
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{
    BundleEntry, ChangeNotice, ChangeNotices, DeliveryMode, EntryKind, HolderBundle, HolderStatus,
    TokenResponse,
};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;
use time::OffsetDateTime;

mod common;

type Posts = Arc<Mutex<Vec<(String, String)>>>;
type Statuses = Arc<Mutex<Vec<HolderStatus>>>;

#[derive(Clone)]
struct Fake {
    holder: String,
    changes: Option<u16>,
    version: u64,
    statuses: Statuses,
}

async fn token_route() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-1".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    })
}

async fn changes_route(State(fake): State<Fake>) -> Response {
    if let Some(status) = fake.changes {
        let body = ErrorBody {
            code: "fixture".to_string(),
            message: "fixture".to_string(),
        };
        return (StatusCode::from_u16(status).expect("status"), Json(body)).into_response();
    }
    let notices = ChangeNotices {
        cursor: 5,
        notices: vec![ChangeNotice {
            credential: CredentialName::parse("db").expect("credential"),
            version: 2,
            holders: vec![HolderName::parse(&fake.holder).expect("holder")],
        }],
    };
    Json(notices).into_response()
}

async fn bundle_route(State(fake): State<Fake>) -> Json<HolderBundle> {
    Json(HolderBundle {
        version: fake.version,
        entries: vec![BundleEntry {
            name: "DB_PASSWORD".to_string(),
            kind: EntryKind::Secret,
            value: "fixture-secret-1".to_string(),
        }],
        env: BTreeMap::new(),
    })
}

async fn status_route(State(fake): State<Fake>, Json(status): Json<HolderStatus>) -> StatusCode {
    fake.statuses.lock().expect("statuses").push(status);
    StatusCode::NO_CONTENT
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{addr}")
}

async fn vault(holder: &str, changes: Option<u16>, version: u64) -> (Statuses, String) {
    let statuses: Statuses = Arc::default();
    let fake = Fake {
        holder: holder.to_string(),
        changes,
        version,
        statuses: statuses.clone(),
    };
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route("/v1/changes", get(changes_route))
        .route(&format!("/v1/holders/{holder}/bundle"), get(bundle_route))
        .route(&format!("/v1/holders/{holder}/status"), post(status_route))
        .with_state(fake);
    (statuses, serve(app).await)
}

async fn record(State(posts): State<Posts>, uri: Uri, body: String) -> StatusCode {
    posts.lock().expect("posts").push((uri.path().to_string(), body));
    StatusCode::OK
}

async fn ntfy() -> (Posts, String) {
    let posts: Posts = Arc::default();
    let app = Router::new().fallback(post(record)).with_state(posts.clone());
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
    wrap::load_or_create(dir, Some(&common::fake_creds(dir))).expect("wrap");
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

fn assert_unreachable_post(posts: &Posts, holder: &str) {
    let posts = posts.lock().expect("posts");
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].0, "/fixture-topic");
    let id = posts[0]
        .1
        .strip_prefix("cred-mgr: vault_unreachable (warn) evt ")
        .expect("prefix");
    assert_eq!(id.len(), 8);
    assert!(id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    assert!(!posts[0].1.contains(holder));
}

#[tokio::test]
async fn render_returns_the_rendered_version() {
    let holder = "j2-render";
    let dir = TempDir::new().expect("tmp");
    let (_, base) = vault(holder, None, 9).await;
    let ctx = context(dir.path(), &base, None, holder);
    assert!(matches!(run_render(&ctx).await, Ok(RenderOutcome::Fresh(9))));
    let (_, other) = vault(holder, None, 12).await;
    let ctx = HolderContext {
        client: VaultClient::with_base_url(&other, None).expect("client"),
        ..ctx
    };
    assert!(matches!(run_render(&ctx).await, Ok(RenderOutcome::Fresh(12))));
}

#[tokio::test]
async fn watch_acks_the_rendered_version() {
    let holder = "j2-ack";
    let dir = TempDir::new().expect("tmp");
    let (statuses, base) = vault(holder, None, 9).await;
    let ctx = context(dir.path(), &base, None, holder);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    let statuses = statuses.lock().expect("statuses");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].version, 9);
}

#[tokio::test]
async fn watch_alerts_on_5xx_once_per_window() {
    let holder = "j2-503";
    let dir = TempDir::new().expect("tmp");
    let (posts, ntfy_url) = ntfy().await;
    let (_, base) = vault(holder, Some(503), 9).await;
    let ctx = context(dir.path(), &base, Some(&ntfy_url), holder);
    assert!(run_watch(&ctx, Some(2)).await.is_ok());
    assert_unreachable_post(&posts, holder);
}

#[tokio::test]
async fn watch_alerts_on_transport_error() {
    let holder = "j2-closed";
    let dir = TempDir::new().expect("tmp");
    let (posts, ntfy_url) = ntfy().await;
    let ctx = context(dir.path(), "http://127.0.0.1:1", Some(&ntfy_url), holder);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert_unreachable_post(&posts, holder);
}

#[tokio::test]
async fn watch_does_not_alert_on_4xx() {
    let holder = "j2-403";
    let dir = TempDir::new().expect("tmp");
    let (posts, ntfy_url) = ntfy().await;
    let (_, base) = vault(holder, Some(403), 9).await;
    let ctx = context(dir.path(), &base, Some(&ntfy_url), holder);
    assert!(run_watch(&ctx, Some(1)).await.is_ok());
    assert!(posts.lock().expect("posts").is_empty());
}

#[tokio::test]
async fn unreachable_notice_rate_limit() {
    let (posts, ntfy_url) = ntfy().await;
    let name = HolderName::parse("j2-window").expect("name");
    let holder = holder_config(Path::new("/nonexistent"), &name);
    let cfg = config("http://127.0.0.1:1", Some(&ntfy_url), &holder);
    let t0 = OffsetDateTime::now_utc();
    assert_eq!(notify_unreachable_at(&cfg, &name, t0).await, StaleNotice::Sent);
    let t9 = t0 + time::Duration::minutes(9);
    assert_eq!(
        notify_unreachable_at(&cfg, &name, t9).await,
        StaleNotice::RateLimited
    );
    let t10 = t0 + STALE_NOTICE_EVERY;
    assert_eq!(notify_unreachable_at(&cfg, &name, t10).await, StaleNotice::Sent);
    assert_eq!(notify_stale_at(&cfg, &name, t0).await, StaleNotice::Sent);
    assert_eq!(posts.lock().expect("posts").len(), 3);
    let off = config("http://127.0.0.1:1", None, &holder);
    assert_eq!(notify_unreachable_at(&off, &name, t0).await, StaleNotice::Off);
}
