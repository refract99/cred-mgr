use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request as AxumRequest, State};
use axum::http::{Request, StatusCode};
use axum::routing::any;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::api::admin_system::NotifierView;
use cred_mgr_vault::notify::{Event, EventKind, NotifierConfig, Severity};
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::load_notifier;
use cred_mgr_vault::state::{AppState, now};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

struct Actor {
    token: String,
    key: SoftwareKey,
}

fn token_for(state: &AppState, principal: &Principal, key: &SoftwareKey) -> String {
    let iat = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: AUD_ADMIN.to_string(),
        iat,
        exp: iat + 600,
        jti: ulid::Ulid::generate().to_string(),
        act: Act {
            sub: principal.id.clone(),
        },
        cmgr_kind: principal.kind,
        cmgr_host: principal.host.clone(),
        cnf: Cnf {
            jkt: jwk_thumbprint(&key.public_jwk()),
        },
    };
    issue_access_token(state.0.vault_signer.as_ref(), &claims).unwrap()
}

async fn actor(state: &AppState, kind: PrincipalKind) -> Actor {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let conn = state.0.db.lock().await;
        let code = issue_enrollment_code(&conn, &state.0.hash_key, kind, "operator", now(), 900).unwrap();
        let pending = enroll(
            &conn,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            "node1",
            now(),
        )
        .unwrap();
        confirm_fingerprint(&conn, &pending.id, &pending.fingerprint, now()).unwrap()
    };
    let token = token_for(state, &principal, &key);
    Actor { token, key }
}

async fn send(
    state: &AppState,
    who: Option<&Actor>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "vault.test");
    if let Some(who) = who {
        let bare = path.split('?').next().unwrap();
        let proof = build_dpop_proof(
            &who.key,
            method,
            &format!("https://vault.test{bare}"),
            now(),
            Some(&access_token_hash(&who.token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {}", who.token))
            .header("dpop", proof);
    }
    let request = match body {
        Some(value) => builder
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = build_admin_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn call(
    state: &AppState,
    who: &Actor,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, text) = send(state, Some(who), method, path, body).await;
    let value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap()
    };
    (status, value)
}

async fn setup() -> (TempDir, AppState, Actor) {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = actor(&state, PrincipalKind::Admin).await;
    (dir, state, admin)
}

type Seen = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

async fn record(State(seen): State<Seen>, request: AxumRequest) -> StatusCode {
    let (parts, body) = request.into_parts();
    let auth = parts
        .headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    seen.lock().unwrap().push((
        parts.method.to_string(),
        parts.uri.path().to_string(),
        auth,
        String::from_utf8_lossy(&bytes).into_owned(),
    ));
    StatusCode::OK
}

async fn fake_ntfy() -> (u16, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new().fallback(any(record)).with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (port, seen)
}

fn write_stale(state: &AppState, port: u16) {
    let text = format!(
        "ntfy_url = \"http://127.0.0.1:{port}\"\ntopic = \"fixture-topic-8\"\nui_url = \"https://stale.example/ui\"\n"
    );
    std::fs::write(&state.0.bootstrap.notifier_config, text).unwrap();
}

#[test]
fn a_file_without_ui_url_loads() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("notifier.toml");
    std::fs::write(
        &path,
        "ntfy_url = \"https://ntfy.example\"\ntopic = \"fixture-topic-7\"\n",
    )
    .unwrap();
    let config = NotifierConfig::load(&path).unwrap();
    assert_eq!(config.topic.as_deref(), Some("fixture-topic-7"));
}

#[tokio::test]
async fn load_notifier_uses_and_files_the_bootstrap_ui_url() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let (port, seen) = fake_ntfy().await;
    write_stale(&state, port);
    let notifier = {
        let unseal = state.0.unseal.read().await;
        let key = unseal.key().unwrap();
        let conn = state.0.db.lock().await;
        load_notifier(&state.0.bootstrap, &conn, key)
    };
    let ev = Event::new(EventKind::DriftFound, Severity::Warn);
    let errors = notifier.send(&ev).await;
    assert!(errors.is_empty());
    let body = seen.lock().unwrap().last().unwrap().3.clone();
    assert!(body.contains(&format!("https://vault.test/ui/events/{}", ev.id)));
    assert!(!body.contains("stale.example"));
    let filed = std::fs::read_to_string(&state.0.bootstrap.notifier_config).unwrap();
    assert!(!filed.contains("stale.example"));
    assert!(filed.contains("fixture-topic-8"));
}

#[tokio::test]
async fn the_admin_view_shows_the_bootstrap_ui_url() {
    let (dir, state, admin) = setup().await;
    let _keep = dir;
    let (port, _seen) = fake_ntfy().await;
    write_stale(&state, port);
    let (status, value) = call(&state, &admin, "GET", "/admin/v1/notifier", None).await;
    assert_eq!(status, StatusCode::OK);
    let view: NotifierView = serde_json::from_value(value).unwrap();
    assert_eq!(view.ui_url, "https://vault.test/ui");
}
