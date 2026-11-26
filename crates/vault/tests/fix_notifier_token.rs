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
use cred_mgr_vault::notify::{
    Event, EventKind, NOTIFIER_TOKEN_KEY, NotifierConfig, Severity, load_token, store_token, write_config,
};
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::load_notifier;
use cred_mgr_vault::state::{AppState, now};
use serde_json::{Value, json};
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

const JS: &str = include_str!("../web/system.js");

fn auth_of(seen: &Seen) -> Option<String> {
    seen.lock().unwrap().last().unwrap().2.clone()
}

async fn post_token(state: &AppState, admin: &Actor, port: u16, token: &str) {
    let update = json!({
        "ntfy_url": format!("http://127.0.0.1:{port}"),
        "topic": "fixture-topic-1",
    });
    let (status, _) = call(state, admin, "POST", "/admin/v1/notifier", Some(update)).await;
    assert_eq!(status, StatusCode::OK);
    {
        let unseal = state.0.unseal.read().await;
        let conn = state.0.db.lock().await;
        store_token(&conn, unseal.key().unwrap(), Some(token)).unwrap();
    }
    state.0.notifier.set_token(Some(token.to_string()));
}

async fn token_row(state: &AppState) -> Option<Vec<u8>> {
    let conn = state.0.db.lock().await;
    conn.query_row(
        "SELECT sealed FROM server_keys WHERE name = ?1",
        [NOTIFIER_TOKEN_KEY],
        |r| r.get(0),
    )
    .ok()
}

async fn get_view(state: &AppState, admin: &Actor) -> NotifierView {
    let (status, text) = send(state, Some(admin), "GET", "/admin/v1/notifier", None).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_str(&text).unwrap()
}

fn event() -> Event {
    Event::new(EventKind::DriftFound, Severity::Warn)
}

#[tokio::test]
async fn posted_token_is_sealed_not_filed() {
    let (_dir, state, admin) = setup().await;
    let (port, seen) = fake_ntfy().await;
    let update = json!({
        "ntfy_url": "https://ntfy.example.test",
        "topic": "fixture-topic-1",
        "token": "fixture-token-1",
    });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/notifier", Some(update)).await;
    assert_eq!(status, StatusCode::OK);

    let text = std::fs::read_to_string(&state.0.bootstrap.notifier_config).unwrap();
    assert!(!text.contains("fixture-token-1"));
    assert!(!text.lines().any(|l| l.trim_start().starts_with("token")));
    let loaded = NotifierConfig::load(&state.0.bootstrap.notifier_config).unwrap();
    assert_eq!(loaded.token, None);

    let row = token_row(&state).await.unwrap();
    assert!(!row.windows(15).any(|w| w == b"fixture-token-1"));
    assert!(get_view(&state, &admin).await.token.set);

    let mut config = loaded;
    config.ntfy_url = Some(format!("http://127.0.0.1:{port}"));
    write_config(&state.0.bootstrap.notifier_config, &config).unwrap();
    config.token = Some("fixture-token-1".to_string());
    state.0.notifier.replace(&config);

    let errors = state.0.notifier.send(&event()).await;
    assert!(errors.is_empty());
    assert_eq!(auth_of(&seen).as_deref(), Some("Bearer fixture-token-1"));

    let (status, _) = call(&state, &admin, "POST", "/admin/v1/notifier/test", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(auth_of(&seen).as_deref(), Some("Bearer fixture-token-1"));
}

#[tokio::test]
async fn empty_token_clears_it() {
    let (_dir, state, admin) = setup().await;
    let (port, seen) = fake_ntfy().await;
    post_token(&state, &admin, port, "fixture-token-1").await;
    assert!(token_row(&state).await.is_some());

    let (status, _) = call(
        &state,
        &admin,
        "POST",
        "/admin/v1/notifier",
        Some(json!({ "token": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(token_row(&state).await.is_none());
    assert!(!get_view(&state, &admin).await.token.set);

    let errors = state.0.notifier.send(&event()).await;
    assert!(errors.is_empty());
    assert_eq!(auth_of(&seen), None);
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/notifier/test", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(auth_of(&seen), None);
}

#[tokio::test]
async fn sealed_vault_sends_without_token() {
    let (_dir, state, admin) = setup().await;
    let (port, seen) = fake_ntfy().await;
    post_token(&state, &admin, port, "fixture-token-1").await;

    let (status, _) = call(&state, &admin, "POST", "/admin/v1/seal", None).await;
    assert_eq!(status, StatusCode::OK);
    let errors = state.0.notifier.send(&event()).await;
    assert!(errors.is_empty());
    assert_eq!(auth_of(&seen), None);
}

#[tokio::test]
async fn load_notifier_migrates_a_filed_token() {
    let (_dir, state, _admin) = setup().await;
    let (port, seen) = fake_ntfy().await;
    let legacy = format!(
        "ntfy_url = \"http://127.0.0.1:{port}\"\ntopic = \"fixture-topic-2\"\ntoken = \"fixture-token-2\"\nui_url = \"https://vault.test\"\n"
    );
    std::fs::write(&state.0.bootstrap.notifier_config, legacy).unwrap();

    let notifier = {
        let unseal = state.0.unseal.read().await;
        let key = unseal.key().unwrap();
        let conn = state.0.db.lock().await;
        let notifier = load_notifier(&state.0.bootstrap, &conn, key);
        assert_eq!(
            load_token(&conn, key).unwrap().as_deref(),
            Some("fixture-token-2")
        );
        notifier
    };
    let text = std::fs::read_to_string(&state.0.bootstrap.notifier_config).unwrap();
    assert!(!text.contains("fixture-token-2"));
    assert!(!text.lines().any(|l| l.trim_start().starts_with("token")));
    assert!(text.contains("fixture-topic-2"));

    let errors = notifier.send(&event()).await;
    assert!(errors.is_empty());
    assert_eq!(auth_of(&seen).as_deref(), Some("Bearer fixture-token-2"));
}

#[test]
fn system_js_never_echoes_the_topic_object() {
    assert!(!JS.contains("String("));
    assert!(!JS.contains("${config.topic"));
    assert!(!JS.contains("config.topic +"));
    assert!(JS.contains("topicInput.value !== ''"));
    assert!(JS.contains("config.topic && config.topic.set"));
}
