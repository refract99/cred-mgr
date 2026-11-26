use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::api::EnrollResponse;
use cred_mgr_protocol::assertion::build_assertion;
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::build_dpop_proof;
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::api::token::{admin_token_routes, token_routes};
use cred_mgr_vault::principals::{confirm_fingerprint, issue_enrollment_code};
use cred_mgr_vault::server::run_maintenance;
use cred_mgr_vault::settings::{
    DEFAULTS, SETTING_RANGES, SettingsError, SettingsStore, clamp_setting, setting_in_range,
};
use cred_mgr_vault::state::{AppState, now};
use rusqlite::Connection;
use serde_json::{Value, json};
use time::{Duration, PrimitiveDateTime};
use tower::ServiceExt;

const HOST: &str = "vault.test";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const TOKEN_URL: &str = "https://vault.test/v1/token";

struct Env {
    _dir: tempfile::TempDir,
    state: AppState,
    agent: Router,
    admin: Router,
}

fn env() -> Env {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let agent = token_routes().with_state(state.clone());
    let admin = admin_token_routes().with_state(state.clone());
    Env {
        _dir: dir,
        state,
        agent,
        admin,
    }
}

async fn send(router: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

async fn code_for(env: &Env, kind: PrincipalKind) -> String {
    let conn = env.state.0.db.lock().await;
    issue_enrollment_code(&conn, &env.state.0.hash_key, kind, "box", now(), 900)
        .unwrap()
        .code
}

fn enroll_request(code: &str, key: &SoftwareKey) -> Request<Body> {
    let body = serde_json::json!({
        "code": code,
        "public_jwk": key.public_jwk(),
        "host": HOST,
        "name": "box",
    });
    Request::post("/v1/enroll")
        .header("Host", HOST)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn enroll_with(router: &Router, code: &str, key: &SoftwareKey) -> (StatusCode, Vec<u8>) {
    send(router, enroll_request(code, key)).await
}

async fn enroll_ok(env: &Env, kind: PrincipalKind, key: &SoftwareKey) -> EnrollResponse {
    let code = code_for(env, kind).await;
    let router = if kind == PrincipalKind::Admin {
        &env.admin
    } else {
        &env.agent
    };
    let (status, body) = enroll_with(router, &code, key).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}

async fn confirm(env: &Env, enrolled: &EnrollResponse) {
    let conn = env.state.0.db.lock().await;
    confirm_fingerprint(&conn, &enrolled.principal_id, &enrolled.fingerprint, now()).unwrap();
}

fn token_request(assertion: &str, proof: Option<&str>) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", GRANT)
        .append_pair("assertion", assertion)
        .finish();
    token_request_body(body, proof)
}

fn token_request_body(body: String, proof: Option<&str>) -> Request<Body> {
    let mut builder = Request::post("/v1/token")
        .header("Host", HOST)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if let Some(proof) = proof {
        builder = builder.header("DPoP", proof);
    }
    builder.body(Body::from(body)).unwrap()
}

fn proof(key: &SoftwareKey) -> String {
    build_dpop_proof(key, "POST", TOKEN_URL, now(), None).unwrap()
}

async fn confirmed_holder(env: &Env) -> (SoftwareKey, EnrollResponse) {
    let key = generate_keypair(KeyAlg::EdDsa);
    let enrolled = enroll_ok(env, PrincipalKind::Holder, &key).await;
    confirm(env, &enrolled).await;
    (key, enrolled)
}

fn raw(conn: &Connection, key: &str, value: Value) {
    conn.execute(
        "INSERT OR REPLACE INTO settings_current(key, value, version) VALUES (?1, ?2, 1)",
        rusqlite::params![key, serde_json::to_string(&value).unwrap()],
    )
    .unwrap();
}

fn is_invalid(result: Result<u64, SettingsError>, key: &str) -> bool {
    matches!(result, Err(SettingsError::Invalid(k)) if k == key)
}

#[tokio::test]
async fn every_range_is_enforced() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    let store = SettingsStore::new(&conn);
    assert_eq!(SETTING_RANGES.len(), DEFAULTS.len());
    for (key, min, max) in SETTING_RANGES {
        assert!(is_invalid(store.set(key, json!(min - 1), now()), key));
        assert!(is_invalid(store.set(key, json!(max + 1), now()), key));
        assert!(store.set(key, json!(min), now()).is_ok());
        assert!(store.set(key, json!(max), now()).is_ok());
        assert!(setting_in_range(key, &json!(min)));
        assert!(!setting_in_range(key, &json!(max + 1)));
    }
    assert!(is_invalid(
        store.set("assertion_lifetime_s", json!("60"), now()),
        "assertion_lifetime_s"
    ));
    assert!(is_invalid(
        store.set("assertion_lifetime_s", json!(60.5), now()),
        "assertion_lifetime_s"
    ));
    assert!(store.set("proxy_grace_s", json!(0), now()).is_ok());
    assert!(store.set("ui_note", json!(-5), now()).is_ok());
    assert_eq!(clamp_setting("ui_note", json!(-5)), json!(-5));
}

#[tokio::test]
async fn stored_values_are_clamped_on_read() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    raw(&conn, "assertion_lifetime_s", json!(30));
    raw(&conn, "holder_token_ttl_s", json!(999_999));
    raw(&conn, "audit_retention_days", json!("x"));
    let store = SettingsStore::new(&conn);
    let expected = [
        ("assertion_lifetime_s", json!(60)),
        ("holder_token_ttl_s", json!(86400)),
        ("audit_retention_days", json!(365)),
    ];
    let all = store.all().unwrap();
    assert_eq!(all.values.len(), 13);
    for (key, value) in &expected {
        assert_eq!(&store.get(key).unwrap().unwrap().value, value);
        assert_eq!(&all.values.iter().find(|v| v.key == *key).unwrap().value, value);
    }
    assert!(store.history("assertion_lifetime_s").unwrap().is_empty());
}

#[tokio::test]
async fn clamped_lifetime_admits_clients() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    {
        let conn = env.state.0.db.lock().await;
        raw(&conn, "assertion_lifetime_s", json!(30));
    }
    let built = build_assertion(&key, &enrolled.principal_id, AUD_AGENT, now()).unwrap();
    let (status, _) = send(&env.agent, token_request(&built, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn confirm_window_is_clamped() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    raw(&conn, "confirm_revert_s", json!(i64::MAX));
    let t0 = now();
    let change = SettingsStore::new(&conn)
        .propose_change("agent_listen", json!("127.0.0.1:9556"), false, t0)
        .unwrap();
    assert_eq!(change.revert_at, t0 + Duration::seconds(3600));
}

#[tokio::test]
async fn revert_time_overflow_is_refused() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    let store = SettingsStore::new(&conn);
    let result = store.propose_change(
        "agent_listen",
        json!("127.0.0.1:9556"),
        false,
        PrimitiveDateTime::MAX.assume_utc(),
    );
    assert!(matches!(result, Err(SettingsError::Invalid(_))));
    assert!(store.pending().unwrap().is_empty());
}

#[tokio::test]
async fn huge_purge_retention_never_panics() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    {
        let conn = state.0.db.lock().await;
        let mut settings = SettingsStore::new(&conn).all().unwrap();
        for v in &mut settings.values {
            if v.key == "old_version_retention_days" {
                v.value = json!(i64::MAX);
            }
        }
        *state.0.settings_cache.write().unwrap() = settings;
    }
    let report = run_maintenance(&state, now()).await.unwrap();
    assert_eq!(report.purged, 0);
}
