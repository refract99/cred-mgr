use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::api::EnrollResponse;
use cred_mgr_protocol::assertion::build_assertion;
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::build_dpop_proof;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::api::token::{admin_token_routes, token_routes};
use cred_mgr_vault::audit::{self, AuditEntry, AuditLog, AuditOutcome};
use cred_mgr_vault::principals::{confirm_fingerprint, issue_enrollment_code};
use cred_mgr_vault::settings::SettingsStore;
use cred_mgr_vault::state::{AppState, now};
use serde_json::json;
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

fn assertion_with_lifetime(key: &SoftwareKey, id: &PrincipalId, seconds: i64) -> String {
    let iat = now().unix_timestamp();
    let header = json!({"alg": "EdDSA", "typ": "JWT"});
    let claims = json!({
        "iss": id.as_str(),
        "sub": id.as_str(),
        "aud": AUD_AGENT,
        "iat": iat,
        "exp": iat + seconds,
        "jti": ulid::Ulid::generate().to_string(),
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

async fn set_setting(env: &Env, key: &str, value: serde_json::Value) {
    let conn = env.state.0.db.lock().await;
    SettingsStore::new(&conn).set(key, value, now()).unwrap();
}

async fn raw_setting(env: &Env, key: &str, value: serde_json::Value) {
    let conn = env.state.0.db.lock().await;
    conn.execute(
        "INSERT OR REPLACE INTO settings_current(key, value, version) VALUES (?1, ?2, 1)",
        rusqlite::params![key, serde_json::to_string(&value).unwrap()],
    )
    .unwrap();
}

async fn status_for(env: &Env, key: &SoftwareKey, id: &PrincipalId, seconds: i64) -> StatusCode {
    let a = assertion_with_lifetime(key, id, seconds);
    send(&env.agent, token_request(&a, Some(&proof(key)))).await.0
}

#[tokio::test]
async fn default_lifetime_refuses_61_seconds() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let id = &enrolled.principal_id;
    assert_eq!(status_for(&env, &key, id, 61).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status_for(&env, &key, id, 60).await, StatusCode::OK);
}

#[tokio::test]
async fn stored_short_lifetime_reads_as_60() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    {
        let conn = env.state.0.db.lock().await;
        assert!(
            SettingsStore::new(&conn)
                .set("assertion_lifetime_s", json!(30), now())
                .is_err()
        );
    }
    raw_setting(&env, "assertion_lifetime_s", json!(30)).await;
    let built = build_assertion(&key, &enrolled.principal_id, AUD_AGENT, now()).unwrap();
    let (status, _) = send(&env.agent, token_request(&built, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        status_for(&env, &key, &enrolled.principal_id, 61).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn longer_lifetime_is_capped_at_300() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let id = &enrolled.principal_id;
    set_setting(&env, "assertion_lifetime_s", json!(120)).await;
    assert_eq!(status_for(&env, &key, id, 120).await, StatusCode::OK);
    raw_setting(&env, "assertion_lifetime_s", json!(600)).await;
    assert_eq!(status_for(&env, &key, id, 300).await, StatusCode::OK);
    assert_eq!(status_for(&env, &key, id, 301).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_lifetime_falls_back_to_60() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let id = &enrolled.principal_id;
    for value in [json!(0), json!("x")] {
        raw_setting(&env, "assertion_lifetime_s", value).await;
        assert_eq!(status_for(&env, &key, id, 61).await, StatusCode::UNAUTHORIZED);
        assert_eq!(status_for(&env, &key, id, 60).await, StatusCode::OK);
    }
}

fn append_rows(state: &AppState, conn: &rusqlite::Connection, count: usize) {
    let log = AuditLog::new(conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0);
    for _ in 0..count {
        let entry = AuditEntry {
            principal: None,
            actor: "anonymous".to_string(),
            action: "test.append".to_string(),
            credential: None,
            holder: None,
            destination: None,
            outcome: AuditOutcome::Allowed,
            instance: None,
            caller: None,
        };
        log.append(&entry, now()).unwrap();
    }
}

#[tokio::test]
async fn checkpoint_every_setting_drives_checkpoints() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    SettingsStore::new(&conn)
        .set("audit_checkpoint_every", json!(2), now())
        .unwrap();
    let h = audit::head(&conn).unwrap().map_or(0, |c| c.seq);
    append_rows(&state, &conn, 2);
    let checkpoints = audit::checkpoints(&conn).unwrap();
    assert!(
        checkpoints
            .iter()
            .any(|c| (h + 1..=h + 2).contains(&c.seq) && c.seq % 2 == 0)
    );
    assert_eq!(
        audit::verify_chain(&conn, &state.0.chain_key, &state.0.vault_jwk).unwrap(),
        h + 2
    );
}

#[tokio::test]
async fn default_checkpoint_every_writes_none() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    let before = audit::checkpoints(&conn).unwrap().len();
    append_rows(&state, &conn, 3);
    assert_eq!(audit::checkpoints(&conn).unwrap().len(), before);
}

#[tokio::test]
async fn token_route_follows_checkpoint_every() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    set_setting(&env, "audit_checkpoint_every", json!(1)).await;
    let a = build_assertion(&key, &enrolled.principal_id, AUD_AGENT, now()).unwrap();
    let (status, _) = send(&env.agent, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::OK);
    let conn = env.state.0.db.lock().await;
    let last = audit::checkpoints(&conn).unwrap().last().unwrap().seq;
    assert_eq!(last, audit::head(&conn).unwrap().unwrap().seq);
}
