use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::verify_access_token;
use cred_mgr_protocol::api::{EnrollResponse, EnrollStatus, TokenResponse};
use cred_mgr_protocol::assertion::build_assertion;
use cred_mgr_protocol::claims::{AUD_ADMIN, AUD_AGENT};
use cred_mgr_protocol::dpop::build_dpop_proof;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::api::token::{admin_token_routes, token_routes};
use cred_mgr_vault::audit::{self, AuditOutcome};
use cred_mgr_vault::principals::{confirm_fingerprint, human_id, issue_enrollment_code};
use cred_mgr_vault::state::{AppState, now};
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

fn assertion(key: &SoftwareKey, id: &PrincipalId, aud: &str) -> String {
    build_assertion(key, id, aud, now()).unwrap()
}

async fn confirmed_holder(env: &Env) -> (SoftwareKey, EnrollResponse) {
    let key = generate_keypair(KeyAlg::EdDsa);
    let enrolled = enroll_ok(env, PrincipalKind::Holder, &key).await;
    confirm(env, &enrolled).await;
    (key, enrolled)
}

async fn confirmed_admin(env: &Env) -> (SoftwareKey, EnrollResponse) {
    let key = generate_keypair(KeyAlg::EdDsa);
    let enrolled = enroll_ok(env, PrincipalKind::Admin, &key).await;
    confirm(env, &enrolled).await;
    (key, enrolled)
}

#[tokio::test]
async fn enroll_with_valid_holder_code() {
    let env = env();
    let key = generate_keypair(KeyAlg::EdDsa);
    let enrolled = enroll_ok(&env, PrincipalKind::Holder, &key).await;
    assert_eq!(enrolled.status, EnrollStatus::Pending);
    assert_eq!(enrolled.fingerprint, jwk_thumbprint(&key.public_jwk()));
    assert!(enrolled.principal_id.as_str().starts_with("hld_"));

    let req = Request::get(format!("/v1/enroll/{}", enrolled.principal_id.as_str()))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&env.agent, req).await;
    assert_eq!(status, StatusCode::OK);
    let polled: EnrollResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(polled.status, EnrollStatus::Pending);
    assert_eq!(polled.principal_id, enrolled.principal_id);
}

#[tokio::test]
async fn enroll_code_is_single_use() {
    let env = env();
    let code = code_for(&env, PrincipalKind::Holder).await;
    let (first, _) = enroll_with(&env.agent, &code, &generate_keypair(KeyAlg::EdDsa)).await;
    assert_eq!(first, StatusCode::OK);
    let (second, body) = enroll_with(&env.agent, &code, &generate_keypair(KeyAlg::EdDsa)).await;
    assert_eq!(second, StatusCode::UNAUTHORIZED);
    assert!(!String::from_utf8_lossy(&body).contains(&code));
}

#[tokio::test]
async fn enroll_status_unknown_id_is_404() {
    let env = env();
    let unknown = PrincipalId::new(PrincipalKind::Holder);
    let req = Request::get(format!("/v1/enroll/{}", unknown.as_str()))
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(&env.agent, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let bad = Request::get("/v1/enroll/not-an-id").body(Body::empty()).unwrap();
    let (status, _) = send(&env.agent, bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn token_before_confirm_is_401() {
    let env = env();
    let key = generate_keypair(KeyAlg::EdDsa);
    let enrolled = enroll_ok(&env, PrincipalKind::Holder, &key).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, _) = send(&env.agent, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_after_confirm_is_bound_to_the_key() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, body) = send(&env.agent, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::OK);
    let token: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(token.token_type, "DPoP");
    assert_eq!(token.expires_in, 600);
    let claims = verify_access_token(&token.access_token, &env.state.0.vault_jwk, AUD_AGENT, now()).unwrap();
    assert_eq!(claims.cnf.jkt, enrolled.fingerprint);
    assert_eq!(claims.cmgr_host, HOST);
    assert_eq!(claims.act.sub, enrolled.principal_id);
}

#[tokio::test]
async fn missing_dpop_header_is_401() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, _) = send(&env.agent, token_request(&a, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn wrong_grant_type_is_400_and_not_audited() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("assertion", &a)
        .finish();
    let (status, bytes) = send(&env.agent, token_request_body(body, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["code"], "bad_request");
    let conn = env.state.0.db.lock().await;
    let rows = audit::list(&conn, 0, 100).unwrap();
    assert!(rows.iter().all(|r| r.entry.action != "token.issue"));
}

#[tokio::test]
async fn replayed_assertion_is_401() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (first, _) = send(&env.agent, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(first, StatusCode::OK);
    let (second, _) = send(&env.agent, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(second, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_code_enrolls_only_on_admin_listener() {
    let env = env();
    let code = code_for(&env, PrincipalKind::Admin).await;
    let (status, _) = enroll_with(&env.agent, &code, &generate_keypair(KeyAlg::EdDsa)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let key = generate_keypair(KeyAlg::EdDsa);
    let (status, body) = enroll_with(&env.admin, &code, &key).await;
    assert_eq!(status, StatusCode::OK);
    let enrolled: EnrollResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(enrolled.status, EnrollStatus::Pending);
    assert!(enrolled.principal_id.as_str().starts_with("adm_"));
}

#[tokio::test]
async fn holder_code_on_admin_listener_is_403() {
    let env = env();
    let code = code_for(&env, PrincipalKind::Holder).await;
    let (status, _) = enroll_with(&env.admin, &code, &generate_keypair(KeyAlg::EdDsa)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = enroll_with(&env.agent, &code, &generate_keypair(KeyAlg::EdDsa)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn holder_request_on_admin_listener_is_403() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_ADMIN);
    let (status, _) = send(&env.admin, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_request_on_agent_listener_is_403() {
    let env = env();
    let (key, enrolled) = confirmed_admin(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, _) = send(&env.agent, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn proof_from_another_key_is_401() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let other = generate_keypair(KeyAlg::EdDsa);
    let a = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, _) = send(&env.agent, token_request(&a, Some(&proof(&other)))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_flow_gets_relaxed_ttl() {
    let env = env();
    let (key, enrolled) = confirmed_admin(&env).await;
    let a = assertion(&key, &enrolled.principal_id, AUD_ADMIN);
    let (status, body) = send(&env.admin, token_request(&a, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::OK);
    let token: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(token.expires_in, 3600);
    let claims = verify_access_token(&token.access_token, &env.state.0.vault_jwk, AUD_ADMIN, now()).unwrap();
    assert_eq!(claims.act.sub, enrolled.principal_id);
}

#[tokio::test]
async fn audit_records_outcomes_without_the_assertion() {
    let env = env();
    let (key, enrolled) = confirmed_holder(&env).await;
    let good = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, _) = send(&env.agent, token_request(&good, Some(&proof(&key)))).await;
    assert_eq!(status, StatusCode::OK);
    let bad = assertion(&key, &enrolled.principal_id, AUD_AGENT);
    let (status, _) = send(&env.agent, token_request(&bad, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let conn = env.state.0.db.lock().await;
    let rows = audit::list(&conn, 0, 100).unwrap();
    let token_rows = || rows.iter().filter(|r| r.entry.action == "token.issue");
    assert!(token_rows().any(|r| r.entry.outcome == AuditOutcome::Allowed));
    assert!(token_rows().any(|r| r.entry.outcome == AuditOutcome::Denied));
    assert!(rows.iter().any(|r| r.entry.action == "principal.enroll"));
    for row in &rows {
        let fields = format!("{:?}", row.entry);
        assert!(!fields.contains(&good));
        assert!(!fields.contains(&bad));
    }
}

#[tokio::test]
async fn d4_2_tokens_name_the_human_as_sub_and_the_caller_as_act_sub() {
    let env = env();
    let human = {
        let conn = env.state.0.db.lock().await;
        human_id(&conn).unwrap().unwrap()
    };
    let cases = [
        (PrincipalKind::Holder, AUD_AGENT),
        (PrincipalKind::Admin, AUD_ADMIN),
    ];
    for (kind, aud) in cases {
        let key = generate_keypair(KeyAlg::EdDsa);
        let enrolled = enroll_ok(&env, kind, &key).await;
        confirm(&env, &enrolled).await;
        let router = if aud == AUD_ADMIN { &env.admin } else { &env.agent };
        let a = assertion(&key, &enrolled.principal_id, aud);
        let (status, body) = send(router, token_request(&a, Some(&proof(&key)))).await;
        assert_eq!(status, StatusCode::OK, "{kind:?}");
        let token: TokenResponse = serde_json::from_slice(&body).unwrap();
        let claims = verify_access_token(&token.access_token, &env.state.0.vault_jwk, aud, now()).unwrap();
        assert_eq!(claims.sub, human, "{kind:?}");
        assert_eq!(claims.act.sub, enrolled.principal_id, "{kind:?}");
        let payload = token.access_token.split('.').nth(1).unwrap();
        let raw: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        assert!(raw["sub"].as_str().unwrap().starts_with("usr_"), "{kind:?}");
        assert_eq!(raw["act"]["sub"], enrolled.principal_id.as_str(), "{kind:?}");
        assert!(raw.get("principal").is_none(), "{kind:?}");
    }
}
