use axum::body::Body;
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::{build_admin_router, build_agent_router};
use cred_mgr_vault::session::SessionStore;
use cred_mgr_vault::state::{AppState, now};
use tempfile::TempDir;
use tower::ServiceExt;

struct Actor {
    id: PrincipalId,
    token: String,
    key: SoftwareKey,
}

type Row = (String, Option<String>, String, Option<String>, Option<String>);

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
    Actor {
        id: principal.id,
        token,
        key,
    }
}

/// `proof_key` signs the DPoP proof; `None` uses the actor's own key.
async fn send(
    state: &AppState,
    who: Option<&Actor>,
    proof_key: Option<&SoftwareKey>,
    method: &str,
    path: &str,
) -> StatusCode {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "vault.test");
    if let Some(who) = who {
        let proof = build_dpop_proof(
            proof_key.unwrap_or(&who.key),
            method,
            &format!("https://vault.test{path}"),
            now(),
            Some(&access_token_hash(&who.token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {}", who.token))
            .header("dpop", proof);
    }
    let request = builder.body(Body::empty()).unwrap();
    build_admin_router(state.clone())
        .oneshot(request)
        .await
        .unwrap()
        .status()
}

async fn denials(state: &AppState) -> Vec<Row> {
    let conn = state.0.db.lock().await;
    let mut stmt = conn
        .prepare(
            "SELECT actor, principal, outcome, destination, holder FROM audit_entries \
             WHERE action = 'access.denied' ORDER BY seq",
        )
        .unwrap();
    stmt.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })
    .unwrap()
    .collect::<Result<Vec<_>, _>>()
    .unwrap()
}

#[tokio::test]
async fn missing_token_on_admin_route_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let status = send(&state, None, None, "GET", "/admin/v1/settings").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let rows = denials(&state).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "unknown");
    assert_eq!(rows[0].1, None);
    assert_eq!(rows[0].2, "denied");
    assert_eq!(rows[0].3.as_deref(), Some("listener:admin"));
}

#[tokio::test]
async fn holder_token_on_admin_route_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let holder = actor(&state, PrincipalKind::Holder).await;
    let status = send(&state, Some(&holder), None, "GET", "/admin/v1/settings").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let rows = denials(&state).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, holder.id.as_str());
    assert_eq!(rows[0].3.as_deref(), Some("listener:admin"));
}

#[tokio::test]
async fn proof_from_another_key_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = actor(&state, PrincipalKind::Admin).await;
    let other = generate_keypair(KeyAlg::EdDsa);
    let status = send(&state, Some(&admin), Some(&other), "GET", "/admin/v1/settings").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let rows = denials(&state).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, admin.id.as_str());
    let columns = [
        Some(rows[0].0.clone()),
        rows[0].1.clone(),
        Some(rows[0].2.clone()),
        rows[0].3.clone(),
        rows[0].4.clone(),
    ];
    for column in columns.into_iter().flatten() {
        assert!(!column.contains(&admin.token));
    }
}

#[tokio::test]
async fn bad_csrf_session_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = actor(&state, PrincipalKind::Admin).await;
    let session = {
        let db = state.0.db.lock().await;
        SessionStore::open(&db, &state.0.hash_key)
            .unwrap()
            .create(&admin.id, now())
            .unwrap()
    };
    let request = Request::builder()
        .method("POST")
        .uri("/admin/v1/settings")
        .header("host", "vault.test")
        .header("cookie", format!("cmgr_session={}", session.id))
        .body(Body::empty())
        .unwrap();
    let status = build_admin_router(state.clone())
        .oneshot(request)
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let rows = denials(&state).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "unknown");
    assert_eq!(rows[0].1, None);
    assert_eq!(rows[0].3.as_deref(), Some("listener:admin"));
}

#[tokio::test]
async fn allowed_admin_request_writes_no_denial() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = actor(&state, PrincipalKind::Admin).await;
    let status = send(&state, Some(&admin), None, "GET", "/admin/v1/settings").await;
    assert_eq!(status, StatusCode::OK);
    assert!(denials(&state).await.is_empty());
}

#[tokio::test]
async fn agent_denial_names_the_agent_listener() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let request = Request::builder()
        .method("GET")
        .uri("/v1/holders/hooks/bundle")
        .header("host", "vault.test")
        .body(Body::empty())
        .unwrap();
    let status = build_agent_router(state.clone())
        .oneshot(request)
        .await
        .unwrap()
        .status();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let rows = denials(&state).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].3.as_deref(), Some("listener:agent"));
    assert_eq!(rows[0].4.as_deref(), Some("hooks"));
}
