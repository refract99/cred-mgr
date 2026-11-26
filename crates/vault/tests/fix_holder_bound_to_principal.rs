use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{DeliveryMode, EnrollStatus, HolderKind, HolderRecord};
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use cred_mgr_vault::api::delivery::delivery_routes;
use cred_mgr_vault::grants::HolderStore;
use cred_mgr_vault::principals::{
    ENROLL_CODE_TTL_S, PrincipalError, PrincipalStore, confirm_fingerprint, enroll, issue_enrollment_code,
};
use cred_mgr_vault::state::{AppState, now};
use tower::ServiceExt;

struct Caller {
    id: String,
    key: SoftwareKey,
    token: String,
}

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

async fn enrolled(state: &AppState, kind: PrincipalKind, name: &str) -> Caller {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let db = state.0.db.lock().await;
        let code =
            issue_enrollment_code(&db, &state.0.hash_key, kind, name, now(), ENROLL_CODE_TTL_S).unwrap();
        let principal = enroll(
            &db,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            "host-a",
            now(),
        )
        .unwrap();
        confirm_fingerprint(&db, &principal.id, &principal.fingerprint, now()).unwrap()
    };
    let iat = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: AUD_AGENT.to_string(),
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
    let token = issue_access_token(state.0.vault_signer.as_ref(), &claims).unwrap();
    Caller {
        id: principal.id.as_str().to_string(),
        key,
        token,
    }
}

fn request(
    method: &str,
    path: &str,
    query: &str,
    caller: Option<&Caller>,
    body: Option<Vec<u8>>,
) -> Request<Body> {
    let uri = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "vault.test")
        .header("content-type", "application/json");
    if let Some(caller) = caller {
        let proof = build_dpop_proof(
            &caller.key,
            method,
            &format!("https://vault.test{path}"),
            now(),
            Some(&access_token_hash(&caller.token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {}", caller.token))
            .header("dpop", proof);
    }
    builder.body(Body::from(body.unwrap_or_default())).unwrap()
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Bytes) {
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, bytes)
}

fn router(state: &AppState) -> Router {
    delivery_routes().with_state(state.clone())
}

async fn rows(state: &AppState, action: &str) -> Vec<(String, String, Option<String>)> {
    let db = state.0.db.lock().await;
    let mut stmt = db
        .prepare("SELECT actor, outcome, holder FROM audit_entries WHERE action = ?1 ORDER BY seq")
        .unwrap();
    stmt.query_map([action], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

async fn add_holder_row(state: &AppState, name: &str) {
    let db = state.0.db.lock().await;
    let record = HolderRecord {
        name: hn(name),
        host: "host-a".to_string(),
        kind: HolderKind::Service,
        env_path: "/tmp/fixture.env".to_string(),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        principal_id: None,
    };
    HolderStore::new(&db).add(&record, now()).unwrap();
}

async fn add_holder(state: &AppState, name: &str) -> Caller {
    add_holder_row(state, name).await;
    enrolled(state, PrincipalKind::Holder, name).await
}

async fn bind(state: &AppState, holder: &str, caller: &Caller) {
    let db = state.0.db.lock().await;
    HolderStore::new(&db)
        .set_principal(&hn(holder), &PrincipalId::parse(&caller.id).unwrap())
        .unwrap();
}

async fn bundle_status(app: &Router, holder: &str, caller: &Caller) -> StatusCode {
    let path = format!("/v1/holders/{holder}/bundle");
    call(app, request("GET", &path, "", Some(caller), None)).await.0
}

async fn route_statuses(app: &Router, holder: &str, caller: &Caller) -> Vec<StatusCode> {
    let base = format!("/v1/holders/{holder}");
    let status_body = serde_json::json!({
        "version": 1,
        "reload": {"result": "ok"},
        "health": {"result": "ok"},
    });
    let drift_body = serde_json::json!({
        "holder": holder,
        "missing": [],
        "unexpected": [],
        "changed": [],
        "unmanaged_copies": [],
    });
    let import_body = serde_json::json!({"entries": []});
    let json = |v: &serde_json::Value| Some(serde_json::to_vec(v).unwrap());
    let requests = vec![
        request("GET", &format!("{base}/bundle"), "", Some(caller), None),
        request("GET", "/v1/changes", "cursor=0&wait=0", Some(caller), None),
        request(
            "POST",
            &format!("{base}/status"),
            "",
            Some(caller),
            json(&status_body),
        ),
        request(
            "POST",
            &format!("{base}/import"),
            "",
            Some(caller),
            json(&import_body),
        ),
        request(
            "POST",
            &format!("{base}/drift"),
            "",
            Some(caller),
            json(&drift_body),
        ),
    ];
    let mut out = Vec::new();
    for req in requests {
        out.push(call(app, req).await.0);
    }
    out
}

#[tokio::test]
async fn name_match_without_binding_is_denied() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let app = router(&state);
    let p = add_holder(&state, "blog").await;
    let statuses = route_statuses(&app, "blog", &p).await;
    assert_eq!(statuses, vec![StatusCode::FORBIDDEN; 5]);
    let denied = rows(&state, "access.denied").await;
    assert_eq!(denied.len(), 5);
    for row in denied {
        assert_eq!(
            row,
            (p.id.clone(), "denied".to_string(), Some("blog".to_string()))
        );
    }
}

#[tokio::test]
async fn bound_principal_is_served() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let app = router(&state);
    let p = add_holder(&state, "blog").await;
    bind(&state, "blog", &p).await;
    assert_eq!(bundle_status(&app, "blog", &p).await, StatusCode::OK);
    assert!(rows(&state, "access.denied").await.is_empty());
}

#[tokio::test]
async fn another_principal_with_the_same_name_is_denied() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let app = router(&state);
    let p = add_holder(&state, "blog").await;
    bind(&state, "blog", &p).await;
    let q = enrolled(&state, PrincipalKind::Holder, "blog").await;
    assert_eq!(bundle_status(&app, "blog", &q).await, StatusCode::FORBIDDEN);
    let denied = rows(&state, "access.denied").await;
    assert_eq!(
        denied,
        vec![(q.id.clone(), "denied".to_string(), Some("blog".to_string()))]
    );
    assert_eq!(bundle_status(&app, "blog", &p).await, StatusCode::OK);
}

#[tokio::test]
async fn deleted_holder_needs_a_new_enrollment() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let app = router(&state);
    let p = add_holder(&state, "blog").await;
    bind(&state, "blog", &p).await;
    let p_id = PrincipalId::parse(&p.id).unwrap();
    let fingerprint = {
        let db = state.0.db.lock().await;
        let fingerprint = PrincipalStore::new(&db).get(&p_id).unwrap().fingerprint;
        HolderStore::new(&db).remove(&hn("blog")).unwrap();
        assert_eq!(
            PrincipalStore::new(&db).get(&p_id).unwrap().status,
            EnrollStatus::Revoked
        );
        fingerprint
    };
    add_holder_row(&state, "blog").await;
    {
        let db = state.0.db.lock().await;
        assert_eq!(HolderStore::new(&db).get(&hn("blog")).unwrap().principal_id, None);
        let err = confirm_fingerprint(&db, &p_id, &fingerprint, now()).unwrap_err();
        assert!(matches!(err, PrincipalError::NotActive));
    }
    assert_eq!(bundle_status(&app, "blog", &p).await, StatusCode::UNAUTHORIZED);
    let r = enrolled(&state, PrincipalKind::Holder, "blog").await;
    bind(&state, "blog", &r).await;
    assert_eq!(bundle_status(&app, "blog", &r).await, StatusCode::OK);
}
