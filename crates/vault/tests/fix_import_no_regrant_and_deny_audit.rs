use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{
    DeliveryMode, EntryKind, HolderBundle, HolderKind, HolderRecord, ImportEntry, ImportRequest, ImportResult,
};
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalKind};
use cred_mgr_vault::api::delivery::delivery_routes;
use cred_mgr_vault::grants::{Grant, GrantStore, HolderStore};
use cred_mgr_vault::principals::{ENROLL_CODE_TTL_S, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use tempfile::TempDir;
use tower::ServiceExt;

const SHARED_1: &str = "fixture-secret-1";
const SHARED_2: &str = "fixture-secret-2";

struct Caller {
    id: String,
    key: SoftwareKey,
    token: String,
}

fn cn(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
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
        let confirmed = confirm_fingerprint(&db, &principal.id, &principal.fingerprint, now()).unwrap();
        if kind == PrincipalKind::Holder {
            HolderStore::new(&db)
                .set_principal(&hn(name), &confirmed.id)
                .unwrap();
        }
        confirmed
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

async fn add_holder(state: &AppState, name: &str) -> Caller {
    {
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
    enrolled(state, PrincipalKind::Holder, name).await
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

async fn import(app: &Router, holder: &str, caller: &Caller, entries: &[(&str, &str)]) -> ImportResult {
    let body = ImportRequest {
        entries: entries
            .iter()
            .map(|(name, value)| ImportEntry {
                name: (*name).to_string(),
                kind: EntryKind::Secret,
                value: (*value).to_string(),
            })
            .collect(),
    };
    let req = request(
        "POST",
        &format!("/v1/holders/{holder}/import"),
        "",
        Some(caller),
        Some(serde_json::to_vec(&body).unwrap()),
    );
    let (status, bytes) = call(app, req).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&bytes).unwrap()
}

async fn revoke(state: &AppState, holder: &str) {
    let db = state.0.db.lock().await;
    GrantStore::new(&db)
        .revoke(&hn(holder), &cn("fixture_shared"), now())
        .unwrap();
}

async fn holders_of(state: &AppState) -> Vec<HolderName> {
    let db = state.0.db.lock().await;
    GrantStore::new(&db).holders_of(&cn("fixture_shared")).unwrap()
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

async fn all_rows_text(state: &AppState) -> String {
    let db = state.0.db.lock().await;
    let mut stmt = db
        .prepare(
            "SELECT COALESCE(principal, '') || actor || action || COALESCE(holder, '') FROM audit_entries",
        )
        .unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>()
        .join("\n")
}

async fn bundle_len(app: &Router, holder: &str, caller: &Caller) -> usize {
    let (status, bytes) = call(
        app,
        request(
            "GET",
            &format!("/v1/holders/{holder}/bundle"),
            "",
            Some(caller),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bundle: HolderBundle = serde_json::from_slice(&bytes).unwrap();
    bundle.entries.len()
}

#[tokio::test]
async fn revoked_holder_cannot_regrant_itself() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    let first = import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    assert_eq!(first.created, vec!["fixture_shared".to_string()]);
    revoke(&state, "blog").await;
    let again = import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    assert_eq!(again.conflicts, vec!["fixture_shared".to_string()]);
    assert!(again.created.is_empty() && again.deduped.is_empty());
    assert!(holders_of(&state).await.is_empty());
    assert_eq!(bundle_len(&app, "blog", &blog).await, 0);
    let imports = rows(&state, "credential.import").await;
    assert_eq!(imports.last().unwrap().1, "denied");
}

#[tokio::test]
async fn never_granted_holder_is_still_deduped() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    let app = router(&state);
    import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    let second = import(&app, "hooks", &hooks, &[("FIXTURE_SHARED", SHARED_1)]).await;
    assert_eq!(second.deduped, vec!["fixture_shared".to_string()]);
    assert_eq!(holders_of(&state).await, vec![hn("blog"), hn("hooks")]);
}

#[tokio::test]
async fn admin_grant_clears_the_revoke() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    revoke(&state, "blog").await;
    {
        let db = state.0.db.lock().await;
        let store = GrantStore::new(&db);
        assert!(store.was_revoked(&hn("blog"), &cn("fixture_shared")).unwrap());
        let grant = Grant {
            holder: hn("blog"),
            credential: cn("fixture_shared"),
            mode: DeliveryMode::Render,
            destinations: vec![],
            created: now(),
        };
        store.grant(&grant, now()).unwrap();
        assert!(!store.was_revoked(&hn("blog"), &cn("fixture_shared")).unwrap());
        store.revoke(&hn("blog"), &cn("fixture_shared"), now()).unwrap();
        store.grant(&grant, now()).unwrap();
        assert!(!store.was_revoked(&hn("blog"), &cn("fixture_shared")).unwrap());
    }
    let again = import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    assert_eq!(again.deduped, vec!["fixture_shared".to_string()]);
}

#[tokio::test]
async fn different_value_is_a_conflict_and_keeps_the_value() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let cassie = add_holder(&state, "cassie").await;
    let app = router(&state);
    import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    let result = import(&app, "cassie", &cassie, &[("FIXTURE_SHARED", SHARED_2)]).await;
    assert_eq!(result.conflicts, vec!["fixture_shared".to_string()]);
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    let (_, value) = store.read_value(&cn("fixture_shared")).unwrap().unwrap();
    assert_eq!(value.expose(), SHARED_1.as_bytes());
}

#[tokio::test]
async fn missing_token_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    add_holder(&state, "hooks").await;
    let app = router(&state);
    let (status, _) = call(&app, request("GET", "/v1/holders/hooks/bundle", "", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let denied = rows(&state, "access.denied").await;
    assert_eq!(
        denied,
        vec![(
            "unknown".to_string(),
            "denied".to_string(),
            Some("hooks".to_string())
        )]
    );
}

#[tokio::test]
async fn cross_holder_request_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    add_holder(&state, "hooks").await;
    let app = router(&state);
    let (status, _) = call(
        &app,
        request("GET", "/v1/holders/hooks/bundle", "", Some(&blog), None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let denied = rows(&state, "access.denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].1, "denied");
    assert_eq!(denied[0].2.as_deref(), Some("hooks"));
    let blog_id = blog.id.clone();
    assert_eq!(denied[0].0, blog_id);
    let text = all_rows_text(&state).await;
    assert!(!text.contains(&blog.token));
}

#[tokio::test]
async fn admin_token_on_agent_route_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    add_holder(&state, "hooks").await;
    let admin = enrolled(&state, PrincipalKind::Admin, "root").await;
    let app = router(&state);
    let (status, _) = call(
        &app,
        request("GET", "/v1/holders/hooks/bundle", "", Some(&admin), None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let admin_id = admin.id.clone();
    let denied = rows(&state, "access.denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].0, admin_id);
}

#[tokio::test]
async fn proof_from_another_key_is_audited() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let other = generate_keypair(KeyAlg::EdDsa);
    let forged = Caller {
        id: blog.id.clone(),
        key: other,
        token: blog.token.clone(),
    };
    let app = router(&state);
    let req = request("GET", "/v1/holders/blog/bundle", "", Some(&forged), None);
    let proof = req.headers().get("dpop").unwrap().to_str().unwrap().to_string();
    let (status, _) = call(&app, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let blog_id = blog.id.clone();
    let denied = rows(&state, "access.denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].0, blog_id);
    let text = all_rows_text(&state).await;
    assert!(!text.contains(&proof) && !text.contains(&blog.token));
}

#[tokio::test]
async fn allowed_request_writes_no_denial() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    assert_eq!(bundle_len(&app, "blog", &blog).await, 0);
    assert!(rows(&state, "access.denied").await.is_empty());
}
