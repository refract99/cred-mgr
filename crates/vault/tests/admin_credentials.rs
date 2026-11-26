use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{
    CredentialSummary, DeliveryMode, HolderKind, HolderRecord, RevealResponse, RotationStatusRow,
};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalKind};
use cred_mgr_vault::api::admin_credentials::{SessionTouch, reveal_touch_ok};
use cred_mgr_vault::audit;
use cred_mgr_vault::grants::{Grant, GrantStore, HolderStore};
use cred_mgr_vault::principals::{confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::settings::{FrictionPolicy, SettingsStore};
use cred_mgr_vault::state::{AppState, now};
use serde_json::{Value, json};
use tempfile::TempDir;
use time::Duration;
use tower::ServiceExt;

const SECRET_1: &str = "fixture-secret-1";
const SECRET_2: &str = "fixture-secret-2";

struct Caller {
    key: SoftwareKey,
    token: String,
}

async fn caller(state: &AppState, kind: PrincipalKind) -> Caller {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let conn = state.0.db.lock().await;
        let code = issue_enrollment_code(&conn, &state.0.hash_key, kind, "operator", now(), 900).unwrap();
        let principal = enroll(
            &conn,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            "laptop",
            now(),
        )
        .unwrap();
        confirm_fingerprint(&conn, &principal.id, &principal.fingerprint, now()).unwrap()
    };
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
        cmgr_kind: kind,
        cmgr_host: "laptop".to_string(),
        cnf: Cnf {
            jkt: jwk_thumbprint(&key.public_jwk()),
        },
    };
    let token = issue_access_token(state.0.vault_signer.as_ref(), &claims).unwrap();
    Caller { key, token }
}

async fn admin(state: &AppState) -> Caller {
    caller(state, PrincipalKind::Admin).await
}

struct Reply {
    status: StatusCode,
    body: String,
}

impl Reply {
    fn json<T: serde::de::DeserializeOwned>(&self) -> T {
        serde_json::from_str(&self.body).unwrap()
    }

    fn error_code(&self) -> String {
        self.json::<ErrorBody>().code
    }
}

async fn call(
    router: &Router,
    who: Option<&Caller>,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Reply {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", "vault.test");
    if let Some(who) = who {
        let proof = build_dpop_proof(
            &who.key,
            method.as_str(),
            &format!("https://vault.test{path}"),
            now(),
            Some(&access_token_hash(&who.token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {}", who.token))
            .header("dpop", proof);
    }
    let request = match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Reply {
        status,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

fn put_body(name: &str, value: &str) -> Value {
    json!({
        "name": name,
        "kind": "secret",
        "direction": "outbound",
        "value": value,
        "max_age_days": 90,
    })
}

struct Fixture {
    _dir: TempDir,
    state: AppState,
    router: Router,
    admin: Caller,
}

async fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let router = build_admin_router(state.clone());
    let admin = admin(&state).await;
    Fixture {
        _dir: dir,
        state,
        router,
        admin,
    }
}

impl Fixture {
    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        call(&self.router, Some(&self.admin), method, path, body).await
    }

    async fn put_fixture(&self) -> Reply {
        self.send(
            Method::POST,
            "/admin/v1/credentials",
            Some(put_body("fixture_db", SECRET_1)),
        )
        .await
    }

    async fn actions(&self) -> Vec<String> {
        let conn = self.state.0.db.lock().await;
        audit::list(&conn, 0, 1000)
            .unwrap()
            .into_iter()
            .map(|e| e.entry.action)
            .collect()
    }
}

#[tokio::test]
async fn put_then_list_never_shows_the_value() {
    let f = fixture().await;
    let put = f.put_fixture().await;
    assert_eq!(put.status, StatusCode::CREATED);
    assert!(!put.body.contains(SECRET_1));
    let created: CredentialSummary = put.json();
    assert_eq!(created.version, 1);

    let list = f.send(Method::GET, "/admin/v1/credentials", None).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(!list.body.contains(SECRET_1));
    let summaries: Vec<CredentialSummary> = list.json();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].name.as_str(), "fixture_db");
    assert_eq!(summaries[0].version, 1);
    assert!(!summaries[0].disabled);
    assert_eq!(summaries[0].max_age_days, Some(90));
}

#[tokio::test]
async fn put_twice_conflicts_without_the_value() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    let again = f.put_fixture().await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.error_code(), "conflict");
    assert!(!again.body.contains(SECRET_1));
}

#[tokio::test]
async fn put_with_empty_value_is_a_bad_request() {
    let f = fixture().await;
    let reply = f
        .send(
            Method::POST,
            "/admin/v1/credentials",
            Some(put_body("fixture_db", "")),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.error_code(), "bad_request");
}

#[tokio::test]
async fn rotate_reports_pending_for_a_granted_holder() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    {
        let conn = f.state.0.db.lock().await;
        HolderStore::new(&conn)
            .add(
                &HolderRecord {
                    name: HolderName::parse("blog").unwrap(),
                    host: "fixture-host".into(),
                    kind: HolderKind::Service,
                    env_path: "/srv/blog/.env".into(),
                    mode: DeliveryMode::Render,
                    reload_cmd: None,
                    health_cmd: None,
                    principal_id: None,
                },
                now(),
            )
            .unwrap();
        GrantStore::new(&conn)
            .grant(
                &Grant {
                    holder: HolderName::parse("blog").unwrap(),
                    credential: CredentialName::parse("fixture_db").unwrap(),
                    mode: DeliveryMode::Render,
                    destinations: Vec::new(),
                    created: now(),
                },
                now(),
            )
            .unwrap();
    }
    let rotated = f
        .send(
            Method::POST,
            "/admin/v1/credentials/fixture_db/rotate",
            Some(json!({ "value": SECRET_2 })),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert_eq!(rotated.json::<Value>(), json!({ "version": 2 }));
    assert!(!rotated.body.contains(SECRET_2));

    let status = f.send(Method::GET, "/admin/v1/rotation/fixture_db", None).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(
        status.json::<Value>(),
        json!([{ "holder": "blog", "version": 2, "state": "pending" }])
    );
    let rows: Vec<RotationStatusRow> = status.json();
    assert_eq!(rows.len(), 1);

    let listed: Vec<CredentialSummary> = f.send(Method::GET, "/admin/v1/credentials", None).await.json();
    assert_eq!(listed[0].holders, [HolderName::parse("blog").unwrap()]);
}

#[tokio::test]
async fn rollback_of_a_first_version_conflicts() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    let reply = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/rollback", None)
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.error_code(), "conflict");
}

#[tokio::test]
async fn rollback_after_rotate_restores_version_one() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    f.send(
        Method::POST,
        "/admin/v1/credentials/fixture_db/rotate",
        Some(json!({ "value": SECRET_2 })),
    )
    .await;
    let reply = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/rollback", None)
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json::<Value>(), json!({ "version": 1 }));
    let revealed = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/reveal", None)
        .await;
    assert_eq!(revealed.json::<RevealResponse>().value, SECRET_1);
    assert!(f.actions().await.contains(&"credential.rollback".to_string()));
}

#[tokio::test]
async fn unknown_credential_is_not_found() {
    let f = fixture().await;
    let rotate = f
        .send(
            Method::POST,
            "/admin/v1/credentials/nope/rotate",
            Some(json!({ "value": SECRET_2 })),
        )
        .await;
    assert_eq!(rotate.status, StatusCode::NOT_FOUND);
    for path in [
        "/admin/v1/credentials/nope/disable",
        "/admin/v1/credentials/nope/reveal",
    ] {
        assert_eq!(
            f.send(Method::POST, path, None).await.status,
            StatusCode::NOT_FOUND
        );
    }
    let status = f.send(Method::GET, "/admin/v1/rotation/nope", None).await;
    assert_eq!(status.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn invalid_name_is_a_bad_request() {
    let f = fixture().await;
    let reply = f
        .send(Method::POST, "/admin/v1/credentials/Not%20Valid/reveal", None)
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rotate_then_reveal_returns_the_value_and_audits_without_it() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    f.send(
        Method::POST,
        "/admin/v1/credentials/fixture_db/rotate",
        Some(json!({ "value": SECRET_2 })),
    )
    .await;
    let reveal = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/reveal", None)
        .await;
    assert_eq!(reveal.status, StatusCode::OK);
    assert_eq!(
        reveal.json::<RevealResponse>(),
        RevealResponse {
            value: SECRET_2.to_string()
        }
    );

    let conn = f.state.0.db.lock().await;
    let entries = audit::list(&conn, 0, 1000).unwrap();
    assert!(entries.iter().any(
        |e| e.entry.action == "credential.reveal" && e.entry.credential.as_deref() == Some("fixture_db")
    ));
    let dump = format!("{entries:?}");
    assert!(!dump.contains(SECRET_1));
    assert!(!dump.contains(SECRET_2));
}

#[tokio::test]
async fn reveal_of_version_one_is_the_only_response_with_the_value() {
    let f = fixture().await;
    let put = f.put_fixture().await;
    assert!(!put.body.contains(SECRET_1));
    let reveal = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/reveal", None)
        .await;
    assert!(reveal.body.contains(SECRET_1));
    let list = f.send(Method::GET, "/admin/v1/credentials", None).await;
    assert!(!list.body.contains(SECRET_1));
}

#[tokio::test]
async fn strict_policy_still_reveals_for_a_dpop_request() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    {
        let conn = f.state.0.db.lock().await;
        SettingsStore::new(&conn)
            .set_friction_policy(FrictionPolicy::Strict, false, now())
            .unwrap();
    }
    let reveal = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/reveal", None)
        .await;
    assert_eq!(reveal.status, StatusCode::OK);
    assert_eq!(reveal.json::<RevealResponse>().value, SECRET_1);
}

#[tokio::test]
async fn disable_blocks_reveal_and_enable_restores_it() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    let disabled = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/disable", None)
        .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.json::<Value>(), json!({ "disabled": true }));
    let listed: Vec<CredentialSummary> = f.send(Method::GET, "/admin/v1/credentials", None).await.json();
    assert!(listed[0].disabled);

    let blocked = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/reveal", None)
        .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert!(!blocked.body.contains(SECRET_1));

    let enabled = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/enable", None)
        .await;
    assert_eq!(enabled.json::<Value>(), json!({ "disabled": false }));
    let reveal = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/reveal", None)
        .await;
    assert_eq!(reveal.status, StatusCode::OK);
}

#[tokio::test]
async fn holder_token_is_forbidden_and_no_token_is_unauthorized() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    let holder = caller(&f.state, PrincipalKind::Holder).await;
    let list = call(
        &f.router,
        Some(&holder),
        Method::GET,
        "/admin/v1/credentials",
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::FORBIDDEN);
    let reveal = call(
        &f.router,
        Some(&holder),
        Method::POST,
        "/admin/v1/credentials/fixture_db/reveal",
        None,
    )
    .await;
    assert_eq!(reveal.status, StatusCode::FORBIDDEN);
    assert!(!reveal.body.contains(SECRET_1));

    let anonymous = call(&f.router, None, Method::GET, "/admin/v1/credentials", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_has_one_row_per_mutation() {
    let f = fixture().await;
    f.put_fixture().await;
    f.send(
        Method::POST,
        "/admin/v1/credentials/fixture_db/rotate",
        Some(json!({ "value": SECRET_2 })),
    )
    .await;
    f.send(Method::POST, "/admin/v1/credentials/fixture_db/disable", None)
        .await;
    f.send(Method::POST, "/admin/v1/credentials/fixture_db/enable", None)
        .await;
    let actions = f.actions().await;
    for action in [
        "credential.put",
        "credential.rotate",
        "credential.disable",
        "credential.enable",
    ] {
        assert_eq!(
            actions.iter().filter(|a| a.as_str() == action).count(),
            1,
            "{action}"
        );
    }
}

#[test]
fn reveal_touch_rules() {
    let t = now();
    assert!(!reveal_touch_ok(FrictionPolicy::Strict, false, None, t));
    assert!(!reveal_touch_ok(
        FrictionPolicy::Strict,
        false,
        Some(t - Duration::seconds(61)),
        t
    ));
    assert!(reveal_touch_ok(
        FrictionPolicy::Strict,
        false,
        Some(t - Duration::seconds(60)),
        t
    ));
    assert!(reveal_touch_ok(FrictionPolicy::Strict, true, None, t));
    assert!(reveal_touch_ok(FrictionPolicy::Relaxed, false, None, t));
}

#[test]
fn session_touch_is_copyable() {
    let touch = SessionTouch(now());
    let copy = touch;
    assert_eq!(touch.0, copy.0);
}
