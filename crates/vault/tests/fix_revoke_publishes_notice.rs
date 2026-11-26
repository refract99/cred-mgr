use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{ChangeNotice, ChangeNotices, CredentialSource};
use cred_mgr_protocol::api::{Direction, EntryKind};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalKind};
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::rotation::rotate_credential;
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const SECRET: &str = "fixture-secret-1";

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

async fn admin(state: &AppState) -> Actor {
    actor(state, PrincipalKind::Admin).await
}

async fn call_with(
    state: &AppState,
    credentials: Option<(&str, &SoftwareKey)>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "vault.test");
    if let Some((token, key)) = credentials {
        let proof = build_dpop_proof(
            key,
            method,
            &format!("https://vault.test{path}"),
            now(),
            Some(&access_token_hash(token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {token}"))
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
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

async fn call(
    state: &AppState,
    who: &Actor,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call_with(state, Some((&who.token, &who.key)), method, path, body).await
}

fn holder_json(name: &str) -> Value {
    json!({
        "name": name,
        "host": "node2",
        "kind": "service",
        "env_path": "/srv/blog/.env",
        "mode": "render",
        "reload_cmd": null,
        "health_cmd": null,
        "principal_id": null,
    })
}

async fn put_credential(state: &AppState, name: &str) {
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().unwrap();
    let conn = state.0.db.lock().await;
    SqliteStore::new(&conn, key)
        .put(
            &CredentialName::parse(name).unwrap(),
            EntryKind::Secret,
            Direction::Outbound,
            SECRET.as_bytes(),
            None,
            &CredentialSource::Manual,
            now(),
        )
        .unwrap();
}

use std::time::Duration;

fn cn(name: &str) -> CredentialName {
    CredentialName::parse(name).unwrap()
}

fn hn(name: &str) -> HolderName {
    HolderName::parse(name).unwrap()
}

async fn add_holder_with_grant(state: &AppState, who: &Actor, holder: &str) {
    let (status, _) = call(state, who, "POST", "/admin/v1/holders", Some(holder_json(holder))).await;
    assert_eq!(status, StatusCode::CREATED);
    let grant = json!({"holder": holder, "credential": "fixture_db", "mode": "render"});
    let (status, _) = call(state, who, "POST", "/admin/v1/grants", Some(grant)).await;
    assert_eq!(status, StatusCode::CREATED);
}

async fn feed_rows(state: &AppState) -> i64 {
    let conn = state.0.db.lock().await;
    conn.query_row("SELECT COUNT(*) FROM rotation_feed", [], |row| row.get(0))
        .unwrap()
}

async fn rotate(state: &AppState) {
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().unwrap();
    let db = state.0.db.lock().await;
    rotate_credential(
        &db,
        &SqliteStore::new(&db, key),
        &state.0.change_feed,
        &cn("fixture_db"),
        b"fixture-secret-2",
        now(),
    )
    .unwrap();
}

fn notice(version: u64, holder: &str) -> ChangeNotice {
    ChangeNotice {
        credential: cn("fixture_db"),
        version,
        holders: vec![hn(holder)],
    }
}

const REVOKE_BLOG: &str = "/admin/v1/grants/blog/fixture_db";

#[tokio::test]
async fn revoke_publishes_a_notice_for_the_holder() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    put_credential(&state, "fixture_db").await;
    add_holder_with_grant(&state, &who, "blog").await;
    let before = state.0.change_feed.latest();
    let rows = feed_rows(&state).await;

    let (status, _) = call(&state, &who, "DELETE", REVOKE_BLOG, None).await;
    assert_eq!(status, StatusCode::OK);

    let got = state
        .0
        .change_feed
        .wait_since(before, Duration::from_millis(100))
        .await;
    assert_eq!(
        got,
        ChangeNotices {
            cursor: before + 1,
            notices: vec![notice(1, "blog")],
        }
    );
    assert_eq!(feed_rows(&state).await, rows + 1);
}

#[tokio::test]
async fn revoke_notice_carries_the_current_version() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    put_credential(&state, "fixture_db").await;
    add_holder_with_grant(&state, &who, "blog").await;
    rotate(&state).await;
    let before = state.0.change_feed.latest();

    let (status, _) = call(&state, &who, "DELETE", REVOKE_BLOG, None).await;
    assert_eq!(status, StatusCode::OK);

    let got = state
        .0
        .change_feed
        .wait_since(before, Duration::from_millis(100))
        .await;
    assert_eq!(got.notices, vec![notice(2, "blog")]);
}

#[tokio::test]
async fn revoke_and_rotation_cursors_do_not_collide() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    put_credential(&state, "fixture_db").await;
    add_holder_with_grant(&state, &who, "blog").await;
    let before = state.0.change_feed.latest();

    let (status, _) = call(&state, &who, "DELETE", REVOKE_BLOG, None).await;
    assert_eq!(status, StatusCode::OK);
    add_holder_with_grant(&state, &who, "hooks").await;
    rotate(&state).await;

    assert_eq!(state.0.change_feed.latest(), before + 2);
    let got = state
        .0
        .change_feed
        .wait_since(before + 1, Duration::from_millis(100))
        .await;
    assert_eq!(
        got,
        ChangeNotices {
            cursor: before + 2,
            notices: vec![notice(2, "hooks")],
        }
    );
}

#[tokio::test]
async fn failed_revoke_publishes_nothing() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    put_credential(&state, "fixture_db").await;
    add_holder_with_grant(&state, &who, "blog").await;
    let (status, _) = call(&state, &who, "DELETE", REVOKE_BLOG, None).await;
    assert_eq!(status, StatusCode::OK);
    let before = state.0.change_feed.latest();
    let rows = feed_rows(&state).await;

    let (status, _) = call(&state, &who, "DELETE", REVOKE_BLOG, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&state, &who, "DELETE", "/admin/v1/grants/blog/missing_cred", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    assert_eq!(state.0.change_feed.latest(), before);
    assert_eq!(feed_rows(&state).await, rows);
}
