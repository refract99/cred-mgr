use std::net::SocketAddr;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::listeners::tag_local_addr;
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
    send_from(state, who, method, path, body, None).await
}

async fn send_from(
    state: &AppState,
    who: Option<&Actor>,
    method: &str,
    path: &str,
    body: Option<Value>,
    local: Option<SocketAddr>,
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
    let router = build_admin_router(state.clone());
    let router = match local {
        Some(l) => tag_local_addr(router, l),
        None => router,
    };
    let response = router.oneshot(request).await.unwrap();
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

const JS: &str = include_str!("../web/system.js");

async fn listed(state: &AppState, admin: &Actor) -> Vec<Value> {
    let (status, body) = call(state, admin, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    body.as_array().unwrap().clone()
}

fn entry<'a>(all: &'a [Value], key: &str) -> &'a Value {
    let found: Vec<&Value> = all.iter().filter(|s| s["key"] == key).collect();
    assert_eq!(found.len(), 1, "{key} listed {} times", found.len());
    found[0]
}

#[tokio::test]
async fn get_lists_every_key() {
    let (dir, state, admin) = setup().await;
    let all = listed(&state, &admin).await;
    assert_eq!(all.len(), 19);
    let keys: Vec<&str> = all.iter().map(|s| s["key"].as_str().unwrap()).collect();
    assert!(keys.windows(2).all(|w| w[0] < w[1]), "keys not sorted and unique");
    assert!(all.iter().all(|s| s["version"] == 0));
    assert_eq!(entry(&all, "allowed_networks")["value"], json!([]));
    assert_eq!(entry(&all, "tls_sans")["value"], json!(["127.0.0.1"]));
    let snapshots = dir.path().join("snapshots");
    assert_eq!(
        entry(&all, "snapshot_dir")["value"],
        json!(snapshots.to_string_lossy())
    );
    assert_eq!(entry(&all, "friction_policy")["value"], "relaxed");
    assert_eq!(entry(&all, "admin_listen")["value"], "127.0.0.1:0");
    assert_eq!(entry(&all, "agent_listen")["value"], "127.0.0.1:0");
    assert_eq!(entry(&all, "confirm_revert_s")["value"], 120);
}

#[tokio::test]
async fn stored_values_replace_defaults() {
    let (_dir, state, admin) = setup().await;
    for change in [
        json!({ "key": "confirm_revert_s", "value": 90 }),
        json!({ "key": "friction_policy", "value": "strict" }),
    ] {
        let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let all = listed(&state, &admin).await;
    assert_eq!(all.len(), 19);
    let revert = entry(&all, "confirm_revert_s");
    assert_eq!(revert["value"], 90);
    assert_eq!(revert["version"], 1);
    let friction = entry(&all, "friction_policy");
    assert_eq!(friction["value"], "strict");
    assert_eq!(friction["version"], 1);
}

#[tokio::test]
async fn pending_network_value_is_listed_once() {
    let (_dir, state, admin) = setup().await;
    let change = json!({ "key": "agent_listen", "value": "127.0.0.1:9556" });
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.get("revert_at").is_some());
    let all = listed(&state, &admin).await;
    assert_eq!(all.len(), 19);
    let found = entry(&all, "agent_listen");
    assert_eq!(found["value"], "127.0.0.1:9556");
    assert_eq!(found["version"], 1);
}

#[test]
fn system_js_has_write_only_token() {
    for needle in [
        "type: 'password'",
        "'aria-label': 'token'",
        "payload.token = ''",
        "payload.token = tokenInput.value",
        "tokenInput.value = ''",
        "topicInput.value !== ''",
        "config.topic && config.topic.set",
    ] {
        assert!(JS.contains(needle), "system.js lacks {needle}");
    }
    for needle in ["String(", "config.token +", "${config.token"] {
        assert!(!JS.contains(needle), "system.js contains {needle}");
    }
}
