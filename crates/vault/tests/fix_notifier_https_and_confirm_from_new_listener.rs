use std::net::SocketAddr;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::api::admin_system::NotifierView;
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::listeners::{BoundListeners, local_addr_matches, tag_listener};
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
        Some(l) => {
            let bound = BoundListeners::default();
            bound.insert(l);
            bound.insert(addr("127.0.0.1:9555"));
            tag_listener(router, l, bound)
        }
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
    let (status, text) = send(state, Some(who), method, path, body, None).await;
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

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

async fn post_notifier(state: &AppState, admin: &Actor, body: Value) -> StatusCode {
    call(state, admin, "POST", "/admin/v1/notifier", Some(body))
        .await
        .0
}

async fn token_set(state: &AppState, admin: &Actor) -> bool {
    let (status, text) = send(state, Some(admin), "GET", "/admin/v1/notifier", None, None).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_str::<NotifierView>(&text).unwrap().token.set
}

async fn propose(state: &AppState, admin: &Actor, key: &str, value: &str) -> String {
    let change = json!({ "key": key, "value": value });
    let (status, body) = call(
        state,
        admin,
        "POST",
        "/admin/v1/settings?confirm_public=true",
        Some(change),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn notifier_urls_must_be_https() {
    let (_dir, state, admin) = setup().await;
    let cases = [
        (
            json!({ "ntfy_url": "http://ntfy.example.test" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "webhook_url": "http://hook.example.test/x" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "ntfy_url": "ftp://example.test" }),
            StatusCode::BAD_REQUEST,
        ),
        (json!({ "ntfy_url": "https://ntfy.example.test" }), StatusCode::OK),
    ];
    for (body, expected) in cases {
        assert_eq!(
            post_notifier(&state, &admin, body.clone()).await,
            expected,
            "{body}"
        );
    }
}

#[tokio::test]
async fn loopback_http_only_without_a_token() {
    let (_dir, state, admin) = setup().await;
    assert_eq!(
        post_notifier(&state, &admin, json!({ "ntfy_url": "http://127.0.0.1:9" })).await,
        StatusCode::OK
    );
    assert_eq!(
        post_notifier(
            &state,
            &admin,
            json!({ "webhook_url": "http://localhost:9/hook" })
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        post_notifier(&state, &admin, json!({ "token": "fixture-token-1" })).await,
        StatusCode::BAD_REQUEST
    );
    assert!(!token_set(&state, &admin).await);

    let secure = json!({
        "ntfy_url": "https://ntfy.example.test",
        "webhook_url": "",
        "token": "fixture-token-1",
    });
    assert_eq!(post_notifier(&state, &admin, secure).await, StatusCode::OK);
    assert!(token_set(&state, &admin).await);
    assert_eq!(
        post_notifier(&state, &admin, json!({ "ntfy_url": "http://127.0.0.1:9" })).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn local_addr_matching() {
    assert!(local_addr_matches(addr("127.0.0.1:9443"), addr("127.0.0.1:9443")));
    assert!(!local_addr_matches(addr("0.0.0.0:9443"), addr("10.0.0.5:9443")));
    assert!(!local_addr_matches(addr("[::]:9443"), addr("127.0.0.1:9443")));
    assert!(!local_addr_matches(
        addr("127.0.0.1:9443"),
        addr("127.0.0.1:8443")
    ));
    assert!(!local_addr_matches(addr("127.0.0.1:9443"), addr("10.0.0.5:9443")));
}

#[tokio::test]
async fn admin_listen_confirm_needs_the_new_listener() {
    let (_dir, state, admin) = setup().await;
    let id = propose(&state, &admin, "admin_listen", "0.0.0.0:9443").await;
    let path = format!("/admin/v1/settings/pending/{id}/confirm");

    let (status, text) = send(&state, Some(&admin), "POST", &path, None, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(text.contains("new listener is not bound"));

    let (status, _) = send(
        &state,
        Some(&admin),
        "POST",
        &path,
        None,
        Some(addr("127.0.0.1:8443")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, text) = send(
        &state,
        Some(&admin),
        "POST",
        &path,
        None,
        Some(addr("0.0.0.0:9443")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body, json!({ "confirmed": id }));

    let (status, _) = send(
        &state,
        Some(&admin),
        "POST",
        &path,
        None,
        Some(addr("0.0.0.0:9443")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn other_network_keys_confirm_as_before() {
    let (_dir, state, admin) = setup().await;
    let id = propose(&state, &admin, "agent_listen", "127.0.0.1:9555").await;
    let path = format!("/admin/v1/settings/pending/{id}/confirm");
    let local = Some(addr("127.0.0.1:8443"));
    let (status, _) = send(&state, Some(&admin), "POST", &path, None, local).await;
    assert_eq!(status, StatusCode::OK);
}
