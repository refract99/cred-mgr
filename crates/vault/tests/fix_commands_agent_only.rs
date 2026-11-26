use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{DeliveryMode, HolderKind, HolderRecord};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{HolderName, PrincipalKind};
use cred_mgr_vault::grants::{COMMANDS_IN_AGENT_TOML, GrantError, HolderStore, clear_holder_commands};
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::{build_admin_router, build_agent_router};
use cred_mgr_vault::server::open_with_passphrase;
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig};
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

fn record(name: &str) -> HolderRecord {
    HolderRecord {
        name: HolderName::parse(name).unwrap(),
        host: "node2".into(),
        kind: HolderKind::Service,
        env_path: "/srv/blog/.env".into(),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        principal_id: None,
    }
}

fn bootstrap(dir: &std::path::Path) -> BootstrapConfig {
    BootstrapConfig {
        admin_listen: "127.0.0.1:0".to_string(),
        agent_listen: "127.0.0.1:0".to_string(),
        data_dir: dir.to_path_buf(),
        key_provider: KeyProviderConfig::Passphrase,
        notifier_config: dir.join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    }
}

async fn assert_refused_and_empty(state: &AppState, who: &Actor, field: &str) {
    let mut body = holder_json("blog");
    body[field] = json!("systemctl reload x");
    let (status, reply) = call(state, who, "POST", "/admin/v1/holders", Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(reply.to_string().contains(COMMANDS_IN_AGENT_TOML));
    let (status, list) = call(state, who, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list, json!([]));
}

#[tokio::test]
async fn admin_add_with_reload_command_is_refused() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    assert_refused_and_empty(&state, &who, "reload_cmd").await;
}

#[tokio::test]
async fn admin_add_with_health_command_is_refused() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    assert_refused_and_empty(&state, &who, "health_cmd").await;
}

#[tokio::test]
async fn plain_add_has_no_commands_and_command_route_is_gone() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    let (status, body) = call(
        &state,
        &who,
        "POST",
        "/admin/v1/holders",
        Some(holder_json("blog")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["reload_cmd"], Value::Null);
    assert_eq!(body["health_cmd"], Value::Null);
    let commands = json!({"reload_cmd": "true", "health_cmd": null});
    let (status, _) = call(
        &state,
        &who,
        "POST",
        "/admin/v1/holders/blog/commands",
        Some(commands),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn agent_record_route_is_gone() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let request = Request::builder()
        .method("GET")
        .uri("/v1/holders/blog/record")
        .header("host", "vault.test")
        .body(Body::empty())
        .unwrap();
    let response = build_agent_router(state).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn store_add_and_update_refuse_commands() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.lock().await;
    let store = HolderStore::new(&conn);
    let mut with_reload = record("blog");
    with_reload.reload_cmd = Some("systemctl reload x".into());
    match store.add(&with_reload, now()) {
        Err(GrantError::Invalid(s)) => assert_eq!(s, COMMANDS_IN_AGENT_TOML),
        other => panic!("expected Invalid, got {other:?}"),
    }
    store.add(&record("blog"), now()).unwrap();
    let mut with_health = record("blog");
    with_health.health_cmd = Some("true".into());
    match store.update(&with_health) {
        Err(GrantError::Invalid(s)) => assert_eq!(s, COMMANDS_IN_AGENT_TOML),
        other => panic!("expected Invalid, got {other:?}"),
    }
    match store.update(&with_reload) {
        Err(GrantError::Invalid(s)) => assert_eq!(s, COMMANDS_IN_AGENT_TOML),
        other => panic!("expected Invalid, got {other:?}"),
    }
}

fn command_columns(conn: &rusqlite::Connection) -> (Option<String>, Option<String>) {
    conn.query_row(
        "SELECT reload_cmd, health_cmd FROM grants_holders WHERE name = 'blog'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
}

const RAW_SET: &str = "UPDATE grants_holders SET reload_cmd = 'x', health_cmd = 'y' WHERE name = 'blog'";

#[tokio::test]
async fn stored_commands_are_cleared() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    {
        let conn = state.0.db.lock().await;
        HolderStore::new(&conn).add(&record("blog"), now()).unwrap();
        conn.execute(RAW_SET, []).unwrap();
        assert_eq!(command_columns(&conn), (Some("x".into()), Some("y".into())));
        assert_eq!(clear_holder_commands(&conn).unwrap(), 1);
        assert_eq!(command_columns(&conn), (None, None));
        assert_eq!(clear_holder_commands(&conn).unwrap(), 0);
        conn.execute(RAW_SET, []).unwrap();
    }
    drop(state);
    let reopened = open_with_passphrase(&bootstrap(dir.path()), b"fixture-passphrase-1").unwrap();
    let conn = reopened.0.db.lock().await;
    assert_eq!(command_columns(&conn), (None, None));
}

#[test]
fn web_ui_has_no_command_editing() {
    let js = include_str!("../web/holders.js");
    for needle in ["/commands", "reload_cmd", "health_cmd", "Commands", "api.put("] {
        assert!(!js.contains(needle), "holders.js still contains {needle}");
    }
}
