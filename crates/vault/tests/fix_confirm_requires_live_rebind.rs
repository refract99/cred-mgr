use std::net::SocketAddr;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::listeners::{
    BoundListeners, confirm_listener_check, local_addr_matches, serve_live_with, tag_listener,
};
use cred_mgr_vault::server::{open_with_passphrase, run_init};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig, SettingsStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::tls::init_ca;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";
const NOT_BOUND: &str = "new listener is not bound";
const WRONG_ADDRESS: &str = "confirm from the new address";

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
    listener: Option<(SocketAddr, BoundListeners)>,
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
    let router = match listener {
        Some((l, bound)) => tag_listener(router, l, bound),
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

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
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

async fn setup() -> (TempDir, AppState, Actor) {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = actor(&state, PrincipalKind::Admin).await;
    (dir, state, admin)
}

fn bound(addrs: &[&str]) -> BoundListeners {
    let set = BoundListeners::default();
    for a in addrs {
        set.insert(addr(a));
    }
    set
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn config(dir: &std::path::Path, provider: KeyProviderConfig) -> BootstrapConfig {
    BootstrapConfig {
        admin_listen: format!("127.0.0.1:{}", free_port()),
        agent_listen: format!("127.0.0.1:{}", free_port()),
        data_dir: dir.join("data"),
        key_provider: provider,
        notifier_config: dir.join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    }
}

async fn refresh(state: &AppState, conn: &rusqlite::Connection) {
    let all = SettingsStore::new(conn).all().unwrap();
    *state.0.settings_cache.write().unwrap() = all;
}

async fn wait_for(what: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if what() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    what()
}

struct Live {
    _dir: TempDir,
    state: AppState,
    bound: BoundListeners,
    admin: SocketAddr,
    agent: SocketAddr,
}

async fn live() -> Live {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path(), KeyProviderConfig::Passphrase);
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    let ca = init_ca("cred-mgr test CA").unwrap();
    let bound = BoundListeners::default();
    tokio::spawn(serve_live_with(state.clone(), ca, bound.clone()));
    let admin = addr(&cfg.admin_listen);
    let agent = addr(&cfg.agent_listen);
    let probe = bound.clone();
    assert!(wait_for(move || probe.contains(admin) && probe.contains(agent)).await);
    Live {
        _dir: dir,
        state,
        bound,
        admin,
        agent,
    }
}

async fn propose_direct(state: &AppState, key: &str, value: Value) {
    let conn = state.0.db.lock().await;
    SettingsStore::new(&conn)
        .propose_change(key, value, false, now())
        .unwrap();
    refresh(state, &conn).await;
}

#[test]
fn confirm_check_table() {
    let wildcard = addr("0.0.0.0:9443");
    let loopback = addr("127.0.0.1:9443");
    let only_wildcard = bound(&["0.0.0.0:9443"]);
    let both = bound(&["0.0.0.0:9443", "127.0.0.1:9443"]);

    assert_eq!(
        confirm_listener_check("admin_listen", loopback, Some(wildcard), Some(&only_wildcard)),
        Err(NOT_BOUND)
    );
    assert_eq!(
        confirm_listener_check("admin_listen", loopback, Some(wildcard), None),
        Err(NOT_BOUND)
    );

    for local in [Some(wildcard), Some(addr("127.0.0.1:8443")), None] {
        assert_eq!(
            confirm_listener_check("admin_listen", loopback, local, Some(&both)),
            Err(WRONG_ADDRESS)
        );
    }
    assert_eq!(
        confirm_listener_check("admin_listen", loopback, Some(loopback), Some(&both)),
        Ok(())
    );

    assert_eq!(
        confirm_listener_check("admin_listen", wildcard, Some(loopback), Some(&only_wildcard)),
        Err(WRONG_ADDRESS)
    );
    assert_eq!(
        confirm_listener_check("admin_listen", wildcard, Some(wildcard), Some(&only_wildcard)),
        Ok(())
    );

    let agent = addr("127.0.0.1:9555");
    let admin_side = Some(addr("127.0.0.1:8443"));
    assert_eq!(
        confirm_listener_check("agent_listen", agent, admin_side, Some(&bound(&[]))),
        Err(NOT_BOUND)
    );
    assert_eq!(
        confirm_listener_check(
            "agent_listen",
            agent,
            admin_side,
            Some(&bound(&["127.0.0.1:9555"]))
        ),
        Ok(())
    );
}

#[test]
fn local_addr_is_exact() {
    assert!(!local_addr_matches(addr("0.0.0.0:9443"), addr("10.0.0.5:9443")));
    assert!(!local_addr_matches(addr("[::]:9443"), addr("127.0.0.1:9443")));
    assert!(local_addr_matches(addr("127.0.0.1:9443"), addr("127.0.0.1:9443")));
    assert!(local_addr_matches(
        addr("[::ffff:127.0.0.1]:9443"),
        addr("127.0.0.1:9443")
    ));
}

#[tokio::test]
async fn admin_listen_route_needs_a_bound_listener() {
    let (_dir, state, admin) = setup().await;
    let id = propose(&state, &admin, "admin_listen", "127.0.0.1:9443").await;
    let path = format!("/admin/v1/settings/pending/{id}/confirm");

    let wildcard = addr("0.0.0.0:9443");
    let (status, text) = send(
        &state,
        Some(&admin),
        "POST",
        &path,
        None,
        Some((wildcard, bound(&["0.0.0.0:9443"]))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(text.contains(NOT_BOUND));

    let (status, text) = send(&state, Some(&admin), "POST", &path, None, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(text.contains(NOT_BOUND));

    let loopback = addr("127.0.0.1:9443");
    let (status, text) = send(
        &state,
        Some(&admin),
        "POST",
        &path,
        None,
        Some((loopback, bound(&["127.0.0.1:9443"]))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body, json!({ "confirmed": id }));
}

#[tokio::test(flavor = "multi_thread")]
async fn rebind_updates_the_bound_set() {
    let vault = live().await;
    assert!(vault.bound.contains(vault.admin));
    assert!(vault.bound.contains(vault.agent));

    let moved = addr(&format!("127.0.0.1:{}", free_port()));
    propose_direct(&vault.state, "admin_listen", json!(moved.to_string())).await;
    let probe = vault.bound.clone();
    let old = vault.admin;
    assert!(wait_for(move || probe.contains(moved) && !probe.contains(old)).await);
    assert!(vault.bound.contains(vault.agent));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_rebind_cannot_be_confirmed() {
    let vault = live().await;
    let held_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let held = held_listener.local_addr().unwrap();
    propose_direct(&vault.state, "admin_listen", json!(held.to_string())).await;

    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(vault.bound.contains(vault.admin));
    assert!(!vault.bound.contains(held));

    let admin = actor(&vault.state, PrincipalKind::Admin).await;
    let id = {
        let conn = vault.state.0.db.lock().await;
        let pending = SettingsStore::new(&conn).pending().unwrap();
        assert_eq!(pending.len(), 1);
        pending[0].id.clone()
    };
    let path = format!("/admin/v1/settings/pending/{id}/confirm");
    let listener = Some((vault.admin, vault.bound.clone()));
    let (status, text) = send(&vault.state, Some(&admin), "POST", &path, None, listener).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(text.contains(NOT_BOUND));

    let conn = vault.state.0.db.lock().await;
    let pending = SettingsStore::new(&conn).pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, id);
    drop(held_listener);
}
