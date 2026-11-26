use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{ChangeNotice, ChangeNotices, CredentialSummary};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalKind};
use cred_mgr_vault::audit::{self, AuditEntry, AuditLog, AuditOutcome};
use cred_mgr_vault::principals::{confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::settings::SettingsStore;
use cred_mgr_vault::state::{AppState, now};
use serde_json::{Value, json};
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

const SECRET_1: &str = "fixture-secret-1";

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
}

const TRIGGER: &str = "CREATE TRIGGER fixture_audit_fail BEFORE INSERT ON audit_entries
    BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;";

fn notice(version: u64, holder: &str) -> ChangeNotice {
    ChangeNotice {
        credential: CredentialName::parse("fixture_db").unwrap(),
        version,
        holders: vec![HolderName::parse(holder).unwrap()],
    }
}

fn holder_body(name: &str) -> Value {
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

impl Fixture {
    async fn grant_blog(&self) {
        let added = self
            .send(Method::POST, "/admin/v1/holders", Some(holder_body("blog")))
            .await;
        assert_eq!(added.status, StatusCode::CREATED);
        let grant = json!({"holder": "blog", "credential": "fixture_db", "mode": "render"});
        let granted = self.send(Method::POST, "/admin/v1/grants", Some(grant)).await;
        assert_eq!(granted.status, StatusCode::CREATED);
    }

    async fn feed_rows(&self) -> i64 {
        let conn = self.state.0.db.lock().await;
        conn.query_row("SELECT COUNT(*) FROM rotation_feed", [], |row| row.get(0))
            .unwrap()
    }

    async fn audit_count(&self) -> usize {
        let conn = self.state.0.db.lock().await;
        audit::list(&conn, 0, 1000).unwrap().len()
    }

    async fn set_trigger(&self, on: bool) {
        let conn = self.state.0.db.lock().await;
        if on {
            conn.execute_batch(TRIGGER).unwrap();
        } else {
            conn.execute_batch("DROP TRIGGER fixture_audit_fail").unwrap();
        }
    }

    async fn summaries(&self) -> Vec<CredentialSummary> {
        let list = self.send(Method::GET, "/admin/v1/credentials", None).await;
        assert_eq!(list.status, StatusCode::OK);
        list.json()
    }
}

#[tokio::test]
async fn disable_and_enable_publish_notices() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    f.grant_blog().await;
    let before = f.state.0.change_feed.latest();
    let rows = f.feed_rows().await;

    let off = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/disable", None)
        .await;
    assert_eq!(off.status, StatusCode::OK);
    assert_eq!(off.json::<Value>(), json!({ "disabled": true }));
    let got = f
        .state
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
    assert_eq!(f.feed_rows().await, rows + 1);

    let on = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/enable", None)
        .await;
    assert_eq!(on.status, StatusCode::OK);
    assert_eq!(on.json::<Value>(), json!({ "disabled": false }));
    let got = f
        .state
        .0
        .change_feed
        .wait_since(before + 1, Duration::from_millis(100))
        .await;
    assert_eq!(
        got,
        ChangeNotices {
            cursor: before + 2,
            notices: vec![notice(1, "blog")],
        }
    );
    assert_eq!(f.feed_rows().await, rows + 2);
}

#[tokio::test]
async fn disable_without_holders_publishes_nothing() {
    let f = fixture().await;
    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    let before = f.state.0.change_feed.latest();
    let rows = f.feed_rows().await;

    let off = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/disable", None)
        .await;
    assert_eq!(off.status, StatusCode::OK);
    assert_eq!(off.json::<Value>(), json!({ "disabled": true }));
    assert_eq!(f.state.0.change_feed.latest(), before);
    assert_eq!(f.feed_rows().await, rows);
}

#[tokio::test]
async fn failed_audit_rolls_back_each_change() {
    let f = fixture().await;
    f.set_trigger(true).await;
    let put = f.put_fixture().await;
    assert_eq!(put.status, StatusCode::INTERNAL_SERVER_ERROR);
    f.set_trigger(false).await;
    assert!(f.summaries().await.is_empty());

    assert_eq!(f.put_fixture().await.status, StatusCode::CREATED);
    f.set_trigger(true).await;
    let before = f.state.0.change_feed.latest();

    let off = f
        .send(Method::POST, "/admin/v1/credentials/fixture_db/disable", None)
        .await;
    assert_eq!(off.status, StatusCode::INTERNAL_SERVER_ERROR);
    let rotate = f
        .send(
            Method::POST,
            "/admin/v1/credentials/fixture_db/rotate",
            Some(json!({ "value": "fixture-secret-2" })),
        )
        .await;
    assert_eq!(rotate.status, StatusCode::INTERNAL_SERVER_ERROR);
    let holder = f
        .send(Method::POST, "/admin/v1/holders", Some(holder_body("blog")))
        .await;
    assert_eq!(holder.status, StatusCode::INTERNAL_SERVER_ERROR);
    let old = f
        .state
        .0
        .settings_cache
        .read()
        .unwrap()
        .get_i64("confirm_revert_s");
    let setting = f
        .send(
            Method::POST,
            "/admin/v1/settings",
            Some(json!({ "key": "confirm_revert_s", "value": 90 })),
        )
        .await;
    assert_eq!(setting.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(f.state.0.change_feed.latest(), before);
    assert_eq!(
        f.state
            .0
            .settings_cache
            .read()
            .unwrap()
            .get_i64("confirm_revert_s"),
        old
    );
    f.set_trigger(false).await;

    let summaries = f.summaries().await;
    assert_eq!(summaries.len(), 1);
    assert!(!summaries[0].disabled);
    assert_eq!(summaries[0].version, 1);
    let holders = f.send(Method::GET, "/admin/v1/holders", None).await;
    assert_eq!(holders.json::<Vec<Value>>().len(), 0);
    let conn = f.state.0.db.lock().await;
    let stored = SettingsStore::new(&conn)
        .get("confirm_revert_s")
        .unwrap()
        .and_then(|s| s.value.as_i64());
    assert_eq!(stored, old);
}

#[tokio::test]
async fn append_tx_follows_its_transaction() {
    let f = fixture().await;
    let state = &f.state;
    let entry = AuditEntry {
        principal: None,
        actor: "fixture".to_string(),
        action: "fixture.action".to_string(),
        credential: None,
        holder: None,
        destination: None,
        outcome: AuditOutcome::Allowed,
        instance: None,
        caller: None,
    };
    let base = f.audit_count().await;
    let conn = state.0.db.lock().await;
    let log = AuditLog::new(&conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0);

    let dropped = conn.unchecked_transaction().unwrap();
    log.append_tx(&dropped, &entry, now()).unwrap();
    drop(dropped);
    assert_eq!(audit::list(&conn, 0, 10).unwrap().len(), base);

    let kept = conn.unchecked_transaction().unwrap();
    log.append_tx(&kept, &entry, now()).unwrap();
    kept.commit().unwrap();
    assert_eq!(audit::list(&conn, 0, 10).unwrap().len(), base + 1);
    audit::verify_chain(&conn, &state.0.chain_key, &state.0.vault_jwk).unwrap();
}
