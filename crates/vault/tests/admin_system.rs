use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request as AxumRequest, State};
use axum::http::{Request, StatusCode};
use axum::routing::any;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{AuditRecord, DriftReport};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::api::admin_system::{NotifierView, SnapshotInfo};
use cred_mgr_vault::api::delivery;
use cred_mgr_vault::audit::{self, AuditEntry, AuditLog, AuditOutcome};
use cred_mgr_vault::notify::store_token;
use cred_mgr_vault::principals::{
    Principal, PrincipalStore, confirm_fingerprint, enroll, human_id, issue_enrollment_code,
};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::listeners::{BoundListeners, tag_listener};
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
        Some(l) => {
            let bound = BoundListeners::default();
            bound.insert(l);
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

#[tokio::test]
async fn settings_versions_and_validation() {
    let (_dir, state, admin) = setup().await;
    let change = json!({ "key": "confirm_revert_s", "value": 60 });
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], 1);
    let change = json!({ "key": "confirm_revert_s", "value": 90 });
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], 2);

    let (status, body) = call(&state, &admin, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    let found = body
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "confirm_revert_s")
        .unwrap();
    assert_eq!(found["value"], 90);
    assert_eq!(found["version"], 2);

    let bad = json!({ "key": "Bad Key", "value": 1 });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn friction_policy_is_set_through_settings() {
    let (_dir, state, admin) = setup().await;
    let strict = json!({ "key": "friction_policy", "value": "strict" });
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/settings", Some(strict)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["value"], "strict");
    let nonsense = json!({ "key": "friction_policy", "value": "wild" });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(nonsense)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn network_change_needs_confirm_public_then_confirmation() {
    let (_dir, state, admin) = setup().await;
    let change = json!({ "key": "admin_listen", "value": "0.0.0.0:9443" });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = call(
        &state,
        &admin,
        "POST",
        "/admin/v1/settings?confirm_public=true",
        Some(change),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["key"], "admin_listen");
    let id = body["id"].as_str().unwrap().to_string();
    assert!(body["revert_at"].as_str().unwrap().contains('T'));

    let path = format!("/admin/v1/settings/pending/{id}/confirm");
    let local: SocketAddr = "0.0.0.0:9443".parse().unwrap();
    let (status, text) = send_from(&state, Some(&admin), "POST", &path, None, Some(local)).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["confirmed"], id.as_str());
    let (status, _) = send_from(&state, Some(&admin), "POST", &path, None, Some(local)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn audit_list_paginates_and_rejects_bad_limit() {
    let (_dir, state, admin) = setup().await;
    for n in [100, 200, 300] {
        let change = json!({ "key": "holder_token_ttl_s", "value": n });
        let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, body) = call(&state, &admin, "GET", "/admin/v1/audit?after=0&limit=2", None).await;
    assert_eq!(status, StatusCode::OK);
    let records: Vec<AuditRecord> = serde_json::from_value(body).unwrap();
    assert_eq!(records.len(), 2);
    assert!(records[0].seq < records[1].seq);
    assert_eq!(records[0].outcome, "allowed");

    let (status, _) = call(&state, &admin, "GET", "/admin/v1/audit?limit=x", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn verify_reports_a_tampered_chain() {
    let (_dir, state, admin) = setup().await;
    let change = json!({ "key": "holder_token_ttl_s", "value": 120 });
    call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/audit/verify", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["verified"].as_u64().unwrap() >= 1);

    {
        let conn = state.0.db.lock().await;
        conn.execute("UPDATE audit_entries SET action = 'tampered' WHERE seq = 1", [])
            .unwrap();
    }
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/audit/verify", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "broken_seq": 1 }));
}

#[tokio::test]
async fn d4_3_audit_entries_record_the_human_and_the_token_caller() {
    let (_dir, state, admin) = setup().await;
    let (human, admin_id) = {
        let conn = state.0.db.lock().await;
        let human = human_id(&conn).unwrap().unwrap();
        // An entry as written before the human principal existed: no human, no caller.
        conn.execute("DELETE FROM principals_humans", []).unwrap();
        let legacy = AuditEntry {
            principal: None,
            actor: "system".to_string(),
            action: "legacy.entry".to_string(),
            credential: None,
            holder: None,
            destination: None,
            outcome: AuditOutcome::Allowed,
            instance: None,
            caller: None,
        };
        AuditLog::new(&conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0)
            .append(&legacy, now())
            .unwrap();
        conn.execute("INSERT INTO principals_humans(id) VALUES (?1)", [human.as_str()])
            .unwrap();
        let admin_id = PrincipalStore::new(&conn).list().unwrap()[0].id.clone();
        (human.as_str().to_string(), admin_id.as_str().to_string())
    };
    let change = json!({ "key": "holder_token_ttl_s", "value": 120 });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&state, None, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let rows = audit::list(&*state.0.db.lock().await, 0, 100).unwrap();
    let cases = [
        ("vault.init", Some(&human), None, "local:init"),
        ("legacy.entry", None, None, "system"),
        ("settings.set", Some(&human), Some(&admin_id), admin_id.as_str()),
        ("access.denied", Some(&human), None, "unknown"),
    ];
    for (action, want_human, want_caller, want_actor) in cases {
        let row = rows.iter().find(|r| r.entry.action == action).unwrap();
        assert_eq!(row.human.as_ref(), want_human, "{action}");
        assert_eq!(row.entry.caller.as_ref(), want_caller, "{action}");
        assert_eq!(row.entry.actor, want_actor, "{action}");
    }
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/audit/verify", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["verified"].as_u64().unwrap(), rows.len() as u64);
}

#[tokio::test]
async fn seal_makes_later_routes_answer_sealed() {
    let (_dir, state, admin) = setup().await;
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/seal", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "sealed": true }));
    let (status, body) = call(&state, &admin, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "sealed");
}

#[tokio::test]
async fn snapshot_is_written_private_and_listed() {
    let (dir, state, admin) = setup().await;
    let (status, body) = call(&state, &admin, "POST", "/admin/v1/snapshots", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let file = body["file"].as_str().unwrap().to_string();
    let path = dir.path().join("snapshots").join(&file);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let (status, body) = call(&state, &admin, "GET", "/admin/v1/snapshots", None).await;
    assert_eq!(status, StatusCode::OK);
    let listed: Vec<SnapshotInfo> = serde_json::from_value(body).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].file, file);
    assert!(listed[0].bytes > 0);
}

#[tokio::test]
async fn snapshots_list_is_empty_without_a_directory() {
    let (_dir, state, admin) = setup().await;
    let (status, body) = call(&state, &admin, "GET", "/admin/v1/snapshots", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));
}

type Seen = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

async fn record(State(seen): State<Seen>, request: AxumRequest) -> StatusCode {
    let (parts, body) = request.into_parts();
    let auth = parts
        .headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    seen.lock().unwrap().push((
        parts.method.to_string(),
        parts.uri.path().to_string(),
        auth,
        String::from_utf8_lossy(&bytes).into_owned(),
    ));
    StatusCode::OK
}

async fn fake_ntfy() -> (u16, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new().fallback(any(record)).with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (port, seen)
}

#[tokio::test]
async fn notifier_hides_secrets_and_sends_a_test_event() {
    let (_dir, state, admin) = setup().await;
    let (port, seen) = fake_ntfy().await;
    let update = json!({
        "ntfy_url": format!("http://127.0.0.1:{port}"),
        "topic": "fixture-topic-1",
    });
    let (status, text) = send(&state, Some(&admin), "POST", "/admin/v1/notifier", Some(update)).await;
    assert_eq!(status, StatusCode::OK);
    {
        let unseal = state.0.unseal.read().await;
        let conn = state.0.db.lock().await;
        store_token(&conn, unseal.key().unwrap(), Some("fixture-token-1")).unwrap();
    }
    state.0.notifier.set_token(Some("fixture-token-1".to_string()));
    assert!(!text.contains("fixture-token-1"));
    assert!(!text.contains("fixture-topic-1"));

    let (status, text) = send(&state, Some(&admin), "GET", "/admin/v1/notifier", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains("fixture-token-1"));
    assert!(!text.contains("fixture-topic-1"));
    let view: NotifierView = serde_json::from_str(&text).unwrap();
    assert!(view.token.set);
    assert!(view.topic.set);
    assert_eq!(view.ntfy_url, Some(format!("http://127.0.0.1:{port}")));

    let mode = std::fs::metadata(&state.0.bootstrap.notifier_config)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let (status, body) = call(&state, &admin, "POST", "/admin/v1/notifier/test", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "sent": true }));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "POST");
    assert_eq!(seen[0].1, "/fixture-topic-1");
    assert_eq!(seen[0].2.as_deref(), Some("Bearer fixture-token-1"));
    assert!(seen[0].3.starts_with("cred-mgr: "));
}

#[tokio::test]
async fn notifier_rejects_empty_and_bad_updates() {
    let (_dir, state, admin) = setup().await;
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/notifier", Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let bad = json!({ "webhook_url": "ftp://example.test" });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/notifier", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/notifier/test", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn drift_lists_the_latest_report() {
    let (_dir, state, admin) = setup().await;
    {
        let conn = state.0.db.lock().await;
        delivery::migrate(&conn).unwrap();
        let report = json!({
            "holder": "blog",
            "missing": [],
            "unexpected": [],
            "changed": [],
            "unmanaged_copies": [],
        });
        conn.execute(
            "INSERT INTO delivery_drift(holder, report, received) VALUES ('blog', ?1, 'now')",
            [report.to_string()],
        )
        .unwrap();
    }
    let (status, body) = call(&state, &admin, "GET", "/admin/v1/drift", None).await;
    assert_eq!(status, StatusCode::OK);
    let reports: Vec<DriftReport> = serde_json::from_value(body).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].holder.as_str(), "blog");
}

#[tokio::test]
async fn access_is_admin_only() {
    let (_dir, state, _admin) = setup().await;
    let holder = actor(&state, PrincipalKind::Holder).await;
    let (status, _) = call(&state, &holder, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&state, &holder, "POST", "/admin/v1/notifier", Some(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(&state, None, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

const SYSTEM_JS: &str = include_str!("../web/system.js");

/// `SettingValue` as clients before row D6 read it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OldSettingValue {
    key: String,
    value: Value,
    version: u64,
}

#[tokio::test]
async fn d6_1_settings_list_gives_each_type_and_the_ui_edits_plain_text() {
    let (_dir, state, admin) = setup().await;
    let flag = json!({ "key": "ui_banner", "value": true });
    let (status, _) = call(&state, &admin, "POST", "/admin/v1/settings", Some(flag)).await;
    assert_eq!(status, StatusCode::OK);
    // Without `types=true` the list keeps the shape an older client reads.
    let (status, body) = call(&state, &admin, "GET", "/admin/v1/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    let old: Vec<OldSettingValue> = serde_json::from_value(body).unwrap();
    assert!(
        old.iter()
            .any(|s| s.key == "ui_banner" && s.value == json!(true) && s.version == 1)
    );
    let (status, body) = call(&state, &admin, "GET", "/admin/v1/settings?types=true", None).await;
    assert_eq!(status, StatusCode::OK);
    let listed = body.as_array().unwrap();
    for (key, kind) in [
        ("confirm_revert_s", "number"),
        ("snapshot_dir", "string"),
        ("friction_policy", "string"),
        ("admin_listen", "string"),
        ("tls_sans", "list"),
        ("allowed_networks", "list"),
        ("ui_banner", "boolean"),
    ] {
        let found = listed.iter().find(|s| s["key"] == key).unwrap();
        assert_eq!(found["type"], kind, "{key}");
    }
    assert!(listed.iter().all(|s| s["type"].is_string()));
    for (needle, present) in [
        ("JSON.stringify(item.value)", false),
        ("JSON.parse", false),
        ("item.type === 'number'", true),
        ("item.type === 'boolean'", true),
        ("'on'", true),
        ("'off'", true),
        ("item.type === 'list'", true),
        ("join('\\n')", true),
        ("split('\\n')", true),
        ("editedValue(item, input.value)", true),
        ("/admin/v1/settings?types=true", true),
    ] {
        assert_eq!(SYSTEM_JS.contains(needle), present, "system.js and {needle}");
    }
}

#[tokio::test]
async fn d6_3_a_wrong_type_is_refused_by_name_and_type_and_stores_nothing() {
    let (_dir, state, admin) = setup().await;
    let (_, before) = call(&state, &admin, "GET", "/admin/v1/settings", None).await;
    for (key, value, expected) in [
        ("snapshot_keep", json!("ten"), "number"),
        ("snapshot_dir", json!(5), "string"),
        ("friction_policy", json!(true), "string"),
        ("admin_listen", json!(["127.0.0.1:9555"]), "string"),
        ("tls_sans", json!("vault.test"), "list"),
        (
            "ui_banner",
            json!({ "on": true }),
            "string, number, boolean or list",
        ),
    ] {
        let change = json!({ "key": key, "value": value });
        let (status, body) = call(&state, &admin, "POST", "/admin/v1/settings", Some(change)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains(key) && message.contains(expected), "{message}");
    }
    let (_, after) = call(&state, &admin, "GET", "/admin/v1/settings", None).await;
    assert_eq!(before, after);
}
