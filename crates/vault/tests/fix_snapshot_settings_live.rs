use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::api::admin_system::SnapshotInfo;
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::run_snapshot_tick;
use cred_mgr_vault::settings::{SettingsError, SettingsStore};
use cred_mgr_vault::snapshot::snapshot_plan;
use cred_mgr_vault::state::{AppState, now};
use serde_json::{Value, json};
use tempfile::TempDir;
use time::Duration;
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

async fn send(state: &AppState, who: &Actor, method: &str, path: &str) -> (StatusCode, String) {
    let proof = build_dpop_proof(
        &who.key,
        method,
        &format!("https://vault.test{path}"),
        now(),
        Some(&access_token_hash(&who.token)),
    )
    .unwrap();
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "vault.test")
        .header("authorization", format!("DPoP {}", who.token))
        .header("dpop", proof)
        .body(Body::empty())
        .unwrap();
    let response = build_admin_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn call(state: &AppState, who: &Actor, method: &str, path: &str) -> (StatusCode, Value) {
    let (status, text) = send(state, who, method, path).await;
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

async fn set(state: &AppState, key: &str, value: Value) {
    let db = state.0.db.lock().await;
    let settings = SettingsStore::new(&db);
    settings.set(key, value, now()).unwrap();
    *state.0.settings_cache.write().unwrap() = settings.all().unwrap();
}

fn snaps(p: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(p)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".snap"))
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn snapshot_defaults_are_settings() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let db = state.0.db.lock().await;
    let store = SettingsStore::new(&db);
    assert_eq!(
        store.get("snapshot_interval_s").unwrap().unwrap().value,
        json!(86400)
    );
    assert_eq!(store.get("snapshot_keep").unwrap().unwrap().value, json!(14));
    assert!(store.get("snapshot_dir").unwrap().is_none());
    let plan = snapshot_plan(dir.path(), &store.all().unwrap());
    assert_eq!(plan.schedule.every, std::time::Duration::from_secs(86400));
    assert_eq!(plan.schedule.keep, 14);
    assert_eq!(plan.dir, dir.path().join("snapshots"));
}

#[tokio::test]
async fn bad_snapshot_values_are_refused() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let db = state.0.db.lock().await;
    let store = SettingsStore::new(&db);
    for (key, value) in [
        ("snapshot_interval_s", json!(59)),
        ("snapshot_interval_s", json!("3600")),
        ("snapshot_keep", json!(0)),
        ("snapshot_keep", json!(1001)),
        ("snapshot_dir", json!("relative/x")),
        ("snapshot_dir", json!("")),
        ("snapshot_dir", json!(5)),
    ] {
        let result = store.set(key, value.clone(), now());
        assert!(matches!(result, Err(SettingsError::Invalid(_))), "{key} {value}");
    }
    assert!(store.set("snapshot_interval_s", json!(3600), now()).is_ok());
    assert!(store.set("snapshot_keep", json!(2), now()).is_ok());
    let abs = dir.path().join("elsewhere");
    assert!(
        store
            .set("snapshot_dir", json!(abs.to_str().unwrap()), now())
            .is_ok()
    );
}

#[tokio::test]
async fn interval_is_read_on_every_tick() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let snap_dir = dir.path().join("snapshots");
    let t = now();
    let last = run_snapshot_tick(&state, None, t).await.unwrap();
    assert_eq!(last, Some(t));
    assert_eq!(snaps(&snap_dir).len(), 1);

    let later = t + Duration::hours(1);
    let last = run_snapshot_tick(&state, last, later).await.unwrap();
    assert_eq!(last, Some(t));
    assert_eq!(snaps(&snap_dir).len(), 1);

    set(&state, "snapshot_interval_s", json!(3600)).await;
    let last = run_snapshot_tick(&state, last, later).await.unwrap();
    assert_eq!(last, Some(later));
    assert_eq!(snaps(&snap_dir).len(), 2);
}

#[tokio::test]
async fn keep_prunes_to_the_setting() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    set(&state, "snapshot_keep", json!(2)).await;
    let t = now();
    let mut last = None;
    for at in [t, t + Duration::days(1), t + Duration::days(2)] {
        last = run_snapshot_tick(&state, last, at).await.unwrap();
        assert_eq!(last, Some(at));
    }
    let names = snaps(&dir.path().join("snapshots"));
    assert_eq!(names.len(), 2);
    for (name, at) in names.iter().zip([t + Duration::days(1), t + Duration::days(2)]) {
        let d = at.date();
        let stamp = format!("cmgr-{:04}{:02}{:02}", d.year(), u8::from(d.month()), d.day());
        assert!(name.starts_with(&stamp), "{name} {stamp}");
    }
}

#[tokio::test]
async fn dir_setting_moves_task_and_route() {
    let (dir, state, admin) = setup().await;
    let other = TempDir::new().unwrap();
    let target = other.path().join("snaps");
    set(&state, "snapshot_dir", json!(target.to_str().unwrap())).await;

    let t = now();
    let last = run_snapshot_tick(&state, None, t + Duration::hours(1))
        .await
        .unwrap();
    assert!(last.is_some());
    assert_eq!(snaps(&target).len(), 1);
    assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o700);
    let first = &snaps(&target)[0];
    let mode = fs::metadata(target.join(first)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!dir.path().join("snapshots").exists());

    let (status, body) = call(&state, &admin, "POST", "/admin/v1/snapshots").await;
    assert_eq!(status, StatusCode::CREATED);
    let file = body["file"].as_str().unwrap().to_string();
    assert!(target.join(&file).exists());
    assert!(!dir.path().join("snapshots").exists());

    let (status, body) = call(&state, &admin, "GET", "/admin/v1/snapshots").await;
    assert_eq!(status, StatusCode::OK);
    let listed: Vec<SnapshotInfo> = serde_json::from_value(body).unwrap();
    assert_eq!(listed.len(), 2);
}

#[tokio::test]
async fn sealed_vault_takes_no_snapshot() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    state.0.unseal.write().await.seal();
    let last = run_snapshot_tick(&state, None, now()).await.unwrap();
    assert_eq!(last, None);
    assert!(!dir.path().join("snapshots").exists());
}
