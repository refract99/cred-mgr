use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::Request;
use axum::routing::any;
use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, Direction, EntryKind, HolderKind, HolderRecord, HolderStatus, StepResult,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::api::delivery::read_bundle;
use cred_mgr_vault::grants::{Grant, GrantStore, HolderStore};
use cred_mgr_vault::notify::NotifierConfig;
use cred_mgr_vault::rotation::{
    MaintenanceReport, current_seq, record_status, rollback_credential, rotate_credential, status_for,
};
use cred_mgr_vault::server::run_maintenance;
use cred_mgr_vault::settings::SettingsStore;
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use serde_json::json;
use tempfile::TempDir;
use time::OffsetDateTime;

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn cn(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

async fn put(state: &AppState, name: &str, max_age: Option<u32>) {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    SqliteStore::new(&db, unseal.key().unwrap())
        .put(
            &cn(name),
            EntryKind::Secret,
            Direction::Outbound,
            b"fixture-secret",
            max_age,
            &CredentialSource::Manual,
            t0(),
        )
        .unwrap();
}

async fn add_holder_with_grants(state: &AppState, names: &[&str]) {
    let db = state.0.db.lock().await;
    HolderStore::new(&db)
        .add(
            &HolderRecord {
                name: hn("h1"),
                host: "fixture-host".into(),
                kind: HolderKind::Service,
                env_path: "/srv/fixture/.env".into(),
                mode: DeliveryMode::Render,
                reload_cmd: None,
                health_cmd: None,
                principal_id: None,
            },
            t0(),
        )
        .unwrap();
    for name in names {
        GrantStore::new(&db)
            .grant(
                &Grant {
                    holder: hn("h1"),
                    credential: cn(name),
                    mode: DeliveryMode::Render,
                    destinations: vec![],
                    created: t0(),
                },
                t0(),
            )
            .unwrap();
    }
}

async fn rotate(state: &AppState, name: &str) {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    rotate_credential(
        &db,
        &store,
        &state.0.change_feed,
        &cn(name),
        b"fixture-next",
        t0(),
    )
    .unwrap();
}

async fn rollback(state: &AppState, name: &str) {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    rollback_credential(&db, &store, &state.0.change_feed, &cn(name), t0()).unwrap();
}

async fn bundle_version(state: &AppState) -> u64 {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    read_bundle(&db, unseal.key().unwrap(), &hn("h1"))
        .unwrap()
        .version
}

async fn report(state: &AppState, version: u64) {
    let db = state.0.db.lock().await;
    let status = HolderStatus {
        version,
        reload: StepResult::Ok,
        health: StepResult::Ok,
    };
    record_status(&db, &hn("h1"), &status, t0()).unwrap();
}

async fn state_of(state: &AppState, name: &str) -> String {
    let db = state.0.db.lock().await;
    status_for(&db, &cn(name)).unwrap().remove(0).state
}

async fn audit_count(state: &AppState, action: &str) -> i64 {
    let db = state.0.db.lock().await;
    db.query_row(
        "SELECT COUNT(*) FROM audit_entries WHERE action = ?1",
        [action],
        |r| r.get(0),
    )
    .unwrap()
}

async fn audit_destinations(state: &AppState, action: &str) -> Vec<String> {
    let db = state.0.db.lock().await;
    let mut stmt = db
        .prepare("SELECT destination FROM audit_entries WHERE action = ?1")
        .unwrap();
    stmt.query_map([action], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

#[tokio::test]
async fn stale_bundle_does_not_ack_newer_rotation() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    put(&state, "alpha", None).await;
    put(&state, "beta", None).await;
    add_holder_with_grants(&state, &["alpha", "beta"]).await;
    for _ in 0..3 {
        rotate(&state, "beta").await;
    }
    let held = bundle_version(&state).await;
    assert_eq!(held, 3);
    rotate(&state, "alpha").await;
    report(&state, held).await;
    assert_eq!(state_of(&state, "alpha").await, "pending");
    let fresh = bundle_version(&state).await;
    assert_eq!(fresh, 4);
    report(&state, fresh).await;
    assert_eq!(state_of(&state, "alpha").await, "ok");
}

#[tokio::test]
async fn rollback_bumps_the_sequence() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    put(&state, "alpha", None).await;
    add_holder_with_grants(&state, &["alpha"]).await;
    assert_eq!(bundle_version(&state).await, 0);
    rotate(&state, "alpha").await;
    rollback(&state, "alpha").await;
    let db = state.0.db.lock().await;
    assert_eq!(current_seq(&db).unwrap(), 2);
}

type Seen = Arc<Mutex<Vec<String>>>;

async fn record(State(seen): State<Seen>, req: Request<Body>) {
    let bytes = to_bytes(req.into_body(), usize::MAX).await.unwrap();
    seen.lock()
        .unwrap()
        .push(String::from_utf8_lossy(&bytes).into_owned());
}

async fn fake_sink(state: &AppState) -> Seen {
    let seen: Seen = Arc::default();
    let app = Router::new().fallback(any(record)).with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    state.0.notifier.replace(&NotifierConfig {
        ntfy_url: None,
        topic: None,
        token: None,
        webhook_url: Some(format!("http://127.0.0.1:{port}/hook")),
        ui_url: "https://vault.test/ui".into(),
    });
    seen
}

#[tokio::test]
async fn max_age_exceeded_is_reported_audited_and_notified() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let seen = fake_sink(&state).await;
    put(&state, "alpha", Some(1)).await;
    let day = time::Duration::days(1);
    let got = run_maintenance(&state, t0() + day * 2).await.unwrap();
    assert_eq!(
        got,
        MaintenanceReport {
            max_age_exceeded: vec![cn("alpha")],
            purged: 0
        }
    );
    assert_eq!(audit_count(&state, "credential.max_age").await, 1);
    let bodies = seen.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    let body: serde_json::Value = serde_json::from_str(&bodies[0]).unwrap();
    assert_eq!(body["event"], "max_age_exceeded");
    assert!(!bodies[0].contains("fixture-secret"));
}

#[tokio::test]
async fn fresh_credential_is_not_flagged() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    put(&state, "alpha", Some(1)).await;
    let got = run_maintenance(&state, t0() + time::Duration::hours(12))
        .await
        .unwrap();
    assert_eq!(got, MaintenanceReport::default());
    assert_eq!(audit_count(&state, "credential.max_age").await, 0);
}

async fn two_rotations(state: &AppState) {
    put(state, "alpha", None).await;
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    store.rotate(&cn("alpha"), b"fixture-v2", t0()).unwrap();
    store.rotate(&cn("alpha"), b"fixture-v3", t0()).unwrap();
}

#[tokio::test]
async fn old_versions_are_purged_after_retention() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    two_rotations(&state).await;
    let day = time::Duration::days(1);
    assert_eq!(run_maintenance(&state, t0() + day * 29).await.unwrap().purged, 0);
    assert_eq!(run_maintenance(&state, t0() + day * 31).await.unwrap().purged, 2);
    assert_eq!(run_maintenance(&state, t0() + day * 31).await.unwrap().purged, 0);
    assert_eq!(audit_count(&state, "credential.purge").await, 1);
    assert_eq!(
        audit_destinations(&state, "credential.purge").await,
        vec!["purged:2".to_string()]
    );
}

#[tokio::test]
async fn retention_setting_applies() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    two_rotations(&state).await;
    {
        let db = state.0.db.lock().await;
        let settings = SettingsStore::new(&db);
        settings
            .set("old_version_retention_days", json!(10), now())
            .unwrap();
        *state.0.settings_cache.write().unwrap() = settings.all().unwrap();
    }
    let got = run_maintenance(&state, t0() + time::Duration::days(11))
        .await
        .unwrap();
    assert_eq!(got.purged, 2);
}

#[tokio::test]
async fn sealed_vault_does_nothing() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    put(&state, "alpha", Some(1)).await;
    state.0.unseal.write().await.seal();
    let before = audit_count(&state, "credential.max_age").await;
    let got = run_maintenance(&state, t0() + time::Duration::days(60))
        .await
        .unwrap();
    assert_eq!(got, MaintenanceReport::default());
    assert_eq!(audit_count(&state, "credential.max_age").await, before);
    assert_eq!(audit_count(&state, "credential.purge").await, 0);
}
