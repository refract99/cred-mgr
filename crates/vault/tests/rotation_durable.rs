use std::time::{Duration, Instant};

use cred_mgr_protocol::api::{
    ChangeNotice, ChangeNotices, CredentialSource, DeliveryMode, Direction, EntryKind, HolderKind,
    HolderRecord, HolderStatus, StepResult,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::grants::{Grant, GrantStore, HolderStore};
use cred_mgr_vault::rotation::{record_status, rotate_credential, status_for};
use cred_mgr_vault::server::open_with_passphrase;
use cred_mgr_vault::state::AppState;
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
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

fn notice(version: u64) -> ChangeNotice {
    ChangeNotice {
        credential: cn("alpha"),
        version,
        holders: vec![hn("h1")],
    }
}

async fn vault() -> (TempDir, AppState) {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        store
            .put(
                &cn("alpha"),
                EntryKind::Secret,
                Direction::Outbound,
                b"fixture-value-1",
                None,
                &CredentialSource::Manual,
                t0(),
            )
            .unwrap();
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
        GrantStore::new(&db)
            .grant(
                &Grant {
                    holder: hn("h1"),
                    credential: cn("alpha"),
                    mode: DeliveryMode::Render,
                    destinations: vec![],
                    created: t0(),
                },
                t0(),
            )
            .unwrap();
    }
    (dir, state)
}

async fn rotate(state: &AppState, value: &[u8]) -> u64 {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    rotate_credential(&db, &store, &state.0.change_feed, &cn("alpha"), value, t0())
        .unwrap()
        .version
}

async fn report(state: &AppState, version: u64, health: StepResult) {
    let db = state.0.db.lock().await;
    let status = HolderStatus {
        version,
        reload: StepResult::Ok,
        health,
    };
    record_status(&db, &hn("h1"), &status, t0()).unwrap();
}

async fn states(state: &AppState) -> Vec<(u64, String)> {
    let db = state.0.db.lock().await;
    status_for(&db, &cn("alpha"))
        .unwrap()
        .into_iter()
        .map(|r| (r.version, r.state))
        .collect()
}

fn restart(state: AppState) -> AppState {
    let cfg = state.0.bootstrap.clone();
    drop(state);
    open_with_passphrase(&cfg, b"fixture-passphrase-1").unwrap()
}

#[tokio::test]
async fn pending_rotation_survives_restart() {
    let (_dir, state) = vault().await;
    assert_eq!(rotate(&state, b"fixture-value-2").await, 2);
    let state = restart(state);
    assert_eq!(state.0.change_feed.latest(), 1);
    let started = Instant::now();
    let got = state.0.change_feed.wait_since(0, Duration::from_secs(5)).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        got,
        ChangeNotices {
            cursor: 1,
            notices: vec![notice(2)]
        }
    );
}

#[tokio::test]
async fn settled_rotation_is_not_replayed_and_cursors_continue() {
    let (_dir, state) = vault().await;
    rotate(&state, b"fixture-value-2").await;
    report(&state, 2, StepResult::Ok).await;
    let state = restart(state);
    assert_eq!(state.0.change_feed.latest(), 1);
    let got = state
        .0
        .change_feed
        .wait_since(0, Duration::from_millis(100))
        .await;
    assert_eq!(
        got,
        ChangeNotices {
            cursor: 1,
            notices: vec![]
        }
    );
    assert_eq!(rotate(&state, b"fixture-value-3").await, 3);
    assert_eq!(state.0.change_feed.latest(), 2);
    let got = state
        .0
        .change_feed
        .wait_since(1, Duration::from_millis(100))
        .await;
    assert_eq!(
        got,
        ChangeNotices {
            cursor: 2,
            notices: vec![notice(3)]
        }
    );
}

#[tokio::test]
async fn stale_cursor_after_restart_gets_the_log_at_once() {
    let (_dir, state) = vault().await;
    rotate(&state, b"fixture-value-2").await;
    let state = restart(state);
    let started = Instant::now();
    let got = state.0.change_feed.wait_since(9, Duration::from_secs(5)).await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        got,
        ChangeNotices {
            cursor: 1,
            notices: vec![notice(2)]
        }
    );
}

#[tokio::test]
async fn report_settles_only_its_own_or_older_versions() {
    let (_dir, state) = vault().await;
    rotate(&state, b"fixture-value-2").await;
    rotate(&state, b"fixture-value-3").await;
    report(&state, 1, StepResult::Ok).await;
    assert_eq!(states(&state).await, vec![(3, "pending".to_string())]);
    report(&state, 2, StepResult::Ok).await;
    assert_eq!(states(&state).await, vec![(3, "ok".to_string())]);
}

#[tokio::test]
async fn report_for_a_newer_version_settles_older_pending_rows() {
    let (_dir, state) = vault().await;
    rotate(&state, b"fixture-value-2").await;
    report(
        &state,
        7,
        StepResult::Failed {
            message: "exit status 1".into(),
        },
    )
    .await;
    assert_eq!(states(&state).await, vec![(2, "failed".to_string())]);
}
