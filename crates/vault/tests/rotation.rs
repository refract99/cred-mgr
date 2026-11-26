use std::sync::Arc;
use std::time::{Duration, Instant};

use cred_mgr_crypto::aead::DataKey;
use cred_mgr_protocol::api::{
    ChangeNotice, ChangeNotices, CredentialSource, DeliveryMode, Direction, EntryKind, HolderKind,
    HolderRecord, HolderStatus, StepResult,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::grants::{self, Grant, GrantStore, HolderStore};
use cred_mgr_vault::rotation::{
    self, ChangeFeed, RotationError, RotationStatus, check_max_age, record_status, rollback_credential,
    rotate_credential, status_for,
};
use cred_mgr_vault::store::{self, SqliteStore, StoreBackend, StoreError};
use rusqlite::Connection;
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

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    store::migrate(&conn).unwrap();
    grants::migrate(&conn).unwrap();
    rotation::migrate(&conn).unwrap();
    conn
}

fn put(store: &SqliteStore<'_>, name: &str, value: &[u8], max_age: Option<u32>) {
    store
        .put(
            &cn(name),
            EntryKind::Secret,
            Direction::Outbound,
            value,
            max_age,
            &CredentialSource::Manual,
            t0(),
        )
        .unwrap();
}

fn add_holder_with_grant(conn: &Connection, holder: &str, credential: &str) {
    HolderStore::new(conn)
        .add(
            &HolderRecord {
                name: hn(holder),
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
    GrantStore::new(conn)
        .grant(
            &Grant {
                holder: hn(holder),
                credential: cn(credential),
                mode: DeliveryMode::Render,
                destinations: vec![],
                created: t0(),
            },
            t0(),
        )
        .unwrap();
}

fn states(conn: &Connection, name: &str) -> Vec<(String, u64, String)> {
    status_for(conn, &cn(name))
        .unwrap()
        .into_iter()
        .map(|r| (r.holder.as_str().to_string(), r.version, r.state))
        .collect()
}

fn row(h: &str, v: u64, s: &str) -> (String, u64, String) {
    (h.to_string(), v, s.to_string())
}

fn notice(version: u64) -> ChangeNotice {
    ChangeNotice {
        credential: cn("alpha"),
        version,
        holders: vec![hn("h1")],
    }
}

#[test]
fn migrate_is_idempotent() {
    let conn = db();
    rotation::migrate(&conn).unwrap();
    let v: i64 = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module = 'rotation'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v, 1);
}

fn setup_alpha(conn: &Connection, store: &SqliteStore<'_>) {
    put(store, "alpha", b"fixture-secret-1", None);
    for h in ["h1", "h2", "h3"] {
        add_holder_with_grant(conn, h, "alpha");
    }
}

#[test]
fn rotate_marks_holders_pending_and_publishes_one_notice() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let feed = ChangeFeed::new();
    setup_alpha(&conn, &store);
    let ev = rotate_credential(&conn, &store, &feed, &cn("alpha"), b"fixture-secret-2", t0()).unwrap();
    assert_eq!(ev.version, 2);
    assert_eq!(
        states(&conn, "alpha"),
        vec![
            row("h1", 2, "pending"),
            row("h2", 2, "pending"),
            row("h3", 2, "pending")
        ]
    );
    let got = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(feed.wait_since(0, Duration::from_millis(100)));
    assert_eq!(
        got,
        ChangeNotices {
            cursor: 1,
            notices: vec![ChangeNotice {
                credential: cn("alpha"),
                version: 2,
                holders: vec![hn("h1"), hn("h2"), hn("h3")],
            }],
        }
    );
}

#[test]
fn record_status_maps_failures_and_leaves_others_pending() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let feed = ChangeFeed::new();
    setup_alpha(&conn, &store);
    rotate_credential(&conn, &store, &feed, &cn("alpha"), b"fixture-secret-2", t0()).unwrap();
    let failed = HolderStatus {
        version: 2,
        reload: StepResult::Ok,
        health: StepResult::Failed {
            message: "fixture failure".into(),
        },
    };
    let state = record_status(&conn, &hn("h2"), &failed, t0()).unwrap();
    assert_eq!(state, RotationStatus::Failed);
    assert!(state.needs_alert());
    assert_eq!(
        states(&conn, "alpha"),
        vec![
            row("h1", 2, "pending"),
            row("h2", 2, "failed"),
            row("h3", 2, "pending")
        ]
    );
    let fine = HolderStatus {
        version: 2,
        reload: StepResult::Skipped,
        health: StepResult::Ok,
    };
    let state = record_status(&conn, &hn("h3"), &fine, t0()).unwrap();
    assert_eq!(state, RotationStatus::Ok);
    assert!(!state.needs_alert());
    assert_eq!(states(&conn, "alpha")[2], row("h3", 2, "ok"));
    // already-settled rows are unchanged
    record_status(&conn, &hn("h2"), &fine, t0()).unwrap();
    assert_eq!(states(&conn, "alpha")[1], row("h2", 2, "failed"));
}

#[test]
fn rollback_resets_rows_and_publishes_second_notice() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let feed = ChangeFeed::new();
    setup_alpha(&conn, &store);
    rotate_credential(&conn, &store, &feed, &cn("alpha"), b"fixture-secret-2", t0()).unwrap();
    let ev = rollback_credential(&conn, &store, &feed, &cn("alpha"), t0()).unwrap();
    assert_eq!(ev.version, 1);
    assert_eq!(
        states(&conn, "alpha"),
        vec![
            row("h1", 1, "pending"),
            row("h2", 1, "pending"),
            row("h3", 1, "pending")
        ]
    );
    assert_eq!(feed.latest(), 2);
    let (version, value) = store.read_value(&cn("alpha")).unwrap().unwrap();
    assert_eq!(version, 1);
    assert_eq!(value.expose(), b"fixture-secret-1");
}

#[test]
fn errors_pass_through_without_publishing() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let feed = ChangeFeed::new();
    let err = rotate_credential(&conn, &store, &feed, &cn("nope"), b"fixture-secret-2", t0()).unwrap_err();
    assert!(matches!(err, RotationError::Store(StoreError::NotFound)));
    assert_eq!(feed.latest(), 0);
    put(&store, "alpha", b"fixture-secret-1", None);
    let err = rollback_credential(&conn, &store, &feed, &cn("alpha"), t0()).unwrap_err();
    assert!(matches!(err, RotationError::Store(StoreError::NoPrevious)));
    assert_eq!(feed.latest(), 0);
}

#[test]
fn check_max_age_boundaries() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put(&store, "aged", b"fixture-secret-1", Some(30));
    put(&store, "free", b"fixture-secret-1", None);
    let day = time::Duration::days(30);
    assert!(check_max_age(&store, t0() + day).unwrap().is_empty());
    assert_eq!(
        check_max_age(&store, t0() + day + time::Duration::seconds(1)).unwrap(),
        vec![cn("aged")]
    );
    store.set_disabled(&cn("aged"), true).unwrap();
    assert!(
        check_max_age(&store, t0() + day + time::Duration::seconds(1))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn no_holders_no_rows_no_notice() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let feed = ChangeFeed::new();
    put(&store, "beta", b"fixture-secret-1", None);
    rotate_credential(&conn, &store, &feed, &cn("beta"), b"fixture-secret-2", t0()).unwrap();
    assert!(status_for(&conn, &cn("beta")).unwrap().is_empty());
    assert_eq!(feed.latest(), 0);
}

#[test]
fn default_feed_starts_at_zero() {
    assert_eq!(ChangeFeed::default().latest(), 0);
}

#[tokio::test]
async fn feed_cursors_and_waits() {
    let feed = ChangeFeed::new();
    assert_eq!(feed.publish(notice(1)), 1);
    assert_eq!(feed.publish(notice(2)), 2);

    let start = Instant::now();
    let all = feed.wait_since(0, Duration::from_secs(5)).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(all.cursor, 2);
    assert_eq!(all.notices, vec![notice(1), notice(2)]);

    let newer = feed.wait_since(1, Duration::from_secs(5)).await;
    assert_eq!(newer.notices, vec![notice(2)]);
    assert_eq!(newer.cursor, 2);

    let start = Instant::now();
    let none = feed.wait_since(2, Duration::from_millis(150)).await;
    let elapsed = start.elapsed();
    assert!(none.notices.is_empty());
    assert_eq!(none.cursor, 2);
    assert!(elapsed >= Duration::from_millis(150) && elapsed < Duration::from_secs(1));

    let start = Instant::now();
    let restarted = feed.wait_since(9, Duration::from_secs(5)).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(restarted.notices, vec![notice(1), notice(2)]);
    assert_eq!(restarted.cursor, 2);
}

#[tokio::test]
async fn publish_wakes_a_waiter() {
    let feed = Arc::new(ChangeFeed::new());
    let start = Instant::now();
    let waiter = {
        let feed = Arc::clone(&feed);
        tokio::spawn(async move { feed.wait_since(0, Duration::from_secs(5)).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    feed.publish(notice(7));
    let got = waiter.await.unwrap();
    assert_eq!(got.cursor, 1);
    assert_eq!(got.notices, vec![notice(7)]);
    assert!(start.elapsed() < Duration::from_secs(1));
}
