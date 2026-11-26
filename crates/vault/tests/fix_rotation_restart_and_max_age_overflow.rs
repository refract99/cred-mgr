use std::time::Duration;

use cred_mgr_crypto::aead::DataKey;
use cred_mgr_protocol::api::{CredentialSource, Direction, EntryKind, HolderStatus, StepResult};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::grants;
use cred_mgr_vault::rotation::{self, ChangeFeed, FEED_REPLAY_PER_HOLDER, check_max_age, record_status};
use cred_mgr_vault::server::run_maintenance;
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{self, SqliteStore, StoreBackend};
use rusqlite::Connection;
use tempfile::TempDir;
use time::OffsetDateTime;

const WAIT: Duration = Duration::from_millis(100);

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

fn put(store: &SqliteStore<'_>, name: &str, value: &[u8], max_age: Option<u32>, at: OffsetDateTime) {
    store
        .put(
            &cn(name),
            EntryKind::Secret,
            Direction::Outbound,
            value,
            max_age,
            &CredentialSource::Manual,
            at,
        )
        .unwrap();
}

fn feed_row(conn: &Connection, credential: &str, version: i64, holder: &str) {
    conn.execute(
        "INSERT INTO rotation_feed(credential, version, holders) VALUES (?1, ?2, ?3)",
        rusqlite::params![credential, version, format!("[\"{holder}\"]")],
    )
    .unwrap();
}

fn status_row(conn: &Connection, credential: &str, holder: &str, version: i64, state: &str) {
    conn.execute(
        "INSERT INTO rotation_status(credential, holder, version, state, updated, seq)
         VALUES (?1, ?2, ?3, ?4, '2027-01-15T08:00:00Z', 1)",
        rusqlite::params![credential, holder, version, state],
    )
    .unwrap();
}

#[tokio::test]
async fn load_replays_an_untracked_notice() {
    let conn = db();
    feed_row(&conn, "fixture_db", 1, "blog");
    let got = ChangeFeed::load(&conn).unwrap().wait_since(0, WAIT).await;
    assert_eq!(got.cursor, 1);
    assert_eq!(got.notices.len(), 1);
    assert_eq!(got.notices[0].credential, cn("fixture_db"));
    assert_eq!(got.notices[0].version, 1);
    assert_eq!(got.notices[0].holders, vec![hn("blog")]);
}

#[tokio::test]
async fn load_keeps_the_newest_per_holder() {
    let conn = db();
    for _ in 0..40 {
        feed_row(&conn, "fixture_db", 1, "blog");
    }
    let feed = ChangeFeed::load(&conn).unwrap();
    assert_eq!(feed.latest(), 40);
    let got = feed.wait_since(0, WAIT).await;
    assert_eq!(got.notices.len(), FEED_REPLAY_PER_HOLDER);
    assert_eq!(
        feed.wait_since(8, WAIT).await.notices.len(),
        FEED_REPLAY_PER_HOLDER
    );
    assert!(feed.wait_since(9, WAIT).await.notices.len() < FEED_REPLAY_PER_HOLDER);
    assert!(feed.wait_since(40, WAIT).await.notices.is_empty());

    let conn = db();
    feed_row(&conn, "fixture_db", 1, "hooks");
    for _ in 0..40 {
        feed_row(&conn, "fixture_db", 1, "blog");
    }
    let got = ChangeFeed::load(&conn).unwrap().wait_since(0, WAIT).await;
    assert_eq!(got.notices.len(), FEED_REPLAY_PER_HOLDER + 1);
    assert_eq!(got.notices[0].holders, vec![hn("hooks")]);
}

#[tokio::test]
async fn load_still_replays_pending_rotations() {
    let conn = db();
    feed_row(&conn, "alpha", 2, "hooks");
    status_row(&conn, "alpha", "hooks", 2, "pending");
    for _ in 0..40 {
        feed_row(&conn, "fixture_db", 1, "hooks");
    }
    let got = ChangeFeed::load(&conn).unwrap().wait_since(0, WAIT).await;
    assert_eq!(got.notices.len(), FEED_REPLAY_PER_HOLDER + 1);
    assert_eq!(got.notices[0].credential, cn("alpha"));
}

#[tokio::test]
async fn load_skips_settled_rotations() {
    let conn = db();
    feed_row(&conn, "alpha", 2, "hooks");
    status_row(&conn, "alpha", "hooks", 2, "pending");
    let status = HolderStatus {
        version: 1,
        reload: StepResult::Ok,
        health: StepResult::Ok,
    };
    record_status(&conn, &hn("hooks"), &status, t0()).unwrap();
    let feed = ChangeFeed::load(&conn).unwrap();
    assert_eq!(feed.latest(), 1);
    assert!(feed.wait_since(0, WAIT).await.notices.is_empty());
}

#[test]
fn max_age_overflow_never_expires() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put(&store, "huge", b"fixture-secret", Some(u32::MAX), t0());
    let day = time::Duration::days(1);
    assert_eq!(check_max_age(&store, t0() + day).unwrap(), vec![]);

    let conn = db();
    let store = SqliteStore::new(&conn, &key);
    let end = time::macros::datetime!(9999-12-31 00:00 UTC);
    put(&store, "edge", b"fixture-secret", Some(1), end);
    assert_eq!(check_max_age(&store, end).unwrap(), vec![]);

    let conn = db();
    let store = SqliteStore::new(&conn, &key);
    put(&store, "plain", b"fixture-secret", Some(1), t0());
    let due = t0() + day + time::Duration::seconds(1);
    assert_eq!(check_max_age(&store, due).unwrap(), vec![cn("plain")]);
}

#[tokio::test]
async fn maintenance_survives_a_huge_max_age() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        put(
            &SqliteStore::new(&db, unseal.key().unwrap()),
            "huge",
            b"fixture-secret",
            Some(u32::MAX),
            t0(),
        );
    }
    let report = run_maintenance(&state, now()).await.unwrap();
    assert!(report.max_age_exceeded.is_empty());
}
