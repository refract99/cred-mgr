use cred_mgr_crypto::aead::DataKey;
use cred_mgr_protocol::api::{CredentialSource, Direction, EntryKind};
use cred_mgr_protocol::ids::CredentialName;
use cred_mgr_vault::store::{
    Entry, EntryVersion, Keyslot, SCHEMA_VERSION, SqliteStore, StoreBackend, StoreError, migrate, source,
};
use rusqlite::Connection;
use time::{Duration, OffsetDateTime};

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn name(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    conn
}

fn put_secret(store: &SqliteStore<'_>, n: &str, value: &[u8]) -> EntryVersion {
    store
        .put(
            &name(n),
            EntryKind::Secret,
            Direction::Outbound,
            value,
            None,
            &CredentialSource::Manual,
            t0(),
        )
        .unwrap()
}

#[test]
fn migrate_is_idempotent_and_records_version() {
    let conn = Connection::open_in_memory().unwrap();
    assert!(migrate(&conn).is_ok());
    assert!(migrate(&conn).is_ok());
    let version: i64 = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module = 'store'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    assert_eq!(version, SCHEMA_VERSION);
}

#[test]
fn put_and_read_back() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let v = store
        .put(
            &name("alpha"),
            EntryKind::Secret,
            Direction::Outbound,
            b"fixture-secret-1",
            Some(90),
            &CredentialSource::Manual,
            t0(),
        )
        .unwrap();
    assert_eq!(
        v,
        EntryVersion {
            version: 1,
            created: t0()
        }
    );
    let entry: Entry = store.get(&name("alpha")).unwrap().unwrap();
    assert_eq!(entry.kind, EntryKind::Secret);
    assert_eq!(entry.direction, Direction::Outbound);
    assert_eq!(entry.current_version, 1);
    assert_eq!(entry.created, t0());
    assert_eq!(entry.rotated, t0());
    assert_eq!(entry.max_age_days, Some(90));
    assert!(!entry.disabled);
    let (version, value) = store.read_value(&name("alpha")).unwrap().unwrap();
    assert_eq!(version, 1);
    assert_eq!(value.expose(), b"fixture-secret-1");
}

#[test]
fn duplicate_and_unknown_names() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "alpha", b"fixture-secret-1");
    let again = store.put(
        &name("alpha"),
        EntryKind::Secret,
        Direction::Outbound,
        b"fixture-secret-2",
        None,
        &CredentialSource::Manual,
        t0(),
    );
    assert!(matches!(again, Err(StoreError::Exists)));
    assert!(store.get(&name("nope")).unwrap().is_none());
    assert!(store.read_value(&name("nope")).unwrap().is_none());
    assert!(matches!(
        store.rotate(&name("nope"), b"fixture-secret-2", t0()),
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.rollback(&name("nope"), t0()),
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store.set_disabled(&name("nope"), true),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn list_is_ordered_by_name() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "zeta", b"fixture-secret-1");
    put_secret(&store, "alpha", b"fixture-secret-2");
    let names: Vec<String> = store
        .list()
        .unwrap()
        .iter()
        .map(|e| e.name.as_str().to_string())
        .collect();
    assert_eq!(names, ["alpha", "zeta"]);
}

#[test]
fn rotate_keeps_old_version_and_rollback_needs_previous() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "alpha", b"fixture-secret-1");
    assert!(matches!(
        store.rollback(&name("alpha"), t0()),
        Err(StoreError::NoPrevious)
    ));
    let later = t0() + Duration::days(1);
    let v = store.rotate(&name("alpha"), b"fixture-secret-2", later).unwrap();
    assert_eq!(v.version, 2);
    assert_eq!(store.get(&name("alpha")).unwrap().unwrap().rotated, later);
    let old = store.read_version(&name("alpha"), 1).unwrap().unwrap();
    assert_eq!(old.expose(), b"fixture-secret-1");
    assert!(store.read_version(&name("alpha"), 9).unwrap().is_none());
}

#[test]
fn disable_blocks_reads() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "alpha", b"fixture-secret-1");
    store.set_disabled(&name("alpha"), true).unwrap();
    assert!(matches!(
        store.read_value(&name("alpha")),
        Err(StoreError::Disabled)
    ));
    store.set_disabled(&name("alpha"), false).unwrap();
    assert!(store.read_value(&name("alpha")).unwrap().is_some());
}

#[test]
fn keyslots_replace_and_order() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    let pass = Keyslot {
        provider: "passphrase".into(),
        wrapped: vec![1, 2, 3],
        salt: Some(vec![4, 5]),
        kdf: Some("argon2id".into()),
    };
    let tpm = Keyslot {
        provider: "tpm".into(),
        wrapped: vec![9],
        salt: None,
        kdf: None,
    };
    let pass2 = Keyslot {
        wrapped: vec![7, 7, 7],
        ..pass.clone()
    };
    store.put_keyslot(&pass).unwrap();
    store.put_keyslot(&tpm).unwrap();
    store.put_keyslot(&pass2).unwrap();
    assert_eq!(store.keyslots().unwrap(), vec![pass2, tpm]);
}

#[test]
fn secret_is_not_plaintext_on_disk_but_setting_is() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("store.db");
    {
        let conn = Connection::open(&path).unwrap();
        migrate(&conn).unwrap();
        let key = DataKey::generate();
        let store = SqliteStore::new(&conn, &key);
        put_secret(&store, "alpha", b"fixture-secret-1");
        store
            .put(
                &name("beta"),
                EntryKind::Setting,
                Direction::Outbound,
                b"fixture-setting-1",
                None,
                &CredentialSource::Manual,
                t0(),
            )
            .unwrap();
    }
    let bytes = std::fs::read(&path).unwrap();
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(!has(b"fixture-secret-1"));
    assert!(has(b"fixture-setting-1"));
}

#[test]
fn wrong_key_fails_to_open() {
    let conn = db();
    let key = DataKey::generate();
    put_secret(&SqliteStore::new(&conn, &key), "alpha", b"fixture-secret-1");
    let other = DataKey::generate();
    let store = SqliteStore::new(&conn, &other);
    assert!(matches!(
        store.read_value(&name("alpha")),
        Err(StoreError::Crypto(_))
    ));
}

#[test]
fn swapped_blobs_fail_to_open() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "a", b"fixture-secret-1");
    put_secret(&store, "b", b"fixture-secret-2");
    conn.execute_batch(
        "UPDATE store_versions SET value = CASE entry_id
            WHEN (SELECT id FROM store_entries WHERE name = 'a') THEN (SELECT value FROM store_versions WHERE entry_id = (SELECT id FROM store_entries WHERE name = 'b'))
            ELSE (SELECT value FROM store_versions WHERE entry_id = (SELECT id FROM store_entries WHERE name = 'a')) END",
    )
    .unwrap();
    assert!(matches!(store.read_value(&name("a")), Err(StoreError::Crypto(_))));
}

#[test]
fn rollback_then_rotate_takes_next_version() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "alpha", b"fixture-secret-1");
    store.rotate(&name("alpha"), b"fixture-secret-2", t0()).unwrap();
    let back = store.rollback(&name("alpha"), t0()).unwrap();
    assert_eq!(back.version, 1);
    let (version, value) = store.read_value(&name("alpha")).unwrap().unwrap();
    assert_eq!(version, 1);
    assert_eq!(value.expose(), b"fixture-secret-1");
    let next = store.rotate(&name("alpha"), b"fixture-secret-3", t0()).unwrap();
    assert_eq!(next.version, 3);
}

#[test]
fn purge_removes_only_old_retired_versions() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    put_secret(&store, "alpha", b"fixture-secret-1");
    store
        .rotate(&name("alpha"), b"fixture-secret-2", t0() + Duration::days(40))
        .unwrap();
    assert_eq!(
        store
            .purge_versions_older_than(t0() + Duration::days(30))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .purge_versions_older_than(t0() + Duration::days(41))
            .unwrap(),
        1
    );
    assert!(store.read_version(&name("alpha"), 1).unwrap().is_none());
    let (version, value) = store.read_value(&name("alpha")).unwrap().unwrap();
    assert_eq!(version, 2);
    assert_eq!(value.expose(), b"fixture-secret-2");
}

#[test]
fn d7_2_migration_marks_existing_credentials_unknown_and_keeps_them_readable() {
    let conn = db();
    let key = DataKey::generate();
    let store = SqliteStore::new(&conn, &key);
    // (credential, kind, value) stored by a version 1 store, before sources were recorded
    let cases = [
        ("alpha", EntryKind::Secret, b"fixture-secret-1".as_slice()),
        ("beta", EntryKind::Setting, b"fixture-setting-1".as_slice()),
    ];
    for (n, kind, value) in cases {
        store
            .put(
                &name(n),
                kind,
                Direction::Outbound,
                value,
                None,
                &CredentialSource::Manual,
                t0(),
            )
            .unwrap();
    }
    conn.execute_batch(
        "ALTER TABLE store_entries DROP COLUMN source;
         UPDATE schema_versions SET version = 1 WHERE module = 'store';",
    )
    .unwrap();

    migrate(&conn).unwrap();

    let version: i64 = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module = 'store'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    for (i, (n, _, value)) in cases.into_iter().enumerate() {
        assert_eq!(
            source(&conn, &name(n)).unwrap(),
            Some(CredentialSource::Unknown),
            "case {i}"
        );
        let (_, read) = store.read_value(&name(n)).unwrap().unwrap();
        assert!(read.expose() == value, "case {i}");
    }
}
