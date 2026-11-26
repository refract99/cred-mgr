use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::kdf::{KDF_TEST, random_salt};
use cred_mgr_crypto::secret::SecretBytes;
use cred_mgr_protocol::api::{CredentialSource, Direction, EntryKind};
use cred_mgr_protocol::ids::CredentialName;
use cred_mgr_vault::keys::{KekFileProvider, KeyProvider, PassphraseProvider};
use cred_mgr_vault::snapshot::{
    SNAPSHOT_MAGIC, SnapshotError, SnapshotSchedule, passphrase_provider_for, pre_migration_snapshot,
    read_header, restore_snapshot, write_snapshot,
};
use cred_mgr_vault::store::{Keyslot, SqliteStore, StoreBackend, migrate};
use rusqlite::Connection;
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn name(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn pass(text: &str) -> SecretBytes {
    SecretBytes::new(text.as_bytes().to_vec())
}

struct Fixture {
    dir: TempDir,
    conn: Connection,
    key: DataKey,
}

fn fixture(with_keyslot: bool) -> Fixture {
    let dir = TempDir::new().unwrap();
    let conn = Connection::open(dir.path().join("store.db")).unwrap();
    migrate(&conn).unwrap();
    let key = DataKey::generate();
    {
        let store = SqliteStore::new(&conn, &key);
        store
            .put(
                &name("alpha"),
                EntryKind::Secret,
                Direction::Outbound,
                b"fixture-secret-1",
                None,
                &CredentialSource::Manual,
                now(),
            )
            .unwrap();
        store
            .put(
                &name("beta"),
                EntryKind::Setting,
                Direction::Outbound,
                b"fixture-setting-1",
                None,
                &CredentialSource::Manual,
                now(),
            )
            .unwrap();
        if with_keyslot {
            let salt = random_salt();
            let pp = PassphraseProvider {
                passphrase: pass("fixture-pass-a"),
                salt,
                params: KDF_TEST,
            };
            store
                .put_keyslot(&Keyslot {
                    provider: "passphrase".into(),
                    wrapped: pp.wrap(&key).unwrap(),
                    salt: Some(salt.to_vec()),
                    kdf: Some(serde_json::to_string(&KDF_TEST).unwrap()),
                })
                .unwrap();
        }
    }
    Fixture { dir, conn, key }
}

fn snap(fx: &Fixture) -> (TempDir, PathBuf) {
    let out = TempDir::new().unwrap();
    let path = write_snapshot(&fx.conn, &fx.key, out.path(), now()).unwrap();
    (out, path)
}

fn restore_with(path: &Path, passphrase: &str, dest: &Path) -> Result<(), SnapshotError> {
    let header = read_header(path).unwrap();
    let provider = passphrase_provider_for(&header, pass(passphrase)).unwrap();
    restore_snapshot(path, &provider, dest)
}

fn has_window(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn round_trip() {
    let fx = fixture(true);
    let (out, path) = snap(&fx);
    assert_eq!(
        file_names(out.path()),
        vec!["cmgr-20270115T080000Z.snap".to_string()]
    );
    assert_eq!(mode(&path), 0o600);

    let header = read_header(&path).unwrap();
    assert_eq!(header.format, 1);
    assert_eq!(header.keyslots.len(), 1);
    assert_eq!(header.keyslots[0].provider, "passphrase");
    assert_eq!(header.created, now().format(&Rfc3339).unwrap());

    let restored = fx.dir.path().join("out");
    std::fs::create_dir(&restored).unwrap();
    let dest = restored.join("restored.db");
    restore_with(&path, "fixture-pass-a", &dest).unwrap();
    assert_eq!(mode(&dest), 0o600);

    let c2 = Connection::open(&dest).unwrap();
    let store = SqliteStore::new(&c2, &fx.key);
    let (version, value) = store.read_value(&name("alpha")).unwrap().unwrap();
    assert_eq!(version, 1);
    assert_eq!(value.expose(), b"fixture-secret-1");
    assert!(store.get(&name("beta")).unwrap().is_some());
}

#[test]
fn restore_to_existing_destination_fails() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let dest = fx.dir.path().join("restored.db");
    restore_with(&path, "fixture-pass-a", &dest).unwrap();
    let again = restore_with(&path, "fixture-pass-a", &dest);
    assert!(matches!(again, Err(SnapshotError::DestExists)));
}

#[test]
fn restore_without_matching_keyslot_fails() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let dest = fx.dir.path().join("restored.db");
    let provider = KekFileProvider {
        kek_path: fx.dir.path().join("kek"),
    };
    assert_eq!(provider.name(), "kek-file");
    let result = restore_snapshot(&path, &provider, &dest);
    assert!(matches!(result, Err(SnapshotError::NoMatchingKeyslot)));
    assert!(!dest.exists());
}

#[test]
fn file_names_use_utc_stamp() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    assert_eq!(path.file_name().unwrap(), "cmgr-20270115T080000Z.snap");

    let dir = TempDir::new().unwrap();
    let pre = pre_migration_snapshot(&fx.conn, &fx.key, dir.path(), 1, now()).unwrap();
    assert_eq!(
        pre.file_name().unwrap(),
        "cmgr-premigrate-v1-20270115T080000Z.snap"
    );
    assert_eq!(file_names(dir.path()).len(), 1);
}

#[test]
fn existing_snapshot_name_is_not_overwritten() {
    let fx = fixture(true);
    let (out, _path) = snap(&fx);
    let again = write_snapshot(&fx.conn, &fx.key, out.path(), now());
    match again {
        Err(SnapshotError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists),
        other => panic!("unexpected result: {other:?}"),
    }
    assert_eq!(file_names(out.path()).len(), 1);
}

#[test]
fn snapshot_bytes_hold_no_plaintext() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(SNAPSHOT_MAGIC));
    assert!(!has_window(&bytes, b"fixture-secret-1"));
    assert!(!has_window(&bytes, b"fixture-setting-1"));

    let plain = std::fs::read(fx.dir.path().join("store.db")).unwrap();
    assert!(has_window(&plain, b"fixture-setting-1"));
}

#[test]
fn wrong_passphrase_fails_without_creating_destination() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let dest = fx.dir.path().join("restored.db");
    let result = restore_with(&path, "fixture-pass-wrong", &dest);
    assert!(matches!(result, Err(SnapshotError::Key(_))));
    assert!(!dest.exists());
}

#[test]
fn truncated_body_is_malformed() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let bytes = std::fs::read(&path).unwrap();
    let newline = bytes[SNAPSHOT_MAGIC.len()..]
        .iter()
        .position(|b| *b == b'\n')
        .unwrap();
    let cut = SNAPSHOT_MAGIC.len() + newline + 1 + 20;
    std::fs::write(&path, &bytes[..cut]).unwrap();
    let dest = fx.dir.path().join("restored.db");
    let result = restore_with(&path, "fixture-pass-a", &dest);
    assert!(matches!(result, Err(SnapshotError::Format)));
    assert!(!dest.exists());
}

#[test]
fn dropped_tail_is_malformed() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() - 5]).unwrap();
    let dest = fx.dir.path().join("restored.db");
    let result = restore_with(&path, "fixture-pass-a", &dest);
    assert!(matches!(result, Err(SnapshotError::Format)));
    assert!(!dest.exists());
}

#[test]
fn changed_magic_is_malformed() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(read_header(&path), Err(SnapshotError::Format)));
}

#[test]
fn header_keyslot_round_trips_through_base64() {
    let fx = fixture(true);
    let (_out, path) = snap(&fx);
    let header = read_header(&path).unwrap();
    let stored = SqliteStore::new(&fx.conn, &fx.key).keyslots().unwrap();
    assert_eq!(
        STANDARD.decode(&header.keyslots[0].wrapped).unwrap(),
        stored[0].wrapped
    );
    assert_eq!(header.keyslots[0].kdf, stored[0].kdf);
}

#[test]
fn store_without_keyslots_writes_nothing() {
    let fx = fixture(false);
    let out = TempDir::new().unwrap();
    let result = write_snapshot(&fx.conn, &fx.key, out.path(), now());
    assert!(matches!(result, Err(SnapshotError::NoKeyslots)));
    assert!(file_names(out.path()).is_empty());
}

#[test]
fn schedule_due() {
    let schedule = SnapshotSchedule {
        every: std::time::Duration::from_secs(3600),
        keep: 2,
    };
    let t = now();
    assert!(schedule.due(None, t));
    assert!(!schedule.due(Some(t), t + Duration::minutes(59)));
    assert!(schedule.due(Some(t), t + Duration::hours(1)));
}

#[test]
fn prune_keeps_newest_scheduled_only() {
    let schedule = SnapshotSchedule {
        every: std::time::Duration::from_secs(3600),
        keep: 2,
    };
    let dir = TempDir::new().unwrap();
    for file in [
        "cmgr-20270101T000000Z.snap",
        "cmgr-20270102T000000Z.snap",
        "cmgr-20270103T000000Z.snap",
        "cmgr-20270104T000000Z.snap",
        "cmgr-premigrate-v1-20270101T000000Z.snap",
        "notes.txt",
    ] {
        std::fs::write(dir.path().join(file), b"x").unwrap();
    }
    assert_eq!(schedule.prune(dir.path()).unwrap(), 2);
    assert_eq!(
        file_names(dir.path()),
        vec![
            "cmgr-20270103T000000Z.snap".to_string(),
            "cmgr-20270104T000000Z.snap".to_string(),
            "cmgr-premigrate-v1-20270101T000000Z.snap".to_string(),
            "notes.txt".to_string(),
        ]
    );
}
