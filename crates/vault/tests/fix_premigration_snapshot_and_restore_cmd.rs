use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::secret::SecretBytes;
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_protocol::api::{CredentialSource, Direction, EntryKind};
use cred_mgr_protocol::ids::{CredentialName, PrincipalId, PrincipalKind};
use cred_mgr_vault::audit::verify_chain;
use cred_mgr_vault::keys::UnsealState;
use cred_mgr_vault::principals::{PrincipalStore, human_id};
use cred_mgr_vault::server::{open_with_passphrase, pending_migration, run_init, run_recover_admin};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig};
use cred_mgr_vault::snapshot::{passphrase_provider_for, read_header, restore_snapshot, write_snapshot};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use rusqlite::Connection;
use tempfile::TempDir;

const PASS: &[u8] = b"fixture-passphrase-1";

fn cfg(dir: &Path) -> BootstrapConfig {
    BootstrapConfig {
        admin_listen: "127.0.0.1:0".to_string(),
        agent_listen: "127.0.0.1:0".to_string(),
        data_dir: dir.to_path_buf(),
        key_provider: KeyProviderConfig::Passphrase,
        notifier_config: dir.join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    }
}

fn init(dir: &Path) -> BootstrapConfig {
    let cfg = cfg(dir);
    std::fs::create_dir_all(dir).unwrap();
    run_init(&cfg, PASS, &KDF_TEST, now()).unwrap();
    cfg
}

fn db(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn premig(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir.join("snapshots")) else {
        return Vec::new();
    };
    entries
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("cmgr-premigrate-"))
        .collect()
}

#[test]
fn fresh_open_takes_no_snapshot() {
    let dir = TempDir::new().unwrap();
    let cfg = init(dir.path());
    assert_eq!(pending_migration(&db(dir.path())).unwrap(), None);
    drop(open_with_passphrase(&cfg, PASS).unwrap());
    assert!(!dir.path().join("snapshots").exists());
}

#[test]
fn clearing_commands_is_snapshotted_once() {
    let dir = TempDir::new().unwrap();
    let cfg = init(dir.path());
    db(dir.path())
        .execute(
            "INSERT INTO grants_holders(name, host, kind, env_path, mode, reload_cmd, health_cmd, principal_id, created) \
             VALUES ('blog','h1','service','/srv/b/.env','render','x','y',NULL,'2026-10-22T00:00:00Z')",
            [],
        )
        .unwrap();
    assert_eq!(pending_migration(&db(dir.path())).unwrap(), Some(1));
    drop(open_with_passphrase(&cfg, PASS).unwrap());
    let files = premig(dir.path());
    assert_eq!(files.len(), 1);
    assert!(files[0].starts_with("cmgr-premigrate-v1-"));
    let (reload, health): (Option<String>, Option<String>) = db(dir.path())
        .query_row("SELECT reload_cmd, health_cmd FROM grants_holders", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((reload, health), (None, None));
    drop(open_with_passphrase(&cfg, PASS).unwrap());
    assert_eq!(premig(dir.path()).len(), 1);

    let snap = dir.path().join("snapshots").join(&files[0]);
    let header = read_header(&snap).unwrap();
    let provider = passphrase_provider_for(&header, SecretBytes::new(PASS.to_vec())).unwrap();
    let out = TempDir::new().unwrap();
    let restored = out.path().join("restored.db");
    restore_snapshot(&snap, &provider, &restored).unwrap();
    let reload: Option<String> = Connection::open(&restored)
        .unwrap()
        .query_row("SELECT reload_cmd FROM grants_holders", [], |r| r.get(0))
        .unwrap();
    assert_eq!(reload.as_deref(), Some("x"));
}

#[test]
fn schema_upgrade_is_snapshotted() {
    let dir = TempDir::new().unwrap();
    let cfg = init(dir.path());
    db(dir.path())
        .execute(
            "UPDATE schema_versions SET version = 0 WHERE module = 'settings'",
            [],
        )
        .unwrap();
    assert_eq!(pending_migration(&db(dir.path())).unwrap(), Some(0));
    drop(open_with_passphrase(&cfg, PASS).unwrap());
    let files = premig(dir.path());
    assert_eq!(files.len(), 1);
    assert!(files[0].starts_with("cmgr-premigrate-v0-"));
    let version: i64 = db(dir.path())
        .query_row(
            "SELECT version FROM schema_versions WHERE module = 'settings'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, 1);
}

#[test]
fn d4_4_store_without_a_human_gains_one_on_first_start() {
    let dir = TempDir::new().unwrap();
    let cfg = init(dir.path());
    let conn = db(dir.path());
    conn.execute_batch(
        "DROP TABLE principals_humans;
         ALTER TABLE principals_records DROP COLUMN human_id;
         UPDATE schema_versions SET version = 1 WHERE module = 'principals';",
    )
    .unwrap();
    let jwk = serde_json::to_string(&generate_keypair(KeyAlg::EdDsa).public_jwk()).unwrap();
    let cases = [
        (PrincipalKind::Admin, "confirmed"),
        (PrincipalKind::Admin, "revoked"),
        (PrincipalKind::Holder, "confirmed"),
        (PrincipalKind::Holder, "pending"),
    ];
    let mut ids = Vec::new();
    for (kind, status) in cases {
        let id = PrincipalId::new(kind);
        let kind_text = serde_json::to_value(kind).unwrap();
        conn.execute(
            "INSERT INTO principals_records(id, kind, name, host, public_jwk, fingerprint, status, created)
             VALUES (?1, ?2, 'old', 'h1', ?3, 'fp', ?4, '2026-10-22T00:00:00Z')",
            rusqlite::params![id.as_str(), kind_text.as_str().unwrap(), jwk, status],
        )
        .unwrap();
        ids.push(id);
    }
    drop(conn);
    assert_eq!(pending_migration(&db(dir.path())).unwrap(), Some(1));

    drop(open_with_passphrase(&cfg, PASS).unwrap());
    let files = premig(dir.path());
    assert_eq!(files.len(), 1);
    assert!(files[0].starts_with("cmgr-premigrate-v1-"));
    let conn = db(dir.path());
    let human = human_id(&conn).unwrap().unwrap();
    assert!(human.as_str().starts_with("usr_"));
    let store = PrincipalStore::new(&conn);
    for (id, (kind, status)) in ids.iter().zip(cases) {
        assert_eq!(store.get(id).unwrap().human, human, "{kind:?} {status}");
    }
    drop(conn);

    drop(open_with_passphrase(&cfg, PASS).unwrap());
    let conn = db(dir.path());
    let humans: i64 = conn
        .query_row("SELECT COUNT(*) FROM principals_humans", [], |r| r.get(0))
        .unwrap();
    assert_eq!(humans, 1);
    assert_eq!(human_id(&conn).unwrap(), Some(human));
    assert_eq!(premig(dir.path()).len(), 1);
}

fn restore(config: &Path, snapshot: &Path, stdin: &str, replace: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cred-mgr-vault"));
    cmd.arg("restore")
        .arg("--config")
        .arg(config)
        .arg("--snapshot")
        .arg(snapshot);
    if replace {
        cmd.arg("--replace");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn write_config(path: &Path, data_dir: &Path) {
    let text = format!(
        "admin_listen = \"127.0.0.1:0\"\nagent_listen = \"127.0.0.1:0\"\ndata_dir = \"{}\"\n\
         notifier_config = \"{}\"\nui_url = \"https://vault.test/ui\"\ntls_sans = [\"127.0.0.1\"]\n\n\
         [key_provider]\nkind = \"passphrase\"\n",
        data_dir.display(),
        data_dir.join("notifier.toml").display(),
    );
    std::fs::write(path, text).unwrap();
}

#[tokio::test]
async fn restore_command_round_trip() {
    let tmp = TempDir::new().unwrap();
    let a = tmp.path().join("a");
    let cfg_a = init(&a);
    let state = open_with_passphrase(&cfg_a, PASS).unwrap();
    std::fs::create_dir_all(tmp.path().join("snaps")).unwrap();
    let snap: PathBuf = {
        let conn = state.0.db.lock().await;
        let n = verify_chain(&conn, &state.0.chain_key, &state.0.vault_jwk).unwrap();
        let unseal = state.0.unseal.read().await;
        let UnsealState::Unsealed(key) = &*unseal else {
            panic!("vault is sealed");
        };
        let path = write_snapshot(&conn, key, &tmp.path().join("snaps"), now()).unwrap();
        std::fs::write(tmp.path().join("n"), n.to_string()).unwrap();
        path
    };
    let n = std::fs::read_to_string(tmp.path().join("n")).unwrap();

    let b = tmp.path().join("b");
    let config_b = tmp.path().join("b.toml");
    write_config(&config_b, &b);
    let stdin = "fixture-passphrase-1\n";

    let out = restore(&config_b, &snap, stdin, false);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("restored: {n} audit entries verified\n")
    );
    let mode = std::fs::metadata(b.join("store.db"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(open_with_passphrase(&cfg(&b), PASS).unwrap());

    let out = restore(&config_b, &snap, stdin, false);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already initialized"));

    let out = restore(&config_b, &snap, stdin, true);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let backups = std::fs::read_dir(&b)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("store.db.pre-restore-")
        })
        .count();
    assert_eq!(backups, 1);

    let c = tmp.path().join("c");
    let config_c = tmp.path().join("c.toml");
    write_config(&config_c, &c);
    let out = restore(&config_c, &snap, "wrong-passphrase\n", false);
    assert!(!out.status.success());
    assert!(!c.join("store.db").exists());
    assert!(!c.join("store.db.restoring").exists());
}

/// The vault's credential names and its verified audit entry count, as `audit verify` reports it.
async fn names_and_verified(state: &AppState) -> (Vec<String>, u64) {
    let conn = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&conn, unseal.key().unwrap());
    let mut names: Vec<String> = store
        .list()
        .unwrap()
        .into_iter()
        .map(|e| e.name.as_str().to_string())
        .collect();
    names.sort();
    let verified = verify_chain(&conn, &state.0.chain_key, &state.0.vault_jwk).unwrap();
    (names, verified)
}

#[tokio::test]
async fn d8_1_kek_file_snapshot_restores_with_the_recovery_passphrase_only() {
    let credentials = ["fixture_api", "fixture_db", "fixture_smtp"];
    let tmp = TempDir::new().unwrap();
    let a = tmp.path().join("a");
    std::fs::create_dir_all(&a).unwrap();
    let kek_path = tmp.path().join("kek");
    std::fs::write(&kek_path, [9u8; 32]).unwrap();
    let cfg_a = BootstrapConfig {
        key_provider: KeyProviderConfig::KekFile {
            kek_path: kek_path.clone(),
        },
        ..cfg(&a)
    };
    run_init(&cfg_a, PASS, &KDF_TEST, now()).unwrap();
    run_recover_admin(&cfg_a, PASS, now()).unwrap();
    let state = open_with_passphrase(&cfg_a, PASS).unwrap();
    let snap = {
        let conn = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let key = unseal.key().unwrap();
        let store = SqliteStore::new(&conn, key);
        for name in credentials {
            let name = CredentialName::parse(name).unwrap();
            store
                .put(
                    &name,
                    EntryKind::Secret,
                    Direction::Outbound,
                    b"fixture-value",
                    None,
                    &CredentialSource::Manual,
                    now(),
                )
                .unwrap();
        }
        let dir = tmp.path().join("snaps");
        std::fs::create_dir_all(&dir).unwrap();
        write_snapshot(&conn, key, &dir, now()).unwrap()
    };
    let (names, verified) = names_and_verified(&state).await;
    assert_eq!(names, credentials);
    assert!(verified >= 2);
    let providers: Vec<String> = read_header(&snap)
        .unwrap()
        .keyslots
        .into_iter()
        .map(|s| s.provider)
        .collect();
    assert_eq!(providers, ["kek-file", "passphrase"]);
    std::fs::remove_file(&kek_path).unwrap();

    let b = tmp.path().join("b");
    let config_b = tmp.path().join("b.toml");
    write_config(&config_b, &b);
    let out = restore(&config_b, &snap, "fixture-passphrase-1\n", false);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("restored: {verified} audit entries verified\n")
    );
    let restored = open_with_passphrase(&cfg(&b), PASS).unwrap();
    assert_eq!(names_and_verified(&restored).await, (names, verified));
}
