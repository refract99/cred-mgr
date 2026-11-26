use cred_mgr_crypto::aead::{DataKey, open};
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_vault::audit::{
    AuditEntry, AuditError, AuditLog, AuditOutcome, HEAD_SEALED_KEY, ensure_origin, head, migrate, origin,
    verify_chain,
};
use cred_mgr_vault::server::{ServerError, open_with_passphrase};
use cred_mgr_vault::state::AppState;
use rusqlite::Connection;
use tempfile::TempDir;
use time::OffsetDateTime;

const SEALED_AAD: &[u8] = b"cmgr-audit-head-sealed-v1";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap()
}

fn entry(n: usize) -> AuditEntry {
    AuditEntry {
        principal: Some("usr_fixture".to_string()),
        actor: "hld_fixture".to_string(),
        action: format!("action_{n}"),
        credential: Some("fixture_cred".to_string()),
        holder: None,
        destination: Some("dest_fixture".to_string()),
        outcome: AuditOutcome::Allowed,
        instance: None,
        caller: None,
    }
}

fn filled(count: usize, key: &DataKey, signer: &dyn Signer) -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    let log = AuditLog::new(&conn, key, signer, 1000);
    for n in 1..=count {
        assert_eq!(log.append(&entry(n), now()).unwrap(), n as u64);
    }
    conn
}

fn count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM audit_entries", [], |r| r.get(0))
        .unwrap()
}

fn erase_log(conn: &Connection) {
    conn.execute_batch("DELETE FROM audit_entries; DELETE FROM audit_head; DELETE FROM audit_checkpoints")
        .unwrap();
}

fn sealed_blob(conn: &Connection) -> Vec<u8> {
    conn.query_row(
        "SELECT sealed FROM server_keys WHERE name = ?1",
        [HEAD_SEALED_KEY],
        |r| r.get(0),
    )
    .unwrap()
}

fn is_broken(result: Result<impl std::fmt::Debug, AuditError>, at: u64) -> bool {
    matches!(result, Err(AuditError::Broken { seq }) if seq == at)
}

#[test]
fn origin_and_sealed_head_are_written() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    let o = origin(&conn).unwrap().unwrap();
    assert_eq!(o.first_seq, 1);
    assert_eq!(o.alg, "EdDSA");
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 3);
    let plain = open(&key, &sealed_blob(&conn), SEALED_AAD).unwrap();
    let h = head(&conn).unwrap().unwrap();
    assert_eq!(plain.len(), 40);
    assert_eq!(&plain.expose()[..8], &3u64.to_be_bytes());
    assert_eq!(&plain.expose()[8..], &h.hash);
}

#[test]
fn erased_log_is_detected_and_blocks_append() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    erase_log(&conn);
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 0));
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    assert!(is_broken(log.append(&entry(4), now()), 0));
    assert_eq!(count(&conn), 0);
}

#[test]
fn erased_log_and_origin_is_detected_and_blocks_append() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    erase_log(&conn);
    conn.execute("DELETE FROM audit_origin", []).unwrap();
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 0));
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    assert!(is_broken(log.append(&entry(4), now()), 0));
    assert_eq!(count(&conn), 0);
}

#[test]
fn missing_sealed_head_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    conn.execute("DELETE FROM server_keys WHERE name = 'audit_head_sealed'", [])
        .unwrap();
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 3));
}

#[test]
fn stale_sealed_head_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    let saved = sealed_blob(&conn);
    AuditLog::new(&conn, &key, &signer, 1000)
        .append(&entry(4), now())
        .unwrap();
    conn.execute(
        "UPDATE server_keys SET sealed = ?1 WHERE name = ?2",
        rusqlite::params![saved, HEAD_SEALED_KEY],
    )
    .unwrap();
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 4));
}

#[test]
fn missing_or_altered_origin_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    conn.execute("UPDATE audit_origin SET first_seq = 2", []).unwrap();
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 0));
    conn.execute("DELETE FROM audit_origin", []).unwrap();
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 0));
}

#[test]
fn old_store_gains_an_origin_once() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    conn.execute_batch("DELETE FROM audit_origin; DELETE FROM server_keys WHERE name = 'audit_head_sealed'")
        .unwrap();
    assert!(is_broken(verify_chain(&conn, &key, &signer.public_jwk()), 3));
    assert!(ensure_origin(&conn, &key, &signer, now()).unwrap());
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 3);
    assert!(!ensure_origin(&conn, &key, &signer, now()).unwrap());
}

#[test]
fn ensure_origin_refuses_an_erased_log() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(3, &key, &signer);
    erase_log(&conn);
    conn.execute("DELETE FROM audit_origin", []).unwrap();
    assert!(is_broken(ensure_origin(&conn, &key, &signer, now()), 0));
}

#[test]
fn fresh_log_still_verifies_empty_and_starts_at_one() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 0);
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    assert_eq!(log.append(&entry(1), now()).unwrap(), 1);
}

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";

#[tokio::test]
async fn vault_open_migrates_an_old_store() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let bootstrap = state.0.bootstrap.clone();
    drop(state);
    let raw = Connection::open(dir.path().join("store.db")).unwrap();
    raw.execute_batch("DELETE FROM audit_origin; DELETE FROM server_keys WHERE name = 'audit_head_sealed'")
        .unwrap();
    drop(raw);

    let reopened = open_with_passphrase(&bootstrap, PASSPHRASE).unwrap();
    let db = reopened.0.db.lock().await;
    let n = verify_chain(&db, &reopened.0.chain_key, &reopened.0.vault_jwk).unwrap();
    assert!(n >= 1);
}

#[tokio::test]
async fn vault_open_refuses_an_erased_log() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let bootstrap = state.0.bootstrap.clone();
    drop(state);
    let raw = Connection::open(dir.path().join("store.db")).unwrap();
    erase_log(&raw);
    raw.execute("DELETE FROM audit_origin", []).unwrap();
    drop(raw);

    let result = open_with_passphrase(&bootstrap, PASSPHRASE);
    assert!(matches!(
        result,
        Err(ServerError::Audit(AuditError::Broken { seq: 0 }))
    ));
}
