use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_vault::audit::{AuditEntry, AuditError, AuditLog, AuditOutcome, head, migrate, verify_chain};
use rusqlite::Connection;
use time::OffsetDateTime;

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

#[test]
fn head_follows_appends() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(5, &key, &signer);
    let h = head(&conn).unwrap().unwrap();
    let row_hash: Vec<u8> = conn
        .query_row("SELECT hash FROM audit_entries WHERE seq = 5", [], |r| r.get(0))
        .unwrap();
    assert_eq!(h.seq, 5);
    assert_eq!(h.alg, "EdDSA");
    assert_eq!(h.hash.to_vec(), row_hash);
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 5);
}

#[test]
fn empty_log_has_no_head() {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    migrate(&conn).unwrap();
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    assert!(head(&conn).unwrap().is_none());
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 0);
}

#[test]
fn deleted_last_row_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(5, &key, &signer);
    conn.execute("DELETE FROM audit_entries WHERE seq = 5", [])
        .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 5 })));
}

#[test]
fn deleted_tail_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(7, &key, &signer);
    conn.execute("DELETE FROM audit_entries WHERE seq > 3", [])
        .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 7 })));
}

#[test]
fn deleted_log_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(4, &key, &signer);
    conn.execute("DELETE FROM audit_entries", []).unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 4 })));
}

#[test]
fn deleted_head_is_detected_and_blocks_append() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(4, &key, &signer);
    conn.execute("DELETE FROM audit_head", []).unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 4 })));
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    let res = log.append(&entry(5), now());
    assert!(matches!(res, Err(AuditError::Broken { seq: 4 })));
    assert_eq!(count(&conn), 4);
}

#[test]
fn rewound_head_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(4, &key, &signer);
    conn.execute("UPDATE audit_head SET seq = 3", []).unwrap();
    conn.execute("DELETE FROM audit_entries WHERE seq = 4", [])
        .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 3 })));
}

#[test]
fn other_key_head_signature_fails() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let other = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(4, &key, &signer);
    let res = verify_chain(&conn, &key, &other.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 4 })));
}

#[test]
fn append_after_tail_delete_stays_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(5, &key, &signer);
    conn.execute("DELETE FROM audit_entries WHERE seq = 5", [])
        .unwrap();
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    assert_eq!(log.append(&entry(6), now()).unwrap(), 6);
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 5 })));
}
