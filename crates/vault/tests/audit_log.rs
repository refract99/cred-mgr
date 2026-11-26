use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_vault::audit::{
    AuditEntry, AuditError, AuditLog, AuditOutcome, checkpoints, export_jsonl, list, migrate, verify_chain,
};
use rusqlite::Connection;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap()
}

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    conn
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

fn filled(count: usize, every: u64, key: &DataKey, signer: &dyn Signer) -> Connection {
    let conn = db();
    let log = AuditLog::new(&conn, key, signer, every);
    for n in 1..=count {
        assert_eq!(log.append(&entry(n), now()).unwrap(), n as u64);
    }
    conn
}

#[test]
fn many_appends_checkpoint_and_verify() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(2500, 1000, &key, &signer);
    let cps = checkpoints(&conn).unwrap();
    assert_eq!(cps.iter().map(|c| c.seq).collect::<Vec<_>>(), [1000, 2000]);
    assert!(cps.iter().all(|c| c.alg == "EdDSA"));
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 2500);
}

#[test]
fn empty_log_and_double_migrate() {
    let conn = db();
    migrate(&conn).unwrap();
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 0);
}

#[test]
fn age_rule_writes_checkpoint() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = db();
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    log.append(&entry(1), now()).unwrap();
    log.append(&entry(2), now() + Duration::seconds(3600)).unwrap();
    let cps = checkpoints(&conn).unwrap();
    assert_eq!(cps.len(), 1);
    assert_eq!(cps[0].seq, 2);
}

#[test]
fn updated_row_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    conn.execute("UPDATE audit_entries SET action = 'tampered' WHERE seq = 7", [])
        .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 7 })));
}

#[test]
fn deleted_row_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    conn.execute("DELETE FROM audit_entries WHERE seq = 5", [])
        .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 5 })));
}

#[test]
fn swapped_rows_are_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    conn.execute_batch(
        "UPDATE audit_entries SET action = CASE seq WHEN 3 THEN 'action_4' ELSE 'action_3' END
         WHERE seq IN (3, 4)",
    )
    .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 3 })));
}

#[test]
fn foreign_checkpoint_signature_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let other = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    let cp = checkpoints(&conn).unwrap().remove(0);
    let msg = format!(
        "cmgr-audit-checkpoint-v1|{}|{}|{}",
        cp.seq,
        hex::encode(cp.hash),
        cp.time
    );
    let forged = other.sign(msg.as_bytes()).unwrap();
    conn.execute(
        "UPDATE audit_checkpoints SET signature = ?1 WHERE seq = ?2",
        rusqlite::params![forged, cp.seq as i64],
    )
    .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq }) if seq == cp.seq));
}

#[test]
fn wrong_verification_key_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let other = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    let res = verify_chain(&conn, &key, &other.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 3 })));
}

#[test]
fn wrong_chain_key_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    let res = verify_chain(&conn, &DataKey::generate(), &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 1 })));
}

#[test]
fn deleting_checkpointed_last_entry_is_detected() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(9, 3, &key, &signer);
    conn.execute("DELETE FROM audit_entries WHERE seq = 9", [])
        .unwrap();
    let res = verify_chain(&conn, &key, &signer.public_jwk());
    assert!(matches!(res, Err(AuditError::Broken { seq: 9 })));
}

#[test]
fn list_pages_entries() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = filled(10, 3, &key, &signer);
    let got = list(&conn, 2, 3).unwrap();
    assert_eq!(got.iter().map(|s| s.seq).collect::<Vec<_>>(), [3, 4, 5]);
    for (stored, n) in got.iter().zip(3..) {
        assert_eq!(stored.entry, entry(n));
    }
}

#[test]
fn export_filters_by_time_and_keeps_rows() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let conn = db();
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    log.append(&entry(1), now()).unwrap();
    log.append(&entry(2), now() + Duration::seconds(10)).unwrap();
    let out = export_jsonl(&conn, now() + Duration::seconds(5)).unwrap();
    assert_eq!(out.lines().count(), 1);
    assert!(out.ends_with('\n'));
    let v: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
    assert_eq!(v["seq"], 1);
    assert_eq!(v["action"], "action_1");
    assert_eq!(list(&conn, 0, 100).unwrap().len(), 2);
}

#[test]
fn es256_signer_verifies() {
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::Es256);
    let conn = filled(6, 3, &key, &signer);
    let cps = checkpoints(&conn).unwrap();
    assert_eq!(cps.len(), 2);
    assert!(cps.iter().all(|c| c.alg == "ES256"));
    assert_eq!(verify_chain(&conn, &key, &signer.public_jwk()).unwrap(), 6);
}
