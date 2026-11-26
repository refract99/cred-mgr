use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::jwk::{PublicJwk, jwk_thumbprint};
use cred_mgr_crypto::keyed_hash::keyed_hash;
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_protocol::api::EnrollStatus;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::principals::{
    CODE_ALPHABET, PrincipalError, PrincipalStore, confirm_fingerprint, enroll, issue_enrollment_code,
    migrate, revoke_principal,
};
use rusqlite::Connection;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap()
}

fn setup() -> (Connection, DataKey) {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    (conn, DataKey::generate())
}

fn jwk(alg: KeyAlg) -> PublicJwk {
    generate_keypair(alg).public_jwk()
}

fn enroll_kind(
    conn: &Connection,
    key: &DataKey,
    kind: PrincipalKind,
    alg: KeyAlg,
    at: OffsetDateTime,
) -> cred_mgr_vault::principals::Principal {
    let code = issue_enrollment_code(conn, key, kind, "thing", at, 900).unwrap();
    enroll(conn, key, &code.code, &jwk(alg), "node2", at).unwrap()
}

#[test]
fn issued_code_shape_and_storage() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "h", now(), 900).unwrap();
    assert_eq!(code.code.len(), 24);
    assert!(code.code.bytes().all(|b| CODE_ALPHABET.contains(&b)));
    assert_eq!(code.expires_at, now() + Duration::seconds(900));
    let count = |hash: Vec<u8>| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM principals_codes WHERE code_hash = ?1",
            [hash],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(count(code.code.as_bytes().to_vec()), 0);
    assert_eq!(count(keyed_hash(&key, code.code.as_bytes()).to_vec()), 1);
    assert!(!format!("{:?}", code).contains(&code.code));
}

#[test]
fn empty_name_is_invalid() {
    let (conn, key) = setup();
    let err = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "", now(), 900);
    assert!(matches!(err, Err(PrincipalError::Invalid(_))));
}

#[test]
fn holder_enrolls_pending() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "box", now(), 900).unwrap();
    let k = jwk(KeyAlg::EdDsa);
    let p = enroll(&conn, &key, &code.code, &k, "node2", now()).unwrap();
    assert_eq!(p.kind, PrincipalKind::Holder);
    assert!(p.id.as_str().starts_with("hld_"));
    assert_eq!(p.name, "box");
    assert_eq!(p.status, EnrollStatus::Pending);
    assert_eq!(p.fingerprint, jwk_thumbprint(&k));
    assert_eq!(p.confirmed, None);
}

#[test]
fn admin_and_proxy_prefixes() {
    let (conn, key) = setup();
    let a = enroll_kind(&conn, &key, PrincipalKind::Admin, KeyAlg::Es256, now());
    assert!(a.id.as_str().starts_with("adm_"));
    let p = enroll_kind(&conn, &key, PrincipalKind::Proxy, KeyAlg::Es256, now());
    assert!(p.id.as_str().starts_with("prx_"));
}

#[test]
fn second_enroll_with_same_code_is_used() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "h", now(), 900).unwrap();
    enroll(&conn, &key, &code.code, &jwk(KeyAlg::EdDsa), "node2", now()).unwrap();
    let again = enroll(&conn, &key, &code.code, &jwk(KeyAlg::EdDsa), "node2", now());
    assert!(matches!(again, Err(PrincipalError::CodeUsed)));
}

#[test]
fn code_expires_at_ttl() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "h", now(), 900).unwrap();
    let k = jwk(KeyAlg::EdDsa);
    let late = enroll(
        &conn,
        &key,
        &code.code,
        &k,
        "node2",
        now() + Duration::seconds(900),
    );
    assert!(matches!(late, Err(PrincipalError::CodeExpired)));
    let ok = enroll(
        &conn,
        &key,
        &code.code,
        &k,
        "node2",
        now() + Duration::seconds(899),
    );
    assert!(ok.is_ok());
}

#[test]
fn unknown_code_is_rejected() {
    let (conn, key) = setup();
    let r = enroll(
        &conn,
        &key,
        "0000000000000000000000AA",
        &jwk(KeyAlg::EdDsa),
        "node2",
        now(),
    );
    assert!(matches!(r, Err(PrincipalError::CodeUnknown)));
}

#[test]
fn bad_key_leaves_code_unused() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "h", now(), 900).unwrap();
    let bad = PublicJwk {
        kty: "RSA".into(),
        crv: "".into(),
        x: "AQAB".into(),
        y: None,
    };
    let r = enroll(&conn, &key, &code.code, &bad, "node2", now());
    assert!(matches!(r, Err(PrincipalError::Key)));
    assert!(enroll(&conn, &key, &code.code, &jwk(KeyAlg::EdDsa), "node2", now()).is_ok());
}

#[test]
fn empty_host_leaves_code_unused() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "h", now(), 900).unwrap();
    let k = jwk(KeyAlg::EdDsa);
    let r = enroll(&conn, &key, &code.code, &k, "", now());
    assert!(matches!(r, Err(PrincipalError::Invalid(_))));
    assert!(enroll(&conn, &key, &code.code, &k, "node2", now()).is_ok());
}

#[test]
fn lowercase_code_enrolls() {
    let (conn, key) = setup();
    let code = issue_enrollment_code(&conn, &key, PrincipalKind::Holder, "h", now(), 900).unwrap();
    let lower = format!(" {} ", code.code.to_lowercase());
    let r = enroll(&conn, &key, &lower, &jwk(KeyAlg::EdDsa), "node2", now());
    assert!(r.is_ok());
}

#[test]
fn wrong_fingerprint_keeps_pending() {
    let (conn, key) = setup();
    let p = enroll_kind(&conn, &key, PrincipalKind::Holder, KeyAlg::EdDsa, now());
    let r = confirm_fingerprint(&conn, &p.id, "wrong", now());
    assert!(matches!(r, Err(PrincipalError::FingerprintMismatch)));
    let store = PrincipalStore::new(&conn);
    assert_eq!(store.get(&p.id).unwrap().status, EnrollStatus::Pending);
}

#[test]
fn lifecycle() {
    let (conn, key) = setup();
    let store = PrincipalStore::new(&conn);
    let p = enroll_kind(&conn, &key, PrincipalKind::Holder, KeyAlg::EdDsa, now());
    assert!(matches!(
        store.active_by_id(&p.id),
        Err(PrincipalError::NotActive)
    ));
    let c = confirm_fingerprint(&conn, &p.id, &p.fingerprint, now()).unwrap();
    assert_eq!(c.status, EnrollStatus::Confirmed);
    assert_eq!(c.confirmed, Some(now()));
    assert!(store.active_by_id(&p.id).is_ok());
    let later = now() + Duration::seconds(60);
    let r = revoke_principal(&conn, &p.id, later).unwrap();
    assert_eq!(r.status, EnrollStatus::Revoked);
    assert_eq!(r.revoked, Some(later));
    let again = revoke_principal(&conn, &p.id, later + Duration::seconds(60)).unwrap();
    assert_eq!(again.revoked, Some(later));
    assert!(matches!(
        store.active_by_id(&p.id),
        Err(PrincipalError::NotActive)
    ));
    assert!(matches!(
        confirm_fingerprint(&conn, &p.id, &p.fingerprint, now()),
        Err(PrincipalError::NotActive)
    ));
    let unknown = PrincipalId::new(PrincipalKind::Holder);
    assert!(matches!(store.get(&unknown), Err(PrincipalError::NotFound)));
}

#[test]
fn check_host_is_exact() {
    let (conn, key) = setup();
    let store = PrincipalStore::new(&conn);
    let p = enroll_kind(&conn, &key, PrincipalKind::Holder, KeyAlg::EdDsa, now());
    assert!(store.check_host(&p, "node2"));
    assert!(!store.check_host(&p, "node1"));
}

#[test]
fn revoke_all_admins_only_touches_admins() {
    let (conn, key) = setup();
    let store = PrincipalStore::new(&conn);
    let a1 = enroll_kind(&conn, &key, PrincipalKind::Admin, KeyAlg::Es256, now());
    let a2 = enroll_kind(&conn, &key, PrincipalKind::Admin, KeyAlg::Es256, now());
    let h = enroll_kind(&conn, &key, PrincipalKind::Holder, KeyAlg::EdDsa, now());
    confirm_fingerprint(&conn, &a1.id, &a1.fingerprint, now()).unwrap();
    confirm_fingerprint(&conn, &h.id, &h.fingerprint, now()).unwrap();
    assert_eq!(store.revoke_all_admins(now()).unwrap(), 2);
    assert_eq!(store.get(&a1.id).unwrap().status, EnrollStatus::Revoked);
    assert_eq!(store.get(&a2.id).unwrap().status, EnrollStatus::Revoked);
    assert_eq!(store.get(&h.id).unwrap().status, EnrollStatus::Confirmed);
    assert_eq!(store.revoke_all_admins(now()).unwrap(), 0);
}

#[test]
fn list_in_creation_order_and_migrate_twice() {
    let (conn, key) = setup();
    let store = PrincipalStore::new(&conn);
    let a = enroll_kind(&conn, &key, PrincipalKind::Admin, KeyAlg::Es256, now());
    let b = enroll_kind(
        &conn,
        &key,
        PrincipalKind::Holder,
        KeyAlg::EdDsa,
        now() + Duration::seconds(1),
    );
    let c = enroll_kind(
        &conn,
        &key,
        PrincipalKind::Proxy,
        KeyAlg::EdDsa,
        now() + Duration::seconds(2),
    );
    let ids: Vec<PrincipalId> = store.list().unwrap().into_iter().map(|p| p.id).collect();
    assert_eq!(ids, vec![a.id, b.id, c.id]);
    assert!(migrate(&conn).is_ok());
    assert!(migrate(&conn).is_ok());
}
