use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use cred_mgr_crypto::file_signer::{
    FileSigner, FileSignerError, create_key_file, create_key_file_with_params,
};
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer, verify_signature};
use tempfile::TempDir;

const P1: &[u8] = b"fixture-pass-1";
const P2: &[u8] = b"fixture-pass-2";
const ALGS: [KeyAlg; 2] = [KeyAlg::EdDsa, KeyAlg::Es256];

fn assert_signer<T: cred_mgr_crypto::sign::Signer>() {}

fn key_path(dir: &TempDir) -> PathBuf {
    dir.path().join("key.json")
}

fn write_raw(content: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    std::fs::write(&path, content).expect("write fixture");
    (dir, path)
}

#[test]
fn file_signer_is_a_signer() {
    assert_signer::<FileSigner>();
}

#[test]
fn passphrase_round_trip() {
    for alg in ALGS {
        let dir = TempDir::new().expect("tempdir");
        let path = key_path(&dir);
        let created = create_key_file_with_params(&path, alg, Some(P1), &KDF_TEST).expect("create");
        let opened = FileSigner::open(&path, Some(P1)).expect("open");
        assert_eq!(opened.alg(), alg);
        assert_eq!(opened.public_jwk(), created.public_jwk());
        let sig = opened.sign(b"msg").expect("sign");
        assert!(verify_signature(&created.public_jwk(), b"msg", &sig).is_ok());
    }
}

#[test]
fn plain_round_trip() {
    for alg in ALGS {
        let dir = TempDir::new().expect("tempdir");
        let path = key_path(&dir);
        let created = create_key_file(&path, alg, None).expect("create");
        let opened = FileSigner::open(&path, None).expect("open");
        assert_eq!(opened.public_jwk(), created.public_jwk());
    }
}

#[test]
fn wrong_passphrase_is_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_params(&path, KeyAlg::EdDsa, Some(P1), &KDF_TEST).expect("create");
    assert!(matches!(
        FileSigner::open(&path, Some(P2)),
        Err(FileSignerError::Passphrase)
    ));
}

#[test]
fn missing_passphrase_is_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_params(&path, KeyAlg::EdDsa, Some(P1), &KDF_TEST).expect("create");
    assert!(matches!(
        FileSigner::open(&path, None),
        Err(FileSignerError::Passphrase)
    ));
}

#[test]
fn unneeded_passphrase_is_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file(&path, KeyAlg::EdDsa, None).expect("create");
    assert!(matches!(
        FileSigner::open(&path, Some(P1)),
        Err(FileSignerError::Passphrase)
    ));
}

#[test]
fn create_refuses_existing_path() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    let first = create_key_file(&path, KeyAlg::EdDsa, None).expect("first");
    match create_key_file(&path, KeyAlg::EdDsa, None) {
        Err(FileSignerError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists),
        _ => panic!("second create must fail with Io"),
    }
    let opened = FileSigner::open(&path, None).expect("open");
    assert_eq!(opened.public_jwk(), first.public_jwk());
}

#[test]
fn key_file_mode_is_0600() {
    let dir = TempDir::new().expect("tempdir");
    let plain = dir.path().join("plain.json");
    let sealed = dir.path().join("sealed.json");
    create_key_file(&plain, KeyAlg::EdDsa, None).expect("plain");
    create_key_file_with_params(&sealed, KeyAlg::EdDsa, Some(P1), &KDF_TEST).expect("sealed");
    for path in [plain, sealed] {
        let mode = std::fs::metadata(path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn malformed_files_are_rejected() {
    let (_d, path) = write_raw("not json");
    assert!(matches!(
        FileSigner::open(&path, None),
        Err(FileSignerError::Format)
    ));
    let (_d, path) = write_raw(r#"{"v":2,"alg":"EdDSA","pkcs8":"AAAA"}"#);
    assert!(matches!(
        FileSigner::open(&path, None),
        Err(FileSignerError::Format)
    ));
    let (_d, path) = write_raw(r#"{"v":1,"alg":"EdDSA","pkcs8":"!!"}"#);
    assert!(matches!(
        FileSigner::open(&path, None),
        Err(FileSignerError::Format)
    ));
}

#[test]
fn invalid_key_bytes_are_rejected() {
    let (_d, path) = write_raw(r#"{"v":1,"alg":"EdDSA","pkcs8":"AAAA"}"#);
    assert!(matches!(FileSigner::open(&path, None), Err(FileSignerError::Key)));
}

#[test]
fn missing_file_is_io_error() {
    let dir = TempDir::new().expect("tempdir");
    assert!(matches!(
        FileSigner::open(&key_path(&dir), None),
        Err(FileSignerError::Io(_))
    ));
}

#[test]
fn sealed_file_shape_has_no_raw_pkcs8() {
    for alg in ALGS {
        let dir = TempDir::new().expect("tempdir");
        let plain = dir.path().join("plain.json");
        let sealed = dir.path().join("sealed.json");
        create_key_file(&plain, alg, None).expect("plain");
        create_key_file_with_params(&sealed, alg, Some(P1), &KDF_TEST).expect("sealed");

        let text = std::fs::read_to_string(&sealed).expect("read");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["alg", "kdf", "salt", "sealed", "v"]);
        assert_eq!(value["kdf"], serde_json::to_value(KDF_TEST).expect("kdf json"));

        let plain_value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&plain).expect("read")).expect("json");
        let header: String = plain_value["pkcs8"]
            .as_str()
            .expect("pkcs8")
            .chars()
            .take(16)
            .collect();
        assert!(!text.contains(&header));
        assert!(!text.contains("pkcs8"));
    }
}

#[test]
fn salts_differ_between_files() {
    let dir = TempDir::new().expect("tempdir");
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    create_key_file_with_params(&a, KeyAlg::EdDsa, Some(P1), &KDF_TEST).expect("a");
    create_key_file_with_params(&b, KeyAlg::EdDsa, Some(P1), &KDF_TEST).expect("b");
    let salt = |p: &PathBuf| -> String {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).expect("read")).expect("json");
        v["salt"].as_str().expect("salt").to_string()
    };
    assert_ne!(salt(&a), salt(&b));
}

#[test]
fn debug_output_is_redacted() {
    let dir = TempDir::new().expect("tempdir");
    let signer = create_key_file(&key_path(&dir), KeyAlg::Es256, None).expect("create");
    assert!(format!("{signer:?}").contains("[REDACTED]"));
}
