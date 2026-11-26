use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::file_signer::{
    FileSigner, FileSignerError, create_key_file, create_key_file_with_kek, create_key_file_with_params,
};
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer};
use tempfile::TempDir;

fn kek(b: u8) -> DataKey {
    DataKey::from_bytes([b; 32])
}

fn key_path(dir: &TempDir) -> PathBuf {
    dir.path().join("key.json")
}

fn json_of(path: &PathBuf) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json")
}

#[test]
fn kek_file_round_trip_keeps_jwk() {
    for alg in [KeyAlg::EdDsa, KeyAlg::Es256] {
        let dir = TempDir::new().expect("tempdir");
        let path = key_path(&dir);
        let k = kek(1);
        let created = create_key_file_with_kek(&path, alg, &k).expect("create");
        let opened = FileSigner::open_with_kek(&path, &k).expect("open");
        assert_eq!(created.public_jwk(), opened.public_jwk());
    }
}

#[test]
fn kek_file_has_exact_keys_and_mode() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_kek(&path, KeyAlg::EdDsa, &kek(1)).expect("create");
    let json = json_of(&path);
    let mut keys: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["alg", "kek", "sealed", "v"]);
    assert_eq!(json["kek"], "external");
    assert_eq!(json["v"], 1);
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn wrong_kek_is_passphrase_error() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_kek(&path, KeyAlg::EdDsa, &kek(1)).expect("create");
    let err = FileSigner::open_with_kek(&path, &kek(2)).expect_err("wrong kek");
    assert!(matches!(err, FileSignerError::Passphrase));
}

#[test]
fn plain_open_on_kek_file_is_format_error() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_kek(&path, KeyAlg::EdDsa, &kek(1)).expect("create");
    let err = FileSigner::open(&path, None).expect_err("plain open");
    assert!(matches!(err, FileSignerError::Format));
}

#[test]
fn plain_file_is_migrated_under_kek() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    let created = create_key_file(&path, KeyAlg::Es256, None).expect("create");
    assert!(json_of(&path).get("pkcs8").is_some());
    let k = kek(3);
    let opened = FileSigner::open_with_kek(&path, &k).expect("migrate");
    assert_eq!(created.public_jwk(), opened.public_jwk());
    let json = json_of(&path);
    assert_eq!(json["kek"], "external");
    assert!(json.get("pkcs8").is_none());
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(names.len(), 1);
    let again = FileSigner::open_with_kek(&path, &k).expect("reopen");
    assert_eq!(created.public_jwk(), again.public_jwk());
}

#[test]
fn stale_tmp_file_is_replaced_on_migration() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file(&path, KeyAlg::EdDsa, None).expect("create");
    std::fs::write(dir.path().join("key.json.tmp"), "stale").expect("stale");
    FileSigner::open_with_kek(&path, &kek(1)).expect("migrate");
    assert_eq!(std::fs::read_dir(dir.path()).expect("read_dir").count(), 1);
}

#[test]
fn passphrase_file_is_passphrase_error() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_params(&path, KeyAlg::EdDsa, Some(b"fixture-pass-1"), &KDF_TEST).expect("create");
    let err = FileSigner::open_with_kek(&path, &kek(1)).expect_err("passphrase file");
    assert!(matches!(err, FileSignerError::Passphrase));
}

#[test]
fn kek_file_version_two_is_format_error() {
    let dir = TempDir::new().expect("tempdir");
    let path = key_path(&dir);
    create_key_file_with_kek(&path, KeyAlg::EdDsa, &kek(1)).expect("create");
    let mut json = json_of(&path);
    json["v"] = serde_json::json!(2);
    std::fs::write(&path, serde_json::to_vec(&json).expect("ser")).expect("write");
    let err = FileSigner::open_with_kek(&path, &kek(1)).expect_err("v2");
    assert!(matches!(err, FileSignerError::Format));
}
