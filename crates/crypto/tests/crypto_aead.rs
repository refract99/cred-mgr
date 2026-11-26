use cred_mgr_crypto::aead::{CryptoError, DataKey, WRAP_AAD, open, seal, unwrap_key, wrap_key};
use cred_mgr_crypto::kdf::{KDF_TEST, KdfParams, derive_kek, random_salt};
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_crypto::secret::SecretBytes;

const P: &[u8] = b"fixture-secret-1";

fn k() -> DataKey {
    DataKey::from_bytes([0x11; 32])
}

fn k2() -> DataKey {
    DataKey::from_bytes([0x22; 32])
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn seal_open_roundtrip() {
    let opened = open(&k(), &seal(&k(), P, b"aad-1"), b"aad-1").unwrap();
    assert_eq!(opened.expose(), P);
}

#[test]
fn empty_plaintext_roundtrip() {
    let sealed = seal(&k(), b"", b"");
    assert_eq!(sealed.len(), 40);
    let opened = open(&k(), &sealed, b"").unwrap();
    assert!(opened.is_empty());
}

#[test]
fn sealed_length_is_plaintext_plus_40() {
    assert_eq!(seal(&k(), P, b"aad-1").len(), 56);
}

#[test]
fn flipped_ciphertext_bit_fails() {
    let mut sealed = seal(&k(), P, b"aad-1");
    sealed[30] ^= 0x01;
    assert_eq!(open(&k(), &sealed, b"aad-1").unwrap_err(), CryptoError::Decrypt);
}

#[test]
fn flipped_nonce_byte_fails() {
    let mut sealed = seal(&k(), P, b"aad-1");
    sealed[0] ^= 0xff;
    assert_eq!(open(&k(), &sealed, b"aad-1").unwrap_err(), CryptoError::Decrypt);
}

#[test]
fn flipped_tag_byte_fails() {
    let mut sealed = seal(&k(), P, b"aad-1");
    let last = sealed.len() - 1;
    sealed[last] ^= 0xff;
    assert_eq!(open(&k(), &sealed, b"aad-1").unwrap_err(), CryptoError::Decrypt);
}

#[test]
fn wrong_aad_fails() {
    let sealed = seal(&k(), P, b"aad-1");
    assert_eq!(open(&k(), &sealed, b"aad-2").unwrap_err(), CryptoError::Decrypt);
}

#[test]
fn wrong_key_fails() {
    let sealed = seal(&k(), P, b"aad-1");
    assert_eq!(open(&k2(), &sealed, b"aad-1").unwrap_err(), CryptoError::Decrypt);
}

#[test]
fn short_input_is_invalid_length() {
    assert_eq!(
        open(&k(), &[0u8; 10], b"").unwrap_err(),
        CryptoError::InvalidLength
    );
    assert_eq!(
        open(&k(), &[0u8; 39], b"").unwrap_err(),
        CryptoError::InvalidLength
    );
    assert_eq!(open(&k(), &[0u8; 40], b"").unwrap_err(), CryptoError::Decrypt);
}

#[test]
fn nonce_is_fresh_per_seal() {
    let a = seal(&k(), P, b"");
    let b = seal(&k(), P, b"");
    assert_ne!(a, b);
    assert_ne!(a[..24], b[..24]);
}

#[test]
fn wrap_unwrap_roundtrip() {
    let d = unwrap_key(&k(), &wrap_key(&k(), &k2())).unwrap();
    assert_eq!(d.expose(), &[0x22; 32]);
}

#[test]
fn unwrap_with_wrong_kek_fails() {
    assert_eq!(
        unwrap_key(&k2(), &wrap_key(&k(), &k2())).unwrap_err(),
        CryptoError::Decrypt
    );
}

#[test]
fn unwrap_wrong_plaintext_length_fails() {
    assert_eq!(
        unwrap_key(&k(), &seal(&k(), &[0u8; 16], WRAP_AAD)).unwrap_err(),
        CryptoError::InvalidLength
    );
}

#[test]
fn unwrap_wrong_aad_fails() {
    assert_eq!(
        unwrap_key(&k(), &seal(&k(), &[0u8; 32], b"other")).unwrap_err(),
        CryptoError::Decrypt
    );
}

#[test]
fn derive_kek_is_deterministic() {
    let a = derive_kek(b"fixture-pass-1", &[7; 16], &KDF_TEST).unwrap();
    let b = derive_kek(b"fixture-pass-1", &[7; 16], &KDF_TEST).unwrap();
    assert_eq!(a.expose(), b.expose());
}

#[test]
fn derive_kek_differs_by_salt() {
    let a = derive_kek(b"fixture-pass-1", &[7; 16], &KDF_TEST).unwrap();
    let b = derive_kek(b"fixture-pass-1", &[8; 16], &KDF_TEST).unwrap();
    assert_ne!(a.expose(), b.expose());
}

#[test]
fn derive_kek_differs_by_passphrase() {
    let a = derive_kek(b"fixture-pass-1", &[7; 16], &KDF_TEST).unwrap();
    let b = derive_kek(b"fixture-pass-2", &[7; 16], &KDF_TEST).unwrap();
    assert_ne!(a.expose(), b.expose());
}

#[test]
fn derive_kek_rejects_bad_params() {
    let params = KdfParams {
        m_cost_kib: 1,
        t_cost: 1,
        p_cost: 1,
    };
    assert_eq!(
        derive_kek(b"fixture-pass-1", &[7; 16], &params).unwrap_err(),
        CryptoError::Kdf
    );
}

#[test]
fn keyed_hash_matches_reference() {
    let expected = unhex("5fb15aad5af6bc3eb107b1430db8d789354dfacaac8549d7ad6741b54bc9720f");
    let got = keyed_hash(&DataKey::from_bytes([0x42; 32]), b"fixture-data");
    assert_eq!(got.to_vec(), expected);
}

#[test]
fn keyed_hash_differs_by_key() {
    let a = keyed_hash(&DataKey::from_bytes([0x42; 32]), b"fixture-data");
    let b = keyed_hash(&k(), b"fixture-data");
    assert_ne!(a, b);
}

#[test]
fn keyed_hash_differs_by_data() {
    let key = DataKey::from_bytes([0x42; 32]);
    assert_ne!(
        keyed_hash(&key, b"fixture-data"),
        keyed_hash(&key, b"fixture-data2")
    );
}

#[test]
fn constant_time_eq_cases() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
}

#[test]
fn debug_output_is_redacted() {
    assert_eq!(
        format!("{:?}", SecretBytes::new(P.to_vec())),
        "SecretBytes([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", DataKey::from_bytes([0x41; 32])),
        "DataKey([REDACTED])"
    );
}

#[test]
fn kdf_params_serde_roundtrip() {
    let json = serde_json::to_string(&KDF_TEST).unwrap();
    assert_eq!(json, "{\"m_cost_kib\":64,\"t_cost\":1,\"p_cost\":1}");
    let back: KdfParams = serde_json::from_str(&json).unwrap();
    assert_eq!(back, KDF_TEST);
}

#[test]
fn generated_keys_differ() {
    assert_ne!(DataKey::generate().expose(), DataKey::generate().expose());
}

#[test]
fn random_salts_differ() {
    assert_ne!(random_salt(), random_salt());
}

#[test]
fn secret_bytes_len_and_empty() {
    assert_eq!(SecretBytes::new(vec![1, 2, 3]).len(), 3);
    assert!(SecretBytes::new(vec![]).is_empty());
}

#[test]
fn crypto_error_messages() {
    assert_eq!(CryptoError::Decrypt.to_string(), "decryption failed");
    assert_eq!(CryptoError::InvalidLength.to_string(), "invalid length");
    assert_eq!(CryptoError::Kdf.to_string(), "key derivation failed");
}
