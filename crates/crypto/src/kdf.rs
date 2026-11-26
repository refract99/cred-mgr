//! Argon2id passphrase key derivation.
use zeroize::Zeroizing;

use crate::aead::{CryptoError, DataKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

pub const KDF_DEFAULT: KdfParams = KdfParams {
    m_cost_kib: 65536,
    t_cost: 3,
    p_cost: 1,
};

pub const KDF_TEST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

pub fn derive_kek(passphrase: &[u8], salt: &[u8; 16], params: &KdfParams) -> Result<DataKey, CryptoError> {
    let argon_params = argon2::Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::Kdf)?;
    let mut out = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon_params)
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(DataKey::from_bytes(*out))
}

pub fn random_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::fill(&mut salt[..]);
    salt
}
