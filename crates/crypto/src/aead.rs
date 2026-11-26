//! XChaCha20-Poly1305 seal/open and data-key wrapping.
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::secret::SecretBytes;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid length")]
    InvalidLength,
    #[error("key derivation failed")]
    Kdf,
}

pub struct DataKey(Zeroizing<[u8; 32]>);

impl DataKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::fill(&mut bytes[..]);
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey([REDACTED])")
    }
}

pub fn seal(key: &DataKey, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let mut nonce = [0u8; NONCE_LEN];
    rand::fill(&mut nonce[..]);
    let ciphertext = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
        .expect("xchacha20poly1305 encrypt");
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

pub fn open(key: &DataKey, sealed: &[u8], aad: &[u8]) -> Result<SecretBytes, CryptoError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::InvalidLength)?;
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let plaintext = cipher
        .decrypt(&XNonce::from(*nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(SecretBytes::new(plaintext))
}

pub const WRAP_AAD: &[u8] = b"cmgr-wrap-v1";

pub fn wrap_key(kek: &DataKey, key: &DataKey) -> Vec<u8> {
    seal(kek, key.expose(), WRAP_AAD)
}

pub fn unwrap_key(kek: &DataKey, wrapped: &[u8]) -> Result<DataKey, CryptoError> {
    let plaintext = open(kek, wrapped, WRAP_AAD)?;
    let bytes: [u8; 32] = plaintext
        .expose()
        .try_into()
        .map_err(|_| CryptoError::InvalidLength)?;
    Ok(DataKey::from_bytes(bytes))
}
