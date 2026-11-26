use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use zeroize::Zeroizing;

use crate::jwk::{PublicJwk, jwk_alg};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum KeyAlg {
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "ES256")]
    Es256,
}

impl KeyAlg {
    pub fn jws_alg(&self) -> &'static str {
        match self {
            KeyAlg::EdDsa => "EdDSA",
            KeyAlg::Es256 => "ES256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    #[error("signing failed")]
    Sign,
    #[error("signature invalid")]
    Verify,
    #[error("invalid key")]
    InvalidKey,
    #[error("{0}")]
    Device(String),
}

pub trait Signer: Send + Sync {
    fn alg(&self) -> KeyAlg;
    fn public_jwk(&self) -> PublicJwk;
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError>;
}

enum Inner {
    Ed(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

pub struct SoftwareKey {
    inner: Inner,
}

impl std::fmt::Debug for SoftwareKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SoftwareKey({:?}, [REDACTED])", self.alg())
    }
}

impl Signer for SoftwareKey {
    fn alg(&self) -> KeyAlg {
        match self.inner {
            Inner::Ed(_) => KeyAlg::EdDsa,
            Inner::P256(_) => KeyAlg::Es256,
        }
    }

    fn public_jwk(&self) -> PublicJwk {
        match &self.inner {
            Inner::Ed(k) => PublicJwk {
                kty: "OKP".to_string(),
                crv: "Ed25519".to_string(),
                x: URL_SAFE_NO_PAD.encode(k.verifying_key().to_bytes()),
                y: None,
            },
            Inner::P256(k) => {
                let point = k.verifying_key().to_sec1_point(false);
                PublicJwk {
                    kty: "EC".to_string(),
                    crv: "P-256".to_string(),
                    x: URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed point has x")),
                    y: Some(URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed point has y"))),
                }
            }
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        match &self.inner {
            Inner::Ed(k) => {
                let sig = ed25519_dalek::Signer::try_sign(k, msg).map_err(|_| SignError::Sign)?;
                Ok(sig.to_bytes().to_vec())
            }
            Inner::P256(k) => {
                let sig: p256::ecdsa::Signature =
                    p256::ecdsa::signature::Signer::<p256::ecdsa::Signature>::try_sign(k, msg)
                        .map_err(|_| SignError::Sign)?;
                Ok(sig.to_bytes().to_vec())
            }
        }
    }
}

impl SoftwareKey {
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let doc = match &self.inner {
            Inner::Ed(k) => k.to_pkcs8_der(),
            Inner::P256(k) => p256::pkcs8::EncodePrivateKey::to_pkcs8_der(k),
        };
        Zeroizing::new(doc.expect("pkcs8 encode").to_bytes().to_vec())
    }

    pub fn from_pkcs8_der(alg: KeyAlg, der: &[u8]) -> Result<SoftwareKey, SignError> {
        let inner = match alg {
            KeyAlg::EdDsa => {
                Inner::Ed(ed25519_dalek::SigningKey::from_pkcs8_der(der).map_err(|_| SignError::InvalidKey)?)
            }
            KeyAlg::Es256 => Inner::P256(
                <p256::ecdsa::SigningKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_der(der)
                    .map_err(|_| SignError::InvalidKey)?,
            ),
        };
        Ok(SoftwareKey { inner })
    }
}

pub fn generate_keypair(alg: KeyAlg) -> SoftwareKey {
    let inner = match alg {
        KeyAlg::EdDsa => Inner::Ed(ed25519_dalek::SigningKey::generate(&mut rand::rng())),
        KeyAlg::Es256 => Inner::P256(
            <p256::ecdsa::SigningKey as p256::elliptic_curve::Generate>::generate_from_rng(&mut rand::rng()),
        ),
    };
    SoftwareKey { inner }
}

fn decode_32(s: &str) -> Result<[u8; 32], SignError> {
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| SignError::InvalidKey)?;
    bytes.try_into().map_err(|_| SignError::InvalidKey)
}

pub fn verify_signature(jwk: &PublicJwk, msg: &[u8], sig: &[u8]) -> Result<(), SignError> {
    match jwk_alg(jwk)? {
        KeyAlg::EdDsa => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&decode_32(&jwk.x)?)
                .map_err(|_| SignError::InvalidKey)?;
            let sig = ed25519_dalek::Signature::from_slice(sig).map_err(|_| SignError::Verify)?;
            vk.verify_strict(msg, &sig).map_err(|_| SignError::Verify)
        }
        KeyAlg::Es256 => {
            let x = decode_32(&jwk.x)?;
            let y = decode_32(jwk.y.as_deref().ok_or(SignError::InvalidKey)?)?;
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| SignError::InvalidKey)?;
            let sig = p256::ecdsa::Signature::from_slice(sig).map_err(|_| SignError::Verify)?;
            p256::ecdsa::signature::Verifier::verify(&vk, msg, &sig).map_err(|_| SignError::Verify)
        }
    }
}
