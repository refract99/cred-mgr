use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::sign::{KeyAlg, SignError};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub y: Option<String>,
}

pub fn jwk_thumbprint(jwk: &PublicJwk) -> String {
    let canonical = match &jwk.y {
        Some(y) => format!(
            "{{\"crv\":\"{}\",\"kty\":\"{}\",\"x\":\"{}\",\"y\":\"{}\"}}",
            jwk.crv, jwk.kty, jwk.x, y
        ),
        None => format!(
            "{{\"crv\":\"{}\",\"kty\":\"{}\",\"x\":\"{}\"}}",
            jwk.crv, jwk.kty, jwk.x
        ),
    };
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

pub fn jwk_alg(jwk: &PublicJwk) -> Result<KeyAlg, SignError> {
    match (jwk.kty.as_str(), jwk.crv.as_str()) {
        ("OKP", "Ed25519") => Ok(KeyAlg::EdDsa),
        ("EC", "P-256") => Ok(KeyAlg::Es256),
        _ => Err(SignError::InvalidKey),
    }
}
