//! `assertion`: RFC 7523 client assertions and the shared compact JWS helpers.
use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::{PublicJwk, jwk_alg};
use cred_mgr_crypto::sign::{SignError, Signer, verify_signature};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ids::PrincipalId;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JoseError {
    #[error("malformed token")]
    Malformed,
    #[error("signature invalid")]
    Signature,
    #[error("token expired")]
    Expired,
    #[error("wrong audience")]
    Audience,
    #[error("token replayed")]
    Replay,
    #[error("invalid claims: {0}")]
    Claims(String),
    #[error("signing failed")]
    Sign,
    #[error("{0}")]
    Device(String),
}

pub(crate) fn sign_compact(
    signer: &dyn Signer,
    header: &serde_json::Value,
    claims: &serde_json::Value,
) -> Result<String, JoseError> {
    let header_json = serde_json::to_vec(header).map_err(|_| JoseError::Sign)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| JoseError::Sign)?;
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let signature = signer.sign(input.as_bytes()).map_err(|e| match e {
        SignError::Device(reason) => JoseError::Device(reason),
        _ => JoseError::Sign,
    })?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

pub(crate) fn decode_compact(
    token: &str,
) -> Result<(serde_json::Value, serde_json::Value, Vec<u8>, String), JoseError> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header_b64, claims_b64, sig_b64] = parts[..] else {
        return Err(JoseError::Malformed);
    };
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| JoseError::Malformed)?;
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| JoseError::Malformed)?;
    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| JoseError::Malformed)?;
    let header = serde_json::from_slice(&header_bytes).map_err(|_| JoseError::Malformed)?;
    let claims = serde_json::from_slice(&claims_bytes).map_err(|_| JoseError::Malformed)?;
    Ok((header, claims, signature, format!("{header_b64}.{claims_b64}")))
}

pub(crate) fn check_alg(header: &serde_json::Value, jwk: &PublicJwk) -> Result<(), JoseError> {
    let expected = jwk_alg(jwk).map_err(|_| JoseError::Signature)?.jws_alg();
    if header.get("alg").and_then(serde_json::Value::as_str) == Some(expected) {
        Ok(())
    } else {
        Err(JoseError::Signature)
    }
}

pub(crate) fn check_typ(header: &serde_json::Value, expected: &str) -> Result<(), JoseError> {
    if header.get("typ").and_then(serde_json::Value::as_str) == Some(expected) {
        Ok(())
    } else {
        Err(JoseError::Claims("typ".to_string()))
    }
}

pub(crate) fn check_signature(
    header: &serde_json::Value,
    jwk: &PublicJwk,
    signature: &[u8],
    signing_input: &str,
) -> Result<(), JoseError> {
    check_alg(header, jwk)?;
    verify_signature(jwk, signing_input.as_bytes(), signature).map_err(|_| JoseError::Signature)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

pub fn build_assertion(
    signer: &dyn Signer,
    principal: &PrincipalId,
    aud: &str,
    now: OffsetDateTime,
) -> Result<String, JoseError> {
    let iat = now.unix_timestamp();
    let header = serde_json::json!({"alg": signer.alg().jws_alg(), "typ": "JWT"});
    let exp = iat
        .checked_add(60)
        .ok_or_else(|| JoseError::Claims("exp".to_string()))?;
    let claims = serde_json::json!({
        "iss": principal.as_str(),
        "sub": principal.as_str(),
        "aud": aud,
        "iat": iat,
        "exp": exp,
        "jti": ulid::Ulid::generate().to_string(),
    });
    sign_compact(signer, &header, &claims)
}

#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: HashMap<String, i64>,
}

/// A store of seen `jti` values: keeps a record while `exp > now`; `false` means already seen.
pub trait ReplayGuard {
    fn check_and_insert(&mut self, jti: &str, exp: i64, now: i64) -> bool;
}

impl ReplayGuard for ReplayCache {
    fn check_and_insert(&mut self, jti: &str, exp: i64, now: i64) -> bool {
        ReplayCache::check_and_insert(self, jti, exp, now)
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_insert(&mut self, jti: &str, exp: i64, now: i64) -> bool {
        self.seen.retain(|_, seen_exp| *seen_exp > now);
        if self.seen.contains_key(jti) {
            return false;
        }
        self.seen.insert(jti.to_string(), exp);
        true
    }
}

pub fn verify_assertion_with(
    token: &str,
    jwk: &PublicJwk,
    expected_aud: &str,
    now: OffsetDateTime,
    replay: &mut dyn ReplayGuard,
) -> Result<AssertionClaims, JoseError> {
    let (header, claims, signature, input) = decode_compact(token)?;
    check_typ(&header, "JWT")?;
    check_signature(&header, jwk, &signature, &input)?;
    let claims: AssertionClaims = serde_json::from_value(claims).map_err(|_| JoseError::Malformed)?;
    let now = now.unix_timestamp();
    if claims.iss != claims.sub {
        return Err(JoseError::Claims("iss".to_string()));
    }
    if claims.aud != expected_aud {
        return Err(JoseError::Audience);
    }
    if claims.exp <= now {
        return Err(JoseError::Expired);
    }
    let latest_iat = now
        .checked_add(30)
        .ok_or_else(|| JoseError::Claims("iat".to_string()))?;
    if claims.iat > latest_iat {
        return Err(JoseError::Claims("iat".to_string()));
    }
    match claims.exp.checked_sub(claims.iat) {
        Some(lifetime) if lifetime <= 300 => {}
        _ => return Err(JoseError::Claims("exp".to_string())),
    }
    if !replay.check_and_insert(&claims.jti, claims.exp, now) {
        return Err(JoseError::Replay);
    }
    Ok(claims)
}

pub fn verify_assertion(
    token: &str,
    jwk: &PublicJwk,
    expected_aud: &str,
    now: OffsetDateTime,
    replay: &mut ReplayCache,
) -> Result<AssertionClaims, JoseError> {
    verify_assertion_with(token, jwk, expected_aud, now, replay)
}
