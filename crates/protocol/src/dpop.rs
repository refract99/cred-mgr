//! `dpop`: RFC 9449 DPoP proofs.
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::{PublicJwk, jwk_thumbprint};
use cred_mgr_crypto::sign::Signer;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::assertion::{
    JoseError, ReplayCache, ReplayGuard, check_signature, check_typ, decode_compact, sign_compact,
};

/// Largest `|now - iat|` in seconds for which a proof is accepted.
pub const DPOP_MAX_SKEW_S: i64 = 60;

pub fn build_dpop_proof(
    signer: &dyn Signer,
    htm: &str,
    htu: &str,
    now: OffsetDateTime,
    ath: Option<&str>,
) -> Result<String, JoseError> {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": signer.alg().jws_alg(),
        "jwk": signer.public_jwk(),
    });
    let mut claims = serde_json::json!({
        "jti": ulid::Ulid::generate().to_string(),
        "htm": htm,
        "htu": htu,
        "iat": now.unix_timestamp(),
    });
    if let (Some(ath), Some(map)) = (ath, claims.as_object_mut()) {
        map.insert("ath".to_string(), serde_json::Value::String(ath.to_string()));
    }
    sign_compact(signer, &header, &claims)
}

fn strip_query_fragment(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}

pub fn verify_dpop_proof_with(
    proof: &str,
    htm: &str,
    htu: &str,
    now: OffsetDateTime,
    replay: &mut dyn ReplayGuard,
    expected_ath: Option<&str>,
) -> Result<String, JoseError> {
    let (header, claims, signature, input) = decode_compact(proof)?;
    check_typ(&header, "dpop+jwt")?;
    let jwk: PublicJwk = header
        .get("jwk")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or(JoseError::Malformed)?;
    check_signature(&header, &jwk, &signature, &input)?;
    let text = |name: &str| claims.get(name).and_then(serde_json::Value::as_str);
    let (Some(jti), Some(claim_htm), Some(claim_htu), Some(iat)) = (
        text("jti"),
        text("htm"),
        text("htu"),
        claims.get("iat").and_then(serde_json::Value::as_i64),
    ) else {
        return Err(JoseError::Malformed);
    };
    if claim_htm != htm {
        return Err(JoseError::Claims("htm".to_string()));
    }
    if strip_query_fragment(claim_htu) != strip_query_fragment(htu) {
        return Err(JoseError::Claims("htu".to_string()));
    }
    let now = now.unix_timestamp();
    let skew = now
        .checked_sub(iat)
        .and_then(i64::checked_abs)
        .ok_or_else(|| JoseError::Claims("iat".to_string()))?;
    if skew > DPOP_MAX_SKEW_S {
        return Err(JoseError::Expired);
    }
    if let Some(expected) = expected_ath
        && text("ath") != Some(expected)
    {
        return Err(JoseError::Claims("ath".to_string()));
    }
    let replay_exp = iat
        .checked_add(DPOP_MAX_SKEW_S + 1)
        .ok_or_else(|| JoseError::Claims("iat".to_string()))?;
    if !replay.check_and_insert(jti, replay_exp, now) {
        return Err(JoseError::Replay);
    }
    Ok(jwk_thumbprint(&jwk))
}

pub fn verify_dpop_proof(
    proof: &str,
    htm: &str,
    htu: &str,
    now: OffsetDateTime,
    replay: &mut ReplayCache,
    expected_ath: Option<&str>,
) -> Result<String, JoseError> {
    verify_dpop_proof_with(proof, htm, htu, now, replay, expected_ath)
}

pub fn access_token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}
