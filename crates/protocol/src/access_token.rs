//! `access_token`: short-lived vault access tokens bound to a caller key (RFC 9068 + DPoP).
use cred_mgr_crypto::jwk::PublicJwk;
use cred_mgr_crypto::sign::Signer;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::assertion::{JoseError, check_signature, check_typ, decode_compact, sign_compact};
use crate::ids::{PrincipalId, PrincipalKind, UserId};

pub const ACCESS_TOKEN_ISSUER: &str = "cred-mgr-vault";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cnf {
    pub jkt: String,
}

/// The RFC 8693 `act` claim: the principal acting for the subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Act {
    pub sub: PrincipalId,
}

/// `sub` is the human principal; `act.sub` is the calling device or holder, which the vault authenticates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: UserId,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub act: Act,
    #[serde(rename = "cmgr_kind")]
    pub cmgr_kind: PrincipalKind,
    #[serde(rename = "cmgr_host")]
    pub cmgr_host: String,
    pub cnf: Cnf,
}

pub fn issue_access_token(vault_signer: &dyn Signer, claims: &AccessClaims) -> Result<String, JoseError> {
    let header = serde_json::json!({"alg": vault_signer.alg().jws_alg(), "typ": "at+jwt"});
    let claims = serde_json::to_value(claims).map_err(|_| JoseError::Sign)?;
    sign_compact(vault_signer, &header, &claims)
}

pub fn verify_access_token(
    token: &str,
    vault_jwk: &PublicJwk,
    expected_aud: &str,
    now: OffsetDateTime,
) -> Result<AccessClaims, JoseError> {
    let (header, claims, signature, input) = decode_compact(token)?;
    check_typ(&header, "at+jwt")?;
    check_signature(&header, vault_jwk, &signature, &input)?;
    let claims: AccessClaims = serde_json::from_value(claims).map_err(|_| JoseError::Malformed)?;
    let now = now.unix_timestamp();
    if claims.iss != ACCESS_TOKEN_ISSUER {
        return Err(JoseError::Claims("iss".to_string()));
    }
    if claims.aud != expected_aud {
        return Err(JoseError::Audience);
    }
    if claims.exp <= now {
        return Err(JoseError::Expired);
    }
    if claims.iat > now + 30 {
        return Err(JoseError::Claims("iat".to_string()));
    }
    Ok(claims)
}
