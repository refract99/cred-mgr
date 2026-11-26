use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::assertion::{JoseError, ReplayCache, verify_assertion};
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::verify_dpop_proof;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use time::OffsetDateTime;

const NOW: i64 = 1_800_000_000;
const HTU: &str = "https://v.example/v1/token";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(NOW).unwrap()
}

fn sign_by_hand(signer: &dyn Signer, header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
    );
    let sig = signer.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn key() -> SoftwareKey {
    generate_keypair(KeyAlg::EdDsa)
}

fn dpop_with_iat(key: &SoftwareKey, iat: i64) -> Result<String, JoseError> {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": key.alg().jws_alg(),
        "jwk": key.public_jwk(),
    });
    let claims = serde_json::json!({
        "jti": format!("jti-{iat}"),
        "htm": "POST",
        "htu": HTU,
        "iat": iat,
    });
    let proof = sign_by_hand(key, &header, &claims);
    verify_dpop_proof(&proof, "POST", HTU, now(), &mut ReplayCache::new(), None)
}

fn assertion_with(
    key: &SoftwareKey,
    iat: i64,
    exp: i64,
) -> Result<cred_mgr_protocol::assertion::AssertionClaims, JoseError> {
    let p = PrincipalId::new(PrincipalKind::Holder);
    let header = serde_json::json!({"alg": key.alg().jws_alg(), "typ": "JWT"});
    let claims = serde_json::json!({
        "iss": p.as_str(),
        "sub": p.as_str(),
        "aud": AUD_AGENT,
        "iat": iat,
        "exp": exp,
        "jti": format!("jti-{iat}-{exp}"),
    });
    let token = sign_by_hand(key, &header, &claims);
    verify_assertion(
        &token,
        &key.public_jwk(),
        AUD_AGENT,
        now(),
        &mut ReplayCache::new(),
    )
}

#[test]
fn dpop_iat_min_is_refused() {
    assert_eq!(
        dpop_with_iat(&key(), i64::MIN),
        Err(JoseError::Claims("iat".to_string()))
    );
}

#[test]
fn dpop_iat_now_minus_2_pow_63_is_refused() {
    assert_eq!(
        dpop_with_iat(&key(), i64::MIN + NOW),
        Err(JoseError::Claims("iat".to_string()))
    );
}

#[test]
fn dpop_iat_max_is_expired() {
    assert_eq!(dpop_with_iat(&key(), i64::MAX), Err(JoseError::Expired));
}

#[test]
fn dpop_in_window_still_verifies() {
    let key = key();
    assert_eq!(dpop_with_iat(&key, NOW), Ok(jwk_thumbprint(&key.public_jwk())));
}

#[test]
fn assertion_min_iat_max_exp_is_refused() {
    assert_eq!(
        assertion_with(&key(), i64::MIN, i64::MAX).map(|_| ()),
        Err(JoseError::Claims("exp".to_string()))
    );
}

#[test]
fn assertion_iat_now_minus_2_pow_63_is_refused() {
    assert_eq!(
        assertion_with(&key(), i64::MIN + NOW, NOW + 60).map(|_| ()),
        Err(JoseError::Claims("exp".to_string()))
    );
}

#[test]
fn assertion_exp_max_is_refused() {
    assert_eq!(
        assertion_with(&key(), NOW, i64::MAX).map(|_| ()),
        Err(JoseError::Claims("exp".to_string()))
    );
}

#[test]
fn assertion_300_second_lifetime_still_verifies() {
    let claims = assertion_with(&key(), NOW, NOW + 300).unwrap();
    assert_eq!(claims.exp - claims.iat, 300);
}
