use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{
    ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token, verify_access_token,
};
use cred_mgr_protocol::assertion::{
    AssertionClaims, JoseError, ReplayCache, build_assertion, verify_assertion,
};
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof, verify_dpop_proof};
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind, UserId};
use serde_json::json;
use time::OffsetDateTime;

const ALGS: [KeyAlg; 2] = [KeyAlg::EdDsa, KeyAlg::Es256];
const HTM: &str = "POST";
const HTU: &str = "https://v.example/v1/token";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn at(offset: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000 + offset).unwrap()
}

fn principal() -> PrincipalId {
    PrincipalId::new(PrincipalKind::Holder)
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

fn swap_signature(token: &str, other: &str) -> String {
    let head: Vec<&str> = token.split('.').take(2).collect();
    let sig = other.split('.').nth(2).unwrap();
    format!("{}.{}.{}", head[0], head[1], sig)
}

fn decoded_claims(token: &str) -> serde_json::Value {
    let segment = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
}

fn assertion_for(key: &SoftwareKey, aud: &str, when: OffsetDateTime) -> String {
    build_assertion(key, &principal(), aud, when).unwrap()
}

fn verify(
    proof: &str,
    htm: &str,
    htu: &str,
    when: OffsetDateTime,
    ath: Option<&str>,
) -> Result<String, JoseError> {
    verify_dpop_proof(proof, htm, htu, when, &mut ReplayCache::new(), ath)
}

fn access_claims(alg_sub: PrincipalId, jkt: &str) -> AccessClaims {
    AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: UserId::new(),
        aud: AUD_AGENT.to_string(),
        iat: 1_800_000_000,
        exp: 1_800_000_300,
        jti: "jti-1".to_string(),
        act: Act { sub: alg_sub },
        cmgr_kind: PrincipalKind::Holder,
        cmgr_host: "host-a".to_string(),
        cnf: Cnf { jkt: jkt.to_string() },
    }
}

#[test]
fn assertion_roundtrip_then_replay() {
    for alg in ALGS {
        let key = generate_keypair(alg);
        let who = principal();
        let token = build_assertion(&key, &who, AUD_AGENT, now()).unwrap();
        let mut cache = ReplayCache::new();
        let claims: AssertionClaims =
            verify_assertion(&token, &key.public_jwk(), AUD_AGENT, now(), &mut cache).unwrap();
        assert_eq!(claims.iss, who.as_str());
        assert_eq!(claims.sub, who.as_str());
        assert_eq!(claims.exp - claims.iat, 60);
        assert_eq!(
            verify_assertion(&token, &key.public_jwk(), AUD_AGENT, now(), &mut cache),
            Err(JoseError::Replay)
        );
    }
}

#[test]
fn assertion_signature_failures() {
    for alg in ALGS {
        let key = generate_keypair(alg);
        let other = generate_keypair(alg);
        let token = assertion_for(&key, AUD_AGENT, now());
        let mut cache = ReplayCache::new();
        assert_eq!(
            verify_assertion(&token, &other.public_jwk(), AUD_AGENT, now(), &mut cache),
            Err(JoseError::Signature)
        );
        let second = assertion_for(&key, AUD_AGENT, now());
        let swapped = swap_signature(&token, &second);
        assert_eq!(
            verify_assertion(&swapped, &key.public_jwk(), AUD_AGENT, now(), &mut cache),
            Err(JoseError::Signature)
        );
    }
    let ed = generate_keypair(KeyAlg::EdDsa);
    let es = generate_keypair(KeyAlg::Es256);
    let token = assertion_for(&ed, AUD_AGENT, now());
    let mut cache = ReplayCache::new();
    assert_eq!(
        verify_assertion(&token, &es.public_jwk(), AUD_AGENT, now(), &mut cache),
        Err(JoseError::Signature)
    );
    assert_eq!(
        verify_assertion("a.b", &ed.public_jwk(), AUD_AGENT, now(), &mut cache),
        Err(JoseError::Malformed)
    );
}

#[test]
fn assertion_claim_failures() {
    for alg in ALGS {
        let key = generate_keypair(alg);
        let jwk = key.public_jwk();
        let mut cache = ReplayCache::new();
        let token = assertion_for(&key, AUD_AGENT, now());
        assert_eq!(
            verify_assertion(&token, &jwk, "other-aud", now(), &mut cache),
            Err(JoseError::Audience)
        );
        // the refused token did not consume its jti
        assert!(verify_assertion(&token, &jwk, AUD_AGENT, now(), &mut cache).is_ok());

        let token = assertion_for(&key, AUD_AGENT, now());
        assert_eq!(
            verify_assertion(&token, &jwk, AUD_AGENT, at(60), &mut cache),
            Err(JoseError::Expired)
        );
        let future = assertion_for(&key, AUD_AGENT, at(31));
        assert_eq!(
            verify_assertion(&future, &jwk, AUD_AGENT, now(), &mut cache),
            Err(JoseError::Claims("iat".to_string()))
        );
        let who = principal();
        let long = sign_by_hand(
            &key,
            &json!({"alg": alg.jws_alg(), "typ": "JWT"}),
            &json!({"iss": who.as_str(), "sub": who.as_str(), "aud": AUD_AGENT,
                    "iat": 1_800_000_000i64, "exp": 1_800_000_301i64, "jti": "x"}),
        );
        assert_eq!(
            verify_assertion(&long, &jwk, AUD_AGENT, now(), &mut cache),
            Err(JoseError::Claims("exp".to_string()))
        );
    }
}

#[test]
fn replay_cache_prunes() {
    let mut cache = ReplayCache::new();
    assert!(cache.check_and_insert("j", 10, 0));
    assert!(!cache.check_and_insert("j", 10, 0));
    assert!(cache.check_and_insert("j", 10, 10));
}

#[test]
fn dpop_roundtrip_and_failures() {
    for alg in ALGS {
        let key = generate_keypair(alg);
        let thumb = jwk_thumbprint(&key.public_jwk());
        let proof = build_dpop_proof(&key, HTM, HTU, now(), None).unwrap();
        assert_eq!(verify(&proof, HTM, HTU, now(), None), Ok(thumb.clone()));
        let with_query = "https://v.example/v1/token?x=1";
        assert_eq!(verify(&proof, HTM, with_query, now(), None), Ok(thumb.clone()));
        assert_eq!(
            verify(&proof, "GET", HTU, now(), None),
            Err(JoseError::Claims("htm".to_string()))
        );
        assert_eq!(
            verify(&proof, HTM, "https://v.example/other", now(), None),
            Err(JoseError::Claims("htu".to_string()))
        );
        assert_eq!(verify(&proof, HTM, HTU, at(61), None), Err(JoseError::Expired));
        assert_eq!(verify(&proof, HTM, HTU, at(-61), None), Err(JoseError::Expired));

        let mut cache = ReplayCache::new();
        assert!(verify_dpop_proof(&proof, HTM, HTU, now(), &mut cache, None).is_ok());
        assert_eq!(
            verify_dpop_proof(&proof, HTM, HTU, now(), &mut cache, None),
            Err(JoseError::Replay)
        );

        let wrong_typ = sign_by_hand(
            &key,
            &json!({"typ": "JWT", "alg": alg.jws_alg(), "jwk": key.public_jwk()}),
            &json!({"jti": "a", "htm": HTM, "htu": HTU, "iat": 1_800_000_000i64}),
        );
        assert_eq!(
            verify(&wrong_typ, HTM, HTU, now(), None),
            Err(JoseError::Claims("typ".to_string()))
        );

        let other = build_dpop_proof(&key, HTM, HTU, now(), None).unwrap();
        let swapped = swap_signature(&proof, &other);
        assert_eq!(verify(&swapped, HTM, HTU, now(), None), Err(JoseError::Signature));

        let bound = build_dpop_proof(&key, HTM, HTU, now(), Some(&access_token_hash("tok"))).unwrap();
        assert_eq!(
            verify(&bound, HTM, HTU, now(), Some(&access_token_hash("tok"))),
            Ok(thumb)
        );
        assert_eq!(
            verify(&bound, HTM, HTU, now(), Some(&access_token_hash("other"))),
            Err(JoseError::Claims("ath".to_string()))
        );
        assert_eq!(
            verify(&proof, HTM, HTU, now(), Some(&access_token_hash("tok"))),
            Err(JoseError::Claims("ath".to_string()))
        );
    }
}

#[test]
fn access_token_hash_vector() {
    assert_eq!(
        access_token_hash("abc"),
        "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    );
}

#[test]
fn access_token_roundtrip_and_failures() {
    for alg in ALGS {
        let vault = generate_keypair(alg);
        let jwk = vault.public_jwk();
        let claims = access_claims(principal(), "thumb");
        let token = issue_access_token(&vault, &claims).unwrap();
        assert_eq!(
            verify_access_token(&token, &jwk, AUD_AGENT, now()),
            Ok(claims.clone())
        );

        let json = decoded_claims(&token);
        assert!(json.get("principal").is_none());
        assert!(json["act"]["sub"].is_string());
        assert!(json.get("cmgr_kind").is_some());
        assert!(json.get("cmgr_host").is_some());
        assert_eq!(json["cnf"]["jkt"], "thumb");

        assert_eq!(
            verify_access_token(&token, &jwk, "other-aud", now()),
            Err(JoseError::Audience)
        );
        assert_eq!(
            verify_access_token(&token, &jwk, AUD_AGENT, at(300)),
            Err(JoseError::Expired)
        );
        let other = generate_keypair(alg);
        assert_eq!(
            verify_access_token(&token, &other.public_jwk(), AUD_AGENT, now()),
            Err(JoseError::Signature)
        );
        let mut bad = serde_json::to_value(&claims).unwrap();
        bad["iss"] = json!("x");
        let forged = sign_by_hand(&vault, &json!({"alg": alg.jws_alg(), "typ": "at+jwt"}), &bad);
        assert_eq!(
            verify_access_token(&forged, &jwk, AUD_AGENT, now()),
            Err(JoseError::Claims("iss".to_string()))
        );
    }
}

#[test]
fn token_types_do_not_cross() {
    for alg in ALGS {
        let key = generate_keypair(alg);
        let jwk = key.public_jwk();
        let assertion = assertion_for(&key, AUD_AGENT, now());
        let proof = build_dpop_proof(&key, HTM, HTU, now(), None).unwrap();
        let access = issue_access_token(&key, &access_claims(principal(), "t")).unwrap();
        let typ = JoseError::Claims("typ".to_string());
        assert_eq!(
            verify_dpop_proof(&assertion, HTM, HTU, now(), &mut ReplayCache::new(), None),
            Err(typ.clone())
        );
        for other in [&proof, &access] {
            assert_eq!(
                verify_assertion(other, &jwk, AUD_AGENT, now(), &mut ReplayCache::new()),
                Err(typ.clone())
            );
        }
    }
}
