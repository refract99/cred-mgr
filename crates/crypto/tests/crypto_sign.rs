use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::{PublicJwk, jwk_alg, jwk_thumbprint};
use cred_mgr_crypto::sign::{KeyAlg, SignError, Signer, SoftwareKey, generate_keypair, verify_signature};

const RFC8037_PKCS8_HEX: &str =
    "302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const RFC8037_MSG: &[u8] = b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
const RFC8037_SIG: &str =
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit pair"))
        .collect()
}

fn rfc_key() -> SoftwareKey {
    SoftwareKey::from_pkcs8_der(KeyAlg::EdDsa, &unhex(RFC8037_PKCS8_HEX)).expect("rfc der")
}

fn rfc_jwk() -> PublicJwk {
    PublicJwk {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: RFC8037_X.to_string(),
        y: None,
    }
}

fn rfc_sig() -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(RFC8037_SIG).expect("rfc sig")
}

const ALGS: [KeyAlg; 2] = [KeyAlg::EdDsa, KeyAlg::Es256];

#[test]
fn rfc8037_import_jwk_and_sign() {
    let k = rfc_key();
    assert_eq!(k.public_jwk(), rfc_jwk());
    assert_eq!(k.sign(RFC8037_MSG).expect("sign"), rfc_sig());
}

#[test]
fn rfc8037_verify() {
    assert_eq!(verify_signature(&rfc_jwk(), RFC8037_MSG, &rfc_sig()), Ok(()));
}

#[test]
fn rfc8037_thumbprint() {
    assert_eq!(
        jwk_thumbprint(&rfc_jwk()),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );
}

#[test]
fn sign_verify_per_alg() {
    for alg in ALGS {
        let k = generate_keypair(alg);
        assert_eq!(k.alg(), alg);
        let sig = k.sign(b"fixture-msg").expect("sign");
        assert_eq!(sig.len(), 64);
        assert_eq!(verify_signature(&k.public_jwk(), b"fixture-msg", &sig), Ok(()));
        assert_eq!(
            verify_signature(&k.public_jwk(), b"fixture-msh", &sig),
            Err(SignError::Verify)
        );
        let other = generate_keypair(alg).sign(b"fixture-msg").expect("sign");
        assert_eq!(
            verify_signature(&k.public_jwk(), b"fixture-msg", &other),
            Err(SignError::Verify)
        );
        assert_eq!(
            verify_signature(&k.public_jwk(), b"fixture-msg", &sig[..63]),
            Err(SignError::Verify)
        );
    }
}

#[test]
fn jwk_shapes() {
    let jwk = generate_keypair(KeyAlg::Es256).public_jwk();
    assert_eq!(jwk.kty, "EC");
    assert_eq!(jwk.crv, "P-256");
    assert_eq!(jwk.x.len(), 43);
    assert_eq!(jwk.y.expect("y").len(), 43);
    let ed = generate_keypair(KeyAlg::EdDsa).public_jwk();
    let json = serde_json::to_string(&ed).expect("json");
    assert!(!json.contains("\"y\""));
}

#[test]
fn invalid_jwks() {
    let rsa = PublicJwk {
        kty: "RSA".to_string(),
        crv: String::new(),
        x: String::new(),
        y: None,
    };
    assert_eq!(jwk_alg(&rsa), Err(SignError::InvalidKey));
    let p384 = PublicJwk {
        kty: "EC".to_string(),
        crv: "P-384".to_string(),
        x: String::new(),
        y: None,
    };
    assert_eq!(jwk_alg(&p384), Err(SignError::InvalidKey));
    assert_eq!(
        verify_signature(&rsa, b"m", &[0u8; 64]),
        Err(SignError::InvalidKey)
    );
    let short = PublicJwk {
        x: "AAAA".to_string(),
        ..rfc_jwk()
    };
    assert_eq!(
        verify_signature(&short, b"m", &[0u8; 64]),
        Err(SignError::InvalidKey)
    );
}

#[test]
fn pkcs8_round_trip_per_alg() {
    for alg in ALGS {
        let k = generate_keypair(alg);
        let back = SoftwareKey::from_pkcs8_der(alg, &k.to_pkcs8_der()).expect("round trip");
        assert_eq!(back.public_jwk(), k.public_jwk());
    }
}

#[test]
fn pkcs8_rejects_wrong_alg_and_junk() {
    let ed = generate_keypair(KeyAlg::EdDsa);
    assert_eq!(
        SoftwareKey::from_pkcs8_der(KeyAlg::Es256, &ed.to_pkcs8_der()).err(),
        Some(SignError::InvalidKey)
    );
    assert_eq!(
        SoftwareKey::from_pkcs8_der(KeyAlg::EdDsa, b"junk").err(),
        Some(SignError::InvalidKey)
    );
}

#[test]
fn thumbprints() {
    let a = generate_keypair(KeyAlg::Es256).public_jwk();
    assert_eq!(jwk_thumbprint(&a), jwk_thumbprint(&a));
    assert_eq!(jwk_thumbprint(&a).len(), 43);
    let b = generate_keypair(KeyAlg::Es256).public_jwk();
    assert_ne!(jwk_thumbprint(&a), jwk_thumbprint(&b));
}

#[test]
fn debug_is_redacted() {
    assert_eq!(
        format!("{:?}", generate_keypair(KeyAlg::Es256)),
        "SoftwareKey(Es256, [REDACTED])"
    );
    assert_eq!(
        format!("{:?}", generate_keypair(KeyAlg::EdDsa)),
        "SoftwareKey(EdDsa, [REDACTED])"
    );
}

#[test]
fn alg_names_and_errors() {
    assert_eq!(serde_json::to_string(&KeyAlg::Es256).expect("json"), "\"ES256\"");
    assert_eq!(KeyAlg::EdDsa.jws_alg(), "EdDSA");
    assert_eq!(SignError::Verify.to_string(), "signature invalid");
}

fn assert_signer<T: Signer>() {}

#[test]
fn software_key_is_signer() {
    assert_signer::<SoftwareKey>();
}
