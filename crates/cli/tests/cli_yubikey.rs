use cred_mgr_cli::piv_signer::{PivBackend, PivError, PivSigner};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, SignError, Signer, generate_keypair, verify_signature};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::pkcs8::DecodePrivateKey;

struct MockPiv {
    key: p256::ecdsa::SigningKey,
    pub_key: p256::ecdsa::SigningKey,
    fail: Option<PivError>,
    bad_der: bool,
}

impl PivBackend for MockPiv {
    fn public_key_sec1(&self) -> Result<Vec<u8>, PivError> {
        Ok(self
            .pub_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec())
    }

    fn sign_prehashed(&self, digest: &[u8; 32]) -> Result<Vec<u8>, PivError> {
        if let Some(e) = &self.fail {
            return Err(e.clone());
        }
        if self.bad_der {
            return Ok(vec![0x30, 0x02, 0x01]);
        }
        let sig: p256::ecdsa::Signature =
            PrehashSigner::<p256::ecdsa::Signature>::sign_prehash(&self.key, digest)
                .map_err(|_| PivError::Sign)?;
        Ok(sig.to_der().as_bytes().to_vec())
    }

    fn serial(&self) -> String {
        "fixture-serial-1".to_string()
    }
}

fn fixture() -> (cred_mgr_crypto::sign::SoftwareKey, p256::ecdsa::SigningKey) {
    let sk = generate_keypair(KeyAlg::Es256);
    let key = p256::ecdsa::SigningKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
    (sk, key)
}

fn mock(key: &p256::ecdsa::SigningKey) -> MockPiv {
    MockPiv {
        key: key.clone(),
        pub_key: key.clone(),
        fail: None,
        bad_der: false,
    }
}

#[test]
fn signs_and_verifies() {
    let (_sk, key) = fixture();
    let signer = PivSigner::new(mock(&key)).unwrap();
    let sig = signer.sign(b"fixture-message-1").unwrap();
    assert_eq!(sig.len(), 64);
    assert_eq!(
        verify_signature(&signer.public_jwk(), b"fixture-message-1", &sig),
        Ok(())
    );
    assert!(verify_signature(&signer.public_jwk(), b"fixture-message-2", &sig).is_err());
}

#[test]
fn jwk_matches_software_key() {
    let (sk, key) = fixture();
    let signer = PivSigner::new(mock(&key)).unwrap();
    assert_eq!(
        jwk_thumbprint(&signer.public_jwk()),
        jwk_thumbprint(&sk.public_jwk())
    );
    assert_eq!(signer.public_jwk(), sk.public_jwk());
    assert_eq!(signer.alg(), KeyAlg::Es256);
    assert_eq!(signer.serial(), "fixture-serial-1");
}

struct BadKey(Result<Vec<u8>, PivError>);

impl PivBackend for BadKey {
    fn public_key_sec1(&self) -> Result<Vec<u8>, PivError> {
        self.0.clone()
    }
    fn sign_prehashed(&self, _digest: &[u8; 32]) -> Result<Vec<u8>, PivError> {
        Err(PivError::Sign)
    }
    fn serial(&self) -> String {
        "fixture-serial-1".to_string()
    }
}

#[test]
fn malformed_public_key_is_key_error() {
    let r = PivSigner::new(BadKey(Ok(vec![0x04; 10])));
    assert!(matches!(r, Err(PivError::Key(_))));
}

#[test]
fn no_device_error_passes_through() {
    let r = PivSigner::new(BadKey(Err(PivError::NoDevice)));
    assert!(matches!(r, Err(PivError::NoDevice)));
}

#[test]
fn malformed_der_fails() {
    let (_sk, key) = fixture();
    let mut m = mock(&key);
    m.bad_der = true;
    let signer = PivSigner::new(m).unwrap();
    assert_eq!(signer.sign(b"m"), Err(SignError::Sign));
}

#[test]
fn backend_error_fails() {
    let (_sk, key) = fixture();
    let mut m = mock(&key);
    m.fail = Some(PivError::Sign);
    let signer = PivSigner::new(m).unwrap();
    assert_eq!(signer.sign(b"m"), Err(SignError::Sign));
}

#[test]
fn mismatched_device_key_fails() {
    let (_a, key_a) = fixture();
    let (_b, key_b) = fixture();
    let m = MockPiv {
        key: key_b,
        pub_key: key_a,
        fail: None,
        bad_der: false,
    };
    let signer = PivSigner::new(m).unwrap();
    assert_eq!(signer.sign(b"m"), Err(SignError::Sign));
}

#[test]
fn pin_error_message_has_no_pin() {
    assert_eq!(format!("{}", PivError::Pin), "YubiKey PIN rejected");
}

#[test]
fn usable_as_boxed_signer() {
    let (_sk, key) = fixture();
    let signer: Box<dyn Signer> = Box::new(PivSigner::new(mock(&key)).unwrap());
    assert_eq!(signer.sign(b"m").unwrap().len(), 64);
}
