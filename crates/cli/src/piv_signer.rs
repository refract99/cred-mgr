use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::PublicJwk;
use cred_mgr_crypto::sign::{KeyAlg, SignError, Signer, verify_signature};
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PivError {
    #[error("no YubiKey found")]
    NoDevice,
    #[error("YubiKey PIN rejected")]
    Pin,
    #[error("YubiKey signing failed")]
    Sign,
    #[error("YubiKey key error: {0}")]
    Key(String),
    #[error("YubiKey PIN rejected ({tries} tries left)")]
    WrongPin { tries: u8 },
    #[error("YubiKey PIN is blocked: unblock it with the PUK (ykman piv access unblock-pin)")]
    PinBlocked,
    #[error("YubiKey was not touched in time")]
    TouchTimeout,
    #[error("YubiKey signing failed: {0}")]
    SignFailed(String),
    #[error(
        "no key in YubiKey slot 9a: create one with ykman piv keys generate --algorithm ECCP256 9a pubkey.pem"
    )]
    NoKey,
}

pub const TOUCH_PROMPT: &str = "Touch your YubiKey if it blinks\u{2026}";

pub fn pin_error(e: yubikey::Error) -> PivError {
    match e {
        yubikey::Error::WrongPin { tries: 0 } | yubikey::Error::PinLocked => PivError::PinBlocked,
        yubikey::Error::WrongPin { tries } => PivError::WrongPin { tries },
        _ => PivError::Pin,
    }
}

pub fn sign_error(e: yubikey::Error) -> PivError {
    match e {
        yubikey::Error::AuthenticationError => PivError::TouchTimeout,
        yubikey::Error::WrongPin { .. } | yubikey::Error::PinLocked => pin_error(e),
        _ => PivError::SignFailed(e.to_string()),
    }
}

pub trait PivBackend: Send + Sync {
    fn public_key_sec1(&self) -> Result<Vec<u8>, PivError>;
    fn sign_prehashed(&self, digest: &[u8; 32]) -> Result<Vec<u8>, PivError>;
    fn serial(&self) -> String;

    fn needs_touch(&self) -> bool {
        false
    }
}

pub struct PivSigner<B: PivBackend> {
    backend: B,
    jwk: PublicJwk,
    prompt: std::sync::Mutex<Box<dyn std::io::Write + Send>>,
}

impl<B: PivBackend> PivSigner<B> {
    pub fn new(backend: B) -> Result<PivSigner<B>, PivError> {
        PivSigner::with_prompt_writer(backend, Box::new(std::io::stderr()))
    }

    pub fn with_prompt_writer(
        backend: B,
        prompt: Box<dyn std::io::Write + Send>,
    ) -> Result<PivSigner<B>, PivError> {
        let sec1 = backend.public_key_sec1()?;
        let not_p256 = || PivError::Key("not a P-256 public key".into());
        let pk = p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| not_p256())?;
        let point = ToSec1Point::to_sec1_point(&pk, false);
        let x = point.x().ok_or_else(not_p256)?;
        let y = point.y().ok_or_else(not_p256)?;
        let jwk = PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(x),
            y: Some(URL_SAFE_NO_PAD.encode(y)),
        };
        Ok(PivSigner {
            backend,
            jwk,
            prompt: std::sync::Mutex::new(prompt),
        })
    }

    pub fn serial(&self) -> String {
        self.backend.serial()
    }
}

impl<B: PivBackend> Signer for PivSigner<B> {
    fn alg(&self) -> KeyAlg {
        KeyAlg::Es256
    }

    fn public_jwk(&self) -> PublicJwk {
        self.jwk.clone()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        let digest: [u8; 32] = Sha256::digest(msg).into();
        if self.backend.needs_touch()
            && let Ok(mut w) = self.prompt.lock()
        {
            let _ = writeln!(w, "{TOUCH_PROMPT}");
            let _ = w.flush();
        }
        let der = self.backend.sign_prehashed(&digest).map_err(|e| match e {
            PivError::Sign => SignError::Sign,
            other => SignError::Device(other.to_string()),
        })?;
        let sig = p256::ecdsa::Signature::from_der(&der).map_err(|_| SignError::Sign)?;
        let out = sig.to_bytes().to_vec();
        verify_signature(&self.jwk, msg, &out).map_err(|_| SignError::Sign)?;
        Ok(out)
    }
}

pub struct YubikeyBackend {
    yk: std::sync::Mutex<yubikey::YubiKey>,
    serial: String,
}

impl YubikeyBackend {
    pub fn open(pin: &str) -> Result<YubikeyBackend, PivError> {
        let mut yk = yubikey::YubiKey::open().map_err(|_| PivError::NoDevice)?;
        yk.verify_pin(pin.as_bytes()).map_err(pin_error)?;
        let serial = yk.serial().to_string();
        Ok(YubikeyBackend {
            yk: std::sync::Mutex::new(yk),
            serial,
        })
    }
}

impl PivBackend for YubikeyBackend {
    fn public_key_sec1(&self) -> Result<Vec<u8>, PivError> {
        let mut yk = self
            .yk
            .lock()
            .map_err(|_| PivError::Key("device lock poisoned".into()))?;
        if let Ok(meta) = yubikey::piv::metadata(&mut yk, yubikey::piv::SlotId::Authentication)
            && let Some(spki) = meta.public
        {
            return Ok(spki.subject_public_key.raw_bytes().to_vec());
        }
        let cert = yubikey::Certificate::read(&mut yk, yubikey::piv::SlotId::Authentication)
            .map_err(|_| PivError::NoKey)?;
        Ok(cert.subject_pki().subject_public_key.raw_bytes().to_vec())
    }

    fn sign_prehashed(&self, digest: &[u8; 32]) -> Result<Vec<u8>, PivError> {
        let mut yk = self.yk.lock().map_err(|_| PivError::Sign)?;
        let buf = yubikey::piv::sign_data(
            &mut yk,
            digest,
            yubikey::piv::AlgorithmId::EccP256,
            yubikey::piv::SlotId::Authentication,
        )
        .map_err(sign_error)?;
        Ok(buf.to_vec())
    }

    fn serial(&self) -> String {
        self.serial.clone()
    }

    fn needs_touch(&self) -> bool {
        true
    }
}
