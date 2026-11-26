use std::sync::{Arc, Mutex};

use cred_mgr_cli::client::CliError;
use cred_mgr_cli::piv_signer::{PivBackend, PivError, PivSigner, TOUCH_PROMPT, pin_error, sign_error};
use cred_mgr_crypto::sign::{KeyAlg, SignError, Signer, generate_keypair};
use cred_mgr_protocol::assertion::build_assertion;
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::pkcs8::DecodePrivateKey;

type Buf = Arc<Mutex<Vec<u8>>>;

struct SharedWriter(Buf);

impl std::io::Write for SharedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Fake {
    key: p256::ecdsa::SigningKey,
    touch: bool,
    fail: Option<PivError>,
    seen: Buf,
    log: Arc<Mutex<Vec<usize>>>,
}

impl PivBackend for Fake {
    fn public_key_sec1(&self) -> Result<Vec<u8>, PivError> {
        Ok(self.key.verifying_key().to_sec1_point(false).as_bytes().to_vec())
    }

    fn sign_prehashed(&self, digest: &[u8; 32]) -> Result<Vec<u8>, PivError> {
        let line = format!("{TOUCH_PROMPT}\n").len();
        self.log
            .lock()
            .unwrap()
            .push(self.seen.lock().unwrap().len() / line);
        if let Some(e) = &self.fail {
            return Err(e.clone());
        }
        let sig: p256::ecdsa::Signature =
            PrehashSigner::<p256::ecdsa::Signature>::sign_prehash(&self.key, digest)
                .map_err(|_| PivError::Sign)?;
        Ok(sig.to_der().as_bytes().to_vec())
    }

    fn serial(&self) -> String {
        "fixture-serial".to_string()
    }

    fn needs_touch(&self) -> bool {
        self.touch
    }
}

fn setup(touch: bool, fail: Option<PivError>) -> (PivSigner<Fake>, Buf, Arc<Mutex<Vec<usize>>>) {
    let sk = generate_keypair(KeyAlg::Es256);
    let key = p256::ecdsa::SigningKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
    let buf: Buf = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::new(Mutex::new(Vec::new()));
    let fake = Fake {
        key,
        touch,
        fail,
        seen: buf.clone(),
        log: log.clone(),
    };
    let signer = PivSigner::with_prompt_writer(fake, Box::new(SharedWriter(buf.clone()))).unwrap();
    (signer, buf, log)
}

fn written(buf: &Buf) -> String {
    String::from_utf8(buf.lock().unwrap().clone()).unwrap()
}

fn cli_message(signer: &PivSigner<Fake>) -> String {
    let err = build_assertion(
        signer,
        &PrincipalId::new(PrincipalKind::Admin),
        AUD_ADMIN,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap_err();
    CliError::from(err).to_string()
}

#[test]
fn touch_prompt_printed_once_before_each_signature() {
    let (signer, buf, log) = setup(true, None);
    signer.sign(b"one").unwrap();
    assert_eq!(written(&buf), format!("{TOUCH_PROMPT}\n"));
    signer.sign(b"two").unwrap();
    assert_eq!(written(&buf), format!("{TOUCH_PROMPT}\n{TOUCH_PROMPT}\n"));
    assert_eq!(*log.lock().unwrap(), vec![1, 2]);
    assert!(TOUCH_PROMPT.ends_with('\u{2026}'));
}

#[test]
fn no_prompt_when_backend_needs_no_touch() {
    let (signer, buf, _log) = setup(false, None);
    signer.sign(b"one").unwrap();
    assert!(written(&buf).is_empty());
}

#[test]
fn wrong_pin_reports_tries_left() {
    let e = pin_error(yubikey::Error::WrongPin { tries: 2 });
    assert_eq!(e, PivError::WrongPin { tries: 2 });
    assert_eq!(e.to_string(), "YubiKey PIN rejected (2 tries left)");
    assert_eq!(pin_error(yubikey::Error::GenericError), PivError::Pin);
}

#[test]
fn blocked_pin_points_to_puk() {
    let msg = "YubiKey PIN is blocked: unblock it with the PUK (ykman piv access unblock-pin)";
    assert_eq!(pin_error(yubikey::Error::WrongPin { tries: 0 }).to_string(), msg);
    assert_eq!(pin_error(yubikey::Error::PinLocked).to_string(), msg);
}

#[test]
fn sign_errors_are_distinct() {
    assert_eq!(
        sign_error(yubikey::Error::AuthenticationError),
        PivError::TouchTimeout
    );
    assert_eq!(
        sign_error(yubikey::Error::GenericError).to_string(),
        "YubiKey signing failed: generic error"
    );
    assert_eq!(
        sign_error(yubikey::Error::WrongPin { tries: 1 }),
        PivError::WrongPin { tries: 1 }
    );
}

#[test]
fn missing_key_points_to_ykman() {
    let msg = PivError::NoKey.to_string();
    assert!(msg.contains("slot 9a"));
    assert!(msg.contains("ykman piv keys generate --algorithm ECCP256 9a pubkey.pem"));
}

#[test]
fn touch_timeout_reaches_the_cli_message_once() {
    let (signer, buf, _log) = setup(true, Some(PivError::TouchTimeout));
    assert_eq!(
        signer.sign(b"x"),
        Err(SignError::Device("YubiKey was not touched in time".into()))
    );
    assert_eq!(written(&buf), format!("{TOUCH_PROMPT}\n"));
    assert_eq!(cli_message(&signer), "YubiKey was not touched in time");

    let (signer, _buf, _log) = setup(true, Some(PivError::SignFailed("generic error".into())));
    assert_eq!(cli_message(&signer), "YubiKey signing failed: generic error");
}

#[test]
fn no_doubled_signing_failed() {
    use cred_mgr_protocol::assertion::JoseError;
    assert_eq!(CliError::from(JoseError::Sign).to_string(), "signing failed");
    let (signer, _buf, _log) = setup(true, Some(PivError::Sign));
    assert!(!cli_message(&signer).contains("signing failed: signing failed"));
}
