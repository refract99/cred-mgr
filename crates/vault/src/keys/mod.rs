//! Key providers that wrap and unwrap the store's data key, and the sealed/unsealed state.
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cred_mgr_crypto::aead::{CryptoError, DataKey, unwrap_key, wrap_key};
use cred_mgr_crypto::kdf::{KdfParams, derive_kek};
use cred_mgr_crypto::secret::SecretBytes;

mod startup;

pub use startup::{KekFileWarning, RAMFS_MAGIC, TMPFS_MAGIC, kek_file_warnings, warn_on_kek_file};

const CREDENTIAL_NAME: &str = "--name=cred-mgr-data-key";
/// The keyslot name stores created before the `kek-file` rename carry.
const LEGACY_KEK_FILE_SLOT: &str = "k8s-secret";
const DEFAULT_SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key provider failed: {0}")]
    Provider(String),
    #[error("key-encryption key must be 32 raw bytes or 44 base64 characters")]
    BadKek,
    #[error("key crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("key provider io: {0}")]
    Io(#[from] std::io::Error),
}

pub trait KeyProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>, KeyError>;
    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey, KeyError>;

    /// Whether a keyslot stored under `slot` belongs to this provider.
    fn opens_slot(&self, slot: &str) -> bool {
        slot == self.name()
    }
}

#[derive(Clone, Debug)]
pub struct TpmProvider {
    pub systemd_creds: PathBuf,
}

impl TpmProvider {
    pub fn from_env() -> TpmProvider {
        let systemd_creds = std::env::var_os("CMGR_SYSTEMD_CREDS")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SYSTEMD_CREDS));
        TpmProvider { systemd_creds }
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut child = Command::new(&self.systemd_creds)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            match stdin.write_all(input) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
                Err(e) => return Err(KeyError::Io(e)),
            }
        }
        let output = child.wait_with_output()?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr.lines().next().unwrap_or("").trim();
        if first.is_empty() {
            let code = output
                .status
                .code()
                .map_or_else(|| "signal".to_string(), |c| c.to_string());
            Err(KeyError::Provider(format!(
                "systemd-creds exited with status {code}"
            )))
        } else {
            Err(KeyError::Provider(first.to_string()))
        }
    }
}

impl KeyProvider for TpmProvider {
    fn name(&self) -> &'static str {
        "tpm"
    }

    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>, KeyError> {
        self.run(
            &["encrypt", "--with-key=tpm2", CREDENTIAL_NAME, "-", "-"],
            key.expose(),
        )
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey, KeyError> {
        let out = self.run(&["decrypt", CREDENTIAL_NAME, "-", "-"], wrapped)?;
        let bytes: [u8; 32] = out
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::Provider("unwrapped key has the wrong length".to_string()))?;
        Ok(DataKey::from_bytes(bytes))
    }
}

#[derive(Clone, Debug)]
pub struct KekFileProvider {
    pub kek_path: PathBuf,
}

impl KekFileProvider {
    fn read_kek(&self) -> Result<DataKey, KeyError> {
        let raw = std::fs::read(&self.kek_path)?;
        if let Ok(bytes) = <[u8; 32]>::try_from(raw.as_slice()) {
            return Ok(DataKey::from_bytes(bytes));
        }
        let text = raw.trim_ascii();
        if text.len() != 44 {
            return Err(KeyError::BadKek);
        }
        let decoded = STANDARD.decode(text).map_err(|_| KeyError::BadKek)?;
        let bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| KeyError::BadKek)?;
        Ok(DataKey::from_bytes(bytes))
    }
}

impl KeyProvider for KekFileProvider {
    fn name(&self) -> &'static str {
        "kek-file"
    }

    fn opens_slot(&self, slot: &str) -> bool {
        slot == self.name() || slot == LEGACY_KEK_FILE_SLOT
    }

    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>, KeyError> {
        Ok(wrap_key(&self.read_kek()?, key))
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey, KeyError> {
        Ok(unwrap_key(&self.read_kek()?, wrapped)?)
    }
}

#[derive(Debug)]
pub struct PassphraseProvider {
    pub passphrase: SecretBytes,
    pub salt: [u8; 16],
    pub params: KdfParams,
}

impl PassphraseProvider {
    fn kek(&self) -> Result<DataKey, KeyError> {
        Ok(derive_kek(self.passphrase.expose(), &self.salt, &self.params)?)
    }
}

impl KeyProvider for PassphraseProvider {
    fn name(&self) -> &'static str {
        "passphrase"
    }

    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>, KeyError> {
        Ok(wrap_key(&self.kek()?, key))
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey, KeyError> {
        Ok(unwrap_key(&self.kek()?, wrapped)?)
    }
}

#[derive(Debug)]
pub enum UnsealState {
    Sealed,
    Unsealed(DataKey),
}

impl UnsealState {
    pub fn seal(&mut self) {
        *self = UnsealState::Sealed;
    }

    pub fn is_sealed(&self) -> bool {
        matches!(self, UnsealState::Sealed)
    }

    pub fn key(&self) -> Option<&DataKey> {
        match self {
            UnsealState::Sealed => None,
            UnsealState::Unsealed(key) => Some(key),
        }
    }
}

pub fn unseal_with(provider: &dyn KeyProvider, wrapped: &[u8]) -> Result<UnsealState, KeyError> {
    Ok(UnsealState::Unsealed(provider.unwrap(wrapped)?))
}
