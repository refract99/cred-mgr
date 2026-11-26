//! Signing keys kept in a 0600 JSON key file, optionally sealed under an Argon2id passphrase KEK.
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::aead::{CryptoError, DataKey, open, seal};
use crate::jwk::PublicJwk;
use crate::kdf::{KDF_DEFAULT, KdfParams, derive_kek, random_salt};
use crate::sign::{KeyAlg, SignError, Signer, SoftwareKey, generate_keypair};

const KEYFILE_AAD: &[u8] = b"cmgr-keyfile-v1";
const KEYFILE_KEK_AAD: &[u8] = b"cmgr-keyfile-kek-v1";
const KEK_EXTERNAL: &str = "external";

#[derive(Debug, thiserror::Error)]
pub enum FileSignerError {
    #[error("key file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("key file format invalid")]
    Format,
    #[error("wrong or missing passphrase")]
    Passphrase,
    #[error("key file holds an invalid key")]
    Key,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PlainFile {
    v: u32,
    alg: KeyAlg,
    pkcs8: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedFile {
    v: u32,
    alg: KeyAlg,
    kdf: KdfParams,
    salt: String,
    sealed: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KekFile {
    v: u32,
    alg: KeyAlg,
    kek: String,
    sealed: String,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum AnyKekFile {
    Kek(KekFile),
    Plain(PlainFile),
    Sealed(SealedFile),
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum AnyFile {
    Plain(PlainFile),
    Sealed(SealedFile),
}

#[derive(Debug)]
pub struct FileSigner {
    key: SoftwareKey,
}

impl Signer for FileSigner {
    fn alg(&self) -> KeyAlg {
        self.key.alg()
    }

    fn public_jwk(&self) -> PublicJwk {
        self.key.public_jwk()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignError> {
        self.key.sign(msg)
    }
}

pub fn create_key_file(
    path: &Path,
    alg: KeyAlg,
    passphrase: Option<&[u8]>,
) -> Result<FileSigner, FileSignerError> {
    create_key_file_with_params(path, alg, passphrase, &KDF_DEFAULT)
}

pub fn create_key_file_with_params(
    path: &Path,
    alg: KeyAlg,
    passphrase: Option<&[u8]>,
    params: &KdfParams,
) -> Result<FileSigner, FileSignerError> {
    let key = generate_keypair(alg);
    let der = key.to_pkcs8_der();
    let json = match passphrase {
        None => serde_json::to_vec(&PlainFile {
            v: 1,
            alg,
            pkcs8: STANDARD.encode(&*der),
        }),
        Some(pass) => {
            let salt = random_salt();
            let kek = derive_kek(pass, &salt, params).map_err(|e| match e {
                CryptoError::Decrypt | CryptoError::InvalidLength | CryptoError::Kdf => {
                    FileSignerError::Format
                }
            })?;
            let sealed = seal(&kek, &der, KEYFILE_AAD);
            serde_json::to_vec(&SealedFile {
                v: 1,
                alg,
                kdf: *params,
                salt: STANDARD.encode(salt),
                sealed: STANDARD.encode(sealed),
            })
        }
    }
    .map_err(|_| FileSignerError::Format)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&json)?;
    file.sync_all()?;
    Ok(FileSigner { key })
}

fn write_new_0600(path: &Path, bytes: &[u8]) -> Result<(), FileSignerError> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn kek_file_json(alg: KeyAlg, kek: &DataKey, der: &[u8]) -> Result<Vec<u8>, FileSignerError> {
    serde_json::to_vec(&KekFile {
        v: 1,
        alg,
        kek: KEK_EXTERNAL.to_string(),
        sealed: STANDARD.encode(seal(kek, der, KEYFILE_KEK_AAD)),
    })
    .map_err(|_| FileSignerError::Format)
}

pub fn create_key_file_with_kek(
    path: &Path,
    alg: KeyAlg,
    kek: &DataKey,
) -> Result<FileSigner, FileSignerError> {
    let key = generate_keypair(alg);
    let json = kek_file_json(alg, kek, &key.to_pkcs8_der())?;
    write_new_0600(path, &json)?;
    Ok(FileSigner { key })
}

impl FileSigner {
    pub fn open_with_kek(path: &Path, kek: &DataKey) -> Result<FileSigner, FileSignerError> {
        let text = std::fs::read(path)?;
        let parsed: AnyKekFile = serde_json::from_slice(&text).map_err(|_| FileSignerError::Format)?;
        match parsed {
            AnyKekFile::Kek(f) => {
                if f.v != 1 || f.kek != KEK_EXTERNAL {
                    return Err(FileSignerError::Format);
                }
                let sealed = STANDARD.decode(&f.sealed).map_err(|_| FileSignerError::Format)?;
                let plain = open(kek, &sealed, KEYFILE_KEK_AAD).map_err(|e| match e {
                    CryptoError::Decrypt => FileSignerError::Passphrase,
                    CryptoError::InvalidLength | CryptoError::Kdf => FileSignerError::Format,
                })?;
                let key = SoftwareKey::from_pkcs8_der(f.alg, plain.expose()).map_err(|e| match e {
                    SignError::InvalidKey | SignError::Sign | SignError::Verify | SignError::Device(_) => {
                        FileSignerError::Key
                    }
                })?;
                Ok(FileSigner { key })
            }
            AnyKekFile::Plain(f) => {
                if f.v != 1 {
                    return Err(FileSignerError::Format);
                }
                let der =
                    zeroize::Zeroizing::new(STANDARD.decode(&f.pkcs8).map_err(|_| FileSignerError::Format)?);
                let key = SoftwareKey::from_pkcs8_der(f.alg, &der).map_err(|e| match e {
                    SignError::InvalidKey | SignError::Sign | SignError::Verify | SignError::Device(_) => {
                        FileSignerError::Key
                    }
                })?;
                let json = kek_file_json(f.alg, kek, &der)?;
                let mut tmp = path.as_os_str().to_owned();
                tmp.push(".tmp");
                let tmp = std::path::PathBuf::from(tmp);
                match std::fs::remove_file(&tmp) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(FileSignerError::Io(e)),
                }
                write_new_0600(&tmp, &json)?;
                std::fs::rename(&tmp, path)?;
                Ok(FileSigner { key })
            }
            AnyKekFile::Sealed(f) => Err(if f.v == 1 {
                FileSignerError::Passphrase
            } else {
                FileSignerError::Format
            }),
        }
    }

    pub fn open(path: &Path, passphrase: Option<&[u8]>) -> Result<FileSigner, FileSignerError> {
        let text = std::fs::read(path)?;
        let parsed: AnyFile = serde_json::from_slice(&text).map_err(|_| FileSignerError::Format)?;
        let (alg, der) = match parsed {
            AnyFile::Plain(f) => {
                if f.v != 1 {
                    return Err(FileSignerError::Format);
                }
                if passphrase.is_some() {
                    return Err(FileSignerError::Passphrase);
                }
                let der = STANDARD.decode(&f.pkcs8).map_err(|_| FileSignerError::Format)?;
                (f.alg, zeroize::Zeroizing::new(der))
            }
            AnyFile::Sealed(f) => {
                if f.v != 1 {
                    return Err(FileSignerError::Format);
                }
                let salt: [u8; 16] = STANDARD
                    .decode(&f.salt)
                    .map_err(|_| FileSignerError::Format)?
                    .try_into()
                    .map_err(|_| FileSignerError::Format)?;
                let sealed = STANDARD.decode(&f.sealed).map_err(|_| FileSignerError::Format)?;
                let pass = passphrase.ok_or(FileSignerError::Passphrase)?;
                let kek = derive_kek(pass, &salt, &f.kdf).map_err(|e| match e {
                    CryptoError::Kdf | CryptoError::Decrypt | CryptoError::InvalidLength => {
                        FileSignerError::Format
                    }
                })?;
                let plain = open(&kek, &sealed, KEYFILE_AAD).map_err(|e| match e {
                    CryptoError::Decrypt => FileSignerError::Passphrase,
                    CryptoError::InvalidLength | CryptoError::Kdf => FileSignerError::Format,
                })?;
                (f.alg, zeroize::Zeroizing::new(plain.expose().to_vec()))
            }
        };
        let key = SoftwareKey::from_pkcs8_der(alg, &der).map_err(|e| match e {
            SignError::InvalidKey | SignError::Sign | SignError::Verify | SignError::Device(_) => {
                FileSignerError::Key
            }
        })?;
        Ok(FileSigner { key })
    }
}
