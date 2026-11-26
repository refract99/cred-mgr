//! `cache`: the sealed last-good bundle served when the vault is unreachable.
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cred_mgr_crypto::aead::{DataKey, open, seal};
use cred_mgr_crypto::keyed_hash::keyed_hash;
use cred_mgr_protocol::api::HolderBundle;
use zeroize::Zeroizing;

use crate::config::AgentError;
use crate::wrap;

const CACHE_AAD: &[u8] = b"cmgr-cache-v1";

pub struct SealedCache {
    path: PathBuf,
    key: DataKey,
}

impl SealedCache {
    pub fn open(key_dir: &Path) -> Result<SealedCache, AgentError> {
        let path = key_dir.join("cache.bin");
        match std::fs::remove_file(key_dir.join("cache.key")) {
            Ok(()) => match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(AgentError::Io(e)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(AgentError::Io(e)),
        }
        let wrap = wrap::loaded(key_dir).ok_or(AgentError::NotEnrolled)?;
        let key = DataKey::from_bytes(keyed_hash(&wrap, CACHE_AAD));
        Ok(SealedCache { path, key })
    }

    pub fn store(&self, bundle: &HolderBundle) -> Result<(), AgentError> {
        let json = Zeroizing::new(serde_json::to_vec(bundle).map_err(|e| AgentError::Config(e.to_string()))?);
        let sealed = seal(&self.key, &json, CACHE_AAD);
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(&sealed)?;
        file.as_file().sync_all()?;
        file.persist(&self.path).map_err(|e| AgentError::Io(e.error))?;
        Ok(())
    }

    pub fn load(&self) -> Result<Option<HolderBundle>, AgentError> {
        let sealed = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(AgentError::Io(e)),
        };
        let plain = open(&self.key, &sealed, CACHE_AAD)?;
        let bundle = serde_json::from_slice(plain.expose())
            .map_err(|_| AgentError::Config("cache.bin".to_string()))?;
        Ok(Some(bundle))
    }
}
