//! `wrap`: the systemd-creds wrap key that seals the holder key and the cache key.
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use cred_mgr_crypto::aead::DataKey;

use crate::config::AgentError;

pub const DEFAULT_CREDS_BIN: &str = "/usr/bin/systemd-creds";
pub const WRAP_CRED_NAME: &str = "cmgr-holder-wrap";

static WRAP_KEYS: OnceLock<Mutex<HashMap<PathBuf, DataKey>>> = OnceLock::new();

fn keys() -> MutexGuard<'static, HashMap<PathBuf, DataKey>> {
    WRAP_KEYS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn copy(key: &DataKey) -> DataKey {
    DataKey::from_bytes(*key.expose())
}

fn run_creds(bin: &Path, verb: &str, input: &[u8]) -> Result<Vec<u8>, AgentError> {
    let mut child = Command::new(bin)
        .arg("--user")
        .arg(verb)
        .arg(format!("--name={WRAP_CRED_NAME}"))
        .arg("-")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AgentError::Config("systemd-creds failed".to_string()))?;
    let payload = input.to_vec();
    let writer = std::thread::spawn(move || {
        let written = stdin.write_all(&payload);
        drop(stdin);
        written
    });
    let output = child.wait_with_output()?;
    let _ = writer.join();
    if !output.status.success() {
        return Err(AgentError::Config("systemd-creds failed".to_string()));
    }
    Ok(output.stdout)
}

pub fn load_or_create(key_dir: &Path, creds_bin: Option<&Path>) -> Result<DataKey, AgentError> {
    let mut map = keys();
    if let Some(key) = map.get(key_dir) {
        return Ok(copy(key));
    }
    let bin = creds_bin.unwrap_or(Path::new(DEFAULT_CREDS_BIN));
    let cred_path = key_dir.join("wrap.cred");
    let key = match std::fs::read(&cred_path) {
        Ok(sealed) => {
            let plain = zeroize::Zeroizing::new(run_creds(bin, "decrypt", &sealed)?);
            let bytes: [u8; 32] = plain
                .as_slice()
                .try_into()
                .map_err(|_| AgentError::Config("wrap.cred".to_string()))?;
            DataKey::from_bytes(bytes)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = DataKey::generate();
            let sealed = run_creds(bin, "encrypt", key.expose())?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&cred_path)?;
            file.write_all(&sealed)?;
            file.sync_all()?;
            key
        }
        Err(e) => return Err(AgentError::Io(e)),
    };
    let out = copy(&key);
    map.insert(key_dir.to_path_buf(), key);
    Ok(out)
}

pub fn loaded(key_dir: &Path) -> Option<DataKey> {
    keys().get(key_dir).map(copy)
}
