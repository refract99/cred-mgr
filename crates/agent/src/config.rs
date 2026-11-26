//! `config`: the agent's TOML config and the error type shared by every agent module.
use std::path::{Path, PathBuf};

use cred_mgr_crypto::aead::CryptoError;
use cred_mgr_crypto::file_signer::FileSignerError;
use cred_mgr_protocol::api::DeliveryMode;
use cred_mgr_protocol::assertion::JoseError;
use cred_mgr_protocol::ids::HolderName;
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("invalid agent config: {0}")]
    Config(String),
    #[error("file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("holder key: {0}")]
    Key(#[from] FileSignerError),
    #[error("token signing: {0}")]
    Jose(#[from] JoseError),
    #[error("cache crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("vault request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("vault returned {status} {code}")]
    Api { status: u16, code: String },
    #[error("TLS setup: {0}")]
    Tls(String),
    #[error("no holder named {0} in the agent config")]
    UnknownHolder(String),
    #[error("holder is not enrolled")]
    NotEnrolled,
    #[error("vault unreachable and no cached bundle")]
    NoCache,
    /// The vault refused this agent's protocol version; never served from cache or retried.
    #[error("{0}")]
    VersionMismatch(String),
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct HolderConfig {
    pub name: HolderName,
    pub key_dir: PathBuf,
    pub env_path: PathBuf,
    pub mode: DeliveryMode,
    pub reload_cmd: Option<String>,
    pub health_cmd: Option<String>,
    /// Loopback address the watch process serves /healthz and /metrics on; unset means no listener.
    #[serde(default)]
    pub health_listen: Option<std::net::SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct AgentConfig {
    pub vault_url: String,
    pub ca_pem: Option<PathBuf>,
    #[serde(default)]
    pub systemd_creds: Option<PathBuf>,
    #[serde(default)]
    pub notify: Option<NotifyConfig>,
    pub holders: Vec<HolderConfig>,
    #[serde(default)]
    pub scan_roots: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct NotifyConfig {
    pub ntfy_url: String,
    pub topic: String,
}

pub fn expand_tilde(path: &Path, home: Option<&Path>) -> PathBuf {
    match (path.strip_prefix("~/"), home) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => path.to_path_buf(),
    }
}

impl AgentConfig {
    pub fn from_toml(text: &str, home: Option<&Path>) -> Result<AgentConfig, AgentError> {
        let mut cfg: AgentConfig =
            toml::from_str(text).map_err(|e| AgentError::Config(e.message().to_string()))?;
        let https = url::Url::parse(&cfg.vault_url).is_ok_and(|u| u.scheme() == "https");
        if !https {
            return Err(AgentError::Config("vault_url".to_string()));
        }
        if cfg.ca_pem.is_none() {
            return Err(AgentError::Config("ca_pem is required".to_string()));
        }
        cfg.ca_pem = cfg.ca_pem.map(|p| expand_tilde(&p, home));
        cfg.systemd_creds = cfg.systemd_creds.map(|p| expand_tilde(&p, home));
        for holder in &mut cfg.holders {
            holder.key_dir = expand_tilde(&holder.key_dir, home);
            holder.env_path = expand_tilde(&holder.env_path, home);
        }
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<AgentConfig, AgentError> {
        let text = std::fs::read_to_string(path)?;
        let home = std::env::var_os("HOME").map(PathBuf::from);
        AgentConfig::from_toml(&text, home.as_deref())
    }

    pub fn holder(&self, name: &str) -> Result<&HolderConfig, AgentError> {
        self.holders
            .iter()
            .find(|h| h.name.as_str() == name)
            .ok_or_else(|| AgentError::UnknownHolder(name.to_string()))
    }
}
