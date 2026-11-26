//! `config`: the admin CLI config file.
use std::path::{Path, PathBuf};

use cred_mgr_protocol::ids::PrincipalId;

use crate::client::CliError;

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum KeyConfig {
    File { path: PathBuf },
    Piv,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliConfig {
    pub admin_url: String,
    pub principal: PrincipalId,
    #[serde(default)]
    pub ca_pem: Option<PathBuf>,
    pub key: KeyConfig,
}

impl CliConfig {
    pub fn load(path: &Path) -> Result<CliConfig, CliError> {
        let text = std::fs::read_to_string(path)
            .map_err(|_| CliError::Config(format!("cannot read {}", path.display())))?;
        let cfg: CliConfig =
            toml::from_str(&text).map_err(|e| CliError::Config(format!("invalid config: {e}")))?;
        match url::Url::parse(&cfg.admin_url) {
            Ok(u) if u.scheme() == "https" => {}
            _ => return Err(CliError::Config("admin_url must be https".into())),
        }
        if cfg.ca_pem.is_none() {
            return Err(CliError::Config("ca_pem is required".into()));
        }
        Ok(cfg)
    }
}

pub fn default_config_path(home: &Path) -> PathBuf {
    home.join(".config/cred-mgr/cli.toml")
}
