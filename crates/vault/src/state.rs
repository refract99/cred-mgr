//! `state`: the shared application state every handler receives.
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::jwk::PublicJwk;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::Signer;
use cred_mgr_protocol::assertion::ReplayCache;
use time::OffsetDateTime;

use crate::keys::UnsealState;
use crate::notify::Notifier;
use crate::rotation::ChangeFeed;
use crate::server::{open_with_passphrase, run_init};
use crate::settings::{BootstrapConfig, KeyProviderConfig, Settings};

const TEST_PASSPHRASE: &[u8] = b"fixture-passphrase-1";

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub db: tokio::sync::Mutex<rusqlite::Connection>,
    pub unseal: tokio::sync::RwLock<UnsealState>,
    pub vault_signer: Box<dyn Signer>,
    pub vault_jwk: PublicJwk,
    pub chain_key: DataKey,
    pub hash_key: DataKey,
    pub notifier: Notifier,
    pub settings_cache: RwLock<Settings>,
    pub replay: Mutex<ReplayCache>,
    pub change_feed: ChangeFeed,
    pub bootstrap: BootstrapConfig,
    pub ui_url: String,
}

pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

impl AppState {
    pub fn for_test(dir: &Path) -> AppState {
        let cfg = BootstrapConfig {
            admin_listen: "127.0.0.1:0".to_string(),
            agent_listen: "127.0.0.1:0".to_string(),
            data_dir: dir.to_path_buf(),
            key_provider: KeyProviderConfig::Passphrase,
            notifier_config: dir.join("notifier.toml"),
            ui_url: "https://vault.test/ui".to_string(),
            tls_sans: vec!["127.0.0.1".to_string()],
        };
        run_init(&cfg, TEST_PASSPHRASE, &KDF_TEST, now()).expect("initialise test vault");
        std::fs::remove_file(&cfg.notifier_config).expect("remove test notifier config");
        open_with_passphrase(&cfg, TEST_PASSPHRASE).expect("open test vault")
    }
}
