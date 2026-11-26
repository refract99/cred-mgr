//! `server`: vault init, unseal, local admin recovery and TLS serving.
use std::fs::{DirBuilder, OpenOptions};
use std::io::{BufRead, ErrorKind, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use cred_mgr_crypto::aead::{CryptoError, DataKey, open, seal};
use cred_mgr_crypto::kdf::{KdfParams, random_salt};
use cred_mgr_crypto::keyed_hash::keyed_hash;
use cred_mgr_crypto::secret::SecretBytes;
use cred_mgr_crypto::sign::{KeyAlg, SignError, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::api::EnrollStatus;
use cred_mgr_protocol::assertion::ReplayCache;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

use crate::audit::{AuditEntry, AuditError, AuditLog, AuditOutcome, export_unarchived, mark_archived};
use crate::grants::GrantError;
use crate::keys::{
    KekFileProvider, KeyError, KeyProvider, PassphraseProvider, TpmProvider, UnsealState, unseal_with,
};
use crate::notify::{Event, EventKind, Severity};
use crate::notify::{
    Notifier, NotifierConfig, NotifyError, ensure_notifier_config, load_token, store_token, write_config,
};
use crate::principals::{
    ENROLL_CODE_TTL_S, EnrollmentCode, PrincipalError, PrincipalStore, confirm_fingerprint,
    issue_enrollment_code,
};
use crate::rotation::{ChangeFeed, MaintenanceReport, check_max_age};
use crate::router::{build_admin_router, build_agent_router};
use crate::settings::{BootstrapConfig, KeyProviderConfig, SettingsError, SettingsStore};
use crate::snapshot::{
    passphrase_provider_for, pre_migration_snapshot, read_header, restore_snapshot, snapshot_plan,
    write_snapshot,
};
use crate::state::{AppState, Inner, now};
use crate::store::{Keyslot, SqliteStore, StoreBackend, StoreError};
use crate::tls::{TlsError, VaultCa, check_names, client_trust_pem, init_ca_for, server_config};

pub mod listeners;

const STORE_DB: &str = "store.db";
const CA_PEM: &str = "ca.pem";
const UNSEAL_SOCKET: &str = "unseal.sock";
pub const AUDIT_ARCHIVE_DIR: &str = "audit-archive";
const CA_COMMON_NAME: &str = "cred-mgr vault CA";
const KEY_SIGNING: &str = "vault_signing_key";
const KEY_CA_CERT: &str = "tls_ca_cert";
const KEY_CA_KEY: &str = "tls_ca_key";
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const UNSEAL_LINE_TIMEOUT: Duration = Duration::from_secs(5);
const UNSEAL_LINE_MAX: u64 = 4096;
const SETTINGS_TICK: Duration = Duration::from_secs(1);
pub const MAINTENANCE_TICK: Duration = Duration::from_secs(60 * 60);
const SNAPSHOT_TICK: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Store(#[from] StoreError),
    #[error("{0}")]
    Audit(#[from] AuditError),
    #[error("{0}")]
    Principal(#[from] PrincipalError),
    #[error("{0}")]
    Grant(#[from] GrantError),
    #[error("{0}")]
    Settings(#[from] SettingsError),
    #[error("{0}")]
    Key(#[from] KeyError),
    #[error("{0}")]
    Tls(#[from] TlsError),
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    #[error("{0}")]
    Sign(#[from] SignError),
    #[error("{0}")]
    Notify(#[from] NotifyError),
    #[error("vault already initialized")]
    AlreadyInitialized,
    #[error("vault not initialized")]
    NotInitialized,
    #[error("no {0} keyslot")]
    NoKeyslot(String),
    #[error("unseal rejected")]
    UnsealRejected,
    #[error("corrupt server row: {0}")]
    Corrupt(String),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug)]
pub struct InitOutput {
    pub admin_code: EnrollmentCode,
    pub ca_pem: String,
}

fn other<E: std::fmt::Display>(err: E) -> ServerError {
    ServerError::Other(err.to_string())
}

fn derived_keys(data_key: &DataKey) -> (DataKey, DataKey) {
    (
        DataKey::from_bytes(keyed_hash(data_key, b"cmgr-chain-v1")),
        DataKey::from_bytes(keyed_hash(data_key, b"cmgr-hash-v1")),
    )
}

fn server_key_aad(name: &str) -> Vec<u8> {
    format!("cmgr-server-key|{name}").into_bytes()
}

fn put_server_key(
    conn: &Connection,
    data_key: &DataKey,
    name: &str,
    value: &[u8],
) -> Result<(), ServerError> {
    let sealed = seal(data_key, value, &server_key_aad(name));
    conn.execute(
        "INSERT OR REPLACE INTO server_keys(name, sealed) VALUES (?1, ?2)",
        params![name, sealed],
    )?;
    Ok(())
}

fn read_server_key(conn: &Connection, data_key: &DataKey, name: &str) -> Result<SecretBytes, ServerError> {
    let sealed: Option<Vec<u8>> = conn
        .query_row(
            "SELECT sealed FROM server_keys WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )
        .optional()?;
    let sealed = sealed.ok_or_else(|| ServerError::Corrupt(name.to_string()))?;
    Ok(open(data_key, &sealed, &server_key_aad(name))?)
}

fn load_signer(conn: &Connection, data_key: &DataKey) -> Result<SoftwareKey, ServerError> {
    let der = read_server_key(conn, data_key, KEY_SIGNING)?;
    Ok(SoftwareKey::from_pkcs8_der(KeyAlg::EdDsa, der.expose())?)
}

fn audit_origin(conn: &Connection, data_key: &DataKey, signer: &SoftwareKey) -> Result<(), ServerError> {
    crate::audit::ensure_origin(conn, &derived_keys(data_key).0, signer, now())?;
    Ok(())
}

fn load_ca(conn: &Connection, data_key: &DataKey) -> Result<VaultCa, ServerError> {
    let ca_cert = read_server_key(conn, data_key, KEY_CA_CERT)?;
    let ca_key = read_server_key(conn, data_key, KEY_CA_KEY)?;
    let ca_pem =
        std::str::from_utf8(ca_cert.expose()).map_err(|_| ServerError::Corrupt(KEY_CA_CERT.to_string()))?;
    Ok(VaultCa::from_parts(CA_COMMON_NAME, ca_pem, ca_key.expose())?)
}

pub fn check_tls_names(conn: &Connection, data_key: &DataKey, names: &[String]) -> Result<(), ServerError> {
    Ok(check_names(&load_ca(conn, data_key)?, names)?)
}

pub(crate) fn local_entry(actor: &str, action: &str, principal: Option<&PrincipalId>) -> AuditEntry {
    AuditEntry {
        principal: principal.map(|p| p.as_str().to_string()),
        actor: actor.to_string(),
        action: action.to_string(),
        credential: None,
        holder: None,
        destination: None,
        outcome: AuditOutcome::Allowed,
        instance: None,
        caller: None,
    }
}

fn empty_notifier(ui_url: &str) -> Notifier {
    Notifier::from_config(&NotifierConfig {
        ntfy_url: None,
        topic: None,
        token: None,
        webhook_url: None,
        ui_url: ui_url.to_string(),
    })
}

fn primary_provider(config: &KeyProviderConfig) -> Option<Box<dyn KeyProvider>> {
    match config {
        KeyProviderConfig::Tpm => Some(Box::new(TpmProvider::from_env())),
        KeyProviderConfig::KekFile { kek_path } => Some(Box::new(KekFileProvider {
            kek_path: kek_path.clone(),
        })),
        KeyProviderConfig::Passphrase => None,
    }
}

pub fn run_init(
    cfg: &BootstrapConfig,
    passphrase: &[u8],
    kdf: &KdfParams,
    now: OffsetDateTime,
) -> Result<InitOutput, ServerError> {
    if passphrase.is_empty() {
        return Err(ServerError::Other("empty passphrase".to_string()));
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&cfg.data_dir)?;
    let db_path = cfg.data_dir.join(STORE_DB);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&db_path)
    {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(ServerError::AlreadyInitialized),
        Err(e) => return Err(e.into()),
    }
    let result = init_store(cfg, passphrase, kdf, now);
    if result.is_err()
        && let Err(e) = std::fs::remove_file(&db_path)
    {
        tracing::warn!("could not remove the unfinished store: {e}");
    }
    result
}

fn init_store(
    cfg: &BootstrapConfig,
    passphrase: &[u8],
    kdf: &KdfParams,
    now: OffsetDateTime,
) -> Result<InitOutput, ServerError> {
    let conn = Connection::open(cfg.data_dir.join(STORE_DB))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    crate::store::migrate(&conn)?;
    crate::audit::migrate(&conn)?;
    crate::principals::migrate(&conn)?;
    crate::grants::migrate(&conn)?;
    crate::settings::migrate(&conn)?;
    crate::rotation::migrate(&conn).map_err(other)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS server_keys(name TEXT PRIMARY KEY, sealed BLOB NOT NULL)",
    )?;

    let data_key = DataKey::generate();
    let store = SqliteStore::new(&conn, &data_key);
    if let Some(provider) = primary_provider(&cfg.key_provider) {
        store.put_keyslot(&Keyslot {
            provider: provider.name().to_string(),
            wrapped: provider.wrap(&data_key)?,
            salt: None,
            kdf: None,
        })?;
    }
    let salt = random_salt();
    let slot_provider = PassphraseProvider {
        passphrase: SecretBytes::new(passphrase.to_vec()),
        salt,
        params: *kdf,
    };
    store.put_keyslot(&Keyslot {
        provider: slot_provider.name().to_string(),
        wrapped: slot_provider.wrap(&data_key)?,
        salt: Some(salt.to_vec()),
        kdf: Some(serde_json::to_string(kdf).map_err(other)?),
    })?;

    let signer = generate_keypair(KeyAlg::EdDsa);
    put_server_key(&conn, &data_key, KEY_SIGNING, &signer.to_pkcs8_der())?;
    let ca = init_ca_for(CA_COMMON_NAME, &cfg.tls_sans)?;
    let (ca_cert, ca_key) = ca.to_parts();
    put_server_key(&conn, &data_key, KEY_CA_CERT, ca_cert.as_bytes())?;
    put_server_key(&conn, &data_key, KEY_CA_KEY, &ca_key)?;
    let ca_pem = client_trust_pem(&ca);
    write_public_file(&cfg.data_dir.join(CA_PEM), ca_pem.as_bytes())?;

    let (chain_key, hash_key) = derived_keys(&data_key);
    AuditLog::new(&conn, &chain_key, &signer, 0)
        .append(&local_entry("local:init", "vault.init", None), now)?;
    let admin_code = issue_enrollment_code(
        &conn,
        &hash_key,
        PrincipalKind::Admin,
        "admin",
        now,
        ENROLL_CODE_TTL_S,
    )?;
    ensure_notifier_config(&cfg.notifier_config, &cfg.ui_url)?;
    Ok(InitOutput { admin_code, ca_pem })
}

fn write_public_file(path: &Path, bytes: &[u8]) -> Result<(), ServerError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

fn open_db(cfg: &BootstrapConfig) -> Result<Connection, ServerError> {
    let path = cfg.data_dir.join(STORE_DB);
    if !path.is_file() {
        return Err(ServerError::NotInitialized);
    }
    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    Ok(conn)
}

/// The recovery-passphrase keyslot, readable without the data key.
struct PassphraseSlot {
    wrapped: Vec<u8>,
    salt: [u8; 16],
    params: KdfParams,
}

impl PassphraseSlot {
    fn load(conn: &Connection) -> Result<PassphraseSlot, ServerError> {
        // Reading keyslots never touches the store key.
        let slots = SqliteStore::new(conn, &DataKey::generate()).keyslots()?;
        let slot = slots
            .into_iter()
            .find(|s| s.provider == "passphrase")
            .ok_or_else(|| ServerError::NoKeyslot("passphrase".to_string()))?;
        let salt = slot
            .salt
            .and_then(|s| <[u8; 16]>::try_from(s).ok())
            .ok_or_else(|| ServerError::Corrupt("passphrase salt".to_string()))?;
        let params = slot
            .kdf
            .and_then(|k| serde_json::from_str::<KdfParams>(&k).ok())
            .ok_or_else(|| ServerError::Corrupt("passphrase kdf".to_string()))?;
        Ok(PassphraseSlot {
            wrapped: slot.wrapped,
            salt,
            params,
        })
    }

    fn unwrap(&self, passphrase: &[u8]) -> Result<DataKey, ServerError> {
        let provider = PassphraseProvider {
            passphrase: SecretBytes::new(passphrase.to_vec()),
            salt: self.salt,
            params: self.params,
        };
        Ok(provider.unwrap(&self.wrapped)?)
    }
}

fn migrate_all(conn: &Connection) -> Result<(), ServerError> {
    crate::store::migrate(conn)?;
    crate::audit::migrate(conn)?;
    crate::principals::migrate(conn)?;
    crate::grants::migrate(conn)?;
    crate::settings::migrate(conn)?;
    crate::rotation::migrate(conn).map_err(other)?;
    Ok(())
}

fn code_schema_versions() -> Result<Vec<(String, i64)>, ServerError> {
    let conn = Connection::open_in_memory()?;
    migrate_all(&conn)?;
    let mut stmt = conn.prepare("SELECT module, version FROM schema_versions")?;
    let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, ServerError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?)
}

/// The lowest stored schema version among the modules a start would migrate, or `None` when nothing is pending.
/// Writes nothing to `conn`.
pub fn pending_migration(conn: &Connection) -> Result<Option<i64>, ServerError> {
    let mut stored = std::collections::HashMap::new();
    if table_exists(conn, "schema_versions")? {
        let mut stmt = conn.prepare("SELECT module, version FROM schema_versions")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
        for row in rows {
            let (module, version) = row?;
            stored.insert(module, version);
        }
    }
    let stored_version = |module: &str| stored.get(module).copied().unwrap_or(0);
    let mut lowest: Option<i64> = None;
    let mut note = |version: i64| lowest = Some(lowest.map_or(version, |low| low.min(version)));
    for (module, code_version) in code_schema_versions()? {
        let version = stored_version(&module);
        if version < code_version {
            note(version);
        }
    }
    if table_exists(conn, "grants_holders")? {
        let has_commands: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grants_holders WHERE reload_cmd IS NOT NULL OR health_cmd IS NOT NULL)",
            [],
            |row| row.get(0),
        )?;
        if has_commands {
            note(stored_version("grants"));
        }
    }
    if table_exists(conn, "rotation_status")? {
        let has_seq: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('rotation_status') WHERE name = 'seq')",
            [],
            |row| row.get(0),
        )?;
        if !has_seq {
            note(stored_version("rotation"));
        }
    }
    Ok(lowest)
}

pub fn open_with_passphrase(cfg: &BootstrapConfig, passphrase: &[u8]) -> Result<AppState, ServerError> {
    let conn = open_db(cfg)?;
    let data_key = PassphraseSlot::load(&conn)?.unwrap(passphrase)?;
    open_state(cfg, conn, data_key, empty_notifier(&cfg.ui_url))
}

/// Brings the store to this code's schema, taking a pre-migration snapshot first when anything is pending.
fn migrate_store(cfg: &BootstrapConfig, conn: &Connection, data_key: &DataKey) -> Result<(), ServerError> {
    if let Some(from) = pending_migration(conn)? {
        let dir = match SettingsStore::new(conn).all() {
            Ok(settings) => snapshot_plan(&cfg.data_dir, &settings).dir,
            Err(SettingsError::Db(_)) => cfg.data_dir.join("snapshots"),
            Err(err) => return Err(err.into()),
        };
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        pre_migration_snapshot(conn, data_key, &dir, from, now()).map_err(other)?;
    }
    migrate_all(conn)
}

pub fn open_state(
    cfg: &BootstrapConfig,
    conn: Connection,
    data_key: DataKey,
    notifier: Notifier,
) -> Result<AppState, ServerError> {
    migrate_store(cfg, &conn, &data_key)?;
    let signer = load_signer(&conn, &data_key)?;
    audit_origin(&conn, &data_key, &signer)?;
    let settings = SettingsStore::new(&conn).all()?;
    let (chain_key, hash_key) = derived_keys(&data_key);
    let change_feed = ChangeFeed::load(&conn).map_err(other)?;
    Ok(AppState(Arc::new(Inner {
        db: tokio::sync::Mutex::new(conn),
        unseal: tokio::sync::RwLock::new(UnsealState::Unsealed(data_key)),
        vault_jwk: signer.public_jwk(),
        vault_signer: Box::new(signer),
        chain_key,
        hash_key,
        notifier,
        settings_cache: RwLock::new(settings),
        replay: Mutex::new(ReplayCache::new()),
        change_feed,
        bootstrap: cfg.clone(),
        ui_url: cfg.ui_url.clone(),
    })))
}

/// A store opened by a local command after the recovery passphrase unwrapped the data key.
struct LocalVault {
    conn: Connection,
    chain_key: DataKey,
    hash_key: DataKey,
    signer: SoftwareKey,
}

impl LocalVault {
    fn open(cfg: &BootstrapConfig, passphrase: &[u8]) -> Result<LocalVault, ServerError> {
        let conn = open_db(cfg)?;
        let data_key = PassphraseSlot::load(&conn)?.unwrap(passphrase)?;
        migrate_store(cfg, &conn, &data_key)?;
        let signer = load_signer(&conn, &data_key)?;
        audit_origin(&conn, &data_key, &signer)?;
        let (chain_key, hash_key) = derived_keys(&data_key);
        Ok(LocalVault {
            conn,
            chain_key,
            hash_key,
            signer,
        })
    }

    fn audit(&self, entry: &AuditEntry, now: OffsetDateTime) -> Result<(), ServerError> {
        AuditLog::new(&self.conn, &self.chain_key, &self.signer, 0).append(entry, now)?;
        Ok(())
    }
}

pub fn run_recover_admin(
    cfg: &BootstrapConfig,
    passphrase: &[u8],
    now: OffsetDateTime,
) -> Result<String, ServerError> {
    let vault = LocalVault::open(cfg, passphrase)?;
    PrincipalStore::new(&vault.conn).revoke_all_admins(now)?;
    vault.audit(&local_entry("local:recover-admin", "admin.recover", None), now)?;
    let code = issue_enrollment_code(
        &vault.conn,
        &vault.hash_key,
        PrincipalKind::Admin,
        "admin",
        now,
        ENROLL_CODE_TTL_S,
    )?;
    Ok(code.code)
}

pub fn run_reissue_ca(
    cfg: &BootstrapConfig,
    passphrase: &[u8],
    now: OffsetDateTime,
) -> Result<PathBuf, ServerError> {
    let conn = open_db(cfg)?;
    let data_key = PassphraseSlot::load(&conn)?.unwrap(passphrase)?;
    migrate_store(cfg, &conn, &data_key)?;
    let mut names = cfg.tls_sans.clone();
    if let Some(stored) = SettingsStore::new(&conn).get("tls_sans")?
        && let Ok(stored) = serde_json::from_value::<Vec<String>>(stored.value)
    {
        for name in stored {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    let ca = load_ca(&conn, &data_key)?.reissue(&names)?;
    server_config(&ca, &names)?;
    let (ca_cert, _) = ca.to_parts();
    let signer = load_signer(&conn, &data_key)?;
    audit_origin(&conn, &data_key, &signer)?;
    let (chain_key, _) = derived_keys(&data_key);
    let mut entry = local_entry("local:reissue-ca", "tls.reissue_ca", None);
    entry.destination = Some(format!("names:{}", names.join(",")));
    let tx = conn.unchecked_transaction()?;
    put_server_key(&conn, &data_key, KEY_CA_CERT, ca_cert.as_bytes())?;
    AuditLog::new(&conn, &chain_key, &signer, 0).append(&entry, now)?;
    tx.commit()?;
    let path = cfg.data_dir.join(CA_PEM);
    write_public_file(&path, client_trust_pem(&ca).as_bytes())?;
    Ok(path)
}

pub fn run_confirm_local(
    cfg: &BootstrapConfig,
    passphrase: &[u8],
    id: &PrincipalId,
    fingerprint: &str,
    now: OffsetDateTime,
) -> Result<(), ServerError> {
    let vault = LocalVault::open(cfg, passphrase)?;
    let principal = PrincipalStore::new(&vault.conn).get(id)?;
    if principal.kind != PrincipalKind::Admin || principal.status != EnrollStatus::Pending {
        return Err(ServerError::Other("not a pending admin".to_string()));
    }
    confirm_fingerprint(&vault.conn, id, fingerprint, now)?;
    vault.audit(&local_entry("local:confirm", "principal.confirm", Some(id)), now)
}

pub async fn serve(
    state: AppState,
    agent_addr: SocketAddr,
    admin_addr: SocketAddr,
    tls: rustls::ServerConfig,
) -> Result<(), ServerError> {
    let tls = Arc::new(tls);
    let agent = axum_server::bind_rustls(agent_addr, RustlsConfig::from_config(tls.clone()))
        .serve(build_agent_router(state.clone()).into_make_service());
    let admin = axum_server::bind_rustls(admin_addr, RustlsConfig::from_config(tls))
        .serve(build_admin_router(state).into_make_service());
    tokio::try_join!(agent, admin)?;
    Ok(())
}

pub async fn serve_on(
    listener: std::net::TcpListener,
    router: axum::Router,
    tls: rustls::ServerConfig,
) -> Result<(), ServerError> {
    listener.set_nonblocking(true)?;
    axum_server::from_tcp_rustls(listener, RustlsConfig::from_config(Arc::new(tls)))?
        .serve(router.into_make_service())
        .await?;
    Ok(())
}

fn unseal_primary(cfg: &BootstrapConfig, conn: &Connection) -> Result<DataKey, ServerError> {
    let Some(provider) = primary_provider(&cfg.key_provider) else {
        return Err(
            KeyError::Provider("the passphrase provider needs the recovery passphrase".to_string()).into(),
        );
    };
    let slots = SqliteStore::new(conn, &DataKey::generate()).keyslots()?;
    let slot = slots
        .into_iter()
        .find(|s| provider.opens_slot(&s.provider))
        .ok_or_else(|| ServerError::NoKeyslot(provider.name().to_string()))?;
    match unseal_with(provider.as_ref(), &slot.wrapped)? {
        UnsealState::Unsealed(key) => Ok(key),
        UnsealState::Sealed => Err(ServerError::UnsealRejected),
    }
}

fn bind_unseal_socket(data_dir: &Path) -> Result<UnixListener, ServerError> {
    let path = data_dir.join(UNSEAL_SOCKET);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

async fn read_passphrase_line(
    stream: UnixStream,
) -> Option<(Zeroizing<Vec<u8>>, tokio::net::unix::OwnedWriteHalf)> {
    let (read, write) = stream.into_split();
    let mut reader = BufReader::new(read.take(UNSEAL_LINE_MAX));
    let mut line = Zeroizing::new(String::new());
    match tokio::time::timeout(UNSEAL_LINE_TIMEOUT, reader.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => {}
        Ok(Ok(_)) => return None,
        Ok(Err(e)) => {
            tracing::warn!("unseal socket read failed: {e}");
            return None;
        }
        Err(_) => {
            tracing::warn!("unseal socket read timed out");
            return None;
        }
    }
    let passphrase = Zeroizing::new(line.trim_end_matches(['\r', '\n']).as_bytes().to_vec());
    Some((passphrase, write))
}

/// Answer one client on the unseal socket; the data key comes back only for a good passphrase.
async fn answer_unseal(stream: UnixStream, slot: &Arc<PassphraseSlot>) -> Option<DataKey> {
    let (passphrase, mut write) = read_passphrase_line(stream).await?;
    let slot = slot.clone();
    let unwrapped = tokio::task::spawn_blocking(move || slot.unwrap(&passphrase)).await;
    let key = match unwrapped {
        Ok(Ok(key)) => Some(key),
        Ok(Err(_)) => None,
        Err(e) => {
            tracing::warn!("unseal task failed: {e}");
            None
        }
    };
    let reply: &[u8] = if key.is_some() { b"ok\n" } else { b"error\n" };
    if key.is_none() {
        tracing::warn!("unseal attempt rejected");
    }
    if let Err(e) = write.write_all(reply).await {
        tracing::warn!("unseal reply failed: {e}");
    }
    key
}

async fn wait_for_unseal(listener: &UnixListener, slot: &Arc<PassphraseSlot>) -> DataKey {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                if let Some(key) = answer_unseal(stream, slot).await {
                    return key;
                }
            }
            Err(e) => {
                tracing::warn!("unseal socket accept failed: {e}");
                tokio::time::sleep(SETTINGS_TICK).await;
            }
        }
    }
}

async fn unseal_socket_task(listener: UnixListener, slot: Arc<PassphraseSlot>, state: AppState) {
    loop {
        let key = wait_for_unseal(&listener, &slot).await;
        *state.0.unseal.write().await = UnsealState::Unsealed(key);
        let token = {
            let unseal = state.0.unseal.read().await;
            let conn = state.0.db.lock().await;
            match unseal.key().map(|key| load_token(&conn, key)) {
                Some(Ok(token)) => token,
                Some(Err(e)) => {
                    tracing::warn!("notifier token not loaded: {e}");
                    None
                }
                None => None,
            }
        };
        state.0.notifier.set_token(token);
    }
}

async fn revert_due_settings(state: &AppState) {
    let conn = state.0.db.lock().await;
    let store = SettingsStore::new(&conn);
    let reverted = match store.revert_due(now()) {
        Ok(reverted) => reverted,
        Err(e) => {
            tracing::warn!("settings revert failed: {e}");
            return;
        }
    };
    if reverted.is_empty() {
        return;
    }
    let log = AuditLog::new(&conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0);
    for change in &reverted {
        let mut entry = local_entry("system", "settings.revert", None);
        entry.destination = Some(change.key.clone());
        if let Err(e) = log.append(&entry, now()) {
            tracing::warn!("settings revert audit failed: {e}");
        }
    }
    match store.all() {
        Ok(settings) => {
            *state
                .0
                .settings_cache
                .write()
                .unwrap_or_else(PoisonError::into_inner) = settings;
        }
        Err(e) => tracing::warn!("settings cache reload failed: {e}"),
    }
}

async fn settings_revert_task(state: AppState) {
    let mut tick = tokio::time::interval(SETTINGS_TICK);
    loop {
        tick.tick().await;
        revert_due_settings(&state).await;
    }
}

pub async fn run_snapshot_tick(
    state: &AppState,
    last: Option<OffsetDateTime>,
    at: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, ServerError> {
    let settings = state
        .0
        .settings_cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let plan = snapshot_plan(&state.0.bootstrap.data_dir, &settings);
    if !plan.schedule.due(last, at) {
        return Ok(last);
    }
    let unseal = state.0.unseal.read().await;
    let Some(key) = unseal.key() else {
        return Ok(last);
    };
    let conn = state.0.db.lock().await;
    DirBuilder::new().recursive(true).mode(0o700).create(&plan.dir)?;
    write_snapshot(&conn, key, &plan.dir, at).map_err(other)?;
    plan.schedule.prune(&plan.dir).map_err(other)?;
    Ok(Some(at))
}

async fn snapshot_task(state: AppState) {
    let mut tick = tokio::time::interval(SNAPSHOT_TICK);
    let mut last: Option<OffsetDateTime> = None;
    loop {
        tick.tick().await;
        match run_snapshot_tick(&state, last, now()).await {
            Ok(next) => last = next,
            Err(e) => tracing::warn!("snapshot failed: {e}"),
        }
    }
}

pub async fn run_maintenance(state: &AppState, at: OffsetDateTime) -> Result<MaintenanceReport, ServerError> {
    let unseal = state.0.unseal.read().await;
    let Some(key) = unseal.key() else {
        return Ok(MaintenanceReport::default());
    };
    let report = {
        let conn = state.0.db.lock().await;
        let store = SqliteStore::new(&conn, key);
        let max_age_exceeded = check_max_age(&store, at).map_err(other)?;
        let days = state
            .0
            .settings_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get_i64("old_version_retention_days")
            .unwrap_or(30)
            .max(0);
        let purge_cutoff = days
            .checked_mul(86_400)
            .map(time::Duration::seconds)
            .and_then(|d| at.checked_sub(d));
        let purged = match purge_cutoff {
            Some(cutoff) => store.purge_versions_older_than(cutoff)?,
            None => {
                tracing::warn!("version purge skipped: retention out of range");
                0
            }
        };
        let log = AuditLog::new(&conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0);
        for name in &max_age_exceeded {
            let mut entry = local_entry("system", "credential.max_age", None);
            entry.credential = Some(name.as_str().to_string());
            log.append(&entry, now())?;
        }
        if purged > 0 {
            let mut entry = local_entry("system", "credential.purge", None);
            entry.destination = Some(format!("purged:{purged}"));
            log.append(&entry, now())?;
        }
        let retention = state
            .0
            .settings_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get_i64("audit_retention_days")
            .unwrap_or(365)
            .max(0);
        let cutoff = retention
            .checked_mul(86_400)
            .map(time::Duration::seconds)
            .and_then(|d| at.checked_sub(d));
        if let Some(cutoff) = cutoff {
            let batch = export_unarchived(&conn, cutoff)?;
            if batch.count > 0 {
                let dir = state.0.bootstrap.data_dir.join(AUDIT_ARCHIVE_DIR);
                DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
                let d = at.date();
                let name = format!(
                    "audit-{:04}-{:02}-{:02}.jsonl",
                    d.year(),
                    u8::from(d.month()),
                    d.day()
                );
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(dir.join(name))?;
                file.write_all(batch.jsonl.as_bytes())?;
                file.sync_all()?;
                mark_archived(&conn, batch.next_seq)?;
                let mut entry = local_entry("system", "audit.archive", None);
                entry.destination = Some(format!("archived:{}", batch.count));
                log.append(&entry, now())?;
            }
        }
        MaintenanceReport {
            max_age_exceeded,
            purged,
        }
    };
    drop(unseal);
    for _ in &report.max_age_exceeded {
        let event = Event::new(EventKind::MaxAgeExceeded, Severity::Warn);
        for e in state.0.notifier.send(&event).await {
            tracing::warn!("max-age notification failed: {e}");
        }
    }
    Ok(report)
}

async fn maintenance_task(state: AppState) {
    let mut tick = tokio::time::interval(MAINTENANCE_TICK);
    loop {
        tick.tick().await;
        if let Err(e) = run_maintenance(&state, now()).await {
            tracing::warn!("maintenance failed: {e}");
        }
    }
}

pub fn load_notifier(cfg: &BootstrapConfig, conn: &Connection, data_key: &DataKey) -> Notifier {
    match ensure_notifier_config(&cfg.notifier_config, &cfg.ui_url) {
        Ok(true) => tracing::info!("wrote a notifier config with a new random topic"),
        Ok(false) => {}
        Err(e) => tracing::warn!("could not write a notifier config: {e}"),
    }
    let mut config = match NotifierConfig::load(&cfg.notifier_config) {
        Ok(config) => config,
        Err(e) => {
            tracing::warn!("notifier disabled: {e}");
            return empty_notifier(&cfg.ui_url);
        }
    };
    let stale = config.ui_url != cfg.ui_url;
    config.ui_url = cfg.ui_url.clone();
    if let Some(filed) = config.token.take() {
        let moved = store_token(conn, data_key, Some(&filed))
            .and_then(|()| write_config(&cfg.notifier_config, &config));
        if let Err(e) = moved {
            tracing::warn!("could not move the notifier token into the store: {e}");
        }
    } else if stale && let Err(e) = write_config(&cfg.notifier_config, &config) {
        tracing::warn!("could not update ui_url in the notifier config: {e}");
    }
    config.token = match load_token(conn, data_key) {
        Ok(token) => token,
        Err(e) => {
            tracing::warn!("notifier token not loaded: {e}");
            None
        }
    };
    Notifier::from_config(&config)
}

pub async fn run_serve(cfg: BootstrapConfig, reset_admin_listener: bool) -> Result<(), ServerError> {
    let conn = open_db(&cfg)?;
    let slot = Arc::new(PassphraseSlot::load(&conn)?);
    let listener = bind_unseal_socket(&cfg.data_dir)?;
    let data_key = match unseal_primary(&cfg, &conn) {
        Ok(key) => key,
        Err(e) => {
            tracing::warn!("sealed, waiting for the recovery passphrase: {e}");
            wait_for_unseal(&listener, &slot).await
        }
    };
    let ca = load_ca(&conn, &data_key)?;
    if reset_admin_listener {
        let signer = load_signer(&conn, &data_key)?;
        audit_origin(&conn, &data_key, &signer)?;
        listeners::reset_admin_listener(&conn)?;
        let (chain_key, _) = derived_keys(&data_key);
        let mut entry = local_entry(
            "local:reset-admin-listener",
            "settings.reset_admin_listener",
            None,
        );
        entry.destination = Some(format!("reset:{}", listeners::RESET_KEYS.join(",")));
        AuditLog::new(&conn, &chain_key, &signer, 0).append(&entry, now())?;
    }
    let settings = SettingsStore::new(&conn).all()?;
    let net = listeners::effective_network(&cfg, &settings)?;
    if let Err(e) = check_names(&ca, &net.tls_sans) {
        tracing::warn!("{e}");
    }

    let state = {
        let notifier = load_notifier(&cfg, &conn, &data_key);
        open_state(&cfg, conn, data_key, notifier)?
    };
    tokio::spawn(unseal_socket_task(listener, slot, state.clone()));
    tokio::spawn(settings_revert_task(state.clone()));
    tokio::spawn(snapshot_task(state.clone()));
    tokio::spawn(maintenance_task(state.clone()));
    tokio::spawn(crate::keys::warn_on_kek_file(state.clone()));
    listeners::serve_live(state, ca).await
}

pub fn run_unseal(cfg: &BootstrapConfig, passphrase: &[u8]) -> Result<(), ServerError> {
    let mut stream = std::os::unix::net::UnixStream::connect(cfg.data_dir.join(UNSEAL_SOCKET))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.write_all(passphrase)?;
    stream.write_all(b"\n")?;
    let mut reply = String::new();
    std::io::BufReader::new(stream).read_line(&mut reply)?;
    match reply.trim() {
        "ok" => Ok(()),
        "error" => Err(ServerError::UnsealRejected),
        _ => Err(ServerError::Other("unexpected reply from the vault".to_string())),
    }
}

/// Restore a snapshot into `data_dir` with the recovery passphrase; returns the verified audit entry count.
pub fn run_restore(
    cfg: &BootstrapConfig,
    snapshot: &Path,
    passphrase: &[u8],
    replace: bool,
    now: OffsetDateTime,
) -> Result<u64, ServerError> {
    if passphrase.is_empty() {
        return Err(ServerError::Other("empty passphrase".to_string()));
    }
    let db = cfg.data_dir.join(STORE_DB);
    if db.try_exists()? && !replace {
        return Err(ServerError::AlreadyInitialized);
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&cfg.data_dir)?;
    let tmp: PathBuf = cfg.data_dir.join(format!("{STORE_DB}.restoring"));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let header = read_header(snapshot).map_err(other)?;
    let provider = passphrase_provider_for(&header, SecretBytes::new(passphrase.to_vec())).map_err(other)?;
    restore_snapshot(snapshot, &provider, &tmp).map_err(other)?;
    let verified = verify_restored(&tmp, passphrase);
    let n = match verified {
        Ok(n) => n,
        Err(err) => {
            std::fs::remove_file(&tmp)?;
            return Err(err);
        }
    };
    if db.try_exists()? {
        let old = cfg
            .data_dir
            .join(format!("{STORE_DB}.pre-restore-{}", now.unix_timestamp()));
        std::fs::rename(&db, old)?;
    }
    std::fs::rename(&tmp, &db)?;
    Ok(n)
}

fn verify_restored(path: &Path, passphrase: &[u8]) -> Result<u64, ServerError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let data_key = PassphraseSlot::load(&conn)?.unwrap(passphrase)?;
    let signer = load_signer(&conn, &data_key)?;
    let (chain_key, _) = derived_keys(&data_key);
    Ok(crate::audit::verify_chain(
        &conn,
        &chain_key,
        &signer.public_jwk(),
    )?)
}
