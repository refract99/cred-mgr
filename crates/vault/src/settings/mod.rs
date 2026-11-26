//! Bootstrap config, versioned runtime settings, friction policy and
//! confirm-or-revert for network changes.
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use cred_mgr_protocol::api::SettingType;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::store::{begin_nested, finish_nested};

mod ui_url;
pub use ui_url::check_ui_url;

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("cannot read bootstrap config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid bootstrap config: {0}")]
    Parse(String),
    #[error("invalid setting: {0}")]
    Invalid(String),
    #[error("settings database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("invalid setting value: {0}")]
    Json(#[from] serde_json::Error),
    #[error("setting {0} changes only through confirm-or-revert")]
    ConfirmRequired(String),
    #[error("setting {0} already has a pending change")]
    PendingExists(String),
    #[error("no such pending change")]
    NotFound,
    #[error("pending change already expired")]
    Expired,
    #[error("a YubiKey touch is required to relax the friction policy")]
    TouchRequired,
    #[error("admin listener on all interfaces needs explicit confirmation")]
    PublicBindNotConfirmed,
    #[error("setting {key} takes a {expected} value")]
    WrongType { key: String, expected: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum KeyProviderConfig {
    Tpm,
    #[serde(alias = "k8s-secret")]
    KekFile {
        kek_path: PathBuf,
    },
    Passphrase,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfig {
    pub admin_listen: String,
    pub agent_listen: String,
    pub data_dir: PathBuf,
    pub key_provider: KeyProviderConfig,
    pub notifier_config: PathBuf,
    pub ui_url: String,
    pub tls_sans: Vec<String>,
}

pub fn load_bootstrap(path: &Path) -> Result<BootstrapConfig, SettingsError> {
    let text = std::fs::read_to_string(path)?;
    let config: BootstrapConfig =
        toml::from_str(&text).map_err(|err| SettingsError::Parse(err.to_string()))?;
    if config.admin_listen.parse::<SocketAddr>().is_err() {
        return Err(SettingsError::Invalid("admin_listen".to_string()));
    }
    if config.agent_listen.parse::<SocketAddr>().is_err() {
        return Err(SettingsError::Invalid("agent_listen".to_string()));
    }
    if config.tls_sans.is_empty() {
        return Err(SettingsError::Invalid("tls_sans".to_string()));
    }
    check_ui_url(&config.ui_url)?;
    Ok(config)
}

pub fn bootstrap_path_from_env() -> Option<PathBuf> {
    bootstrap_path_from_value(std::env::var_os("CMGR_VAULT_CONFIG"))
}

pub fn bootstrap_path_from_value(value: Option<OsString>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub const DEFAULTS: &[(&str, i64)] = &[
    ("assertion_lifetime_s", 60),
    ("holder_token_ttl_s", 600),
    ("enrollment_code_ttl_s", 900),
    ("reveal_request_ttl_s", 600),
    ("revocation_propagation_s", 5),
    ("proxy_grace_s", 43200),
    ("confirm_revert_s", 120),
    ("old_version_retention_days", 30),
    ("admin_reveal_display_s", 30),
    ("audit_retention_days", 365),
    ("audit_checkpoint_every", 1000),
    ("snapshot_interval_s", 86400),
    ("snapshot_keep", 14),
];

pub const SETTING_RANGES: &[(&str, i64, i64)] = &[
    ("old_version_retention_days", 1, 3650),
    ("audit_retention_days", 1, 36500),
    ("confirm_revert_s", 10, 3600),
    ("assertion_lifetime_s", 60, 300),
    ("holder_token_ttl_s", 60, 86400),
    ("enrollment_code_ttl_s", 60, 86400),
    ("reveal_request_ttl_s", 60, 3600),
    ("revocation_propagation_s", 1, 60),
    ("proxy_grace_s", 0, 604_800),
    ("admin_reveal_display_s", 5, 300),
    ("audit_checkpoint_every", 1, 100_000),
    ("snapshot_interval_s", 60, 31_536_000),
    ("snapshot_keep", 1, 1000),
];

pub fn setting_in_range(key: &str, value: &Value) -> bool {
    match SETTING_RANGES.iter().find(|(name, _, _)| *name == key) {
        None => true,
        Some((_, min, max)) => value.as_i64().is_some_and(|n| (*min..=*max).contains(&n)),
    }
}

pub fn clamp_setting(key: &str, value: Value) -> Value {
    let Some((_, min, max)) = SETTING_RANGES.iter().find(|(name, _, _)| *name == key) else {
        return value;
    };
    match value.as_i64() {
        Some(n) => json!(n.clamp(*min, *max)),
        None => {
            let default = DEFAULTS
                .iter()
                .find(|(name, _)| *name == key)
                .map_or(*min, |(_, n)| *n);
            json!(default)
        }
    }
}

pub const SNAPSHOT_DIR_KEY: &str = "snapshot_dir";

pub fn valid_snapshot_setting(key: &str, value: &Value) -> bool {
    match key {
        "snapshot_interval_s" => value.as_i64().is_some_and(|n| (60..=31_536_000).contains(&n)),
        "snapshot_keep" => value.as_i64().is_some_and(|n| (1..=1000).contains(&n)),
        SNAPSHOT_DIR_KEY => value
            .as_str()
            .is_some_and(|s| !s.is_empty() && Path::new(s).is_absolute()),
        _ => true,
    }
}

pub const NETWORK_KEYS: &[&str] = &["admin_listen", "agent_listen", "allowed_networks", "tls_sans"];

pub const FRICTION_KEY: &str = "friction_policy";

const STRING_KEYS: &[&str] = &["admin_listen", "agent_listen", SNAPSHOT_DIR_KEY, FRICTION_KEY];

const LIST_KEYS: &[&str] = &["allowed_networks", "tls_sans"];

/// A setting's type: fixed for the vault's own keys, taken from the value for any other key.
pub fn setting_type(key: &str, value: &Value) -> Option<SettingType> {
    if DEFAULTS.iter().any(|(name, _)| *name == key) {
        Some(SettingType::Number)
    } else if STRING_KEYS.contains(&key) {
        Some(SettingType::String)
    } else if LIST_KEYS.contains(&key) {
        Some(SettingType::List)
    } else {
        SettingType::of(value)
    }
}

/// Refuses a value whose type is not the setting's, naming the setting and the type it takes.
pub fn check_setting_type(key: &str, value: &Value) -> Result<(), SettingsError> {
    match setting_type(key, value) {
        Some(expected) if SettingType::of(value) == Some(expected) => Ok(()),
        expected => Err(SettingsError::WrongType {
            key: key.to_string(),
            expected: expected.map_or_else(
                || "string, number, boolean or list".to_string(),
                |t| t.to_string(),
            ),
        }),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FrictionPolicy {
    Relaxed,
    Strict,
}

impl FrictionPolicy {
    pub fn admin_token_ttl_s(&self) -> i64 {
        match self {
            Self::Relaxed => 3600,
            Self::Strict => 300,
        }
    }

    pub fn ui_session_idle_s(&self) -> i64 {
        match self {
            Self::Relaxed => 43200,
            Self::Strict => 900,
        }
    }

    pub fn ui_session_max_s(&self) -> i64 {
        match self {
            Self::Relaxed => 43200,
            Self::Strict => 28800,
        }
    }

    pub fn touch_every_write(&self) -> bool {
        matches!(self, Self::Strict)
    }

    pub fn touch_every_reveal(&self) -> bool {
        matches!(self, Self::Strict)
    }
}

pub fn public_bind_warning(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return sock.ip().is_unspecified();
    }
    addr.parse::<IpAddr>()
        .map(|ip| ip.is_unspecified())
        .unwrap_or(false)
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingValue {
    pub key: String,
    pub value: Value,
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub values: Vec<SettingValue>,
}

impl Settings {
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.values
            .iter()
            .find(|v| v.key == key)
            .and_then(|v| v.value.as_i64())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PendingChange {
    pub id: String,
    pub key: String,
    pub value: Value,
    pub previous: Value,
    pub revert_at: OffsetDateTime,
}

pub fn migrate(conn: &Connection) -> Result<(), SettingsError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_versions(
             module TEXT PRIMARY KEY, version INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS settings_current(
             key TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS settings_history(
             key TEXT NOT NULL, version INTEGER NOT NULL, value TEXT NOT NULL,
             changed_at TEXT NOT NULL, PRIMARY KEY(key, version));
         CREATE TABLE IF NOT EXISTS settings_pending(
             id TEXT PRIMARY KEY, key TEXT NOT NULL, value TEXT NOT NULL,
             previous TEXT NOT NULL, revert_at TEXT NOT NULL, state TEXT NOT NULL);",
    )?;
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES ('settings', 1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        [],
    )?;
    Ok(())
}

fn format_time(t: OffsetDateTime) -> Result<String, SettingsError> {
    t.format(&Rfc3339)
        .map_err(|err| SettingsError::Invalid(err.to_string()))
}

fn parse_time(text: &str) -> Result<OffsetDateTime, SettingsError> {
    OffsetDateTime::parse(text, &Rfc3339).map_err(|err| SettingsError::Invalid(err.to_string()))
}

fn valid_key(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

pub struct SettingsStore<'a> {
    conn: &'a Connection,
}

impl<'a> SettingsStore<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    fn stored(&self, key: &str) -> Result<Option<SettingValue>, SettingsError> {
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT value, version FROM settings_current WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((text, version)) => Ok(Some(SettingValue {
                key: key.to_string(),
                value: serde_json::from_str(&text)?,
                version: to_u64(version),
            })),
            None => Ok(None),
        }
    }

    pub fn get(&self, key: &str) -> Result<Option<SettingValue>, SettingsError> {
        if let Some(mut found) = self.stored(key)? {
            found.value = clamp_setting(key, found.value);
            return Ok(Some(found));
        }
        Ok(DEFAULTS
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(name, n)| SettingValue {
                key: (*name).to_string(),
                value: json!(n),
                version: 0,
            }))
    }

    pub fn all(&self) -> Result<Settings, SettingsError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value, version FROM settings_current")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut values = Vec::new();
        for row in rows {
            let (key, text, version) = row?;
            let value = clamp_setting(&key, serde_json::from_str(&text)?);
            values.push(SettingValue {
                key,
                value,
                version: to_u64(version),
            });
        }
        for (name, n) in DEFAULTS {
            if !values.iter().any(|v| v.key == *name) {
                values.push(SettingValue {
                    key: (*name).to_string(),
                    value: json!(n),
                    version: 0,
                });
            }
        }
        values.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(Settings { values })
    }

    fn write_version(&self, key: &str, value: &Value, now: OffsetDateTime) -> Result<u64, SettingsError> {
        let latest: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM settings_history WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )?;
        let version = latest + 1;
        let text = serde_json::to_string(value)?;
        self.conn.execute(
            "INSERT INTO settings_history(key, version, value, changed_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![key, version, text, format_time(now)?],
        )?;
        self.conn.execute(
            "INSERT INTO settings_current(key, value, version) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, version = excluded.version",
            params![key, text, version],
        )?;
        Ok(to_u64(version))
    }

    pub fn set(&self, key: &str, value: Value, now: OffsetDateTime) -> Result<u64, SettingsError> {
        if !valid_key(key) {
            return Err(SettingsError::Invalid(key.to_string()));
        }
        if NETWORK_KEYS.contains(&key) {
            return Err(SettingsError::ConfirmRequired(key.to_string()));
        }
        if key == FRICTION_KEY {
            return Err(SettingsError::Invalid(key.to_string()));
        }
        if !valid_snapshot_setting(key, &value) {
            return Err(SettingsError::Invalid(key.to_string()));
        }
        if !setting_in_range(key, &value) {
            return Err(SettingsError::Invalid(key.to_string()));
        }
        let tx = begin_nested(self.conn)?;
        let version = self.write_version(key, &value, now)?;
        finish_nested(tx)?;
        Ok(version)
    }

    pub fn history(&self, key: &str) -> Result<Vec<SettingValue>, SettingsError> {
        let mut stmt = self
            .conn
            .prepare("SELECT value, version FROM settings_history WHERE key = ?1 ORDER BY version")?;
        let rows = stmt.query_map(params![key], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (text, version) = row?;
            out.push(SettingValue {
                key: key.to_string(),
                value: serde_json::from_str(&text)?,
                version: to_u64(version),
            });
        }
        Ok(out)
    }

    pub fn friction_policy(&self) -> Result<FrictionPolicy, SettingsError> {
        match self.stored(FRICTION_KEY)? {
            Some(found) => Ok(serde_json::from_value(found.value)?),
            None => Ok(FrictionPolicy::Relaxed),
        }
    }

    pub fn set_friction_policy(
        &self,
        policy: FrictionPolicy,
        touch_confirmed: bool,
        now: OffsetDateTime,
    ) -> Result<u64, SettingsError> {
        let tx = begin_nested(self.conn)?;
        let current = self.friction_policy()?;
        if current == FrictionPolicy::Strict && policy == FrictionPolicy::Relaxed && !touch_confirmed {
            return Err(SettingsError::TouchRequired);
        }
        let version = self.write_version(FRICTION_KEY, &serde_json::to_value(policy)?, now)?;
        finish_nested(tx)?;
        Ok(version)
    }

    pub fn propose_change(
        &self,
        key: &str,
        value: Value,
        confirm_public: bool,
        now: OffsetDateTime,
    ) -> Result<PendingChange, SettingsError> {
        if !NETWORK_KEYS.contains(&key) {
            return Err(SettingsError::Invalid(key.to_string()));
        }
        if key == "admin_listen" && !confirm_public && value.as_str().is_some_and(public_bind_warning) {
            return Err(SettingsError::PublicBindNotConfirmed);
        }
        let tx = begin_nested(self.conn)?;
        let existing: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM settings_pending WHERE key = ?1 AND state = 'pending'",
            params![key],
            |r| r.get(0),
        )?;
        if existing > 0 {
            return Err(SettingsError::PendingExists(key.to_string()));
        }
        let window = self
            .get("confirm_revert_s")?
            .and_then(|v| v.value.as_i64())
            .ok_or_else(|| SettingsError::Invalid("confirm_revert_s".to_string()))?;
        let previous = self.stored(key)?.map_or(Value::Null, |v| v.value);
        let revert_at = now
            .checked_add(time::Duration::seconds(window))
            .ok_or_else(|| SettingsError::Invalid("confirm_revert_s".to_string()))?;
        self.write_version(key, &value, now)?;
        let id = ulid::Ulid::generate().to_string();
        self.conn.execute(
            "INSERT INTO settings_pending(id, key, value, previous, revert_at, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending')",
            params![
                id,
                key,
                serde_json::to_string(&value)?,
                serde_json::to_string(&previous)?,
                format_time(revert_at)?
            ],
        )?;
        finish_nested(tx)?;
        Ok(PendingChange {
            id,
            key: key.to_string(),
            value,
            previous,
            revert_at,
        })
    }

    pub fn confirm(&self, id: &str, now: OffsetDateTime) -> Result<(), SettingsError> {
        let revert_at: Option<String> = self
            .conn
            .query_row(
                "SELECT revert_at FROM settings_pending WHERE id = ?1 AND state = 'pending'",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let revert_at = parse_time(&revert_at.ok_or(SettingsError::NotFound)?)?;
        if now >= revert_at {
            return Err(SettingsError::Expired);
        }
        self.conn.execute(
            "UPDATE settings_pending SET state = 'confirmed' WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    fn pending_rows(&self) -> Result<Vec<PendingChange>, SettingsError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, key, value, previous, revert_at FROM settings_pending
             WHERE state = 'pending'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, key, value, previous, revert_at) = row?;
            out.push(PendingChange {
                id,
                key,
                value: serde_json::from_str(&value)?,
                previous: serde_json::from_str(&previous)?,
                revert_at: parse_time(&revert_at)?,
            });
        }
        out.sort_by_key(|p| p.revert_at);
        Ok(out)
    }

    pub fn pending(&self) -> Result<Vec<PendingChange>, SettingsError> {
        self.pending_rows()
    }

    pub fn revert_due(&self, now: OffsetDateTime) -> Result<Vec<PendingChange>, SettingsError> {
        let tx = self.conn.unchecked_transaction()?;
        let due: Vec<PendingChange> = self
            .pending_rows()?
            .into_iter()
            .filter(|p| p.revert_at <= now)
            .collect();
        for change in &due {
            if change.previous.is_null() {
                self.conn
                    .execute("DELETE FROM settings_current WHERE key = ?1", params![change.key])?;
            } else {
                self.write_version(&change.key, &change.previous, now)?;
            }
            self.conn.execute(
                "UPDATE settings_pending SET state = 'reverted' WHERE id = ?1",
                params![change.id],
            )?;
        }
        tx.commit()?;
        Ok(due)
    }
}
