//! `store`: encrypted SQLite credential store with versions, rollback and keyslots.
use cred_mgr_crypto::aead::{CryptoError, DataKey, open, seal};
use cred_mgr_crypto::secret::SecretBytes;
use cred_mgr_protocol::api::{CredentialSource, Direction, EntryKind};
use cred_mgr_protocol::ids::CredentialName;
use rusqlite::{Connection, OptionalExtension, params};
use time::OffsetDateTime;
use time::UtcOffset;
use time::format_description::well_known::Rfc3339;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("credential already exists")]
    Exists,
    #[error("credential not found")]
    NotFound,
    #[error("credential is disabled")]
    Disabled,
    #[error("no previous version")]
    NoPrevious,
    #[error("store crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("store database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("corrupt store row: {0}")]
    Corrupt(String),
}

pub const SCHEMA_VERSION: i64 = 2;

/// Opens a transaction unless the connection is already inside one, whose commit then covers the caller.
pub fn begin_nested(conn: &Connection) -> rusqlite::Result<Option<rusqlite::Transaction<'_>>> {
    if conn.is_autocommit() {
        Ok(Some(conn.unchecked_transaction()?))
    } else {
        Ok(None)
    }
}

/// Commits a transaction opened by `begin_nested`; a `None` is left to the enclosing transaction.
pub fn finish_nested(tx: Option<rusqlite::Transaction<'_>>) -> rusqlite::Result<()> {
    match tx {
        Some(tx) => tx.commit(),
        None => Ok(()),
    }
}

pub fn migrate(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_versions(module TEXT PRIMARY KEY, version INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS store_entries(
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            direction TEXT NOT NULL,
            current_version INTEGER NOT NULL,
            created TEXT NOT NULL,
            rotated TEXT NOT NULL,
            max_age_days INTEGER,
            disabled INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS store_versions(
            entry_id INTEGER NOT NULL,
            version INTEGER NOT NULL,
            value BLOB NOT NULL,
            created TEXT NOT NULL,
            retired TEXT,
            PRIMARY KEY(entry_id, version));
         CREATE TABLE IF NOT EXISTS store_keyslots(
            provider TEXT PRIMARY KEY,
            wrapped BLOB NOT NULL,
            salt BLOB,
            kdf TEXT);",
    )?;
    // Version 2: every credential stored before sources were recorded reads as `unknown`.
    let has_source: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('store_entries') WHERE name = 'source')",
        [],
        |row| row.get(0),
    )?;
    if !has_source {
        conn.execute(
            r#"ALTER TABLE store_entries ADD COLUMN source TEXT NOT NULL DEFAULT '{"kind":"unknown"}'"#,
            [],
        )?;
    }
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES ('store', ?1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        params![SCHEMA_VERSION],
    )?;
    Ok(())
}

/// The source recorded when `name` was first stored, or `None` when no such credential exists.
pub fn source(conn: &Connection, name: &CredentialName) -> Result<Option<CredentialSource>, StoreError> {
    let text: Option<String> = conn
        .query_row(
            "SELECT source FROM store_entries WHERE name = ?1",
            params![name.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    text.map(|t| serde_json::from_str(&t).map_err(|_| corrupt("source")))
        .transpose()
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: i64,
    pub name: CredentialName,
    pub kind: EntryKind,
    pub direction: Direction,
    pub current_version: u64,
    pub created: OffsetDateTime,
    pub rotated: OffsetDateTime,
    pub max_age_days: Option<u32>,
    pub disabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryVersion {
    pub version: u64,
    pub created: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyslot {
    pub provider: String,
    pub wrapped: Vec<u8>,
    pub salt: Option<Vec<u8>>,
    pub kdf: Option<String>,
}

pub trait StoreBackend {
    /// Stores a new credential and records `source`, which nothing later changes.
    #[allow(clippy::too_many_arguments)]
    fn put(
        &self,
        name: &CredentialName,
        kind: EntryKind,
        direction: Direction,
        value: &[u8],
        max_age_days: Option<u32>,
        source: &CredentialSource,
        now: OffsetDateTime,
    ) -> Result<EntryVersion, StoreError>;
    fn get(&self, name: &CredentialName) -> Result<Option<Entry>, StoreError>;
    fn read_value(&self, name: &CredentialName) -> Result<Option<(u64, SecretBytes)>, StoreError>;
    fn read_version(&self, name: &CredentialName, version: u64) -> Result<Option<SecretBytes>, StoreError>;
    fn list(&self) -> Result<Vec<Entry>, StoreError>;
    fn rotate(
        &self,
        name: &CredentialName,
        value: &[u8],
        now: OffsetDateTime,
    ) -> Result<EntryVersion, StoreError>;
    fn rollback(&self, name: &CredentialName, now: OffsetDateTime) -> Result<EntryVersion, StoreError>;
    fn set_disabled(&self, name: &CredentialName, disabled: bool) -> Result<(), StoreError>;
    fn reclassify_secret(&self, name: &CredentialName, now: OffsetDateTime) -> Result<usize, StoreError>;
    fn purge_versions_older_than(&self, cutoff: OffsetDateTime) -> Result<usize, StoreError>;
    fn put_keyslot(&self, slot: &Keyslot) -> Result<(), StoreError>;
    fn keyslots(&self) -> Result<Vec<Keyslot>, StoreError>;
}

pub struct SqliteStore<'c> {
    conn: &'c Connection,
    key: &'c DataKey,
}

impl<'c> SqliteStore<'c> {
    pub fn new(conn: &'c Connection, key: &'c DataKey) -> SqliteStore<'c> {
        SqliteStore { conn, key }
    }

    fn entry(&self, name: &CredentialName) -> Result<Option<Entry>, StoreError> {
        let raw = self
            .conn
            .query_row(
                &format!("{ENTRY_SELECT} WHERE name = ?1"),
                params![name.as_str()],
                raw_entry,
            )
            .optional()?;
        raw.map(entry_from_raw).transpose()
    }

    fn require(&self, name: &CredentialName) -> Result<Entry, StoreError> {
        self.entry(name)?.ok_or(StoreError::NotFound)
    }

    fn store_value(&self, entry_id: i64, version: u64, kind: EntryKind, value: &[u8]) -> Vec<u8> {
        match kind {
            EntryKind::Secret => seal(self.key, value, aad(entry_id, version).as_bytes()),
            EntryKind::Setting => value.to_vec(),
        }
    }

    fn load_version(&self, entry: &Entry, version: u64) -> Result<Option<SecretBytes>, StoreError> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value FROM store_versions WHERE entry_id = ?1 AND version = ?2",
                params![entry.id, to_i64(version)?],
                |row| row.get(0),
            )
            .optional()?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        match entry.kind {
            EntryKind::Secret => Ok(Some(open(self.key, &blob, aad(entry.id, version).as_bytes())?)),
            EntryKind::Setting => Ok(Some(SecretBytes::new(blob))),
        }
    }
}

const ENTRY_SELECT: &str = "SELECT id, name, kind, direction, current_version, created, rotated, max_age_days, disabled FROM store_entries";

type RawEntry = (i64, String, String, String, i64, String, String, Option<i64>, i64);

fn raw_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawEntry> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    ))
}

fn entry_from_raw(raw: RawEntry) -> Result<Entry, StoreError> {
    let (id, name, kind, direction, current_version, created, rotated, max_age_days, disabled) = raw;
    Ok(Entry {
        id,
        name: CredentialName::parse(&name).map_err(|_| corrupt("name"))?,
        kind: match kind.as_str() {
            "secret" => EntryKind::Secret,
            "setting" => EntryKind::Setting,
            _ => return Err(corrupt("kind")),
        },
        direction: match direction.as_str() {
            "outbound" => Direction::Outbound,
            "inbound" => Direction::Inbound,
            _ => return Err(corrupt("direction")),
        },
        current_version: u64::try_from(current_version).map_err(|_| corrupt("current_version"))?,
        created: parse_time(&created, "created")?,
        rotated: parse_time(&rotated, "rotated")?,
        max_age_days: max_age_days
            .map(|d| u32::try_from(d).map_err(|_| corrupt("max_age_days")))
            .transpose()?,
        disabled: disabled != 0,
    })
}

fn corrupt(column: &str) -> StoreError {
    StoreError::Corrupt(column.to_string())
}

fn aad(entry_id: i64, version: u64) -> String {
    format!("{entry_id}|{version}")
}

fn to_i64(version: u64) -> Result<i64, StoreError> {
    i64::try_from(version).map_err(|_| corrupt("version"))
}

fn format_time(t: OffsetDateTime) -> Result<String, StoreError> {
    t.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| corrupt("time"))
}

fn parse_time(s: &str, column: &str) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|_| corrupt(column))
}

fn kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Secret => "secret",
        EntryKind::Setting => "setting",
    }
}

fn direction_str(direction: Direction) -> &'static str {
    match direction {
        Direction::Outbound => "outbound",
        Direction::Inbound => "inbound",
    }
}

impl StoreBackend for SqliteStore<'_> {
    fn put(
        &self,
        name: &CredentialName,
        kind: EntryKind,
        direction: Direction,
        value: &[u8],
        max_age_days: Option<u32>,
        source: &CredentialSource,
        now: OffsetDateTime,
    ) -> Result<EntryVersion, StoreError> {
        let source = serde_json::to_string(source).map_err(|_| corrupt("source"))?;
        let tx = begin_nested(self.conn)?;
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM store_entries WHERE name = ?1)",
            params![name.as_str()],
            |row| row.get(0),
        )?;
        if exists {
            return Err(StoreError::Exists);
        }
        let stamp = format_time(now)?;
        self.conn.execute(
            "INSERT INTO store_entries(name, kind, direction, current_version, created, rotated, max_age_days, disabled, source)
             VALUES (?1, ?2, ?3, 1, ?4, ?4, ?5, 0, ?6)",
            params![
                name.as_str(),
                kind_str(kind),
                direction_str(direction),
                stamp,
                max_age_days.map(i64::from),
                source
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        let blob = self.store_value(id, 1, kind, value);
        self.conn.execute(
            "INSERT INTO store_versions(entry_id, version, value, created, retired) VALUES (?1, 1, ?2, ?3, NULL)",
            params![id, blob, stamp],
        )?;
        finish_nested(tx)?;
        Ok(EntryVersion {
            version: 1,
            created: now,
        })
    }

    fn get(&self, name: &CredentialName) -> Result<Option<Entry>, StoreError> {
        self.entry(name)
    }

    fn read_value(&self, name: &CredentialName) -> Result<Option<(u64, SecretBytes)>, StoreError> {
        let Some(entry) = self.entry(name)? else {
            return Ok(None);
        };
        if entry.disabled {
            return Err(StoreError::Disabled);
        }
        match self.load_version(&entry, entry.current_version)? {
            Some(value) => Ok(Some((entry.current_version, value))),
            None => Err(corrupt("current_version")),
        }
    }

    fn read_version(&self, name: &CredentialName, version: u64) -> Result<Option<SecretBytes>, StoreError> {
        let Some(entry) = self.entry(name)? else {
            return Ok(None);
        };
        if entry.disabled {
            return Err(StoreError::Disabled);
        }
        self.load_version(&entry, version)
    }

    fn list(&self) -> Result<Vec<Entry>, StoreError> {
        let mut stmt = self.conn.prepare(&format!("{ENTRY_SELECT} ORDER BY name"))?;
        let raws = stmt.query_map([], raw_entry)?.collect::<Result<Vec<_>, _>>()?;
        raws.into_iter().map(entry_from_raw).collect()
    }

    fn rotate(
        &self,
        name: &CredentialName,
        value: &[u8],
        now: OffsetDateTime,
    ) -> Result<EntryVersion, StoreError> {
        let tx = begin_nested(self.conn)?;
        let entry = self.require(name)?;
        let highest: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM store_versions WHERE entry_id = ?1",
            params![entry.id],
            |row| row.get(0),
        )?;
        let version = u64::try_from(highest).map_err(|_| corrupt("version"))? + 1;
        let stamp = format_time(now)?;
        self.conn.execute(
            "UPDATE store_versions SET retired = ?1 WHERE entry_id = ?2 AND version = ?3",
            params![stamp, entry.id, to_i64(entry.current_version)?],
        )?;
        let blob = self.store_value(entry.id, version, entry.kind, value);
        self.conn.execute(
            "INSERT INTO store_versions(entry_id, version, value, created, retired) VALUES (?1, ?2, ?3, ?4, NULL)",
            params![entry.id, to_i64(version)?, blob, stamp],
        )?;
        self.conn.execute(
            "UPDATE store_entries SET current_version = ?1, rotated = ?2 WHERE id = ?3",
            params![to_i64(version)?, stamp, entry.id],
        )?;
        finish_nested(tx)?;
        Ok(EntryVersion {
            version,
            created: now,
        })
    }

    fn rollback(&self, name: &CredentialName, now: OffsetDateTime) -> Result<EntryVersion, StoreError> {
        let tx = begin_nested(self.conn)?;
        let entry = self.require(name)?;
        let current = to_i64(entry.current_version)?;
        let previous: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT version, created FROM store_versions WHERE entry_id = ?1 AND version < ?2
                 ORDER BY version DESC LIMIT 1",
                params![entry.id, current],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((previous, created)) = previous else {
            return Err(StoreError::NoPrevious);
        };
        let stamp = format_time(now)?;
        self.conn.execute(
            "UPDATE store_versions SET retired = ?1 WHERE entry_id = ?2 AND version = ?3",
            params![stamp, entry.id, current],
        )?;
        self.conn.execute(
            "UPDATE store_versions SET retired = NULL WHERE entry_id = ?1 AND version = ?2",
            params![entry.id, previous],
        )?;
        self.conn.execute(
            "UPDATE store_entries SET current_version = ?1, rotated = ?2 WHERE id = ?3",
            params![previous, stamp, entry.id],
        )?;
        finish_nested(tx)?;
        Ok(EntryVersion {
            version: u64::try_from(previous).map_err(|_| corrupt("version"))?,
            created: parse_time(&created, "created")?,
        })
    }

    fn set_disabled(&self, name: &CredentialName, disabled: bool) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE store_entries SET disabled = ?1 WHERE name = ?2",
            params![i64::from(disabled), name.as_str()],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    fn reclassify_secret(&self, name: &CredentialName, _now: OffsetDateTime) -> Result<usize, StoreError> {
        self.conn.pragma_update(None, "secure_delete", true)?;
        let tx = begin_nested(self.conn)?;
        let entry = self.require(name)?;
        if entry.kind == EntryKind::Secret {
            finish_nested(tx)?;
            return Ok(0);
        }
        let rows = {
            let mut stmt = self
                .conn
                .prepare("SELECT version, value FROM store_versions WHERE entry_id = ?1 ORDER BY version")?;
            stmt.query_map(params![entry.id], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        for (version, plain) in &rows {
            let version_u = u64::try_from(*version).map_err(|_| corrupt("version"))?;
            let sealed = seal(self.key, plain, aad(entry.id, version_u).as_bytes());
            self.conn.execute(
                "UPDATE store_versions SET value = ?1 WHERE entry_id = ?2 AND version = ?3",
                params![sealed, entry.id, version],
            )?;
        }
        self.conn.execute(
            "UPDATE store_entries SET kind = 'secret' WHERE id = ?1",
            params![entry.id],
        )?;
        let opened = tx.is_some();
        finish_nested(tx)?;
        if opened {
            self.conn.execute_batch("VACUUM")?;
        }
        Ok(rows.len())
    }

    fn purge_versions_older_than(&self, cutoff: OffsetDateTime) -> Result<usize, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let mut stmt =
            tx.prepare("SELECT entry_id, version, retired FROM store_versions WHERE retired IS NOT NULL")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut purged = 0;
        for (entry_id, version, retired) in rows {
            if parse_time(&retired, "retired")? < cutoff {
                purged += tx.execute(
                    "DELETE FROM store_versions WHERE entry_id = ?1 AND version = ?2
                     AND version <> (SELECT current_version FROM store_entries WHERE id = ?1)",
                    params![entry_id, version],
                )?;
            }
        }
        tx.commit()?;
        Ok(purged)
    }

    fn put_keyslot(&self, slot: &Keyslot) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO store_keyslots(provider, wrapped, salt, kdf) VALUES (?1, ?2, ?3, ?4)",
            params![slot.provider, slot.wrapped, slot.salt, slot.kdf],
        )?;
        Ok(())
    }

    fn keyslots(&self) -> Result<Vec<Keyslot>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT provider, wrapped, salt, kdf FROM store_keyslots ORDER BY provider")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(Keyslot {
                    provider: row.get(0)?,
                    wrapped: row.get(1)?,
                    salt: row.get(2)?,
                    kdf: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
