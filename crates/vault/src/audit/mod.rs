//! `audit`: append-only, hash-chained audit log with signed checkpoints.

use crate::principals::human_id;
use crate::settings::SettingsError;
use crate::store::{begin_nested, finish_nested};
use cred_mgr_crypto::aead::{DataKey, open, seal};
use cred_mgr_crypto::jwk::PublicJwk;
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_crypto::sign::{SignError, Signer, verify_signature};
use rusqlite::{Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("audit signing failed: {0}")]
    Sign(#[from] SignError),
    #[error("audit chain broken at seq {seq}")]
    Broken { seq: u64 },
    #[error("corrupt audit row: {0}")]
    Corrupt(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    Allowed,
    Denied,
    Error,
}

impl AuditOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditOutcome::Allowed => "allowed",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Error => "error",
        }
    }

    fn from_cell(cell: &str) -> Result<AuditOutcome, AuditError> {
        [AuditOutcome::Allowed, AuditOutcome::Denied, AuditOutcome::Error]
            .into_iter()
            .find(|o| o.as_str() == cell)
            .ok_or_else(|| AuditError::Corrupt(format!("outcome {cell}")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub principal: Option<String>,
    pub actor: String,
    pub action: String,
    pub credential: Option<String>,
    pub holder: Option<String>,
    pub destination: Option<String>,
    pub outcome: AuditOutcome,
    pub instance: Option<String>,
    /// The caller's principal ID when an access token authenticated the request; otherwise `actor` is the caller.
    pub caller: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEntry {
    pub seq: u64,
    pub time: String,
    /// The human principal ID, recorded by the log on every entry; `None` on entries written before it existed.
    pub human: Option<String>,
    pub entry: AuditEntry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub seq: u64,
    pub hash: [u8; 32],
    pub time: String,
    pub signature: Vec<u8>,
    pub alg: String,
}

/// The signed record of where the chain began; erasing it is detected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub created: String,
    pub first_seq: u64,
    pub signature: Vec<u8>,
    pub alg: String,
}

/// The `server_keys` row holding the sealed `(seq, hash)` of the chain head.
pub const HEAD_SEALED_KEY: &str = "audit_head_sealed";

const HEAD_SEALED_AAD: &[u8] = b"cmgr-audit-head-sealed-v1";

pub const CHECKPOINT_EVERY: u64 = 1000;
pub const CHECKPOINT_MAX_AGE_S: i64 = 3600;

const ENTRY_COLUMNS: &str = "seq, time, principal, actor, action, credential, holder, \
                             destination, outcome, instance, prev_hash, hash, human, caller";

/// The `audit` schema version; version 4 added the `human` and `caller` columns.
const SCHEMA_VERSION: i64 = 4;

pub fn migrate(conn: &Connection) -> Result<(), AuditError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_entries(
            seq INTEGER PRIMARY KEY, time TEXT NOT NULL, principal TEXT,
            actor TEXT NOT NULL, action TEXT NOT NULL, credential TEXT,
            holder TEXT, destination TEXT, outcome TEXT NOT NULL, instance TEXT,
            prev_hash BLOB NOT NULL, hash BLOB NOT NULL, human TEXT, caller TEXT);
         CREATE TABLE IF NOT EXISTS audit_checkpoints(
            seq INTEGER PRIMARY KEY, hash BLOB NOT NULL, time TEXT NOT NULL,
            signature BLOB NOT NULL, alg TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS audit_head(
            id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL,
            hash BLOB NOT NULL, time TEXT NOT NULL, signature BLOB NOT NULL,
            alg TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS schema_versions(
            module TEXT PRIMARY KEY, version INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS audit_archive(
            id INTEGER PRIMARY KEY CHECK (id = 1), archived_before INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS audit_origin(
            id INTEGER PRIMARY KEY CHECK (id = 1), created TEXT NOT NULL,
            first_seq INTEGER NOT NULL, signature BLOB NOT NULL, alg TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS server_keys(name TEXT PRIMARY KEY, sealed BLOB NOT NULL);",
    )?;
    let has_human: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit_entries') WHERE name = 'human')",
        [],
        |r| r.get(0),
    )?;
    if !has_human {
        conn.execute_batch(
            "ALTER TABLE audit_entries ADD COLUMN human TEXT;
             ALTER TABLE audit_entries ADD COLUMN caller TEXT;",
        )?;
    }
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES('audit', ?1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        [SCHEMA_VERSION],
    )?;
    Ok(())
}

/// A row exactly as stored, before any interpretation.
struct RawRow {
    seq: u64,
    time: String,
    principal: Option<String>,
    actor: String,
    action: String,
    credential: Option<String>,
    holder: Option<String>,
    destination: Option<String>,
    outcome: String,
    instance: Option<String>,
    prev_hash: Vec<u8>,
    hash: Vec<u8>,
    human: Option<String>,
    caller: Option<String>,
}

impl RawRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<RawRow> {
        Ok(RawRow {
            seq: seq_cell(row, 0)?,
            time: row.get(1)?,
            principal: row.get(2)?,
            actor: row.get(3)?,
            action: row.get(4)?,
            credential: row.get(5)?,
            holder: row.get(6)?,
            destination: row.get(7)?,
            outcome: row.get(8)?,
            instance: row.get(9)?,
            prev_hash: row.get(10)?,
            hash: row.get(11)?,
            human: row.get(12)?,
            caller: row.get(13)?,
        })
    }

    fn chain_hash(&self, key: &DataKey) -> Result<[u8; 32], AuditError> {
        Ok(chain_hash(key, &self.prev_hash, &canonical(self.cells())?))
    }

    fn cells(&self) -> Cells<'_> {
        Cells {
            seq: self.seq,
            time: &self.time,
            principal: self.principal.as_deref(),
            actor: &self.actor,
            action: &self.action,
            credential: self.credential.as_deref(),
            holder: self.holder.as_deref(),
            destination: self.destination.as_deref(),
            outcome: &self.outcome,
            instance: self.instance.as_deref(),
            human: self.human.as_deref(),
            caller: self.caller.as_deref(),
        }
    }

    fn into_stored(self) -> Result<StoredEntry, AuditError> {
        let outcome = AuditOutcome::from_cell(&self.outcome)?;
        Ok(StoredEntry {
            seq: self.seq,
            time: self.time,
            human: self.human,
            entry: AuditEntry {
                principal: self.principal,
                actor: self.actor,
                action: self.action,
                credential: self.credential,
                holder: self.holder,
                destination: self.destination,
                outcome,
                instance: self.instance,
                caller: self.caller,
            },
        })
    }
}

struct Cells<'a> {
    seq: u64,
    time: &'a str,
    principal: Option<&'a str>,
    actor: &'a str,
    action: &'a str,
    credential: Option<&'a str>,
    holder: Option<&'a str>,
    destination: Option<&'a str>,
    outcome: &'a str,
    instance: Option<&'a str>,
    human: Option<&'a str>,
    caller: Option<&'a str>,
}

fn opt_value(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |s| Value::String(s.to_owned()))
}

fn canonical(c: Cells<'_>) -> Result<Vec<u8>, AuditError> {
    let mut map = Map::new();
    map.insert("action".into(), Value::String(c.action.to_owned()));
    map.insert("actor".into(), Value::String(c.actor.to_owned()));
    map.insert("credential".into(), opt_value(c.credential));
    map.insert("destination".into(), opt_value(c.destination));
    map.insert("holder".into(), opt_value(c.holder));
    map.insert("instance".into(), opt_value(c.instance));
    map.insert("outcome".into(), Value::String(c.outcome.to_owned()));
    map.insert("principal".into(), opt_value(c.principal));
    map.insert("seq".into(), Value::from(c.seq));
    map.insert("time".into(), Value::String(c.time.to_owned()));
    // Added in schema version 4: hashed only when present, so entries written before keep their hash.
    if let Some(human) = c.human {
        map.insert("human".into(), Value::String(human.to_owned()));
    }
    if let Some(caller) = c.caller {
        map.insert("caller".into(), Value::String(caller.to_owned()));
    }
    serde_json::to_vec(&map).map_err(|e| AuditError::Corrupt(format!("canonical form: {e}")))
}

fn chain_hash(key: &DataKey, prev_hash: &[u8], canonical: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(prev_hash.len() + canonical.len());
    data.extend_from_slice(prev_hash);
    data.extend_from_slice(canonical);
    keyed_hash(key, &data)
}

fn checkpoint_message(seq: u64, hash: &[u8], time: &str) -> Vec<u8> {
    format!("cmgr-audit-checkpoint-v1|{seq}|{}|{time}", hex::encode(hash)).into_bytes()
}

fn head_message(seq: u64, hash: &[u8], time: &str) -> Vec<u8> {
    format!("cmgr-audit-head-v1|{seq}|{}|{time}", hex::encode(hash)).into_bytes()
}

fn origin_message(first_seq: u64, created: &str) -> Vec<u8> {
    format!("cmgr-audit-origin-v1|{first_seq}|{created}").into_bytes()
}

fn rfc3339(t: OffsetDateTime) -> Result<String, AuditError> {
    t.format(&Rfc3339)
        .map_err(|e| AuditError::Corrupt(format!("time: {e}")))
}

fn seq_cell(row: &Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    let raw: i64 = row.get(idx)?;
    u64::try_from(raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Integer, Box::new(e))
    })
}

fn hash_array(cell: Vec<u8>, what: &str) -> Result<[u8; 32], AuditError> {
    <[u8; 32]>::try_from(cell).map_err(|_| AuditError::Corrupt(format!("{what} length")))
}

/// The `audit_checkpoint_every` setting, or `CHECKPOINT_EVERY` when it is missing or invalid.
fn configured_checkpoint_every(conn: &Connection) -> u64 {
    match crate::settings::SettingsStore::new(conn).get("audit_checkpoint_every") {
        Ok(Some(setting)) => setting
            .value
            .as_u64()
            .filter(|n| *n >= 1)
            .unwrap_or(CHECKPOINT_EVERY),
        Ok(None) | Err(SettingsError::Db(_) | SettingsError::Json(_)) => CHECKPOINT_EVERY,
        Err(_) => CHECKPOINT_EVERY,
    }
}

pub struct AuditLog<'c> {
    conn: &'c Connection,
    chain_key: &'c DataKey,
    signer: &'c dyn Signer,
    checkpoint_every: u64,
}

impl<'c> AuditLog<'c> {
    pub fn new(
        conn: &'c Connection,
        chain_key: &'c DataKey,
        signer: &'c dyn Signer,
        checkpoint_every: u64,
    ) -> AuditLog<'c> {
        let checkpoint_every = if checkpoint_every == 0 {
            configured_checkpoint_every(conn)
        } else {
            checkpoint_every
        };
        AuditLog {
            conn,
            chain_key,
            signer,
            checkpoint_every,
        }
    }

    pub fn append(&self, entry: &AuditEntry, now: OffsetDateTime) -> Result<u64, AuditError> {
        let tx = begin_nested(self.conn)?;
        let seq = self.write(self.conn, entry, now)?;
        finish_nested(tx)?;
        Ok(seq)
    }

    /// Appends inside the caller's transaction; its commit or rollback decides whether the entry stays.
    pub fn append_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        entry: &AuditEntry,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        self.write(tx, entry, now)
    }

    fn write(&self, conn: &Connection, entry: &AuditEntry, now: OffsetDateTime) -> Result<u64, AuditError> {
        let (seq, prev_hash) = match head(conn)? {
            Some(h) => (h.seq + 1, h.hash.to_vec()),
            None => {
                let max: Option<i64> =
                    conn.query_row("SELECT MAX(seq) FROM audit_entries", [], |r| r.get(0))?;
                match max {
                    Some(m) => {
                        return Err(AuditError::Broken {
                            seq: u64::try_from(m).map_err(|_| AuditError::Corrupt("seq".into()))?,
                        });
                    }
                    None => {
                        if origin(conn)?.is_some() || sealed_head(conn)?.is_some() {
                            return Err(AuditError::Broken { seq: 0 });
                        }
                        (1, vec![0u8; 32])
                    }
                }
            }
        };
        let time = rfc3339(now)?;
        let human = human_id(conn)
            .map_err(|e| AuditError::Corrupt(format!("human principal: {e}")))?
            .map(String::from);
        let canon = canonical(Cells {
            seq,
            time: &time,
            principal: entry.principal.as_deref(),
            actor: &entry.actor,
            action: &entry.action,
            credential: entry.credential.as_deref(),
            holder: entry.holder.as_deref(),
            destination: entry.destination.as_deref(),
            outcome: entry.outcome.as_str(),
            instance: entry.instance.as_deref(),
            human: human.as_deref(),
            caller: entry.caller.as_deref(),
        })?;
        let hash = chain_hash(self.chain_key, &prev_hash, &canon);
        conn.execute(
            "INSERT INTO audit_entries(seq, time, principal, actor, action, credential, holder,
                destination, outcome, instance, prev_hash, hash, human, caller)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            rusqlite::params![
                seq as i64,
                time,
                entry.principal,
                entry.actor,
                entry.action,
                entry.credential,
                entry.holder,
                entry.destination,
                entry.outcome.as_str(),
                entry.instance,
                prev_hash,
                hash.to_vec(),
                human,
                entry.caller,
            ],
        )?;
        if seq == 1 && origin(conn)?.is_none() {
            insert_origin(conn, self.signer, 1, &time)?;
        }
        if seq % self.checkpoint_every == 0 || self.checkpoint_is_stale(conn, now)? {
            let message = checkpoint_message(seq, &hash, &time);
            let signature = self.signer.sign(&message)?;
            conn.execute(
                "INSERT INTO audit_checkpoints(seq, hash, time, signature, alg)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    seq as i64,
                    hash.to_vec(),
                    time,
                    signature,
                    self.signer.alg().jws_alg()
                ],
            )?;
        }
        let head_sig = self.signer.sign(&head_message(seq, &hash, &time))?;
        conn.execute(
            "INSERT INTO audit_head(id, seq, hash, time, signature, alg)
             VALUES(1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash,
                time = excluded.time, signature = excluded.signature, alg = excluded.alg",
            rusqlite::params![
                seq as i64,
                hash.to_vec(),
                time,
                head_sig,
                self.signer.alg().jws_alg()
            ],
        )?;
        put_sealed_head(conn, self.chain_key, seq, &hash)?;
        Ok(seq)
    }

    fn checkpoint_is_stale(&self, conn: &Connection, now: OffsetDateTime) -> Result<bool, AuditError> {
        let reference: Option<String> = conn
            .query_row(
                "SELECT time FROM audit_checkpoints ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let reference = match reference {
            Some(t) => t,
            None => conn.query_row("SELECT time FROM audit_entries WHERE seq = 1", [], |r| r.get(0))?,
        };
        let since = OffsetDateTime::parse(&reference, &Rfc3339)
            .map_err(|e| AuditError::Corrupt(format!("time: {e}")))?;
        Ok(now - since >= Duration::seconds(CHECKPOINT_MAX_AGE_S))
    }
}

pub fn verify_chain(
    conn: &Connection,
    chain_key: &DataKey,
    vault_jwk: &PublicJwk,
) -> Result<u64, AuditError> {
    let mut stmt = conn.prepare(&format!("SELECT {ENTRY_COLUMNS} FROM audit_entries ORDER BY seq"))?;
    let rows = stmt.query_map([], RawRow::read)?;
    let mut expected: u64 = 0;
    let mut previous = vec![0u8; 32];
    for row in rows {
        let row = row?;
        expected += 1;
        if row.seq != expected {
            return Err(AuditError::Broken { seq: expected });
        }
        let linked = constant_time_eq(&row.prev_hash, &previous);
        let intact = constant_time_eq(&row.chain_hash(chain_key)?, &row.hash);
        if !(linked && intact) {
            return Err(AuditError::Broken { seq: row.seq });
        }
        previous = row.hash;
    }
    for cp in checkpoints(conn)? {
        let stored: Option<Vec<u8>> = conn
            .query_row(
                "SELECT hash FROM audit_entries WHERE seq = ?1",
                [cp.seq as i64],
                |r| r.get(0),
            )
            .optional()?;
        let named = stored.is_some_and(|h| constant_time_eq(&h, &cp.hash));
        let message = checkpoint_message(cp.seq, &cp.hash, &cp.time);
        if !named || verify_signature(vault_jwk, &message, &cp.signature).is_err() {
            return Err(AuditError::Broken { seq: cp.seq });
        }
    }
    let origin_row = origin(conn)?;
    let sealed = sealed_head(conn)?;
    let Some(h) = head(conn)? else {
        return if expected == 0 && origin_row.is_none() && sealed.is_none() {
            Ok(0)
        } else {
            Err(AuditError::Broken { seq: expected })
        };
    };
    let message = head_message(h.seq, &h.hash, &h.time);
    let signed = verify_signature(vault_jwk, &message, &h.signature).is_ok();
    if !signed || h.seq != expected || !constant_time_eq(&h.hash, &previous) {
        return Err(AuditError::Broken { seq: h.seq });
    }
    let sealed_matches = sealed
        .and_then(|blob| open(chain_key, &blob, HEAD_SEALED_AAD).ok())
        .is_some_and(|plain| {
            let plain = plain.expose();
            plain.len() == 40 && plain[..8] == h.seq.to_be_bytes() && constant_time_eq(&plain[8..], &h.hash)
        });
    if !sealed_matches {
        return Err(AuditError::Broken { seq: h.seq });
    }
    let origin_ok = origin_row.is_some_and(|o| {
        o.first_seq == 1
            && verify_signature(vault_jwk, &origin_message(o.first_seq, &o.created), &o.signature).is_ok()
    });
    if !origin_ok {
        return Err(AuditError::Broken { seq: 0 });
    }
    Ok(expected)
}

pub fn origin(conn: &Connection) -> Result<Option<Origin>, AuditError> {
    let row: Option<(String, i64, Vec<u8>, String)> = conn
        .query_row(
            "SELECT created, first_seq, signature, alg FROM audit_origin WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    row.map(|(created, first_seq, signature, alg)| {
        Ok(Origin {
            created,
            first_seq: u64::try_from(first_seq).map_err(|_| AuditError::Corrupt("seq".into()))?,
            signature,
            alg,
        })
    })
    .transpose()
}

fn insert_origin(
    conn: &Connection,
    signer: &dyn Signer,
    first_seq: u64,
    created: &str,
) -> Result<(), AuditError> {
    let signature = signer.sign(&origin_message(first_seq, created))?;
    conn.execute(
        "INSERT INTO audit_origin(id, created, first_seq, signature, alg) VALUES(1, ?1, ?2, ?3, ?4)",
        rusqlite::params![created, first_seq as i64, signature, signer.alg().jws_alg()],
    )?;
    Ok(())
}

fn sealed_head(conn: &Connection) -> Result<Option<Vec<u8>>, AuditError> {
    Ok(conn
        .query_row(
            "SELECT sealed FROM server_keys WHERE name = ?1",
            [HEAD_SEALED_KEY],
            |r| r.get(0),
        )
        .optional()?)
}

fn put_sealed_head(conn: &Connection, key: &DataKey, seq: u64, hash: &[u8]) -> Result<(), AuditError> {
    let mut plain = Vec::with_capacity(8 + hash.len());
    plain.extend_from_slice(&seq.to_be_bytes());
    plain.extend_from_slice(hash);
    let sealed = seal(key, &plain, HEAD_SEALED_AAD);
    conn.execute(
        "INSERT INTO server_keys(name, sealed) VALUES(?1, ?2)
         ON CONFLICT(name) DO UPDATE SET sealed = excluded.sealed",
        rusqlite::params![HEAD_SEALED_KEY, sealed],
    )?;
    Ok(())
}

/// Brings a store made before the origin record up to date; `true` when it wrote anything.
pub fn ensure_origin(
    conn: &Connection,
    chain_key: &DataKey,
    signer: &dyn Signer,
    now: OffsetDateTime,
) -> Result<bool, AuditError> {
    if origin(conn)?.is_some() {
        return Ok(false);
    }
    let min: Option<i64> = conn.query_row("SELECT MIN(seq) FROM audit_entries", [], |r| r.get(0))?;
    let Some(h) = head(conn)? else {
        return if min.is_none() {
            Err(AuditError::Broken { seq: 0 })
        } else {
            Ok(false)
        };
    };
    let first_seq = match min {
        Some(m) => u64::try_from(m).map_err(|_| AuditError::Corrupt("seq".into()))?,
        None => 1,
    };
    let created = rfc3339(now)?;
    let tx = begin_nested(conn)?;
    insert_origin(conn, signer, first_seq, &created)?;
    if sealed_head(conn)?.is_none() {
        put_sealed_head(conn, chain_key, h.seq, &h.hash)?;
    }
    finish_nested(tx)?;
    Ok(true)
}

type HeadRow = (i64, Vec<u8>, String, Vec<u8>, String);

pub fn head(conn: &Connection) -> Result<Option<Checkpoint>, AuditError> {
    let row: Option<HeadRow> = conn
        .query_row(
            "SELECT seq, hash, time, signature, alg FROM audit_head WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    row.map(|(seq, hash, time, signature, alg)| {
        Ok(Checkpoint {
            seq: u64::try_from(seq).map_err(|_| AuditError::Corrupt("seq".into()))?,
            hash: hash_array(hash, "head hash")?,
            time,
            signature,
            alg,
        })
    })
    .transpose()
}

pub fn list(conn: &Connection, after_seq: u64, limit: u32) -> Result<Vec<StoredEntry>, AuditError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {ENTRY_COLUMNS} FROM audit_entries WHERE seq > ?1 ORDER BY seq LIMIT ?2"
    ))?;
    let rows = stmt.query_map(rusqlite::params![after_seq as i64, limit], RawRow::read)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?.into_stored()?);
    }
    Ok(out)
}

pub fn checkpoints(conn: &Connection) -> Result<Vec<Checkpoint>, AuditError> {
    let mut stmt =
        conn.prepare("SELECT seq, hash, time, signature, alg FROM audit_checkpoints ORDER BY seq")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (seq, hash, time, signature, alg) = row?;
        let seq = u64::try_from(seq).map_err(|_| AuditError::Corrupt("seq".into()))?;
        out.push(Checkpoint {
            seq,
            hash: hash_array(hash, "checkpoint hash")?,
            time,
            signature,
            alg,
        });
    }
    Ok(out)
}

fn row_line(row: &RawRow) -> Result<String, AuditError> {
    let mut obj = Map::new();
    obj.insert("seq".into(), Value::from(row.seq));
    obj.insert("time".into(), Value::String(row.time.clone()));
    obj.insert("principal".into(), opt_value(row.principal.as_deref()));
    obj.insert("actor".into(), Value::String(row.actor.clone()));
    obj.insert("action".into(), Value::String(row.action.clone()));
    obj.insert("credential".into(), opt_value(row.credential.as_deref()));
    obj.insert("holder".into(), opt_value(row.holder.as_deref()));
    obj.insert("destination".into(), opt_value(row.destination.as_deref()));
    obj.insert("outcome".into(), Value::String(row.outcome.clone()));
    obj.insert("instance".into(), opt_value(row.instance.as_deref()));
    obj.insert("prev_hash".into(), Value::String(hex::encode(&row.prev_hash)));
    obj.insert("hash".into(), Value::String(hex::encode(&row.hash)));
    obj.insert("human".into(), opt_value(row.human.as_deref()));
    obj.insert("caller".into(), opt_value(row.caller.as_deref()));
    serde_json::to_string(&obj).map_err(|e| AuditError::Corrupt(format!("export: {e}")))
}

fn row_time(row: &RawRow) -> Result<OffsetDateTime, AuditError> {
    OffsetDateTime::parse(&row.time, &Rfc3339).map_err(|e| AuditError::Corrupt(format!("time: {e}")))
}

pub fn export_jsonl(conn: &Connection, before: OffsetDateTime) -> Result<String, AuditError> {
    let mut stmt = conn.prepare(&format!("SELECT {ENTRY_COLUMNS} FROM audit_entries ORDER BY seq"))?;
    let rows = stmt.query_map([], RawRow::read)?;
    let mut out = String::new();
    for row in rows {
        let row = row?;
        if row_time(&row)? >= before {
            continue;
        }
        out.push_str(&row_line(&row)?);
        out.push('\n');
    }
    Ok(out)
}

/// The first seq not yet archived; `1` when nothing has been archived.
pub fn archived_before(conn: &Connection) -> Result<u64, AuditError> {
    let raw: Option<i64> = conn
        .query_row(
            "SELECT archived_before FROM audit_archive WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(n) => u64::try_from(n).map_err(|_| AuditError::Corrupt("archived_before".into())),
        None => Ok(1),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveBatch {
    pub jsonl: String,
    pub count: u64,
    pub next_seq: u64,
}

/// The unarchived rows older than `before`, as one contiguous seq range.
pub fn export_unarchived(conn: &Connection, before: OffsetDateTime) -> Result<ArchiveBatch, AuditError> {
    let start = archived_before(conn)?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {ENTRY_COLUMNS} FROM audit_entries WHERE seq >= ?1 ORDER BY seq"
    ))?;
    let rows = stmt.query_map([start as i64], RawRow::read)?;
    let mut batch = ArchiveBatch {
        jsonl: String::new(),
        count: 0,
        next_seq: start,
    };
    for row in rows {
        let row = row?;
        if row_time(&row)? >= before {
            break;
        }
        batch.jsonl.push_str(&row_line(&row)?);
        batch.jsonl.push('\n');
        batch.count += 1;
        batch.next_seq = row.seq + 1;
    }
    Ok(batch)
}

/// Record that every seq below `next_seq` is archived; the marker never moves back.
pub fn mark_archived(conn: &Connection, next_seq: u64) -> Result<(), AuditError> {
    conn.execute(
        "INSERT INTO audit_archive(id, archived_before) VALUES(1, ?1)
         ON CONFLICT(id) DO UPDATE SET archived_before = MAX(archived_before, excluded.archived_before)",
        [next_seq as i64],
    )?;
    Ok(())
}
