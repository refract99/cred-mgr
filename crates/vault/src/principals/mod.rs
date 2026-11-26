//! `principals`: enrollment codes, enrollment, fingerprint confirmation and revocation.
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::jwk::{PublicJwk, jwk_alg, jwk_thumbprint};
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_protocol::api::EnrollStatus;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind, UserId};
use rusqlite::{Connection, OptionalExtension, Row, params};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::store::{begin_nested, finish_nested};

#[derive(Debug, thiserror::Error)]
pub enum PrincipalError {
    #[error("principal database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("enrollment code unknown")]
    CodeUnknown,
    #[error("enrollment code already used")]
    CodeUsed,
    #[error("enrollment code expired")]
    CodeExpired,
    #[error("unsupported public key")]
    Key,
    #[error("fingerprint does not match")]
    FingerprintMismatch,
    #[error("principal not found")]
    NotFound,
    #[error("principal not active")]
    NotActive,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("corrupt principal row: {0}")]
    Corrupt(String),
}

pub const ENROLL_CODE_TTL_S: i64 = 900;
pub const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const CODE_LEN: usize = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub id: PrincipalId,
    pub kind: PrincipalKind,
    /// The human principal this admin device or holder belongs to.
    pub human: UserId,
    pub name: String,
    pub host: String,
    pub public_jwk: PublicJwk,
    pub fingerprint: String,
    pub status: EnrollStatus,
    pub created: OffsetDateTime,
    pub confirmed: Option<OffsetDateTime>,
    pub revoked: Option<OffsetDateTime>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentCode {
    pub code: String,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for EnrollmentCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentCode")
            .field("code", &format_args!("[REDACTED]"))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn corrupt(what: &str) -> PrincipalError {
    PrincipalError::Corrupt(what.to_string())
}

fn fmt_time(t: OffsetDateTime) -> Result<String, PrincipalError> {
    t.format(&Rfc3339).map_err(|_| corrupt("time"))
}

fn parse_time(s: &str) -> Result<OffsetDateTime, PrincipalError> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|_| corrupt("time"))
}

fn kind_str(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::Admin => "admin",
        PrincipalKind::Holder => "holder",
        PrincipalKind::Proxy => "proxy",
    }
}

fn parse_kind(s: &str) -> Result<PrincipalKind, PrincipalError> {
    match s {
        "admin" => Ok(PrincipalKind::Admin),
        "holder" => Ok(PrincipalKind::Holder),
        "proxy" => Ok(PrincipalKind::Proxy),
        _ => Err(corrupt("kind")),
    }
}

fn status_str(status: EnrollStatus) -> &'static str {
    match status {
        EnrollStatus::Pending => "pending",
        EnrollStatus::Confirmed => "confirmed",
        EnrollStatus::Revoked => "revoked",
    }
}

fn parse_status(s: &str) -> Result<EnrollStatus, PrincipalError> {
    match s {
        "pending" => Ok(EnrollStatus::Pending),
        "confirmed" => Ok(EnrollStatus::Confirmed),
        "revoked" => Ok(EnrollStatus::Revoked),
        _ => Err(corrupt("status")),
    }
}

/// The `principals` schema version this code writes; version 2 added the human principal.
const SCHEMA_VERSION: i64 = 2;

/// Forward-only: the version 1 tables, then version 2 adds the one human principal and links every
/// admin device and holder to it. A new store gets its human principal here, during `init`.
pub fn migrate(conn: &Connection) -> Result<(), PrincipalError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS principals_codes(
            code_hash BLOB PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            created TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS principals_records(
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            public_jwk TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            status TEXT NOT NULL,
            created TEXT NOT NULL,
            confirmed TEXT,
            revoked TEXT
        );
        CREATE TABLE IF NOT EXISTS schema_versions(
            module TEXT PRIMARY KEY,
            version INTEGER NOT NULL
        );",
    )?;
    let stored: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module = 'principals'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if stored.unwrap_or(0) >= SCHEMA_VERSION {
        return Ok(());
    }
    let tx = begin_nested(conn)?;
    conn.execute_batch(
        "ALTER TABLE principals_records ADD COLUMN human_id TEXT;
         CREATE TABLE principals_humans(id TEXT PRIMARY KEY);",
    )?;
    let human = UserId::new();
    conn.execute(
        "INSERT INTO principals_humans(id) VALUES (?1)",
        params![human.as_str()],
    )?;
    conn.execute(
        "UPDATE principals_records SET human_id = ?1",
        params![human.as_str()],
    )?;
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES ('principals', ?1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        params![SCHEMA_VERSION],
    )?;
    finish_nested(tx)?;
    Ok(())
}

/// The human principal every admin device and holder belongs to; `None` before the version 2 migration.
pub fn human_id(conn: &Connection) -> Result<Option<UserId>, PrincipalError> {
    let migrated: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'principals_humans')",
        [],
        |r| r.get(0),
    )?;
    if !migrated {
        return Ok(None);
    }
    let id: Option<String> = conn
        .query_row("SELECT id FROM principals_humans ORDER BY id LIMIT 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    id.map(|id| UserId::parse(&id).map_err(|_| corrupt("human id")))
        .transpose()
}

pub fn issue_enrollment_code(
    conn: &Connection,
    hash_key: &DataKey,
    kind: PrincipalKind,
    name: &str,
    now: OffsetDateTime,
    ttl_s: i64,
) -> Result<EnrollmentCode, PrincipalError> {
    if name.is_empty() {
        return Err(PrincipalError::Invalid("name".into()));
    }
    let random = DataKey::generate();
    let code: String = random
        .expose()
        .iter()
        .take(CODE_LEN)
        .map(|b| char::from(CODE_ALPHABET[usize::from(b % 32)]))
        .collect();
    let expires_at = now + Duration::seconds(ttl_s);
    conn.execute(
        "INSERT INTO principals_codes(code_hash, kind, name, created, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            keyed_hash(hash_key, code.as_bytes()).to_vec(),
            kind_str(kind),
            name,
            fmt_time(now)?,
            fmt_time(expires_at)?,
        ],
    )?;
    Ok(EnrollmentCode { code, expires_at })
}

pub fn enroll(
    conn: &Connection,
    hash_key: &DataKey,
    code: &str,
    public_jwk: &PublicJwk,
    host: &str,
    now: OffsetDateTime,
) -> Result<Principal, PrincipalError> {
    let normalized = code.trim().to_uppercase();
    let code_hash = keyed_hash(hash_key, normalized.as_bytes()).to_vec();
    let row: Option<(String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT kind, name, expires_at, used_at FROM principals_codes WHERE code_hash = ?1",
            params![code_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((kind, name, expires_at, used_at)) = row else {
        return Err(PrincipalError::CodeUnknown);
    };
    if used_at.is_some() {
        return Err(PrincipalError::CodeUsed);
    }
    if now >= parse_time(&expires_at)? {
        return Err(PrincipalError::CodeExpired);
    }
    if jwk_alg(public_jwk).is_err() {
        return Err(PrincipalError::Key);
    }
    if host.is_empty() {
        return Err(PrincipalError::Invalid("host".into()));
    }
    let kind = parse_kind(&kind)?;
    let human = human_id(conn)?.ok_or_else(|| corrupt("no human principal"))?;
    let principal = Principal {
        id: PrincipalId::new(kind),
        kind,
        human,
        name,
        host: host.to_string(),
        public_jwk: public_jwk.clone(),
        fingerprint: jwk_thumbprint(public_jwk),
        status: EnrollStatus::Pending,
        created: now,
        confirmed: None,
        revoked: None,
    };
    let jwk_json = serde_json::to_string(public_jwk).map_err(|_| corrupt("public_jwk"))?;
    let now_text = fmt_time(now)?;
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE principals_codes SET used_at = ?1 WHERE code_hash = ?2",
        params![now_text, code_hash],
    )?;
    tx.execute(
        "INSERT INTO principals_records(id, kind, name, host, public_jwk, fingerprint, status, created, human_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            principal.id.as_str(),
            kind_str(kind),
            principal.name,
            principal.host,
            jwk_json,
            principal.fingerprint,
            status_str(EnrollStatus::Pending),
            now_text,
            principal.human.as_str(),
        ],
    )?;
    tx.commit()?;
    Ok(principal)
}

pub fn confirm_fingerprint(
    conn: &Connection,
    id: &PrincipalId,
    fingerprint: &str,
    now: OffsetDateTime,
) -> Result<Principal, PrincipalError> {
    let store = PrincipalStore::new(conn);
    let principal = store.get(id)?;
    match principal.status {
        EnrollStatus::Revoked => return Err(PrincipalError::NotActive),
        EnrollStatus::Confirmed => return Ok(principal),
        EnrollStatus::Pending => {}
    }
    if !constant_time_eq(fingerprint.as_bytes(), principal.fingerprint.as_bytes()) {
        return Err(PrincipalError::FingerprintMismatch);
    }
    conn.execute(
        "UPDATE principals_records SET status = ?1, confirmed = ?2 WHERE id = ?3",
        params![status_str(EnrollStatus::Confirmed), fmt_time(now)?, id.as_str()],
    )?;
    store.get(id)
}

pub fn revoke_principal(
    conn: &Connection,
    id: &PrincipalId,
    now: OffsetDateTime,
) -> Result<Principal, PrincipalError> {
    let store = PrincipalStore::new(conn);
    let principal = store.get(id)?;
    if principal.status == EnrollStatus::Revoked {
        return Ok(principal);
    }
    conn.execute(
        "UPDATE principals_records SET status = ?1, revoked = ?2 WHERE id = ?3",
        params![status_str(EnrollStatus::Revoked), fmt_time(now)?, id.as_str()],
    )?;
    store.get(id)
}

pub struct PrincipalStore<'c> {
    conn: &'c Connection,
}

const COLUMNS: &str =
    "id, kind, name, host, public_jwk, fingerprint, status, created, confirmed, revoked, human_id";

fn row_to_principal(row: &Row<'_>) -> Result<Principal, PrincipalError> {
    let id: String = row.get(0)?;
    let kind: String = row.get(1)?;
    let jwk: String = row.get(4)?;
    let status: String = row.get(6)?;
    let created: String = row.get(7)?;
    let confirmed: Option<String> = row.get(8)?;
    let revoked: Option<String> = row.get(9)?;
    let human: Option<String> = row.get(10)?;
    Ok(Principal {
        id: PrincipalId::parse(&id).map_err(|_| corrupt("id"))?,
        kind: parse_kind(&kind)?,
        human: human
            .and_then(|h| UserId::parse(&h).ok())
            .ok_or_else(|| corrupt("human_id"))?,
        name: row.get(2)?,
        host: row.get(3)?,
        public_jwk: serde_json::from_str(&jwk).map_err(|_| corrupt("public_jwk"))?,
        fingerprint: row.get(5)?,
        status: parse_status(&status)?,
        created: parse_time(&created)?,
        confirmed: confirmed.as_deref().map(parse_time).transpose()?,
        revoked: revoked.as_deref().map(parse_time).transpose()?,
    })
}

impl<'c> PrincipalStore<'c> {
    pub fn new(conn: &'c Connection) -> PrincipalStore<'c> {
        PrincipalStore { conn }
    }

    pub fn get(&self, id: &PrincipalId) -> Result<Principal, PrincipalError> {
        let sql = format!("SELECT {COLUMNS} FROM principals_records WHERE id = ?1");
        let principal = self
            .conn
            .query_row(&sql, params![id.as_str()], |r| Ok(row_to_principal(r)))
            .optional()?;
        match principal {
            Some(p) => p,
            None => Err(PrincipalError::NotFound),
        }
    }

    pub fn list(&self) -> Result<Vec<Principal>, PrincipalError> {
        let sql = format!("SELECT {COLUMNS} FROM principals_records ORDER BY created, id");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| Ok(row_to_principal(r)))?;
        rows.map(|r| r?).collect()
    }

    pub fn active_by_id(&self, id: &PrincipalId) -> Result<Principal, PrincipalError> {
        let principal = self.get(id)?;
        match principal.status {
            EnrollStatus::Confirmed => Ok(principal),
            EnrollStatus::Pending | EnrollStatus::Revoked => Err(PrincipalError::NotActive),
        }
    }

    pub fn check_host(&self, principal: &Principal, host: &str) -> bool {
        principal.host == host
    }

    pub fn revoke_all_admins(&self, now: OffsetDateTime) -> Result<usize, PrincipalError> {
        let changed = self.conn.execute(
            "UPDATE principals_records SET status = ?1, revoked = ?2
             WHERE kind = ?3 AND status != ?1",
            params![
                status_str(EnrollStatus::Revoked),
                fmt_time(now)?,
                kind_str(PrincipalKind::Admin)
            ],
        )?;
        Ok(changed)
    }
}
