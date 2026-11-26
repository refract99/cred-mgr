//! `grants`: holder records, grants with destinations, inventory and readable counts.
use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, HolderKind, HolderRecord, InventoryCredential, InventoryRow,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::principals::PrincipalError;
use crate::store::{StoreError, begin_nested, finish_nested};

#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    #[error("grants database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("already exists")]
    Exists,
    #[error("unknown holder")]
    UnknownHolder,
    #[error("not found")]
    NotFound,
    #[error("holder still has grants")]
    HasGrants,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("corrupt grants row: {0}")]
    Corrupt(String),
}

pub const COMMANDS_IN_AGENT_TOML: &str = "commands are set in agent.toml";

pub fn migrate(conn: &Connection) -> Result<(), GrantError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS grants_holders(
            name TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL,
            env_path TEXT NOT NULL, mode TEXT NOT NULL, reload_cmd TEXT,
            health_cmd TEXT, principal_id TEXT, created TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS grants_grants(
            holder TEXT NOT NULL, credential TEXT NOT NULL, mode TEXT NOT NULL,
            created TEXT NOT NULL, PRIMARY KEY(holder, credential));
         CREATE TABLE IF NOT EXISTS grants_destinations(
            holder TEXT NOT NULL, credential TEXT NOT NULL, position INTEGER NOT NULL,
            spec TEXT NOT NULL, PRIMARY KEY(holder, credential, position));
         CREATE TABLE IF NOT EXISTS grants_revoked(
            holder TEXT NOT NULL, credential TEXT NOT NULL, revoked_at TEXT NOT NULL,
            PRIMARY KEY(holder, credential));
         CREATE TABLE IF NOT EXISTS schema_versions(
            module TEXT PRIMARY KEY, version INTEGER NOT NULL);",
    )?;
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES('grants', 1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        [],
    )?;
    clear_holder_commands(conn)?;
    Ok(())
}

pub fn clear_holder_commands(conn: &Connection) -> Result<usize, GrantError> {
    Ok(conn.execute(
        "UPDATE grants_holders SET reload_cmd = NULL, health_cmd = NULL
         WHERE reload_cmd IS NOT NULL OR health_cmd IS NOT NULL",
        [],
    )?)
}

fn corrupt<E: std::fmt::Display>(what: &str, e: E) -> GrantError {
    GrantError::Corrupt(format!("{what}: {e}"))
}

fn kind_text(kind: HolderKind) -> &'static str {
    match kind {
        HolderKind::Profile => "profile",
        HolderKind::Service => "service",
    }
}

fn parse_kind(s: &str) -> Result<HolderKind, GrantError> {
    match s {
        "profile" => Ok(HolderKind::Profile),
        "service" => Ok(HolderKind::Service),
        other => Err(GrantError::Corrupt(format!("kind {other}"))),
    }
}

fn mode_text(mode: DeliveryMode) -> &'static str {
    match mode {
        DeliveryMode::Render => "render",
        DeliveryMode::Exec => "exec",
    }
}

fn parse_mode(s: &str) -> Result<DeliveryMode, GrantError> {
    match s {
        "render" => Ok(DeliveryMode::Render),
        "exec" => Ok(DeliveryMode::Exec),
        other => Err(GrantError::Corrupt(format!("mode {other}"))),
    }
}

fn time_text(t: OffsetDateTime) -> Result<String, GrantError> {
    t.format(&Rfc3339).map_err(|e| corrupt("time", e))
}

fn parse_time(s: &str) -> Result<OffsetDateTime, GrantError> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|e| corrupt("time", e))
}

fn parse_holder_name(s: &str) -> Result<HolderName, GrantError> {
    HolderName::parse(s).map_err(|e| corrupt("holder name", e))
}

fn parse_credential_name(s: &str) -> Result<CredentialName, GrantError> {
    CredentialName::parse(s).map_err(|e| corrupt("credential name", e))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub name: HolderName,
    pub host: String,
    pub kind: HolderKind,
    pub env_path: String,
    pub mode: DeliveryMode,
    pub principal_id: Option<PrincipalId>,
    pub created: OffsetDateTime,
}

impl Holder {
    pub fn to_record(&self) -> HolderRecord {
        HolderRecord {
            name: self.name.clone(),
            host: self.host.clone(),
            kind: self.kind,
            env_path: self.env_path.clone(),
            mode: self.mode,
            reload_cmd: None,
            health_cmd: None,
            principal_id: self.principal_id.clone(),
        }
    }
}

const HOLDER_COLUMNS: &str = "name, host, kind, env_path, mode, principal_id, created";

fn holder_from_row(row: &Row<'_>) -> Result<Holder, GrantError> {
    let name: String = row.get(0)?;
    let kind: String = row.get(2)?;
    let mode: String = row.get(4)?;
    let principal: Option<String> = row.get(5)?;
    let created: String = row.get(6)?;
    let principal_id = principal
        .map(|p| PrincipalId::parse(&p).map_err(|e| corrupt("principal id", e)))
        .transpose()?;
    Ok(Holder {
        name: parse_holder_name(&name)?,
        host: row.get(1)?,
        kind: parse_kind(&kind)?,
        env_path: row.get(3)?,
        mode: parse_mode(&mode)?,
        principal_id,
        created: parse_time(&created)?,
    })
}

fn validate_record(record: &HolderRecord) -> Result<(), GrantError> {
    if record.host.is_empty() {
        return Err(GrantError::Invalid("host".into()));
    }
    if record.env_path.is_empty() {
        return Err(GrantError::Invalid("env_path".into()));
    }
    if record.reload_cmd.is_some() || record.health_cmd.is_some() {
        return Err(GrantError::Invalid(COMMANDS_IN_AGENT_TOML.into()));
    }
    Ok(())
}

pub struct HolderStore<'c> {
    conn: &'c Connection,
}

impl<'c> HolderStore<'c> {
    pub fn new(conn: &'c Connection) -> HolderStore<'c> {
        HolderStore { conn }
    }

    fn exists(&self, name: &HolderName) -> Result<bool, GrantError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM grants_holders WHERE name = ?1",
                params![name.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn add(&self, record: &HolderRecord, now: OffsetDateTime) -> Result<Holder, GrantError> {
        validate_record(record)?;
        if self.exists(&record.name)? {
            return Err(GrantError::Exists);
        }
        self.conn.execute(
            "INSERT INTO grants_holders(name, host, kind, env_path, mode, reload_cmd, health_cmd, principal_id, created)
             VALUES(?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, ?7)",
            params![
                record.name.as_str(),
                record.host,
                kind_text(record.kind),
                record.env_path,
                mode_text(record.mode),
                record.principal_id.as_ref().map(PrincipalId::as_str),
                time_text(now)?,
            ],
        )?;
        self.get(&record.name)
    }

    pub fn get(&self, name: &HolderName) -> Result<Holder, GrantError> {
        let sql = format!("SELECT {HOLDER_COLUMNS} FROM grants_holders WHERE name = ?1");
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(params![name.as_str()])?;
        match rows.next()? {
            Some(row) => holder_from_row(row),
            None => Err(GrantError::NotFound),
        }
    }

    pub fn list(&self) -> Result<Vec<Holder>, GrantError> {
        let sql = format!("SELECT {HOLDER_COLUMNS} FROM grants_holders ORDER BY name");
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(holder_from_row(row)?);
        }
        Ok(out)
    }

    pub fn update(&self, record: &HolderRecord) -> Result<Holder, GrantError> {
        validate_record(record)?;
        let changed = self.conn.execute(
            "UPDATE grants_holders SET host = ?2, kind = ?3, env_path = ?4, mode = ?5,
                reload_cmd = NULL, health_cmd = NULL, principal_id = ?6 WHERE name = ?1",
            params![
                record.name.as_str(),
                record.host,
                kind_text(record.kind),
                record.env_path,
                mode_text(record.mode),
                record.principal_id.as_ref().map(PrincipalId::as_str),
            ],
        )?;
        if changed == 0 {
            return Err(GrantError::NotFound);
        }
        self.get(&record.name)
    }

    pub fn set_principal(&self, name: &HolderName, principal: &PrincipalId) -> Result<(), GrantError> {
        let changed = self.conn.execute(
            "UPDATE grants_holders SET principal_id = ?2 WHERE name = ?1",
            params![name.as_str(), principal.as_str()],
        )?;
        if changed == 0 {
            return Err(GrantError::NotFound);
        }
        Ok(())
    }

    pub fn remove(&self, name: &HolderName) -> Result<(), GrantError> {
        if !self.exists(name)? {
            return Err(GrantError::NotFound);
        }
        let grants: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM grants_grants WHERE holder = ?1",
            params![name.as_str()],
            |row| row.get(0),
        )?;
        if grants > 0 {
            return Err(GrantError::HasGrants);
        }
        if let Some(id) = self.get(name)?.principal_id {
            match crate::principals::revoke_principal(self.conn, &id, OffsetDateTime::now_utc()) {
                Ok(_) | Err(PrincipalError::NotFound) => {}
                Err(PrincipalError::Db(e)) => return Err(GrantError::Db(e)),
                Err(_) => return Err(GrantError::Corrupt("principal".into())),
            }
        }
        self.conn.execute(
            "DELETE FROM grants_holders WHERE name = ?1",
            params![name.as_str()],
        )?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_prefix: Option<String>,
    pub methods: Option<Vec<String>>,
    pub rate_per_min: Option<u32>,
    pub route: String,
}

impl Destination {
    pub fn validate(&self) -> Result<(), GrantError> {
        let invalid = |field: &str| Err(GrantError::Invalid(field.into()));
        if self.scheme != "http" && self.scheme != "https" {
            return invalid("scheme");
        }
        let host_ok = match self.host.strip_prefix("*.") {
            Some(rest) => !rest.is_empty() && !rest.contains('*'),
            None => !self.host.is_empty() && !self.host.contains('*'),
        };
        if !host_ok {
            return invalid("host");
        }
        if self.port == 0 {
            return invalid("port");
        }
        if self.path_prefix.as_deref().is_some_and(|p| !p.starts_with('/')) {
            return invalid("path_prefix");
        }
        if self.route != "forward" && self.route != "base-url" {
            return invalid("route");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub holder: HolderName,
    pub credential: CredentialName,
    pub mode: DeliveryMode,
    pub destinations: Vec<Destination>,
    pub created: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokeOutcome {
    pub rotate_recommended: bool,
}

pub struct GrantStore<'c> {
    conn: &'c Connection,
}

impl<'c> GrantStore<'c> {
    pub fn new(conn: &'c Connection) -> GrantStore<'c> {
        GrantStore { conn }
    }

    pub fn grant(&self, grant: &Grant, now: OffsetDateTime) -> Result<Grant, GrantError> {
        for destination in &grant.destinations {
            destination.validate()?;
        }
        if !HolderStore::new(self.conn).exists(&grant.holder)? {
            return Err(GrantError::UnknownHolder);
        }
        if self.pair_mode(&grant.holder, &grant.credential)?.is_some() {
            return Err(GrantError::Exists);
        }
        let created = time_text(now)?;
        let tx = begin_nested(self.conn)?;
        self.conn.execute(
            "DELETE FROM grants_revoked WHERE holder = ?1 AND credential = ?2",
            params![grant.holder.as_str(), grant.credential.as_str()],
        )?;
        self.conn.execute(
            "INSERT INTO grants_grants(holder, credential, mode, created) VALUES(?1, ?2, ?3, ?4)",
            params![
                grant.holder.as_str(),
                grant.credential.as_str(),
                mode_text(grant.mode),
                created,
            ],
        )?;
        for (position, destination) in grant.destinations.iter().enumerate() {
            let spec = serde_json::to_string(destination).map_err(|e| corrupt("destination", e))?;
            self.conn.execute(
                "INSERT INTO grants_destinations(holder, credential, position, spec) VALUES(?1, ?2, ?3, ?4)",
                params![
                    grant.holder.as_str(),
                    grant.credential.as_str(),
                    position as i64,
                    spec,
                ],
            )?;
        }
        finish_nested(tx)?;
        Ok(Grant {
            created: now,
            ..grant.clone()
        })
    }

    fn pair_mode(
        &self,
        holder: &HolderName,
        credential: &CredentialName,
    ) -> Result<Option<DeliveryMode>, GrantError> {
        let mode: Option<String> = self
            .conn
            .query_row(
                "SELECT mode FROM grants_grants WHERE holder = ?1 AND credential = ?2",
                params![holder.as_str(), credential.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        mode.map(|m| parse_mode(&m)).transpose()
    }

    pub fn revoke(
        &self,
        holder: &HolderName,
        credential: &CredentialName,
        now: OffsetDateTime,
    ) -> Result<RevokeOutcome, GrantError> {
        let mode = self.pair_mode(holder, credential)?.ok_or(GrantError::NotFound)?;
        let revoked_at = time_text(now)?;
        let tx = begin_nested(self.conn)?;
        self.conn.execute(
            "INSERT INTO grants_revoked(holder, credential, revoked_at) VALUES(?1, ?2, ?3)
             ON CONFLICT(holder, credential) DO UPDATE SET revoked_at = excluded.revoked_at",
            params![holder.as_str(), credential.as_str(), revoked_at],
        )?;
        self.conn.execute(
            "DELETE FROM grants_destinations WHERE holder = ?1 AND credential = ?2",
            params![holder.as_str(), credential.as_str()],
        )?;
        self.conn.execute(
            "DELETE FROM grants_grants WHERE holder = ?1 AND credential = ?2",
            params![holder.as_str(), credential.as_str()],
        )?;
        finish_nested(tx)?;
        Ok(RevokeOutcome {
            rotate_recommended: matches!(mode, DeliveryMode::Render | DeliveryMode::Exec),
        })
    }

    /// True when an admin revoked this pair and no later admin grant cleared it.
    pub fn was_revoked(&self, holder: &HolderName, credential: &CredentialName) -> Result<bool, GrantError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM grants_revoked WHERE holder = ?1 AND credential = ?2)",
            params![holder.as_str(), credential.as_str()],
            |row| row.get(0),
        )?)
    }

    pub fn for_holder(&self, holder: &HolderName) -> Result<Vec<Grant>, GrantError> {
        let mut stmt = self.conn.prepare(
            "SELECT credential, mode, created FROM grants_grants WHERE holder = ?1 ORDER BY credential",
        )?;
        let mut rows = stmt.query(params![holder.as_str()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let credential: String = row.get(0)?;
            let mode: String = row.get(1)?;
            let created: String = row.get(2)?;
            let credential = parse_credential_name(&credential)?;
            let destinations = self.destinations(holder, &credential)?;
            out.push(Grant {
                holder: holder.clone(),
                credential,
                mode: parse_mode(&mode)?,
                destinations,
                created: parse_time(&created)?,
            });
        }
        Ok(out)
    }

    fn destinations(
        &self,
        holder: &HolderName,
        credential: &CredentialName,
    ) -> Result<Vec<Destination>, GrantError> {
        let mut stmt = self.conn.prepare(
            "SELECT spec FROM grants_destinations WHERE holder = ?1 AND credential = ?2 ORDER BY position",
        )?;
        let specs = stmt.query_map(params![holder.as_str(), credential.as_str()], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for spec in specs {
            let destination: Destination =
                serde_json::from_str(&spec?).map_err(|e| corrupt("destination", e))?;
            out.push(destination);
        }
        Ok(out)
    }

    pub fn holders_of(&self, credential: &CredentialName) -> Result<Vec<HolderName>, GrantError> {
        let mut stmt = self
            .conn
            .prepare("SELECT holder FROM grants_grants WHERE credential = ?1 ORDER BY holder")?;
        let names = stmt.query_map(params![credential.as_str()], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for name in names {
            out.push(parse_holder_name(&name?)?);
        }
        Ok(out)
    }
}

/// `detail` adds each grant's mode and credential source as `entries`; without it rows keep the older shape.
pub fn inventory(conn: &Connection, detail: bool) -> Result<Vec<InventoryRow>, GrantError> {
    let holders = HolderStore::new(conn).list()?;
    let grants = GrantStore::new(conn);
    let mut out = Vec::new();
    for holder in holders {
        let held = grants.for_holder(&holder.name)?;
        let readable = held
            .iter()
            .filter(|g| matches!(g.mode, DeliveryMode::Render | DeliveryMode::Exec))
            .count();
        let detailed = if detail { held.as_slice() } else { &[] };
        let entries = detailed
            .iter()
            .map(|g| {
                Ok(InventoryCredential {
                    credential: g.credential.clone(),
                    mode: g.mode,
                    source: credential_source(conn, &g.credential)?,
                })
            })
            .collect::<Result<Vec<_>, GrantError>>()?;
        out.push(InventoryRow {
            holder: holder.name,
            readable_count: u32::try_from(readable).map_err(|e| corrupt("count", e))?,
            credentials: held.into_iter().map(|g| g.credential).collect(),
            entries,
        });
    }
    Ok(out)
}

/// A grant can name a credential the store does not hold; its source is then `unknown`.
fn credential_source(conn: &Connection, name: &CredentialName) -> Result<CredentialSource, GrantError> {
    match crate::store::source(conn, name) {
        Ok(source) => Ok(source.unwrap_or(CredentialSource::Unknown)),
        Err(StoreError::Db(e)) => Err(GrantError::Db(e)),
        Err(e) => Err(corrupt("source", e)),
    }
}

pub fn readable_count(conn: &Connection, holder: &HolderName) -> Result<u32, GrantError> {
    if !HolderStore::new(conn).exists(holder)? {
        return Err(GrantError::UnknownHolder);
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM grants_grants WHERE holder = ?1 AND mode IN ('render', 'exec')",
        params![holder.as_str()],
        |row| row.get(0),
    )?;
    u32::try_from(count).map_err(|e| corrupt("count", e))
}
