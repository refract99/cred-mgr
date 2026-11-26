//! `api::delivery`: holder bundle, change long-poll, rotation status, import with dedup and drift reports.
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_protocol::api::{
    BundleEntry, ChangeNotices, CredentialSource, Direction, DriftReport, EntryKind, HolderBundle,
    HolderStatus, ImportRequest, ImportResult,
};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalKind};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use time::format_description::well_known::Rfc3339;

use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::auth::{ApiErrorResponse, Authenticated, require_kind};
use crate::grants::{Grant, GrantError, GrantStore, Holder, HolderStore};
use crate::notify::{Event, EventKind, Severity};
use crate::rotation::{ChangeFeed, record_status};
use crate::state::{AppState, now};
use crate::store::{SqliteStore, StoreBackend};

const MAX_WAIT_S: u64 = 30;

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS delivery_drift(
            holder TEXT PRIMARY KEY, report TEXT NOT NULL, received TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS delivery_env_names(
            holder TEXT NOT NULL, credential TEXT NOT NULL, env_name TEXT NOT NULL,
            PRIMARY KEY(holder, credential));",
    )
}

pub fn latest_drift(conn: &Connection) -> rusqlite::Result<Vec<DriftReport>> {
    migrate(conn)?;
    let mut stmt = conn.prepare("SELECT report FROM delivery_drift ORDER BY holder")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        if let Ok(report) = serde_json::from_str::<DriftReport>(&row?) {
            out.push(report);
        }
    }
    Ok(out)
}

pub fn delivery_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/holders/{h}/bundle", get(bundle))
        .route("/v1/changes", get(changes))
        .route("/v1/holders/{h}/status", post(status))
        .route("/v1/holders/{h}/import", post(import))
        .route("/v1/holders/{h}/drift", post(drift))
}

fn internal<E>(_: E) -> ApiError {
    ApiError::Internal
}

/// The caller's holder name: holders only, and a path holder must be the caller.
fn caller_holder(auth: &Authenticated, path_holder: Option<&str>) -> Result<HolderName, ApiError> {
    require_kind(auth, PrincipalKind::Holder)?;
    let holder = HolderName::parse(&auth.principal.name).map_err(|_| ApiError::Forbidden)?;
    if path_holder.is_some_and(|h| h != holder.as_str()) {
        return Err(ApiError::Forbidden);
    }
    Ok(holder)
}

fn holder_record(conn: &Connection, holder: &HolderName) -> Result<Holder, ApiError> {
    HolderStore::new(conn).get(holder).map_err(|e| match e {
        GrantError::NotFound => ApiError::NotFound,
        _ => ApiError::Internal,
    })
}

/// The stored holder, served only to the principal an admin bound to it.
fn bound_holder(
    conn: &Connection,
    state: &AppState,
    auth: &Authenticated,
    holder: &HolderName,
) -> Result<Holder, ApiError> {
    let stored = holder_record(conn, holder)?;
    if stored.principal_id.as_ref() != Some(&auth.principal.id) {
        Auditor::new(conn, state, auth.principal.id.as_str(), holder).record(
            "access.denied",
            None,
            AuditOutcome::Denied,
        )?;
        return Err(ApiError::Forbidden);
    }
    Ok(stored)
}

fn parse_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| ApiError::BadRequest("body".into()))
}

struct Auditor<'a> {
    log: AuditLog<'a>,
    principal: String,
    holder: &'a HolderName,
}

impl<'a> Auditor<'a> {
    fn new(conn: &'a Connection, state: &'a AppState, principal: &str, holder: &'a HolderName) -> Self {
        Auditor {
            log: AuditLog::new(conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0),
            principal: principal.to_string(),
            holder,
        }
    }

    fn record(&self, action: &str, credential: Option<&str>, outcome: AuditOutcome) -> Result<(), ApiError> {
        let entry = AuditEntry {
            principal: Some(self.principal.clone()),
            actor: self.principal.clone(),
            action: action.to_string(),
            credential: credential.map(str::to_string),
            holder: Some(self.holder.as_str().to_string()),
            destination: None,
            outcome,
            instance: None,
            caller: Some(self.principal.clone()),
        };
        self.log.append(&entry, now()).map_err(internal)?;
        Ok(())
    }
}

pub fn default_env_name(credential: &CredentialName) -> String {
    credential.as_str().to_uppercase().replace('-', "_")
}

fn stored_env_name(
    conn: &Connection,
    holder: &HolderName,
    credential: &CredentialName,
) -> Result<Option<String>, ApiError> {
    conn.query_row(
        "SELECT env_name FROM delivery_env_names WHERE holder = ?1 AND credential = ?2",
        params![holder.as_str(), credential.as_str()],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(internal)
}

pub fn read_bundle(conn: &Connection, key: &DataKey, holder: &HolderName) -> Result<HolderBundle, ApiError> {
    migrate(conn).map_err(internal)?;
    let store = SqliteStore::new(conn, key);
    let mut entries = Vec::new();
    for grant in GrantStore::new(conn).for_holder(holder).map_err(internal)? {
        let Some(entry) = store.get(&grant.credential).map_err(internal)? else {
            continue;
        };
        if entry.disabled {
            continue;
        }
        let Some((_, value)) = store.read_value(&grant.credential).map_err(internal)? else {
            continue;
        };
        let value = String::from_utf8(value.expose().to_vec()).map_err(internal)?;
        let name = match stored_env_name(conn, holder, &grant.credential)? {
            Some(name) => name,
            None => default_env_name(&grant.credential),
        };
        entries.push(BundleEntry {
            name,
            kind: entry.kind,
            value,
        });
    }
    Ok(HolderBundle {
        version: crate::rotation::current_seq(conn).map_err(internal)?,
        entries,
        env: Default::default(),
    })
}

async fn bundle(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(h): Path<String>,
) -> Result<Json<HolderBundle>, ApiErrorResponse> {
    let holder = caller_holder(&auth, Some(&h))?;
    let result = {
        let unseal = state.0.unseal.read().await;
        let key = unseal.key().ok_or(ApiError::Sealed)?;
        let db = state.0.db.lock().await;
        bound_holder(&db, &state, &auth, &holder)?;
        let result = read_bundle(&db, key, &holder)?;
        Auditor::new(&db, &state, auth.principal.id.as_str(), &holder).record(
            "bundle.read",
            None,
            AuditOutcome::Allowed,
        )?;
        result
    };
    Ok(Json(result))
}

fn numeric_param(query: &str, name: &str) -> Result<u64, ApiError> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map_or(Ok(0), |(_, v)| {
            v.parse::<u64>()
                .map_err(|_| ApiError::BadRequest(name.to_string()))
        })
}

async fn changes(
    State(state): State<AppState>,
    auth: Authenticated,
    RawQuery(query): RawQuery,
) -> Result<Json<ChangeNotices>, ApiErrorResponse> {
    let holder = caller_holder(&auth, None)?;
    let query = query.unwrap_or_default();
    let cursor = numeric_param(&query, "cursor")?;
    let wait = numeric_param(&query, "wait")?;
    {
        let db = state.0.db.lock().await;
        bound_holder(&db, &state, &auth, &holder)?;
    }
    let feed: &ChangeFeed = &state.0.change_feed;
    let found = feed
        .wait_since(cursor, Duration::from_secs(wait.min(MAX_WAIT_S)))
        .await;
    Ok(Json(ChangeNotices {
        cursor: found.cursor,
        notices: found
            .notices
            .into_iter()
            .filter(|n| n.holders.contains(&holder))
            .collect(),
    }))
}

async fn status(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(h): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiErrorResponse> {
    let holder = caller_holder(&auth, Some(&h))?;
    let report: HolderStatus = parse_body(&body)?;
    let alert = {
        let db = state.0.db.lock().await;
        bound_holder(&db, &state, &auth, &holder)?;
        let mapped = record_status(&db, &holder, &report, now()).map_err(internal)?;
        let outcome = if mapped.needs_alert() {
            AuditOutcome::Denied
        } else {
            AuditOutcome::Allowed
        };
        Auditor::new(&db, &state, auth.principal.id.as_str(), &holder).record(
            "rotation.status",
            None,
            outcome,
        )?;
        mapped.needs_alert()
    };
    if alert {
        let _ = state
            .0
            .notifier
            .send(&Event::new(EventKind::RotationHealthFailed, Severity::Warn))
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn import_name(raw: &str) -> String {
    raw.to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// One credential name per key, in order: equal keys share a name, distinct keys never do.
pub fn import_credential_names(keys: &[&str]) -> Vec<String> {
    import_credential_names_for(keys, &[])
}

/// Like `import_credential_names`, but against the holder's stored `(env_name, credential)`
/// pairs: a key already stored keeps its credential, and a new key never takes a stored name.
pub fn import_credential_names_for(keys: &[&str], stored: &[(String, String)]) -> Vec<String> {
    let bases: Vec<String> = keys.iter().map(|k| import_name(k)).collect();
    let taken = |candidate: &String, names: &[String]| {
        names.contains(candidate) || stored.iter().any(|(_, credential)| credential == candidate)
    };
    let mut names: Vec<String> = Vec::with_capacity(keys.len());
    for (i, key) in keys.iter().enumerate() {
        if let Some(j) = keys[..i].iter().position(|earlier| earlier == key) {
            let same = names[j].clone();
            names.push(same);
            continue;
        }
        if let Some((_, credential)) = stored.iter().find(|(env_name, _)| env_name == key) {
            names.push(credential.clone());
            continue;
        }
        let base = &bases[i];
        if !taken(base, &names) {
            names.push(base.clone());
            continue;
        }
        let mut n = 2;
        let name = loop {
            let candidate = format!("{base}-{n}");
            if !taken(&candidate, &names) && !bases.contains(&candidate) {
                break candidate;
            }
            n += 1;
        };
        names.push(name);
    }
    names
}

fn holder_env_names(conn: &Connection, holder: &HolderName) -> Result<Vec<(String, String)>, ApiError> {
    let mut statement = conn
        .prepare("SELECT env_name, credential FROM delivery_env_names WHERE holder = ?1 ORDER BY credential")
        .map_err(internal)?;
    let rows = statement
        .query_map(params![holder.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(internal)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(internal)
}

fn remember_env_name(
    conn: &Connection,
    holder: &HolderName,
    credential: &str,
    env_name: &str,
) -> Result<(), ApiError> {
    conn.execute(
        "INSERT INTO delivery_env_names(holder, credential, env_name) VALUES (?1, ?2, ?3)
         ON CONFLICT(holder, credential) DO UPDATE SET env_name = excluded.env_name",
        params![holder.as_str(), credential, env_name],
    )
    .map_err(internal)?;
    Ok(())
}

enum ImportOutcome {
    Created,
    Deduped,
    Conflict,
}

fn grant_to(
    conn: &Connection,
    holder: &Holder,
    name: &CredentialName,
    at: time::OffsetDateTime,
) -> Result<(), ApiError> {
    let grant = Grant {
        holder: holder.name.clone(),
        credential: name.clone(),
        mode: holder.mode,
        destinations: vec![],
        created: at,
    };
    match GrantStore::new(conn).grant(&grant, at) {
        Ok(_) | Err(GrantError::Exists) => Ok(()),
        Err(_) => Err(ApiError::Internal),
    }
}

#[allow(clippy::too_many_arguments)]
fn import_one(
    conn: &Connection,
    key: &DataKey,
    hash_key: &DataKey,
    holder: &Holder,
    entry: &cred_mgr_protocol::api::ImportEntry,
    name: &CredentialName,
    source: &CredentialSource,
    auditor: &Auditor<'_>,
) -> Result<ImportOutcome, ApiError> {
    let store = SqliteStore::new(conn, key);
    let at = now();
    let Some(existing) = store.get(name).map_err(internal)? else {
        store
            .put(
                name,
                entry.kind,
                Direction::Outbound,
                entry.value.as_bytes(),
                None,
                source,
                at,
            )
            .map_err(internal)?;
        grant_to(conn, holder, name, at)?;
        return Ok(ImportOutcome::Created);
    };
    if existing.disabled {
        return Ok(ImportOutcome::Conflict);
    }
    let Some((_, current)) = store.read_value(name).map_err(internal)? else {
        return Ok(ImportOutcome::Conflict);
    };
    let same = constant_time_eq(
        &keyed_hash(hash_key, current.expose()),
        &keyed_hash(hash_key, entry.value.as_bytes()),
    );
    if !same {
        return Ok(ImportOutcome::Conflict);
    }
    if GrantStore::new(conn)
        .was_revoked(&holder.name, name)
        .map_err(internal)?
    {
        return Ok(ImportOutcome::Conflict);
    }
    if entry.kind == EntryKind::Secret && existing.kind == EntryKind::Setting {
        let held = GrantStore::new(conn)
            .holders_of(name)
            .map_err(internal)?
            .contains(&holder.name);
        if !held {
            return Ok(ImportOutcome::Conflict);
        }
        store.reclassify_secret(name, at).map_err(internal)?;
        auditor.record(
            "credential.reclassify",
            Some(name.as_str()),
            AuditOutcome::Allowed,
        )?;
    }
    grant_to(conn, holder, name, at)?;
    Ok(ImportOutcome::Deduped)
}

pub fn import_entries(
    conn: &Connection,
    state: &AppState,
    key: &DataKey,
    principal: &str,
    holder: &Holder,
    request: &ImportRequest,
    env_path: Option<&str>,
) -> Result<ImportResult, ApiError> {
    migrate(conn).map_err(internal)?;
    let auditor = Auditor::new(conn, state, principal, &holder.name);
    let source = CredentialSource::ImportEnv {
        holder: holder.name.clone(),
        env_path: env_path.map(str::to_string),
    };
    let mut result = ImportResult {
        created: vec![],
        deduped: vec![],
        conflicts: vec![],
    };
    let keys: Vec<&str> = request.entries.iter().map(|e| e.name.as_str()).collect();
    let stored = holder_env_names(conn, &holder.name)?;
    let names = import_credential_names_for(&keys, &stored);
    for (entry, raw) in request.entries.iter().zip(names) {
        let outcome = match CredentialName::parse(&raw) {
            Ok(name) => import_one(
                conn,
                key,
                &state.0.hash_key,
                holder,
                entry,
                &name,
                &source,
                &auditor,
            )?,
            Err(_) => ImportOutcome::Conflict,
        };
        let audit_outcome = match outcome {
            ImportOutcome::Created => {
                remember_env_name(conn, &holder.name, &raw, &entry.name)?;
                result.created.push(raw.clone());
                AuditOutcome::Allowed
            }
            ImportOutcome::Deduped => {
                remember_env_name(conn, &holder.name, &raw, &entry.name)?;
                result.deduped.push(raw.clone());
                AuditOutcome::Allowed
            }
            ImportOutcome::Conflict => {
                result.conflicts.push(raw.clone());
                AuditOutcome::Denied
            }
        };
        auditor.record("credential.import", Some(&raw), audit_outcome)?;
    }
    Ok(result)
}

/// The env file path `cred-mgr-agent import-env` sends; an older agent omits it.
#[derive(Deserialize)]
struct ImportParams {
    env_path: Option<String>,
}

async fn import(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(h): Path<String>,
    Query(params): Query<ImportParams>,
    body: Bytes,
) -> Result<Json<ImportResult>, ApiErrorResponse> {
    let name = caller_holder(&auth, Some(&h))?;
    let request: ImportRequest = parse_body(&body)?;
    let result = {
        let unseal = state.0.unseal.read().await;
        let key = unseal.key().ok_or(ApiError::Sealed)?;
        let db = state.0.db.lock().await;
        let holder = bound_holder(&db, &state, &auth, &name)?;
        import_entries(
            &db,
            &state,
            key,
            auth.principal.id.as_str(),
            &holder,
            &request,
            params.env_path.as_deref(),
        )?
    };
    Ok(Json(result))
}

fn store_drift(conn: &Connection, report: &DriftReport) -> Result<(), ApiError> {
    migrate(conn).map_err(internal)?;
    let json = serde_json::to_string(report).map_err(internal)?;
    let received = now().format(&Rfc3339).map_err(internal)?;
    conn.execute(
        "INSERT INTO delivery_drift(holder, report, received) VALUES (?1, ?2, ?3)
         ON CONFLICT(holder) DO UPDATE SET report = excluded.report, received = excluded.received",
        params![report.holder.as_str(), json, received],
    )
    .map_err(internal)?;
    Ok(())
}

async fn drift(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(h): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ApiErrorResponse> {
    let holder = caller_holder(&auth, Some(&h))?;
    let report: DriftReport = parse_body(&body)?;
    if report.holder != holder {
        return Err(ApiError::BadRequest("holder".into()).into());
    }
    {
        let db = state.0.db.lock().await;
        bound_holder(&db, &state, &auth, &holder)?;
        store_drift(&db, &report)?;
        Auditor::new(&db, &state, auth.principal.id.as_str(), &holder).record(
            "holder.drift",
            None,
            AuditOutcome::Allowed,
        )?;
    }
    let found = [
        &report.missing,
        &report.unexpected,
        &report.changed,
        &report.unmanaged_copies,
    ]
    .iter()
    .any(|list| !list.is_empty());
    if found {
        let _ = state
            .0
            .notifier
            .send(&Event::new(EventKind::DriftFound, Severity::Warn))
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}
