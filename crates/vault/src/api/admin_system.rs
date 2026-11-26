//! `api::admin_system`: admin routes for audit, settings, seal, snapshots, notifier and drift.
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path as FsPath, PathBuf};
use std::sync::PoisonError;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};
use axum::{Extension, Json, Router};
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_protocol::api::{AuditRecord, DriftReport, PendingChange, SettingValue, SettingsChange};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

use crate::api::delivery::latest_drift;
use crate::audit::{self, AuditEntry, AuditError, AuditLog, AuditOutcome};
use crate::auth::{ApiErrorResponse, Authenticated, require_kind};
use crate::notify;
use crate::notify::{
    Event, EventKind, Notifier, NotifierConfig, NotifyError, Severity, load_token, store_token, write_config,
};
use crate::server::listeners::{BoundListeners, LocalAddr, check_network_value, confirm_listener_check};
use crate::server::{ServerError, check_tls_names};
use crate::settings::{
    FRICTION_KEY, FrictionPolicy, NETWORK_KEYS, SettingsError, SettingsStore, check_setting_type,
    setting_type,
};
use crate::snapshot::{SnapshotError, snapshot_plan, write_snapshot};
use crate::state::{AppState, now};
use crate::tls::TlsError;

const DEFAULT_AUDIT_LIMIT: u32 = 100;
const MAX_AUDIT_LIMIT: u32 = 1000;
const ADMIN_LISTEN_KEY: &str = "admin_listen";
const AGENT_LISTEN_KEY: &str = "agent_listen";
const SNAPSHOT_SUFFIX: &str = ".snap";

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct SnapshotInfo {
    pub file: String,
    pub bytes: u64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct SecretField {
    pub set: bool,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct NotifierView {
    pub ntfy_url: Option<String>,
    pub topic: SecretField,
    pub token: SecretField,
    pub webhook_url: Option<String>,
    pub ui_url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifierUpdate {
    #[serde(default)]
    pub ntfy_url: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
}

impl fmt::Debug for NotifierUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NotifierUpdate {{ ntfy_url: {:?}, topic: [REDACTED], token: [REDACTED], webhook_url: {:?} }}",
            self.ntfy_url, self.webhook_url
        )
    }
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct SettingsQuery {
    #[serde(default)]
    confirm_public: bool,
}

/// `types=true` asks the settings list for each setting's type; without it the list keeps the
/// shape older clients read.
#[derive(Debug, Deserialize)]
struct SettingsListQuery {
    #[serde(default)]
    types: bool,
}

type ApiResult<T> = Result<T, ApiErrorResponse>;

fn fail(err: ApiError) -> ApiErrorResponse {
    ApiErrorResponse(err)
}

fn internal<E>(_: E) -> ApiErrorResponse {
    fail(ApiError::Internal)
}

fn bad_request(field: &str) -> ApiErrorResponse {
    fail(ApiError::BadRequest(field.into()))
}

fn settings_error(err: SettingsError) -> ApiErrorResponse {
    fail(match err {
        SettingsError::Invalid(key) | SettingsError::ConfirmRequired(key) => ApiError::BadRequest(key),
        SettingsError::PublicBindNotConfirmed => {
            ApiError::BadRequest("public bind needs confirm_public=true".into())
        }
        SettingsError::PendingExists(key) => {
            ApiError::Conflict(format!("{key} already has a pending change"))
        }
        SettingsError::TouchRequired => ApiError::Forbidden,
        SettingsError::NotFound => ApiError::NotFound,
        SettingsError::Expired => ApiError::Conflict("pending change expired".into()),
        err @ SettingsError::WrongType { .. } => ApiError::BadRequest(err.to_string()),
        SettingsError::Io(_) | SettingsError::Parse(_) | SettingsError::Db(_) | SettingsError::Json(_) => {
            ApiError::Internal
        }
    })
}

fn admin_only(auth: &Authenticated) -> ApiResult<()> {
    require_kind(auth, PrincipalKind::Admin).map_err(fail)
}

/// Admin check, then the unseal read lock, then the database lock; both are released when `work`
/// returns, so callers do their network calls afterwards.
async fn admin_session<R>(
    state: &AppState,
    auth: &Authenticated,
    work: impl FnOnce(&Transaction<'_>, &DataKey) -> ApiResult<R>,
) -> ApiResult<R> {
    admin_only(auth)?;
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    match work(&tx, key) {
        Ok(result) => {
            tx.commit().map_err(internal)?;
            Ok(result)
        }
        Err(err) => {
            drop(tx);
            let _ = refresh_settings_cache(state, &conn);
            Err(err)
        }
    }
}

fn record_audit(state: &AppState, tx: &Transaction<'_>, auth: &Authenticated, action: &str) -> ApiResult<()> {
    let id = auth.principal.id.as_str();
    let entry = AuditEntry {
        principal: Some(id.to_string()),
        actor: id.to_string(),
        action: action.to_string(),
        credential: None,
        holder: None,
        destination: None,
        outcome: AuditOutcome::Allowed,
        instance: None,
        caller: Some(id.to_string()),
    };
    AuditLog::new(tx, &state.0.chain_key, state.0.vault_signer.as_ref(), 0)
        .append_tx(tx, &entry, now())
        .map_err(internal)?;
    Ok(())
}

fn refresh_settings_cache(state: &AppState, conn: &Connection) -> ApiResult<()> {
    let all = SettingsStore::new(conn).all().map_err(settings_error)?;
    *state.0.settings_cache.write().map_err(internal)? = all;
    Ok(())
}

async fn get_audit(
    State(state): State<AppState>,
    auth: Authenticated,
    query: Result<Query<AuditQuery>, QueryRejection>,
) -> ApiResult<Json<Vec<AuditRecord>>> {
    admin_only(&auth)?;
    let Query(query) = query.map_err(|_| bad_request("query"))?;
    let limit = query.limit.unwrap_or(DEFAULT_AUDIT_LIMIT).min(MAX_AUDIT_LIMIT);
    admin_session(&state, &auth, |conn, _| {
        let entries = audit::list(conn, query.after, limit).map_err(internal)?;
        Ok(Json(
            entries
                .into_iter()
                .map(|stored| AuditRecord {
                    seq: stored.seq,
                    time: stored.time,
                    principal: stored.entry.principal.and_then(|p| PrincipalId::parse(&p).ok()),
                    actor: stored.entry.actor,
                    action: stored.entry.action,
                    credential: stored.entry.credential,
                    holder: stored.entry.holder,
                    outcome: stored.entry.outcome.as_str().to_string(),
                })
                .collect(),
        ))
    })
    .await
}

async fn verify_audit(State(state): State<AppState>, auth: Authenticated) -> ApiResult<Response> {
    let verdict = admin_session(&state, &auth, |conn, _| {
        Ok(audit::verify_chain(conn, &state.0.chain_key, &state.0.vault_jwk))
    })
    .await?;
    match verdict {
        Ok(verified) => Ok(Json(json!({ "verified": verified })).into_response()),
        Err(AuditError::Broken { seq }) => {
            let alert = Event::new(EventKind::AuditChainBroken, Severity::Critical);
            let _ = state.0.notifier.send(&alert).await;
            Ok((StatusCode::CONFLICT, Json(json!({ "broken_seq": seq }))).into_response())
        }
        Err(AuditError::Db(_) | AuditError::Sign(_) | AuditError::Corrupt(_)) => {
            Err(fail(ApiError::Internal))
        }
    }
}

fn untyped(key: String, value: Value, version: u64) -> SettingValue {
    SettingValue {
        key,
        value,
        version,
        kind: None,
    }
}

async fn list_settings(
    State(state): State<AppState>,
    auth: Authenticated,
    query: Result<Query<SettingsListQuery>, QueryRejection>,
) -> ApiResult<Json<Vec<SettingValue>>> {
    admin_only(&auth)?;
    let Query(query) = query.map_err(|_| bad_request("query"))?;
    admin_session(&state, &auth, |conn, _| {
        let all = SettingsStore::new(conn).all().map_err(settings_error)?;
        let mut listed: Vec<SettingValue> = all
            .values
            .into_iter()
            .map(|v| untyped(v.key, v.value, v.version))
            .collect();
        let bootstrap = &state.0.bootstrap;
        let missing = [
            ("allowed_networks", json!([])),
            ("tls_sans", json!(bootstrap.tls_sans)),
            (
                "snapshot_dir",
                json!(bootstrap.data_dir.join("snapshots").to_string_lossy()),
            ),
            (FRICTION_KEY, json!("relaxed")),
            (ADMIN_LISTEN_KEY, json!(bootstrap.admin_listen)),
            ("agent_listen", json!(bootstrap.agent_listen)),
        ];
        for (key, value) in missing {
            if !listed.iter().any(|v| v.key == key) {
                listed.push(untyped(key.to_string(), value, 0));
            }
        }
        listed.sort_by(|a, b| a.key.cmp(&b.key));
        if query.types {
            for setting in &mut listed {
                setting.kind = setting_type(&setting.key, &setting.value);
            }
        }
        Ok(Json(listed))
    })
    .await
}

async fn change_setting(
    State(state): State<AppState>,
    auth: Authenticated,
    query: Result<Query<SettingsQuery>, QueryRejection>,
    Json(change): Json<SettingsChange>,
) -> ApiResult<Json<Value>> {
    admin_only(&auth)?;
    let Query(query) = query.map_err(|_| bad_request("query"))?;
    admin_session(&state, &auth, |conn, data_key| {
        let store = SettingsStore::new(conn);
        let SettingsChange { key, value } = change;
        check_setting_type(&key, &value).map_err(settings_error)?;
        let (action, body) = if NETWORK_KEYS.contains(&key.as_str()) {
            if !check_network_value(&key, &value) {
                return Err(bad_request(&key));
            }
            if key == "tls_sans" {
                check_tls_sans_change(conn, data_key, &value)?;
            }
            let pending = store
                .propose_change(&key, value, query.confirm_public, now())
                .map_err(settings_error)?;
            let body = PendingChange {
                id: pending.id,
                key: pending.key,
                revert_at: pending.revert_at.format(&Rfc3339).map_err(internal)?,
            };
            ("settings.propose", serde_json::to_value(body).map_err(internal)?)
        } else if key == FRICTION_KEY {
            let policy = serde_json::from_value::<FrictionPolicy>(value).map_err(|_| bad_request(&key))?;
            let version = store
                .set_friction_policy(policy, true, now())
                .map_err(settings_error)?;
            let value = serde_json::to_value(policy).map_err(internal)?;
            let body = untyped(key, value, version);
            ("settings.friction", serde_json::to_value(body).map_err(internal)?)
        } else {
            let version = store.set(&key, value.clone(), now()).map_err(settings_error)?;
            let body = untyped(key, value, version);
            ("settings.set", serde_json::to_value(body).map_err(internal)?)
        };
        refresh_settings_cache(&state, conn)?;
        record_audit(&state, conn, &auth, action)?;
        Ok(Json(body))
    })
    .await
}

/// A `tls_sans` change must stay inside the vault CA's name constraints; `reissue-ca` widens them.
fn check_tls_sans_change(conn: &Connection, data_key: &DataKey, value: &Value) -> ApiResult<()> {
    let names = serde_json::from_value::<Vec<String>>(value.clone()).map_err(|_| bad_request("tls_sans"))?;
    match check_tls_names(conn, data_key, &names) {
        Ok(()) => Ok(()),
        Err(ServerError::Tls(e @ TlsError::OutsideConstraints(_))) => {
            Err(fail(ApiError::Conflict(e.to_string())))
        }
        Err(e) => Err(internal(e)),
    }
}

/// A pending listener move is confirmed only once its new listener is bound; `admin_listen` also
/// only through that listener.
fn check_confirm_listener(
    conn: &Connection,
    id: &str,
    local: Option<SocketAddr>,
    bound: Option<&BoundListeners>,
) -> ApiResult<()> {
    let pending = SettingsStore::new(conn).pending().map_err(settings_error)?;
    let Some(row) = pending.iter().find(|p| p.id == id) else {
        return Ok(());
    };
    if row.key != ADMIN_LISTEN_KEY && row.key != AGENT_LISTEN_KEY {
        return Ok(());
    }
    let wanted = row
        .value
        .as_str()
        .and_then(|text| text.parse::<SocketAddr>().ok())
        .ok_or_else(|| fail(ApiError::Internal))?;
    confirm_listener_check(&row.key, wanted, local, bound).map_err(|m| fail(ApiError::Conflict(m.into())))
}

async fn confirm_setting(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(id): Path<String>,
    local: Option<Extension<LocalAddr>>,
    bound: Option<Extension<BoundListeners>>,
) -> ApiResult<Json<Value>> {
    admin_session(&state, &auth, |conn, _| {
        check_confirm_listener(
            conn,
            &id,
            local.map(|Extension(l)| l.0),
            bound.as_ref().map(|Extension(b)| b),
        )?;
        SettingsStore::new(conn)
            .confirm(&id, now())
            .map_err(settings_error)?;
        refresh_settings_cache(&state, conn)?;
        record_audit(&state, conn, &auth, "settings.confirm")?;
        Ok(Json(json!({ "confirmed": id })))
    })
    .await
}

async fn seal_vault(State(state): State<AppState>, auth: Authenticated) -> ApiResult<Json<Value>> {
    admin_session(&state, &auth, |conn, _| {
        record_audit(&state, conn, &auth, "vault.seal")
    })
    .await?;
    state.0.unseal.write().await.seal();
    state.0.notifier.set_token(None);
    Ok(Json(json!({ "sealed": true })))
}

fn snapshot_dir(state: &AppState) -> PathBuf {
    let cache = state
        .0
        .settings_cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    snapshot_plan(&state.0.bootstrap.data_dir, &cache).dir
}

fn snapshot_error(err: SnapshotError) -> ApiErrorResponse {
    fail(match err {
        SnapshotError::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => {
            ApiError::Conflict("snapshot exists".into())
        }
        SnapshotError::Io(_)
        | SnapshotError::Db(_)
        | SnapshotError::Store(_)
        | SnapshotError::Key(_)
        | SnapshotError::Format
        | SnapshotError::NoKeyslots
        | SnapshotError::NoMatchingKeyslot
        | SnapshotError::DestExists => ApiError::Internal,
    })
}

async fn create_snapshot(
    State(state): State<AppState>,
    auth: Authenticated,
) -> ApiResult<(StatusCode, Json<Value>)> {
    admin_session(&state, &auth, |conn, key| {
        let dir = snapshot_dir(&state);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(internal)?;
        let written = write_snapshot(conn, key, &dir, now()).map_err(snapshot_error)?;
        let file = written
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or_else(|| fail(ApiError::Internal))?;
        record_audit(&state, conn, &auth, "snapshot.write")?;
        Ok((StatusCode::CREATED, Json(json!({ "file": file }))))
    })
    .await
}

fn read_snapshots(dir: &FsPath) -> std::io::Result<Vec<SnapshotInfo>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file = entry.file_name().to_string_lossy().into_owned();
        if file.ends_with(SNAPSHOT_SUFFIX) {
            out.push(SnapshotInfo {
                file,
                bytes: entry.metadata()?.len(),
            });
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(out)
}

async fn list_snapshots(
    State(state): State<AppState>,
    auth: Authenticated,
) -> ApiResult<Json<Vec<SnapshotInfo>>> {
    admin_session(&state, &auth, |_, _| {
        read_snapshots(&snapshot_dir(&state)).map(Json).map_err(internal)
    })
    .await
}

fn read_notifier(path: &FsPath) -> Result<Option<NotifierConfig>, NotifyError> {
    match NotifierConfig::load(path) {
        Ok(config) => Ok(Some(config)),
        Err(NotifyError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn empty_notifier(state: &AppState) -> NotifierConfig {
    NotifierConfig {
        ntfy_url: None,
        topic: None,
        token: None,
        webhook_url: None,
        ui_url: state.0.ui_url.clone(),
    }
}

fn load_notifier(state: &AppState) -> ApiResult<NotifierConfig> {
    let found = read_notifier(&state.0.bootstrap.notifier_config).map_err(internal)?;
    let mut config = found.unwrap_or_else(|| empty_notifier(state));
    config.ui_url = state.0.ui_url.clone();
    Ok(config)
}

fn notifier_view(config: &NotifierConfig, token_set: bool) -> NotifierView {
    NotifierView {
        ntfy_url: config.ntfy_url.clone(),
        topic: SecretField {
            set: config.topic.is_some(),
        },
        token: SecretField { set: token_set },
        webhook_url: config.webhook_url.clone(),
        ui_url: config.ui_url.clone(),
    }
}

fn merge_field(current: Option<String>, update: Option<String>) -> Option<String> {
    match update {
        None => current,
        Some(text) if text.is_empty() => None,
        Some(text) => Some(text),
    }
}

fn check_url(field: &str, value: Option<&str>, token_set: bool) -> ApiResult<()> {
    match value {
        Some(url) if !notify::sink_url_allowed(url, token_set) => Err(bad_request(field)),
        _ => Ok(()),
    }
}

async fn get_notifier(State(state): State<AppState>, auth: Authenticated) -> ApiResult<Json<NotifierView>> {
    admin_session(&state, &auth, |conn, key| {
        let token = load_token(conn, key).map_err(internal)?;
        Ok(Json(notifier_view(&load_notifier(&state)?, token.is_some())))
    })
    .await
}

async fn set_notifier(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(update): Json<NotifierUpdate>,
) -> ApiResult<Json<NotifierView>> {
    admin_only(&auth)?;
    if update.ntfy_url.is_none()
        && update.topic.is_none()
        && update.token.is_none()
        && update.webhook_url.is_none()
    {
        return Err(bad_request("nothing to set"));
    }
    admin_session(&state, &auth, |conn, key| {
        let current = load_notifier(&state)?;
        let token = merge_field(load_token(conn, key).map_err(internal)?, update.token);
        let merged = NotifierConfig {
            ntfy_url: merge_field(current.ntfy_url, update.ntfy_url),
            topic: merge_field(current.topic, update.topic),
            token,
            webhook_url: merge_field(current.webhook_url, update.webhook_url),
            ui_url: current.ui_url,
        };
        check_url("ntfy_url", merged.ntfy_url.as_deref(), merged.token.is_some())?;
        check_url(
            "webhook_url",
            merged.webhook_url.as_deref(),
            merged.token.is_some(),
        )?;
        store_token(conn, key, merged.token.as_deref()).map_err(internal)?;
        record_audit(&state, conn, &auth, "notifier.set")?;
        write_config(&state.0.bootstrap.notifier_config, &merged).map_err(internal)?;
        state.0.notifier.replace(&merged);
        Ok(Json(notifier_view(&merged, merged.token.is_some())))
    })
    .await
}

async fn test_notifier(State(state): State<AppState>, auth: Authenticated) -> ApiResult<Json<Value>> {
    let config = admin_session(&state, &auth, |conn, key| {
        match read_notifier(&state.0.bootstrap.notifier_config) {
            Ok(Some(mut config)) => {
                config.token = load_token(conn, key).map_err(internal)?;
                Ok(config)
            }
            Ok(None) => Err(fail(ApiError::Conflict("notifier not configured".into()))),
            Err(_) => Err(fail(ApiError::Internal)),
        }
    })
    .await?;
    let test = Event::new(EventKind::EnrollmentPending, Severity::Info);
    let errors = Notifier::from_config(&config).send(&test).await;
    if let Some(first) = errors.first() {
        return Err(fail(ApiError::Conflict(first.to_string())));
    }
    admin_session(&state, &auth, |conn, _| {
        record_audit(&state, conn, &auth, "notifier.test")
    })
    .await?;
    Ok(Json(json!({ "sent": true })))
}

async fn get_drift(State(state): State<AppState>, auth: Authenticated) -> ApiResult<Json<Vec<DriftReport>>> {
    admin_session(&state, &auth, |conn, _| {
        latest_drift(conn).map(Json).map_err(internal)
    })
    .await
}

pub fn admin_system_routes() -> Router<AppState> {
    let table: [(&str, MethodRouter<AppState>); 9] = [
        ("/admin/v1/audit", get(get_audit)),
        ("/admin/v1/audit/verify", post(verify_audit)),
        ("/admin/v1/settings", get(list_settings).post(change_setting)),
        ("/admin/v1/settings/pending/{id}/confirm", post(confirm_setting)),
        ("/admin/v1/seal", post(seal_vault)),
        ("/admin/v1/snapshots", get(list_snapshots).post(create_snapshot)),
        ("/admin/v1/notifier", get(get_notifier).post(set_notifier)),
        ("/admin/v1/notifier/test", post(test_notifier)),
        ("/admin/v1/drift", get(get_drift)),
    ];
    table
        .into_iter()
        .fold(Router::new(), |router, (path, method)| router.route(path, method))
}
