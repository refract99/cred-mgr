//! `api::admin_credentials`: admin routes to put, list, rotate, roll back, disable, reveal and track credentials.
use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use cred_mgr_protocol::api::{
    CredentialSource, CredentialSummary, PutCredentialRequest, RevealResponse, RotateRequest,
    RotationStatusRow,
};
use cred_mgr_protocol::errors::{ApiError, ErrorBody};
use cred_mgr_protocol::ids::{CredentialName, PrincipalKind};
use rusqlite::{Connection, Transaction};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::api::admin_holders::publish_notice;
use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::auth::{ApiErrorResponse, Authenticated, require_kind};
use crate::grants::GrantStore;
use crate::rotation::{RotationError, rollback_credential, rotate_credential, status_for};
use crate::settings::{FrictionPolicy, SettingsStore};
use crate::state::{AppState, now};
use crate::store::{Entry, SqliteStore, StoreBackend, StoreError};

const DPOP_SCHEME: &str = "DPoP ";
const TOUCH_WINDOW_S: i64 = 60;

/// The time of the UI session's last YubiKey touch; the session layer inserts it into request extensions.
#[derive(Clone, Copy, Debug)]
pub struct SessionTouch(pub OffsetDateTime);

pub fn reveal_touch_ok(
    policy: FrictionPolicy,
    dpop_request: bool,
    session_touch: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> bool {
    if !policy.touch_every_reveal() || dpop_request {
        return true;
    }
    session_touch.is_some_and(|t| now - t <= time::Duration::seconds(TOUCH_WINDOW_S))
}

pub fn admin_credential_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/admin/v1/credentials",
            get(list_credentials).post(put_credential),
        )
        .route("/admin/v1/credentials/{name}/rotate", post(rotate))
        .route("/admin/v1/credentials/{name}/rollback", post(rollback))
        .route("/admin/v1/credentials/{name}/disable", post(disable))
        .route("/admin/v1/credentials/{name}/enable", post(enable))
        .route("/admin/v1/credentials/{name}/reveal", post(reveal))
        .route("/admin/v1/rotation/{name}", get(rotation_status))
}

fn store_error(err: &StoreError) -> ApiError {
    match err {
        StoreError::Exists => ApiError::Conflict("credential exists".into()),
        StoreError::NotFound => ApiError::NotFound,
        StoreError::NoPrevious => ApiError::Conflict("no previous version".into()),
        StoreError::Disabled => ApiError::Conflict("credential disabled".into()),
        StoreError::Crypto(_) | StoreError::Db(_) | StoreError::Corrupt(_) => ApiError::Internal,
    }
}

fn rotation_error(err: &RotationError) -> ApiError {
    match err {
        RotationError::Store(e) => store_error(e),
        RotationError::Grants(_) | RotationError::Db(_) | RotationError::Corrupt(_) => ApiError::Internal,
    }
}

fn internal<E>(_: E) -> ApiError {
    ApiError::Internal
}

fn admin_name(auth: &Authenticated, raw: &str) -> Result<CredentialName, ApiError> {
    require_kind(auth, PrincipalKind::Admin)?;
    CredentialName::parse(raw).map_err(|_| ApiError::BadRequest("name".into()))
}

/// Takes the locks in the fixed order (unseal, then database) and runs `work` synchronously under both,
/// in one transaction that commits only when `work` succeeds.
async fn with_store<T>(
    state: &AppState,
    work: impl FnOnce(&Transaction<'_>, &SqliteStore<'_>) -> Result<T, ApiError>,
) -> Result<T, ApiErrorResponse> {
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().ok_or(ApiError::Sealed)?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let store = SqliteStore::new(&tx, key);
    let result = work(&tx, &store)?;
    tx.commit().map_err(internal)?;
    Ok(result)
}

fn record(
    state: &AppState,
    tx: &Transaction<'_>,
    auth: &Authenticated,
    action: &str,
    name: &CredentialName,
    outcome: AuditOutcome,
) -> Result<(), ApiError> {
    let id = auth.principal.id.as_str();
    AuditLog::new(tx, &state.0.chain_key, state.0.vault_signer.as_ref(), 0)
        .append_tx(
            tx,
            &AuditEntry {
                principal: Some(id.to_string()),
                actor: id.to_string(),
                action: action.to_string(),
                credential: Some(name.as_str().to_string()),
                holder: None,
                destination: None,
                outcome,
                instance: None,
                caller: Some(id.to_string()),
            },
            now(),
        )
        .map(|_| ())
        .map_err(internal)
}

fn rfc3339(t: OffsetDateTime) -> Result<String, ApiError> {
    t.format(&Rfc3339).map_err(internal)
}

fn summarize(conn: &Connection, entry: &Entry) -> Result<CredentialSummary, ApiError> {
    Ok(CredentialSummary {
        name: entry.name.clone(),
        kind: entry.kind,
        direction: entry.direction,
        version: entry.current_version,
        created: rfc3339(entry.created)?,
        rotated: rfc3339(entry.rotated)?,
        max_age_days: entry.max_age_days,
        holders: GrantStore::new(conn).holders_of(&entry.name).map_err(internal)?,
        disabled: entry.disabled,
    })
}

async fn list_credentials(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<Vec<CredentialSummary>>, ApiErrorResponse> {
    require_kind(&auth, PrincipalKind::Admin)?;
    let summaries = with_store(&state, |conn, store| {
        store
            .list()
            .map_err(|e| store_error(&e))?
            .iter()
            .map(|entry| summarize(conn, entry))
            .collect::<Result<Vec<_>, _>>()
    })
    .await?;
    Ok(Json(summaries))
}

async fn put_credential(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(req): Json<PutCredentialRequest>,
) -> Result<(StatusCode, Json<CredentialSummary>), ApiErrorResponse> {
    require_kind(&auth, PrincipalKind::Admin)?;
    if req.value.is_empty() {
        return Err(ApiError::BadRequest("value".into()).into());
    }
    let summary = with_store(&state, |conn, store| {
        store
            .put(
                &req.name,
                req.kind,
                req.direction,
                req.value.as_bytes(),
                req.max_age_days,
                &CredentialSource::Manual,
                now(),
            )
            .map_err(|e| store_error(&e))?;
        record(
            &state,
            conn,
            &auth,
            "credential.put",
            &req.name,
            AuditOutcome::Allowed,
        )?;
        let entry = store
            .get(&req.name)
            .map_err(|e| store_error(&e))?
            .ok_or(ApiError::Internal)?;
        summarize(conn, &entry)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn rotate(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
    Json(req): Json<RotateRequest>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let name = admin_name(&auth, &raw)?;
    if req.value.is_empty() {
        return Err(ApiError::BadRequest("value".into()).into());
    }
    let version = with_store(&state, |conn, store| {
        record(
            &state,
            conn,
            &auth,
            "credential.rotate",
            &name,
            AuditOutcome::Allowed,
        )?;
        let ev = rotate_credential(
            conn,
            store,
            &state.0.change_feed,
            &name,
            req.value.as_bytes(),
            now(),
        )
        .map_err(|e| rotation_error(&e))?;
        Ok(ev.version)
    })
    .await?;
    Ok(Json(json!({ "version": version })))
}

async fn rollback(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    let name = admin_name(&auth, &raw)?;
    let version = with_store(&state, |conn, store| {
        record(
            &state,
            conn,
            &auth,
            "credential.rollback",
            &name,
            AuditOutcome::Allowed,
        )?;
        let ev = rollback_credential(conn, store, &state.0.change_feed, &name, now())
            .map_err(|e| rotation_error(&e))?;
        Ok(ev.version)
    })
    .await?;
    Ok(Json(json!({ "version": version })))
}

async fn set_disabled(
    state: &AppState,
    auth: &Authenticated,
    raw: &str,
    disabled: bool,
) -> Result<Json<Value>, ApiErrorResponse> {
    let name = admin_name(auth, raw)?;
    let action = if disabled {
        "credential.disable"
    } else {
        "credential.enable"
    };
    with_store(state, |conn, store| {
        store.set_disabled(&name, disabled).map_err(|e| store_error(&e))?;
        record(state, conn, auth, action, &name, AuditOutcome::Allowed)?;
        let entry = store
            .get(&name)
            .map_err(|e| store_error(&e))?
            .ok_or(ApiError::NotFound)?;
        let holders = GrantStore::new(conn).holders_of(&name).map_err(internal)?;
        if !holders.is_empty() {
            publish_notice(conn, &state.0.change_feed, &name, entry.current_version, &holders)
                .map_err(|e| e.0)?;
        }
        Ok(())
    })
    .await?;
    Ok(Json(json!({ "disabled": disabled })))
}

async fn disable(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    set_disabled(&state, &auth, &raw, true).await
}

async fn enable(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<Json<Value>, ApiErrorResponse> {
    set_disabled(&state, &auth, &raw, false).await
}

async fn rotation_status(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<Json<Vec<RotationStatusRow>>, ApiErrorResponse> {
    let name = admin_name(&auth, &raw)?;
    let rows = with_store(&state, |conn, store| {
        store
            .get(&name)
            .map_err(|e| store_error(&e))?
            .ok_or(ApiError::NotFound)?;
        status_for(conn, &name).map_err(|e| rotation_error(&e))
    })
    .await?;
    Ok(Json(rows))
}

enum Revealed {
    Value(String),
    TouchRequired,
}

async fn reveal(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
    headers: HeaderMap,
    touch: Option<Extension<SessionTouch>>,
) -> Result<Response, ApiErrorResponse> {
    let name = admin_name(&auth, &raw)?;
    let dpop_request = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with(DPOP_SCHEME));
    let session_touch = touch.map(|Extension(t)| t.0);
    let outcome = with_store(&state, |conn, store| {
        let policy = SettingsStore::new(conn).friction_policy().map_err(internal)?;
        if !reveal_touch_ok(policy, dpop_request, session_touch, now()) {
            record(
                &state,
                conn,
                &auth,
                "credential.reveal",
                &name,
                AuditOutcome::Denied,
            )?;
            return Ok(Revealed::TouchRequired);
        }
        let (_, secret) = store
            .read_value(&name)
            .map_err(|e| store_error(&e))?
            .ok_or(ApiError::NotFound)?;
        let value = String::from_utf8(secret.expose().to_vec()).map_err(internal)?;
        record(
            &state,
            conn,
            &auth,
            "credential.reveal",
            &name,
            AuditOutcome::Allowed,
        )?;
        Ok(Revealed::Value(value))
    })
    .await?;
    Ok(match outcome {
        Revealed::Value(value) => Json(RevealResponse { value }).into_response(),
        Revealed::TouchRequired => (
            StatusCode::FORBIDDEN,
            Json(ErrorBody {
                code: "forbidden".to_string(),
                message: "touch required".to_string(),
            }),
        )
            .into_response(),
    })
}
