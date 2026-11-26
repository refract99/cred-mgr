//! `api::admin_holders`: admin routes for holders, grants, inventory and principal enrollment.
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use cred_mgr_protocol::api::{
    ChangeNotice, EnrollStatus, EnrollmentCodeResponse, GrantRequest, HolderRecord, InventoryRow,
    PrincipalSummary,
};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use rusqlite::{Connection, Transaction, params};
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;

use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::auth::{ApiErrorResponse, Authenticated, require_kind};
use crate::grants::{Grant, GrantError, GrantStore, HolderStore, inventory};
use crate::principals::{
    ENROLL_CODE_TTL_S, Principal, PrincipalError, PrincipalStore, confirm_fingerprint, issue_enrollment_code,
    revoke_principal,
};
use crate::rotation::ChangeFeed;
use crate::settings::SettingsStore;
use crate::state::{AppState, now};
use crate::store::{SqliteStore, StoreBackend};

const ENROLL_TTL_SETTING: &str = "enrollment_code_ttl_s";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeRequest {
    pub kind: PrincipalKind,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    pub fingerprint: String,
}

type ApiResult<T> = Result<T, ApiErrorResponse>;

fn fail(err: ApiError) -> ApiErrorResponse {
    ApiErrorResponse(err)
}

fn internal<E>(_: E) -> ApiErrorResponse {
    fail(ApiError::Internal)
}

fn grant_error(err: GrantError) -> ApiErrorResponse {
    fail(match err {
        GrantError::Exists => ApiError::Conflict("exists".into()),
        GrantError::UnknownHolder | GrantError::NotFound => ApiError::NotFound,
        GrantError::HasGrants => ApiError::Conflict("holder still has grants".into()),
        GrantError::Invalid(field) => ApiError::BadRequest(field),
        GrantError::Db(_) | GrantError::Corrupt(_) => ApiError::Internal,
    })
}

fn principal_error(err: PrincipalError) -> ApiErrorResponse {
    fail(match err {
        PrincipalError::NotFound => ApiError::NotFound,
        PrincipalError::FingerprintMismatch => ApiError::Conflict("fingerprint does not match".into()),
        PrincipalError::NotActive => ApiError::Conflict("principal not active".into()),
        PrincipalError::Invalid(field) => ApiError::BadRequest(field),
        PrincipalError::Db(_)
        | PrincipalError::CodeUnknown
        | PrincipalError::CodeUsed
        | PrincipalError::CodeExpired
        | PrincipalError::Key
        | PrincipalError::Corrupt(_) => ApiError::Internal,
    })
}

fn admin_only(auth: &Authenticated) -> ApiResult<()> {
    require_kind(auth, PrincipalKind::Admin).map_err(fail)
}

fn bad_request(field: &str) -> ApiErrorResponse {
    fail(ApiError::BadRequest(field.into()))
}

fn holder_name(raw: &str) -> ApiResult<HolderName> {
    HolderName::parse(raw).map_err(|_| bad_request("holder"))
}

fn credential_name(raw: &str) -> ApiResult<CredentialName> {
    CredentialName::parse(raw).map_err(|_| bad_request("credential"))
}

fn principal_id(raw: &str) -> ApiResult<PrincipalId> {
    PrincipalId::parse(raw).map_err(|_| bad_request("id"))
}

fn summary(principal: &Principal) -> PrincipalSummary {
    PrincipalSummary {
        id: principal.id.clone(),
        kind: principal.kind,
        name: principal.name.clone(),
        host: principal.host.clone(),
        fingerprint: principal.fingerprint.clone(),
        status: principal.status,
    }
}

fn record_audit(
    state: &AppState,
    tx: &Transaction<'_>,
    auth: &Authenticated,
    action: &str,
    credential: Option<&str>,
    holder: Option<&str>,
) -> ApiResult<()> {
    let id = auth.principal.id.as_str();
    let entry = AuditEntry {
        principal: Some(id.to_string()),
        actor: id.to_string(),
        action: action.to_string(),
        credential: credential.map(str::to_string),
        holder: holder.map(str::to_string),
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

async fn list_holders(
    State(state): State<AppState>,
    auth: Authenticated,
) -> ApiResult<Json<Vec<HolderRecord>>> {
    admin_only(&auth)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let holders = HolderStore::new(&conn).list().map_err(grant_error)?;
    Ok(Json(holders.iter().map(|h| h.to_record()).collect()))
}

async fn add_holder(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(record): Json<HolderRecord>,
) -> ApiResult<(StatusCode, Json<HolderRecord>)> {
    admin_only(&auth)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let holder = HolderStore::new(&tx).add(&record, now()).map_err(grant_error)?;
    record_audit(&state, &tx, &auth, "holder.add", None, Some(holder.name.as_str()))?;
    tx.commit().map_err(internal)?;
    Ok((StatusCode::CREATED, Json(holder.to_record())))
}

async fn remove_holder(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(holder): Path<String>,
) -> ApiResult<StatusCode> {
    admin_only(&auth)?;
    let holder = holder_name(&holder)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    HolderStore::new(&tx).remove(&holder).map_err(grant_error)?;
    record_audit(&state, &tx, &auth, "holder.remove", None, Some(holder.as_str()))?;
    tx.commit().map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_grant(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(request): Json<GrantRequest>,
) -> ApiResult<(StatusCode, Json<GrantRequest>)> {
    admin_only(&auth)?;
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    if SqliteStore::new(&tx, key)
        .get(&request.credential)
        .map_err(internal)?
        .is_none()
    {
        return Err(fail(ApiError::NotFound));
    }
    let at = now();
    let grant = Grant {
        holder: request.holder.clone(),
        credential: request.credential.clone(),
        mode: request.mode,
        destinations: vec![],
        created: at,
    };
    GrantStore::new(&tx).grant(&grant, at).map_err(grant_error)?;
    record_audit(
        &state,
        &tx,
        &auth,
        "grant.add",
        Some(request.credential.as_str()),
        Some(request.holder.as_str()),
    )?;
    tx.commit().map_err(internal)?;
    Ok((StatusCode::CREATED, Json(request)))
}

pub fn publish_notice(
    conn: &Connection,
    feed: &ChangeFeed,
    credential: &CredentialName,
    version: u64,
    holders: &[HolderName],
) -> ApiResult<u64> {
    let stored = i64::try_from(version).map_err(internal)?;
    let names: Vec<&str> = holders.iter().map(HolderName::as_str).collect();
    let listed = serde_json::to_string(&names).map_err(internal)?;
    conn.execute(
        "INSERT INTO rotation_feed(credential, version, holders) VALUES (?1, ?2, ?3)",
        params![credential.as_str(), stored, listed],
    )
    .map_err(internal)?;
    let cursor = u64::try_from(conn.last_insert_rowid()).map_err(internal)?;
    feed.publish_at(
        cursor,
        ChangeNotice {
            credential: credential.clone(),
            version,
            holders: holders.to_vec(),
        },
    );
    Ok(cursor)
}

async fn revoke_grant(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((holder, credential)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    admin_only(&auth)?;
    let holder = holder_name(&holder)?;
    let credential = credential_name(&credential)?;
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let Some(entry) = SqliteStore::new(&tx, key).get(&credential).map_err(internal)? else {
        return Err(fail(ApiError::NotFound));
    };
    let outcome = GrantStore::new(&tx)
        .revoke(&holder, &credential, now())
        .map_err(grant_error)?;
    record_audit(
        &state,
        &tx,
        &auth,
        "grant.revoke",
        Some(credential.as_str()),
        Some(holder.as_str()),
    )?;
    publish_notice(
        &tx,
        &state.0.change_feed,
        &credential,
        entry.current_version,
        std::slice::from_ref(&holder),
    )?;
    tx.commit().map_err(internal)?;
    Ok(Json(
        serde_json::json!({ "rotate_recommended": outcome.rotate_recommended }),
    ))
}

/// `detail=true` asks for each row's `entries` (grant mode and credential source); an older client omits it.
#[derive(Deserialize)]
struct InventoryParams {
    #[serde(default)]
    detail: bool,
}

async fn get_inventory(
    State(state): State<AppState>,
    auth: Authenticated,
    Query(params): Query<InventoryParams>,
) -> ApiResult<Json<Vec<InventoryRow>>> {
    admin_only(&auth)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    Ok(Json(inventory(&conn, params.detail).map_err(grant_error)?))
}

async fn issue_code(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(request): Json<CodeRequest>,
) -> ApiResult<(StatusCode, Json<EnrollmentCodeResponse>)> {
    admin_only(&auth)?;
    if HolderName::parse(&request.name).is_err() {
        return Err(bad_request("name"));
    }
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let ttl = SettingsStore::new(&tx)
        .get(ENROLL_TTL_SETTING)
        .map_err(internal)?
        .and_then(|setting| setting.value.as_i64())
        .unwrap_or(ENROLL_CODE_TTL_S);
    let issued = issue_enrollment_code(&tx, &state.0.hash_key, request.kind, &request.name, now(), ttl)
        .map_err(principal_error)?;
    let expires_at = issued.expires_at.format(&Rfc3339).map_err(internal)?;
    record_audit(&state, &tx, &auth, "principal.code", None, Some(&request.name))?;
    tx.commit().map_err(internal)?;
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentCodeResponse {
            code: issued.code,
            expires_at,
        }),
    ))
}

async fn list_principals(
    State(state): State<AppState>,
    auth: Authenticated,
) -> ApiResult<Json<Vec<PrincipalSummary>>> {
    admin_only(&auth)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let principals = PrincipalStore::new(&conn).list().map_err(principal_error)?;
    Ok(Json(principals.iter().map(summary).collect()))
}

async fn confirm_principal(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(id): Path<String>,
    Json(request): Json<ConfirmRequest>,
) -> ApiResult<Json<PrincipalSummary>> {
    admin_only(&auth)?;
    let id = principal_id(&id)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let principal = confirm_fingerprint(&tx, &id, &request.fingerprint, now()).map_err(principal_error)?;
    if principal.kind == PrincipalKind::Holder
        && principal.status == EnrollStatus::Confirmed
        && let Ok(name) = HolderName::parse(&principal.name)
    {
        let holders = HolderStore::new(&tx);
        match holders.get(&name) {
            Ok(_) => holders.set_principal(&name, &id).map_err(grant_error)?,
            Err(GrantError::NotFound) => {}
            Err(err) => return Err(grant_error(err)),
        }
    }
    record_audit(
        &state,
        &tx,
        &auth,
        "principal.confirm",
        None,
        Some(&principal.name),
    )?;
    tx.commit().map_err(internal)?;
    Ok(Json(summary(&principal)))
}

async fn revoke_principal_route(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(id): Path<String>,
) -> ApiResult<Json<PrincipalSummary>> {
    admin_only(&auth)?;
    let id = principal_id(&id)?;
    let unseal = state.0.unseal.read().await;
    unseal.key().ok_or_else(|| fail(ApiError::Sealed))?;
    let conn = state.0.db.lock().await;
    let tx = conn.unchecked_transaction().map_err(internal)?;
    let principal = revoke_principal(&tx, &id, now()).map_err(principal_error)?;
    record_audit(
        &state,
        &tx,
        &auth,
        "principal.revoke",
        None,
        Some(&principal.name),
    )?;
    tx.commit().map_err(internal)?;
    Ok(Json(summary(&principal)))
}

pub fn admin_holder_routes() -> Router<AppState> {
    Router::new()
        .route("/admin/v1/holders", get(list_holders).post(add_holder))
        .route("/admin/v1/holders/{h}", delete(remove_holder))
        .route("/admin/v1/grants", post(add_grant))
        .route("/admin/v1/grants/{h}/{cred}", delete(revoke_grant))
        .route("/admin/v1/inventory", get(get_inventory))
        .route("/admin/v1/principals/codes", post(issue_code))
        .route("/admin/v1/principals", get(list_principals))
        .route("/admin/v1/principals/{id}/confirm", post(confirm_principal))
        .route("/admin/v1/principals/{id}/revoke", post(revoke_principal_route))
}
