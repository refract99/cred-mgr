//! `api::webauthn`: passkey registration, passkey login, UI session touch and logout.
use axum::extract::{Path, State};
use axum::http::header::{ORIGIN, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::cookie::{Cookie, SameSite};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::{
    CredentialID, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder, WebauthnError,
};

use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::auth::{ApiErrorResponse, Authenticated, require_kind};
use crate::principals::{PrincipalError, PrincipalStore};
use crate::session::{
    CeremonyKind, SESSION_COOKIE, SessionError, SessionStore, require_session, session_cookie,
};
use crate::settings::SettingsStore;
use crate::state::{AppState, now};

const BASE: &str = "/admin/v1/webauthn";
const ULID_OFFSET: usize = 4;

#[derive(Debug, Deserialize)]
struct FinishBody {
    ceremony: String,
    credential: Value,
}

type ApiResult<T> = Result<T, ApiErrorResponse>;

fn fail(err: ApiError) -> ApiErrorResponse {
    ApiErrorResponse(err)
}

fn internal<E>(_: E) -> ApiError {
    ApiError::Internal
}

fn unauthorized<E>(_: E) -> ApiError {
    ApiError::Unauthorized
}

fn session_error(err: SessionError) -> ApiError {
    match err {
        SessionError::NotFound | SessionError::Expired | SessionError::Webauthn => ApiError::Unauthorized,
        SessionError::Db(_) | SessionError::Json(_) => ApiError::Internal,
    }
}

/// Sign-in refusals name their cause; none carries credential material.
fn authentication_error(err: WebauthnError) -> ApiError {
    match err {
        WebauthnError::InvalidRPOrigin => ApiError::OriginMismatch,
        WebauthnError::CredentialNotFound => ApiError::CredentialUnknown,
        _ => ApiError::Unauthorized,
    }
}

pub fn webauthn_routes() -> Router<AppState> {
    let public = Router::new()
        .route(&format!("{BASE}/register/{{ceremony}}"), get(register_options))
        .route(&format!("{BASE}/register/finish"), post(register_finish))
        .route(&format!("{BASE}/login/start"), post(login_start))
        .route(&format!("{BASE}/login/finish"), post(login_finish));
    let authorized = Router::new()
        .route(&format!("{BASE}/register/start"), post(register_start))
        .route(&format!("{BASE}/touch/start"), post(touch_start))
        .route(&format!("{BASE}/touch/finish"), post(touch_finish))
        .route(&format!("{BASE}/logout"), post(logout));
    public.merge(authorized)
}

/// The origin of the configured UI URL, the only page address sign-in works from.
fn ui_origin(state: &AppState) -> Result<String, ApiError> {
    Ok(Url::parse(&state.0.ui_url)
        .map_err(internal)?
        .origin()
        .ascii_serialization())
}

/// Refuses a browser request whose page address (`Origin`) is not the vault's `ui_url`.
fn check_page_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    match headers.get(ORIGIN) {
        Some(origin) if origin.as_bytes() != ui_origin(state)?.as_bytes() => Err(ApiError::OriginMismatch),
        _ => Ok(()),
    }
}

/// Relying party from the configured UI URL: its origin and its host as RP id.
fn relying_party(state: &AppState) -> Result<Webauthn, ApiError> {
    let origin = Url::parse(&ui_origin(state)?).map_err(internal)?;
    let rp_id = origin.host_str().ok_or(ApiError::Internal)?;
    WebauthnBuilder::new(rp_id, &origin)
        .map_err(internal)?
        .rp_name("cred-mgr")
        .build()
        .map_err(internal)
}

fn user_handle(id: &PrincipalId) -> Result<Uuid, ApiError> {
    let ulid = id.as_str().get(ULID_OFFSET..).ok_or(ApiError::Internal)?;
    let ulid = ulid::Ulid::from_string(ulid).map_err(internal)?;
    Ok(Uuid::from_u128(u128::from(ulid)))
}

fn active_admin(conn: &Connection, id: &PrincipalId) -> Result<(), ApiError> {
    match PrincipalStore::new(conn).active_by_id(id) {
        Ok(principal) if principal.kind == PrincipalKind::Admin => Ok(()),
        Ok(_) | Err(PrincipalError::NotFound | PrincipalError::NotActive) => Err(ApiError::Unauthorized),
        Err(_) => Err(ApiError::Internal),
    }
}

fn record(
    state: &AppState,
    conn: &Connection,
    principal: Option<&PrincipalId>,
    action: &str,
    outcome: AuditOutcome,
) -> Result<(), ApiError> {
    let id = principal.map(|p| p.as_str().to_string());
    AuditLog::new(conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0)
        .append(
            &AuditEntry {
                actor: id.clone().unwrap_or_else(|| "webauthn".to_string()),
                principal: id,
                action: action.to_string(),
                credential: None,
                holder: None,
                destination: None,
                outcome,
                instance: None,
                caller: None,
            },
            now(),
        )
        .map(|_| ())
        .map_err(internal)
}

fn session_cookie_header(value: &str, expire: bool) -> String {
    let cookie = Cookie::build((SESSION_COOKIE, value.to_string()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .path("/");
    if expire {
        cookie.max_age(time::Duration::ZERO).build().to_string()
    } else {
        cookie.build().to_string()
    }
}

fn from_json<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ApiError> {
    serde_json::from_value(value).map_err(unauthorized)
}

async fn register_start(State(state): State<AppState>, auth: Authenticated) -> ApiResult<Json<Value>> {
    require_kind(&auth, PrincipalKind::Admin)?;
    let webauthn = relying_party(&state)?;
    let id = &auth.principal.id;
    let db = state.0.db.lock().await;
    let store = SessionStore::open(&db, &state.0.hash_key)
        .map_err(internal)
        .map_err(fail)?;
    let exclude: Vec<CredentialID> = store
        .passkeys(Some(id))
        .map_err(session_error)?
        .iter()
        .map(|(_, passkey)| passkey.cred_id().clone())
        .collect();
    let name = auth.principal.name.as_str();
    let (options, registration) = webauthn
        .start_passkey_registration(
            user_handle(id)?,
            name,
            name,
            (!exclude.is_empty()).then_some(exclude),
        )
        .map_err(internal)?;
    let options = serde_json::to_value(&options).map_err(internal)?;
    let ceremony = store
        .save_ceremony(
            CeremonyKind::Register,
            Some(id),
            &options,
            &serde_json::to_value(&registration).map_err(internal)?,
            now(),
        )
        .map_err(session_error)?;
    let url = format!("{}#register={ceremony}", state.0.ui_url);
    Ok(Json(
        json!({ "ceremony": ceremony, "options": options, "url": url }),
    ))
}

async fn register_options(
    State(state): State<AppState>,
    Path(ceremony): Path<String>,
) -> ApiResult<Json<Value>> {
    let db = state.0.db.lock().await;
    let store = SessionStore::open(&db, &state.0.hash_key).map_err(internal)?;
    match store.peek_ceremony(CeremonyKind::Register, &ceremony, now()) {
        Ok(found) => Ok(Json(json!({ "options": found.options }))),
        Err(SessionError::NotFound | SessionError::Expired) => Err(fail(ApiError::NotFound)),
        Err(_) => Err(fail(ApiError::Internal)),
    }
}

async fn register_finish(
    State(state): State<AppState>,
    Json(body): Json<FinishBody>,
) -> ApiResult<StatusCode> {
    let webauthn = relying_party(&state)?;
    let t = now();
    let db = state.0.db.lock().await;
    let store = SessionStore::open(&db, &state.0.hash_key).map_err(internal)?;
    let ceremony = store
        .take_ceremony(CeremonyKind::Register, &body.ceremony, t)
        .map_err(session_error)?;
    let principal = ceremony.principal.ok_or(ApiError::Unauthorized)?;
    active_admin(&db, &principal)?;
    let registration: PasskeyRegistration = from_json(ceremony.state)?;
    let credential: RegisterPublicKeyCredential = from_json(body.credential)?;
    let passkey = webauthn
        .finish_passkey_registration(&credential, &registration)
        .map_err(unauthorized)?;
    store
        .save_passkey(&principal, &passkey, t)
        .map_err(session_error)?;
    record(
        &state,
        &db,
        Some(&principal),
        "webauthn.register",
        AuditOutcome::Allowed,
    )?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts an authentication ceremony over `principal`'s passkeys, or every passkey when `None`.
fn start_authentication(
    state: &AppState,
    db: &Connection,
    kind: CeremonyKind,
    principal: Option<&PrincipalId>,
) -> Result<Value, ApiError> {
    let webauthn = relying_party(state)?;
    let store = SessionStore::open(db, &state.0.hash_key).map_err(internal)?;
    let keys: Vec<_> = store
        .passkeys(principal)
        .map_err(session_error)?
        .into_iter()
        .map(|(_, passkey)| passkey)
        .collect();
    if keys.is_empty() {
        return Err(ApiError::NoPasskey);
    }
    let (options, authentication) = webauthn.start_passkey_authentication(&keys).map_err(internal)?;
    let options = serde_json::to_value(&options).map_err(internal)?;
    let ceremony = store
        .save_ceremony(
            kind,
            principal,
            &options,
            &serde_json::to_value(&authentication).map_err(internal)?,
            now(),
        )
        .map_err(session_error)?;
    Ok(json!({ "ceremony": ceremony, "options": options }))
}

/// Verifies a finished authentication ceremony and returns the owner of the credential used.
fn finish_authentication(
    state: &AppState,
    db: &Connection,
    kind: CeremonyKind,
    body: FinishBody,
) -> Result<PrincipalId, ApiError> {
    let webauthn = relying_party(state)?;
    let t = now();
    let store = SessionStore::open(db, &state.0.hash_key).map_err(internal)?;
    let ceremony = match store.take_ceremony(kind, &body.ceremony, t) {
        Err(SessionError::Expired) => return Err(ApiError::CeremonyExpired),
        found => found.map_err(session_error)?,
    };
    let authentication: PasskeyAuthentication = from_json(ceremony.state)?;
    let credential: PublicKeyCredential = from_json(body.credential)?;
    let result = webauthn
        .finish_passkey_authentication(&credential, &authentication)
        .map_err(authentication_error)?;
    let (owner, mut passkey) = store
        .passkeys(ceremony.principal.as_ref())
        .map_err(session_error)?
        .into_iter()
        .find(|(_, passkey)| passkey.cred_id() == result.cred_id())
        .ok_or(ApiError::CredentialUnknown)?;
    if passkey.update_credential(&result) == Some(true) {
        store.save_passkey(&owner, &passkey, t).map_err(session_error)?;
    }
    Ok(owner)
}

async fn login_start(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    check_page_origin(&state, &headers)?;
    let db = state.0.db.lock().await;
    Ok(Json(start_authentication(
        &state,
        &db,
        CeremonyKind::Login,
        None,
    )?))
}

async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FinishBody>,
) -> ApiResult<impl IntoResponse> {
    let db = state.0.db.lock().await;
    let t = now();
    let verified = check_page_origin(&state, &headers)
        .and_then(|()| finish_authentication(&state, &db, CeremonyKind::Login, body))
        .and_then(|owner| active_admin(&db, &owner).map(|()| owner));
    let principal = match verified {
        Ok(principal) => principal,
        Err(err) => {
            record(&state, &db, None, "session.login", AuditOutcome::Denied)?;
            return Err(fail(err));
        }
    };
    let policy = SettingsStore::new(&db).friction_policy().map_err(internal)?;
    let created = SessionStore::open(&db, &state.0.hash_key)
        .and_then(|store| store.create(&principal, t))
        .map_err(session_error)?;
    record(
        &state,
        &db,
        Some(&principal),
        "session.login",
        AuditOutcome::Allowed,
    )?;
    Ok((
        [(SET_COOKIE, session_cookie_header(&created.id, false))],
        Json(json!({
            "csrf": created.csrf,
            "principal": principal.as_str(),
            "idle_s": policy.ui_session_idle_s(),
        })),
    ))
}

async fn touch_start(State(state): State<AppState>, parts: Parts) -> ApiResult<Json<Value>> {
    let session = require_session(&state, &parts).await?;
    let db = state.0.db.lock().await;
    Ok(Json(start_authentication(
        &state,
        &db,
        CeremonyKind::Touch,
        Some(&session.principal),
    )?))
}

async fn touch_finish(
    State(state): State<AppState>,
    parts: Parts,
    Json(body): Json<FinishBody>,
) -> ApiResult<StatusCode> {
    let session = require_session(&state, &parts).await?;
    let db = state.0.db.lock().await;
    let owner = finish_authentication(&state, &db, CeremonyKind::Touch, body)?;
    if owner != session.principal {
        return Err(fail(ApiError::Unauthorized));
    }
    SessionStore::open(&db, &state.0.hash_key)
        .and_then(|store| store.mark_touch(&session.id_hash, now()))
        .map_err(session_error)?;
    record(&state, &db, Some(&owner), "session.touch", AuditOutcome::Allowed)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn logout(State(state): State<AppState>, parts: Parts) -> ApiResult<impl IntoResponse> {
    let session = require_session(&state, &parts).await?;
    let id = session_cookie(&parts).ok_or(ApiError::Unauthorized)?;
    let db = state.0.db.lock().await;
    SessionStore::open(&db, &state.0.hash_key)
        .and_then(|store| store.delete(&id))
        .map_err(session_error)?;
    record(
        &state,
        &db,
        Some(&session.principal),
        "session.logout",
        AuditOutcome::Allowed,
    )?;
    Ok((
        StatusCode::NO_CONTENT,
        [(SET_COOKIE, session_cookie_header("", true))],
    ))
}
