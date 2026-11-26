//! `require_session`: cookie plus CSRF check for admin routes.
use axum::http::Method;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::PrincipalKind;

use super::{CSRF_HEADER, SESSION_COOKIE, SessionError, SessionStore, WebSession};
use crate::principals::{PrincipalError, PrincipalStore};
use crate::settings::SettingsStore;
use crate::state::{AppState, now};

pub fn session_cookie(parts: &Parts) -> Option<String> {
    CookieJar::from_headers(&parts.headers)
        .get(SESSION_COOKIE)
        .map(|cookie| cookie.value().to_string())
        .filter(|value| !value.is_empty())
}

fn internal<E>(_: E) -> ApiError {
    ApiError::Internal
}

pub async fn require_session(state: &AppState, parts: &Parts) -> Result<WebSession, ApiError> {
    let id = session_cookie(parts).ok_or(ApiError::Unauthorized)?;
    let csrf = parts.headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok());
    let read_only = matches!(parts.method, Method::GET | Method::HEAD);

    let db = state.0.db.lock().await;
    let policy = SettingsStore::new(&db).friction_policy().map_err(internal)?;
    let store = SessionStore::open(&db, &state.0.hash_key).map_err(internal)?;
    let session = match store.validate(&id, policy, now()) {
        Ok(session) => session,
        Err(SessionError::NotFound | SessionError::Expired) => return Err(ApiError::Unauthorized),
        Err(_) => return Err(ApiError::Internal),
    };
    if !read_only && !csrf.is_some_and(|token| store.csrf_ok(&session, token)) {
        return Err(ApiError::Forbidden);
    }
    let active_admin = match PrincipalStore::new(&db).active_by_id(&session.principal) {
        Ok(principal) => principal.kind == PrincipalKind::Admin,
        Err(PrincipalError::NotFound | PrincipalError::NotActive) => false,
        Err(_) => return Err(ApiError::Internal),
    };
    if !active_admin {
        store.delete_hashed(&session.id_hash).map_err(internal)?;
        return Err(ApiError::Unauthorized);
    }
    Ok(session)
}
