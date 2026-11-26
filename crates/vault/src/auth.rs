//! `auth`: DPoP-bound request authentication and the shared error response.
use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, HOST};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, verify_access_token};
use cred_mgr_protocol::claims::{AUD_ADMIN, AUD_AGENT};
use cred_mgr_protocol::dpop::{access_token_hash, verify_dpop_proof_with};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};

use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::principals::{Principal, PrincipalStore};
use crate::replay::StoreReplay;
use crate::session::{require_session, session_cookie};
use crate::settings::SettingsStore;
use crate::state::{AppState, now};

const DPOP_SCHEME: &str = "DPoP ";
const DPOP_HEADER: &str = "dpop";

/// The access-token audience a listener accepts; set as a request extension by the router.
#[derive(Clone, Copy, Debug)]
pub struct Audience(pub &'static str);

#[derive(Clone, Debug)]
pub struct Authenticated {
    pub principal: Principal,
    pub claims: AccessClaims,
}

pub fn require_kind(auth: &Authenticated, kind: PrincipalKind) -> Result<(), ApiError> {
    if auth.principal.kind == kind {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

#[derive(Debug)]
pub struct ApiErrorResponse(pub ApiError);

impl From<ApiError> for ApiErrorResponse {
    fn from(err: ApiError) -> Self {
        ApiErrorResponse(err)
    }
}

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0.body())).into_response()
    }
}

fn unauthorized<E>(_: E) -> ApiErrorResponse {
    ApiErrorResponse(ApiError::Unauthorized)
}

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = ApiErrorResponse;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        if state.0.unseal.read().await.is_sealed() {
            return Err(ApiError::Sealed.into());
        }
        let mut seen = None;
        let result = authenticate(parts, state, &mut seen).await;
        let listener = if parts
            .extensions
            .get::<Audience>()
            .is_some_and(|a| a.0 == AUD_ADMIN)
        {
            "admin"
        } else {
            "agent"
        };
        let path = parts.uri.path();
        let result = match result {
            Ok(auth) if listener == "agent" && !path_allowed(&auth, path) => Err(ApiError::Forbidden.into()),
            Ok(auth) if listener == "admin" && auth.principal.kind != PrincipalKind::Admin => {
                Err(ApiError::Forbidden.into())
            }
            other => other,
        };
        if let Err(ApiErrorResponse(ApiError::Unauthorized | ApiError::Forbidden)) = &result {
            audit_denied(state, seen.as_ref(), path, listener).await;
        }
        result
    }
}

/// The agent-route path rule, as `caller_holder` applies it: holders only, and a path holder is the caller.
fn path_allowed(auth: &Authenticated, path: &str) -> bool {
    let holder_path = path.strip_prefix("/v1/holders/");
    if holder_path.is_none() && path != "/v1/changes" {
        return true;
    }
    auth.principal.kind == PrincipalKind::Holder
        && holder_path
            .and_then(|rest| rest.split('/').next())
            .is_none_or(|h| h == auth.principal.name)
}

async fn audit_denied(state: &AppState, seen: Option<&PrincipalId>, path: &str, listener: &str) {
    let actor = seen.map_or_else(|| "unknown".to_string(), |id| id.as_str().to_string());
    let holder = path
        .strip_prefix("/v1/holders/")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(h, _)| HolderName::parse(h).ok())
        .map(|h| h.as_str().to_string());
    let entry = AuditEntry {
        principal: seen.map(|id| id.as_str().to_string()),
        actor,
        action: "access.denied".to_string(),
        credential: None,
        holder,
        destination: Some(format!("listener:{listener}")),
        outcome: AuditOutcome::Denied,
        instance: None,
        caller: None,
    };
    let db = state.0.db.lock().await;
    let log = AuditLog::new(&db, &state.0.chain_key, state.0.vault_signer.as_ref(), 0);
    if let Err(e) = log.append(&entry, now()) {
        tracing::warn!("access.denied audit append failed: {e}");
    }
}

async fn authenticate(
    parts: &Parts,
    state: &AppState,
    seen: &mut Option<PrincipalId>,
) -> Result<Authenticated, ApiErrorResponse> {
    let admin_listener = parts
        .extensions
        .get::<Audience>()
        .is_some_and(|a| a.0 == AUD_ADMIN);
    if admin_listener && !parts.headers.contains_key(AUTHORIZATION) && session_cookie(parts).is_some() {
        return from_session(parts, state).await;
    }
    let token = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix(DPOP_SCHEME))
        .filter(|t| !t.is_empty())
        .ok_or(ApiErrorResponse(ApiError::Unauthorized))?;
    let proof = parts
        .headers
        .get(DPOP_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiErrorResponse(ApiError::Unauthorized))?;
    let host = parts
        .headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiErrorResponse(ApiError::Unauthorized))?;
    let aud = parts.extensions.get::<Audience>().map_or(AUD_AGENT, |a| a.0);

    let claims = verify_access_token(token, &state.0.vault_jwk, aud, now()).map_err(unauthorized)?;
    *seen = Some(claims.act.sub.clone());
    let htu = format!("https://{host}{}", parts.uri.path());
    let thumbprint = {
        let db = state.0.db.lock().await;
        verify_dpop_proof_with(
            proof,
            parts.method.as_str(),
            &htu,
            now(),
            &mut StoreReplay::new(&db),
            Some(&access_token_hash(token)),
        )
    }
    .map_err(unauthorized)?;
    if thumbprint != claims.cnf.jkt {
        return Err(ApiError::Unauthorized.into());
    }
    let principal = {
        let db = state.0.db.lock().await;
        PrincipalStore::new(&db).active_by_id(&claims.act.sub)
    }
    .map_err(unauthorized)?;
    if principal.kind != claims.cmgr_kind || principal.human != claims.sub {
        return Err(ApiError::Unauthorized.into());
    }
    Ok(Authenticated { principal, claims })
}

async fn from_session(parts: &Parts, state: &AppState) -> Result<Authenticated, ApiErrorResponse> {
    let session = require_session(state, parts).await?;
    let db = state.0.db.lock().await;
    let policy = SettingsStore::new(&db).friction_policy().map_err(internal)?;
    let principal = PrincipalStore::new(&db)
        .get(&session.principal)
        .map_err(internal)?;
    let created = session.created.unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: AUD_ADMIN.to_string(),
        iat: created,
        exp: created + policy.ui_session_max_s(),
        jti: session.id_hash,
        act: Act {
            sub: session.principal.clone(),
        },
        cmgr_kind: PrincipalKind::Admin,
        cmgr_host: "web-ui".to_string(),
        cnf: Cnf { jkt: String::new() },
    };
    Ok(Authenticated { principal, claims })
}

fn internal<E>(_: E) -> ApiErrorResponse {
    ApiErrorResponse(ApiError::Internal)
}
