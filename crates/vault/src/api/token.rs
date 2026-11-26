//! `api::token`: holder enrollment and DPoP-bound access tokens on both listeners.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::header::HOST;
use axum::routing::{get, post};
use axum::{Json, response::IntoResponse, response::Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::jwk::PublicJwk;
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{EnrollRequest, EnrollResponse, TokenResponse};
use cred_mgr_protocol::assertion::verify_assertion_with;
use cred_mgr_protocol::claims::{AUD_ADMIN, AUD_AGENT};
use cred_mgr_protocol::dpop::verify_dpop_proof_with;
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use rusqlite::{OptionalExtension, params};

use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::auth::ApiErrorResponse;
use crate::notify::{Event, EventKind, Severity};
use crate::principals::{Principal, PrincipalError, PrincipalStore, enroll};
use crate::replay::StoreReplay;
use crate::settings::SettingsStore;
use crate::state::{AppState, now};

const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DPOP_HEADER: &str = "dpop";
const ANONYMOUS: &str = "anonymous";
const DEFAULT_HOLDER_TOKEN_TTL_S: i64 = 600;
const DEFAULT_ASSERTION_LIFETIME_S: i64 = 60;
const MAX_ASSERTION_LIFETIME_S: i64 = 300;

const AGENT_KINDS: &[PrincipalKind] = &[PrincipalKind::Holder, PrincipalKind::Proxy];
const ADMIN_KINDS: &[PrincipalKind] = &[PrincipalKind::Admin];

pub fn token_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/enroll",
            post(|State(state): State<AppState>, body: Bytes| enroll_handler(state, AGENT_KINDS, body)),
        )
        .route("/v1/enroll/{id}", get(enroll_status_handler))
        .route(
            "/v1/token",
            post(|State(state): State<AppState>, headers: HeaderMap, body: Bytes| {
                token_handler(state, AUD_AGENT, AGENT_KINDS, headers, body)
            }),
        )
}

pub fn admin_token_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/enroll",
            post(|State(state): State<AppState>, body: Bytes| enroll_handler(state, ADMIN_KINDS, body)),
        )
        .route("/v1/enroll/{id}", get(enroll_status_handler))
        .route(
            "/v1/token",
            post(|State(state): State<AppState>, headers: HeaderMap, body: Bytes| {
                token_handler(state, AUD_ADMIN, ADMIN_KINDS, headers, body)
            }),
        )
}

fn internal<E>(_: E) -> ApiError {
    ApiError::Internal
}

fn enroll_response(principal: &Principal) -> EnrollResponse {
    EnrollResponse {
        principal_id: principal.id.clone(),
        fingerprint: principal.fingerprint.clone(),
        status: principal.status,
    }
}

fn audit(
    state: &AppState,
    conn: &rusqlite::Connection,
    action: &str,
    principal: Option<&PrincipalId>,
    outcome: AuditOutcome,
) -> Result<(), ApiError> {
    let entry = AuditEntry {
        principal: principal.map(|p| p.as_str().to_string()),
        actor: principal.map_or_else(|| ANONYMOUS.to_string(), |p| p.as_str().to_string()),
        action: action.to_string(),
        credential: None,
        holder: None,
        destination: None,
        outcome,
        instance: None,
        caller: None,
    };
    AuditLog::new(conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0)
        .append(&entry, now())
        .map(|_| ())
        .map_err(internal)
}

/// The kind recorded for an enrollment code, read without consuming it.
fn code_kind(
    state: &AppState,
    conn: &rusqlite::Connection,
    code: &str,
) -> Result<Option<PrincipalKind>, ApiError> {
    let normalized = code.trim().to_uppercase();
    let code_hash = keyed_hash(&state.0.hash_key, normalized.as_bytes()).to_vec();
    let kind: Option<String> = conn
        .query_row(
            "SELECT kind FROM principals_codes WHERE code_hash = ?1",
            params![code_hash],
            |r| r.get(0),
        )
        .optional()
        .map_err(internal)?;
    Ok(kind.and_then(|k| match k.as_str() {
        "admin" => Some(PrincipalKind::Admin),
        "holder" => Some(PrincipalKind::Holder),
        "proxy" => Some(PrincipalKind::Proxy),
        _ => None,
    }))
}

fn enroll_error(err: PrincipalError) -> ApiError {
    match err {
        PrincipalError::CodeUnknown | PrincipalError::CodeUsed | PrincipalError::CodeExpired => {
            ApiError::Unauthorized
        }
        PrincipalError::Key => ApiError::BadRequest("public_jwk".to_string()),
        PrincipalError::Invalid(field) => ApiError::BadRequest(field),
        _ => ApiError::Internal,
    }
}

fn enroll_locked(
    state: &AppState,
    conn: &rusqlite::Connection,
    req: &EnrollRequest,
    jwk: &PublicJwk,
    allowed: &[PrincipalKind],
) -> Result<Principal, ApiError> {
    let outcome = match code_kind(state, conn, &req.code) {
        Ok(Some(kind)) if !allowed.contains(&kind) => Err(ApiError::Forbidden),
        Ok(_) => enroll(conn, &state.0.hash_key, &req.code, jwk, &req.host, now()).map_err(enroll_error),
        Err(err) => Err(err),
    };
    match &outcome {
        Ok(principal) => audit(
            state,
            conn,
            "principal.enroll",
            Some(&principal.id),
            AuditOutcome::Allowed,
        )?,
        Err(_) => audit(state, conn, "principal.enroll", None, AuditOutcome::Denied)?,
    }
    outcome
}

async fn enroll_handler(
    state: AppState,
    allowed: &'static [PrincipalKind],
    body: Bytes,
) -> Result<Json<EnrollResponse>, ApiErrorResponse> {
    let req: EnrollRequest =
        serde_json::from_slice(&body).map_err(|_| ApiError::BadRequest("body".to_string()))?;
    let jwk: PublicJwk = serde_json::from_value(req.public_jwk.clone())
        .map_err(|_| ApiError::BadRequest("public_jwk".to_string()))?;
    let principal = {
        let conn = state.0.db.lock().await;
        enroll_locked(&state, &conn, &req, &jwk, allowed)?
    };
    let _ = state
        .0
        .notifier
        .send(&Event::new(EventKind::EnrollmentPending, Severity::Info))
        .await;
    Ok(Json(enroll_response(&principal)))
}

async fn enroll_status_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<EnrollResponse>, ApiErrorResponse> {
    let id = PrincipalId::parse(&id)?;
    let principal = {
        let conn = state.0.db.lock().await;
        PrincipalStore::new(&conn).get(&id)
    }
    .map_err(|err| match err {
        PrincipalError::NotFound => ApiError::NotFound,
        _ => ApiError::Internal,
    })?;
    Ok(Json(enroll_response(&principal)))
}

/// The `iss` claim of an assertion, read before the signature is checked.
fn unverified_issuer(assertion: &str) -> Option<PrincipalId> {
    let payload = assertion.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    PrincipalId::parse(claims.get("iss")?.as_str()?).ok()
}

struct TokenForm {
    assertion: String,
}

fn parse_form(body: &Bytes) -> Result<TokenForm, ApiError> {
    let text = String::from_utf8(body.to_vec()).map_err(|_| ApiError::BadRequest("body".to_string()))?;
    let mut grant_type = None;
    let mut assertion = None;
    for (key, value) in url::form_urlencoded::parse(text.as_bytes()) {
        match key.as_ref() {
            "grant_type" => grant_type = Some(value.into_owned()),
            "assertion" => assertion = Some(value.into_owned()),
            _ => {}
        }
    }
    if grant_type.as_deref() != Some(GRANT_TYPE_JWT_BEARER) {
        return Err(ApiError::BadRequest("grant_type".to_string()));
    }
    let assertion = assertion.ok_or_else(|| ApiError::BadRequest("assertion".to_string()))?;
    Ok(TokenForm { assertion })
}

struct Issued {
    response: TokenResponse,
    principal: PrincipalId,
}

struct Denied {
    error: ApiError,
    principal: Option<PrincipalId>,
}

fn denied(error: ApiError, principal: Option<&PrincipalId>) -> Denied {
    Denied {
        error,
        principal: principal.cloned(),
    }
}

fn token_ttl(conn: &rusqlite::Connection, aud: &str) -> Result<i64, ApiError> {
    let store = SettingsStore::new(conn);
    if aud == AUD_ADMIN {
        return Ok(store.friction_policy().map_err(internal)?.admin_token_ttl_s());
    }
    let configured = store
        .get("holder_token_ttl_s")
        .map_err(internal)?
        .and_then(|setting| setting.value.as_i64());
    Ok(configured.unwrap_or(DEFAULT_HOLDER_TOKEN_TTL_S))
}

/// The longest `exp - iat` a client assertion may claim, from `assertion_lifetime_s`.
fn assertion_lifetime(conn: &rusqlite::Connection) -> Result<i64, ApiError> {
    let configured = SettingsStore::new(conn)
        .get("assertion_lifetime_s")
        .map_err(internal)?
        .and_then(|setting| setting.value.as_i64());
    Ok(match configured {
        Some(n) if n > MAX_ASSERTION_LIFETIME_S => MAX_ASSERTION_LIFETIME_S,
        Some(n) if n >= 1 => n,
        _ => DEFAULT_ASSERTION_LIFETIME_S,
    })
}

fn issue_locked(
    state: &AppState,
    conn: &rusqlite::Connection,
    aud: &'static str,
    allowed: &[PrincipalKind],
    form: &TokenForm,
    host: &str,
    proof: Option<&str>,
) -> Result<Issued, Denied> {
    let issuer = unverified_issuer(&form.assertion).ok_or_else(|| denied(ApiError::Unauthorized, None))?;
    let known = Some(&issuer);
    let principal = PrincipalStore::new(conn)
        .active_by_id(&issuer)
        .map_err(|err| match err {
            PrincipalError::NotFound | PrincipalError::NotActive => denied(ApiError::Unauthorized, known),
            _ => denied(ApiError::Internal, known),
        })?;
    let claims = verify_assertion_with(
        &form.assertion,
        &principal.public_jwk,
        aud,
        now(),
        &mut StoreReplay::new(conn),
    )
    .map_err(|_| denied(ApiError::Unauthorized, known))?;
    let max_lifetime = assertion_lifetime(conn).map_err(|e| denied(e, known))?;
    if claims
        .exp
        .checked_sub(claims.iat)
        .is_none_or(|n| n > max_lifetime)
    {
        return Err(denied(ApiError::Unauthorized, known));
    }
    if !allowed.contains(&principal.kind) {
        return Err(denied(ApiError::Forbidden, known));
    }
    let proof = proof.ok_or_else(|| denied(ApiError::Unauthorized, known))?;
    let thumbprint = verify_dpop_proof_with(
        proof,
        "POST",
        &format!("https://{host}/v1/token"),
        now(),
        &mut StoreReplay::new(conn),
        None,
    )
    .map_err(|_| denied(ApiError::Unauthorized, known))?;
    if !constant_time_eq(thumbprint.as_bytes(), principal.fingerprint.as_bytes()) {
        return Err(denied(ApiError::Unauthorized, known));
    }
    let ttl = token_ttl(conn, aud).map_err(|e| denied(e, known))?;
    let expires_in = u64::try_from(ttl).map_err(|_| denied(ApiError::Internal, known))?;
    let issued_at = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: aud.to_string(),
        iat: issued_at,
        exp: issued_at + ttl,
        jti: ulid::Ulid::generate().to_string(),
        act: Act {
            sub: principal.id.clone(),
        },
        cmgr_kind: principal.kind,
        cmgr_host: principal.host.clone(),
        cnf: Cnf { jkt: thumbprint },
    };
    let access_token = issue_access_token(state.0.vault_signer.as_ref(), &claims)
        .map_err(|_| denied(ApiError::Internal, known))?;
    Ok(Issued {
        response: TokenResponse {
            access_token,
            token_type: "DPoP".to_string(),
            expires_in,
        },
        principal: principal.id,
    })
}

async fn token_handler(
    state: AppState,
    aud: &'static str,
    allowed: &'static [PrincipalKind],
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiErrorResponse> {
    let form = parse_form(&body)?;
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::BadRequest("host".to_string()))?;
    let proof = headers.get(DPOP_HEADER).and_then(|v| v.to_str().ok());
    let result = {
        let conn = state.0.db.lock().await;
        let result = issue_locked(&state, &conn, aud, allowed, &form, host, proof);
        let (principal, outcome) = match &result {
            Ok(issued) => (Some(&issued.principal), AuditOutcome::Allowed),
            Err(failure) => (failure.principal.as_ref(), AuditOutcome::Denied),
        };
        audit(&state, &conn, "token.issue", principal, outcome)?;
        result
    };
    match result {
        Ok(issued) => Ok(Json(issued.response).into_response()),
        Err(failure) => Err(failure.error.into()),
    }
}
