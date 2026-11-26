//! `router`: the agent and admin routers with the sealed guard, listener audience and protocol negotiation.
use axum::extract::{Request, State};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use cred_mgr_protocol::claims::{AUD_ADMIN, AUD_AGENT};
use cred_mgr_protocol::errors::ApiError;

use crate::api::{admin_credentials, admin_holders, admin_system, delivery, health, token, ui, webauthn};
use crate::auth::{ApiErrorResponse, Audience};
use crate::state::AppState;
use crate::version::negotiate_version;

async fn sealed_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let open_path = matches!(req.uri().path(), "/healthz" | "/metrics");
    if !open_path && state.0.unseal.read().await.is_sealed() {
        return ApiErrorResponse(ApiError::Sealed).into_response();
    }
    next.run(req).await
}

pub fn build_agent_router(state: AppState) -> Router {
    Router::new()
        .merge(health::health_routes())
        .merge(token::token_routes())
        .merge(delivery::delivery_routes())
        .layer(from_fn_with_state(state.clone(), sealed_guard))
        .layer(Extension(Audience(AUD_AGENT)))
        .layer(from_fn(negotiate_version))
        .with_state(state)
}

pub fn build_admin_router(state: AppState) -> Router {
    Router::new()
        .merge(health::health_routes())
        .merge(token::admin_token_routes())
        .merge(admin_credentials::admin_credential_routes())
        .merge(admin_holders::admin_holder_routes())
        .merge(admin_system::admin_system_routes())
        .merge(webauthn::webauthn_routes())
        .merge(ui::ui_routes())
        .layer(from_fn_with_state(state.clone(), sealed_guard))
        .layer(Extension(Audience(AUD_ADMIN)))
        .layer(from_fn(negotiate_version))
        .with_state(state)
}
