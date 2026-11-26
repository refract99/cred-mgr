//! `api::health`: liveness and Prometheus metrics, served even while sealed.
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use cred_mgr_protocol::errors::ApiError;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use serde_json::json;

use crate::auth::ApiErrorResponse;
use crate::state::AppState;

const METRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

pub fn health_routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
}

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    let sealed = state.0.unseal.read().await.is_sealed();
    Json(json!({"status": if sealed { "sealed" } else { "ok" }}))
}

async fn metrics(State(state): State<AppState>) -> Result<Response, ApiErrorResponse> {
    let sealed = state.0.unseal.read().await.is_sealed();
    let gauge: Gauge = Gauge::default();
    gauge.set(i64::from(sealed));
    let mut registry = Registry::default();
    registry.register("cmgr_sealed", "1 while the vault is sealed", gauge);
    let mut body = String::new();
    encode(&mut body, &registry).map_err(|_| ApiError::Internal)?;
    let mut response = body.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(METRICS_CONTENT_TYPE),
    );
    Ok(response)
}
