//! `health`: the watch process's `/healthz` and `/metrics` on the holder's `health_listen` address.
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::config::AgentError;

const METRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

#[derive(Default)]
struct Status {
    last_sync: Option<OffsetDateTime>,
    stale: bool,
    vault_reachable: Option<bool>,
}

/// What one watch process knows about its holder's sync with the vault.
pub struct Health {
    status: Mutex<Status>,
    renders: Counter,
    failed_syncs: Counter,
    stale_runs: Counter,
    cursor: Gauge,
    registry: Registry,
}

impl Health {
    pub fn new() -> Arc<Health> {
        let (renders, failed_syncs, stale_runs) =
            (Counter::default(), Counter::default(), Counter::default());
        let cursor = Gauge::default();
        let mut registry = Registry::default();
        registry.register(
            "cmgr_agent_renders",
            "Renders that wrote a fresh bundle",
            renders.clone(),
        );
        registry.register(
            "cmgr_agent_failed_syncs",
            "Watch attempts that did not sync",
            failed_syncs.clone(),
        );
        registry.register(
            "cmgr_agent_stale_runs",
            "Renders that kept the last bundle",
            stale_runs.clone(),
        );
        registry.register(
            "cmgr_agent_rotation_cursor",
            "Change-notice cursor reached",
            cursor.clone(),
        );
        Arc::new(Health {
            status: Mutex::new(Status::default()),
            renders,
            failed_syncs,
            stale_runs,
            cursor,
            registry,
        })
    }

    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A render wrote a fresh bundle.
    pub fn record_render(&self) {
        self.renders.inc();
        self.status().last_sync = Some(OffsetDateTime::now_utc());
    }

    /// A render could not fetch the bundle and kept the last one.
    pub fn record_stale_run(&self) {
        self.stale_runs.inc();
    }

    /// One watch attempt ended; `synced` is false when the holder may be behind the vault.
    pub fn record_attempt(&self, synced: bool, vault_reachable: bool, cursor: u64) {
        if !synced {
            self.failed_syncs.inc();
        }
        self.cursor.set(i64::try_from(cursor).unwrap_or(i64::MAX));
        let mut status = self.status();
        status.stale = !synced;
        status.vault_reachable = Some(vault_reachable);
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/healthz", get(healthz))
            .route("/metrics", get(metrics))
            .with_state(self)
    }
}

/// Bind `addr` and serve the health routes for the life of the process.
pub async fn serve(addr: SocketAddr, health: Arc<Health>) -> Result<(), AgentError> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "serving /healthz and /metrics");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, health.router()).await {
            tracing::warn!(error = %e, "health listener stopped");
        }
    });
    Ok(())
}

async fn healthz(State(health): State<Arc<Health>>) -> Response {
    let status = health.status();
    let code = if status.stale {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let body = json!({
        "last_sync": status.last_sync.and_then(|t| t.format(&Rfc3339).ok()),
        "stale": status.stale,
        "vault_reachable": status.vault_reachable,
    });
    (code, axum::Json(body)).into_response()
}

async fn metrics(State(health): State<Arc<Health>>) -> Response {
    let mut body = String::new();
    if encode(&mut body, &health.registry).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    ([(header::CONTENT_TYPE, METRICS_CONTENT_TYPE)], body).into_response()
}
