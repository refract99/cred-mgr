//! `cmd::watch`: follow change notices and re-render.
use std::sync::Arc;
use std::time::Duration;

use cred_mgr_protocol::api::{ChangeNotices, HolderStatus, StepResult};

use crate::cmd::render::{RenderOutcome, run_render};
use crate::config::AgentError;
use crate::health::{self, Health};
use crate::identity::HolderContext;
use crate::notify;
use crate::reload::{run_health_check, run_reload};

const MAX_BACKOFF_SECS: u64 = 30;

pub fn backoff_delay(failures: u32) -> Duration {
    if failures == 0 {
        return Duration::ZERO;
    }
    let secs = 1u64
        .checked_shl(failures - 1)
        .unwrap_or(MAX_BACKOFF_SECS)
        .min(MAX_BACKOFF_SECS);
    Duration::from_secs(secs)
}

fn step_label(step: &StepResult) -> &'static str {
    match step {
        StepResult::Ok => "ok",
        StepResult::Failed { .. } => "failed",
        StepResult::Skipped => "skipped",
    }
}

/// Render and report one rotation; `Ok(true)` means it was applied.
async fn handle_rotation(ctx: &HolderContext, sync: &Health) -> Result<bool, AgentError> {
    let holder = ctx.identity.holder.as_str();
    let RenderOutcome::Fresh(version) = run_render(ctx).await? else {
        sync.record_stale_run();
        return Ok(false);
    };
    sync.record_render();
    let reload = run_reload(ctx.holder.reload_cmd.as_deref()).await;
    let health = if matches!(reload, StepResult::Failed { .. }) {
        StepResult::Skipped
    } else {
        run_health_check(ctx.holder.health_cmd.as_deref()).await
    };
    let status = HolderStatus {
        version,
        reload,
        health,
    };
    ctx.client
        .post::<(), _>(&ctx.identity, &format!("/v1/holders/{holder}/status"), &status)
        .await?;
    tracing::info!(
        holder = %holder,
        version,
        reload = step_label(&status.reload),
        health = step_label(&status.health),
        "rotation applied"
    );
    Ok(true)
}

fn vault_unreachable(e: &AgentError) -> bool {
    match e {
        AgentError::Http(_) => true,
        AgentError::Api { status, .. } => *status >= 500,
        _ => false,
    }
}

async fn iterate(ctx: &HolderContext, health: &Health, cursor: &mut u64) -> Result<bool, AgentError> {
    let notices: ChangeNotices = ctx
        .client
        .get(&ctx.identity, &format!("/v1/changes?cursor={cursor}&wait=30"))
        .await?;
    let named = notices
        .notices
        .iter()
        .any(|notice| notice.holders.contains(&ctx.identity.holder));
    if named && !handle_rotation(ctx, health).await? {
        return Ok(false);
    }
    *cursor = notices.cursor;
    Ok(true)
}

pub async fn run_watch(ctx: &HolderContext, max_iterations: Option<u32>) -> Result<(), AgentError> {
    let health = Health::new();
    match ctx.holder.health_listen {
        Some(addr) => health::serve(addr, Arc::clone(&health)).await?,
        None => tracing::info!(
            holder = %ctx.identity.holder.as_str(),
            "health_listen not set; serving no /healthz or /metrics"
        ),
    }
    let mut cursor = 0u64;
    let mut failures = 0u32;
    let mut done = 0u32;
    while max_iterations.is_none_or(|max| done < max) {
        done += 1;
        match iterate(ctx, &health, &mut cursor).await {
            Ok(true) => {
                failures = 0;
                health.record_attempt(true, true, cursor);
            }
            Ok(false) => {
                failures = failures.saturating_add(1);
                health.record_attempt(false, true, cursor);
            }
            Err(e @ (AgentError::Http(_) | AgentError::Api { .. })) => {
                failures = failures.saturating_add(1);
                health.record_attempt(false, matches!(e, AgentError::Api { .. }), cursor);
                tracing::warn!(error = %e, "watch iteration failed");
                if vault_unreachable(&e) {
                    notify::notify_unreachable(&ctx.agent, &ctx.identity.holder).await;
                }
            }
            Err(e) => return Err(e),
        }
        if failures > 0 && max_iterations.is_none_or(|max| done < max) {
            tokio::time::sleep(backoff_delay(failures)).await;
        }
    }
    Ok(())
}
