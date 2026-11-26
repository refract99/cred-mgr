//! `cmd::render`: render the holder's bundle to its env file (render mode) or refresh its sealed cache (exec mode).
use cred_mgr_protocol::api::{DeliveryMode, HolderBundle};

use crate::cache::SealedCache;
use crate::config::AgentError;
use crate::envfile::write_env_file;
use crate::identity::HolderContext;
use crate::notify;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderOutcome {
    Fresh(u64),
    Stale,
}

pub async fn run_render(ctx: &HolderContext) -> Result<RenderOutcome, AgentError> {
    let name = ctx.identity.holder.clone();
    let fetched: Result<HolderBundle, AgentError> = ctx
        .client
        .get(&ctx.identity, &format!("/v1/holders/{}/bundle", name.as_str()))
        .await;
    match fetched {
        Ok(bundle) => {
            let version = bundle.version;
            match ctx.holder.mode {
                DeliveryMode::Render => {
                    write_env_file(&ctx.holder.env_path, &bundle)?;
                    SealedCache::open(&ctx.holder.key_dir)?.store(&bundle)?;
                }
                DeliveryMode::Exec => {
                    SealedCache::open(&ctx.holder.key_dir)?.store(&bundle)?;
                }
            }
            Ok(RenderOutcome::Fresh(version))
        }
        Err(AgentError::Http(_) | AgentError::Api { .. }) => {
            notify::notify_stale(&ctx.agent, &name).await;
            tracing::warn!(holder = %name.as_str(), "render served stale");
            Ok(RenderOutcome::Stale)
        }
        Err(e) => Err(e),
    }
}
