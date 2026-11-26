//! `cmd::exec`: run a command with the holder's bundle in its environment.
use cred_mgr_protocol::api::HolderBundle;

use crate::cache::SealedCache;
use crate::config::AgentError;
use crate::identity::HolderContext;
use crate::notify;

pub async fn run_exec(ctx: &HolderContext, argv: &[String]) -> Result<i32, AgentError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(AgentError::Config("exec needs a command".to_string()));
    };
    let fetched: Result<HolderBundle, AgentError> = ctx
        .client
        .get(
            &ctx.identity,
            &format!("/v1/holders/{}/bundle", ctx.identity.holder.as_str()),
        )
        .await;
    let bundle = match fetched {
        Ok(bundle) => {
            SealedCache::open(&ctx.holder.key_dir)?.store(&bundle)?;
            bundle
        }
        Err(AgentError::Http(_)) => serve_stale(ctx).await?,
        Err(AgentError::Api { status, .. }) if status >= 500 => serve_stale(ctx).await?,
        Err(e) => return Err(e),
    };
    let mut command = std::process::Command::new(program);
    command.args(args);
    for entry in &bundle.entries {
        command.env(&entry.name, &entry.value);
    }
    for (key, value) in &bundle.env {
        if !bundle.entries.iter().any(|e| &e.name == key) {
            command.env(key, value);
        }
    }
    let status = tokio::task::spawn_blocking(move || command.status())
        .await
        .map_err(|e| AgentError::Io(std::io::Error::other(e)))??;
    Ok(status.code().unwrap_or(1))
}

async fn serve_stale(ctx: &HolderContext) -> Result<HolderBundle, AgentError> {
    tracing::warn!(holder = %ctx.identity.holder.as_str(), "exec served stale");
    notify::notify_stale(&ctx.agent, &ctx.identity.holder).await;
    let cache = SealedCache::open(&ctx.holder.key_dir)?;
    cache.load()?.ok_or(AgentError::NoCache)
}
