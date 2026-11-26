//! `commands`: the clap command line and the subcommand dispatcher.
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::cmd;
use crate::config::{AgentConfig, AgentError, expand_tilde};
use crate::identity::{HolderContext, VaultClient};

#[derive(Debug, Parser)]
#[command(name = "cred-mgr-agent", version = cred_mgr_protocol::build_info::version_text())]
pub struct Cli {
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum Command {
    Enroll {
        #[arg(long)]
        code: String,
        #[arg(long)]
        holder: String,
        #[arg(long)]
        host: String,
    },
    Render {
        #[arg(long)]
        holder: String,
    },
    Exec {
        #[arg(long)]
        holder: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    ImportEnv {
        #[arg(long)]
        holder: String,
        path: PathBuf,
        #[arg(long = "secret", value_name = "KEY")]
        secret: Vec<String>,
        #[arg(long = "setting", value_name = "KEY")]
        setting: Vec<String>,
    },
    Drift {
        #[arg(long)]
        holder: String,
    },
    Watch {
        #[arg(long)]
        holder: String,
    },
}

pub async fn dispatch(cli: Cli) -> Result<i32, AgentError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path = match cli.config {
        Some(path) => path,
        None => expand_tilde(
            std::path::Path::new("~/.config/cred-mgr/agent.toml"),
            home.as_deref(),
        ),
    };
    let agent = AgentConfig::load(&path)?;
    match cli.command {
        Command::Enroll { code, holder, host } => {
            let holder = agent.holder(&holder)?;
            let client = VaultClient::from_config(&agent)?;
            client.enroll(&code, &holder.name, &holder.key_dir, &host).await?;
            Ok(0)
        }
        Command::Render { holder } => {
            let ctx = HolderContext::open(&agent, &holder)?;
            cmd::render::run_render(&ctx).await?;
            Ok(0)
        }
        Command::Exec { holder, command } => {
            let ctx = HolderContext::open(&agent, &holder)?;
            cmd::exec::run_exec(&ctx, &command).await
        }
        Command::ImportEnv {
            holder,
            path,
            secret,
            setting,
        } => {
            let ctx = HolderContext::open(&agent, &holder)?;
            let overrides = cmd::import_env::KindOverrides { secret, setting };
            cmd::import_env::run_import_env_with(&ctx, &path, &overrides, &mut std::io::stdout()).await?;
            Ok(0)
        }
        Command::Drift { holder } => {
            let ctx = HolderContext::open(&agent, &holder)?;
            cmd::drift::run_drift(&ctx, &mut std::io::stdout()).await?;
            Ok(0)
        }
        Command::Watch { holder } => {
            let ctx = HolderContext::open(&agent, &holder)?;
            cmd::watch::run_watch(&ctx, None).await?;
            Ok(0)
        }
    }
}
