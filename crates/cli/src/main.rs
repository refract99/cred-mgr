use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use cred_mgr_cli::client::CliError;
use cred_mgr_cli::commands::{Cli, Command, dispatch, run_enroll};
use cred_mgr_cli::config::{CliConfig, default_config_path};

async fn run(cli: Cli) -> Result<(), CliError> {
    let config_path = match cli.config {
        Some(path) => path,
        None => {
            let home = std::env::var_os("HOME").ok_or_else(|| CliError::Config("HOME is not set".into()))?;
            default_config_path(&PathBuf::from(home))
        }
    };
    if let Command::Enroll(args) = cli.command {
        return run_enroll(args, &config_path, &mut std::io::stdout().lock()).await;
    }
    let cfg = CliConfig::load(&config_path)?;
    dispatch(cli.command, &cfg).await
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cred-mgr: {e}");
            ExitCode::FAILURE
        }
    }
}
