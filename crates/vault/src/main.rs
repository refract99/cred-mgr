//! `cred-mgr-vault`: init, serve, recover-admin, unseal and confirm.
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use cred_mgr_crypto::kdf::KDF_DEFAULT;
use cred_mgr_protocol::ids::PrincipalId;
use cred_mgr_vault::passphrase::read_recovery_passphrase;
use cred_mgr_vault::server::{
    ServerError, run_confirm_local, run_init, run_recover_admin, run_reissue_ca, run_restore, run_serve,
    run_unseal,
};
use cred_mgr_vault::settings::{BootstrapConfig, SettingsError, bootstrap_path_from_env, load_bootstrap};
use cred_mgr_vault::state::now;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "cred-mgr-vault", about = "cred-mgr vault server", version = cred_mgr_protocol::build_info::version_text())]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct ConfigArg {
    /// Bootstrap config file (default: $CMGR_VAULT_CONFIG).
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Create the store, keys and CA; print a one-time admin enrollment code.
    Init(ConfigArg),
    /// Unseal and serve both listeners.
    Serve {
        #[command(flatten)]
        config: ConfigArg,
        /// Drop the stored admin_listen, allowed_networks and tls_sans overrides and serve the bootstrap admin listener and TLS names.
        #[arg(long)]
        reset_admin_listener: bool,
    },
    /// Revoke every admin and print a new admin enrollment code.
    RecoverAdmin(ConfigArg),
    /// Re-sign the CA with the same key, name-constrained to the current TLS names, and rewrite ca.pem.
    ReissueCa(ConfigArg),
    /// Unseal a running vault with the recovery passphrase.
    Unseal(ConfigArg),
    /// Confirm a pending admin by fingerprint, locally.
    Confirm {
        #[command(flatten)]
        config: ConfigArg,
        #[arg(long)]
        id: String,
        #[arg(long, allow_hyphen_values = true)]
        fingerprint: String,
    },
    /// Restore a snapshot into data_dir with the recovery passphrase.
    Restore {
        #[command(flatten)]
        config: ConfigArg,
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("no config: pass --config <path> or set CMGR_VAULT_CONFIG")]
    NoConfig,
    #[error("{0}")]
    Settings(#[from] SettingsError),
    #[error("{0}")]
    Server(#[from] ServerError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("invalid principal id")]
    BadId,
    #[error("{0}")]
    Format(#[from] time::error::Format),
}

fn load_config(arg: &ConfigArg) -> Result<BootstrapConfig, CliError> {
    let path = arg
        .config
        .clone()
        .or_else(bootstrap_path_from_env)
        .ok_or(CliError::NoConfig)?;
    Ok(load_bootstrap(&path)?)
}

fn read_passphrase() -> Result<Zeroizing<String>, CliError> {
    Ok(read_recovery_passphrase()?)
}

fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Command::Init(arg) => {
            let cfg = load_config(&arg)?;
            let passphrase = read_passphrase()?;
            let out = run_init(&cfg, passphrase.as_bytes(), &KDF_DEFAULT, now())?;
            println!("admin enrollment code: {}", out.admin_code.code);
            println!("expires: {}", out.admin_code.expires_at.format(&Rfc3339)?);
            println!("ca: {}", cfg.data_dir.join("ca.pem").display());
        }
        Command::Serve {
            config,
            reset_admin_listener,
        } => {
            let cfg = load_config(&config)?;
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            runtime.block_on(run_serve(cfg, reset_admin_listener))?;
        }
        Command::RecoverAdmin(arg) => {
            let cfg = load_config(&arg)?;
            let passphrase = read_passphrase()?;
            println!("{}", run_recover_admin(&cfg, passphrase.as_bytes(), now())?);
        }
        Command::ReissueCa(arg) => {
            let cfg = load_config(&arg)?;
            let passphrase = read_passphrase()?;
            let path = run_reissue_ca(&cfg, passphrase.as_bytes(), now())?;
            println!("ca: {}", path.display());
            println!("copy the new ca.pem to every client that trusts the vault CA");
        }
        Command::Unseal(arg) => {
            let cfg = load_config(&arg)?;
            let passphrase = read_passphrase()?;
            run_unseal(&cfg, passphrase.as_bytes())?;
        }
        Command::Confirm {
            config,
            id,
            fingerprint,
        } => {
            let cfg = load_config(&config)?;
            let id = PrincipalId::parse(&id).map_err(|_| CliError::BadId)?;
            let passphrase = read_passphrase()?;
            run_confirm_local(&cfg, passphrase.as_bytes(), &id, &fingerprint, now())?;
        }
        Command::Restore {
            config,
            snapshot,
            replace,
        } => {
            let cfg = load_config(&config)?;
            let passphrase = read_passphrase()?;
            let n = run_restore(&cfg, &snapshot, passphrase.as_bytes(), replace, now())?;
            println!("restored: {n} audit entries verified");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err @ CliError::NoConfig) => {
            eprintln!("cred-mgr-vault: {err}");
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("cred-mgr-vault: {err}");
            ExitCode::FAILURE
        }
    }
}
