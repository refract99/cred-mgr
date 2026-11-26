//! `cmd::holders`: holders, grants, inventory, enrollment codes and principals commands.
use crate::client::{AdminClient, CliError};
use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, EnrollStatus, EnrollmentCodeResponse, GrantRequest, HolderKind,
    HolderRecord, InventoryRow, PrincipalSummary,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use reqwest::Method;
use serde_json::{Value, json};

#[derive(clap::Args, Debug)]
pub struct HoldersArgs {
    #[command(subcommand)]
    pub command: HoldersCommand,
}

#[derive(clap::Subcommand, Debug)]
pub enum HoldersCommand {
    Add {
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, value_enum)]
        kind: HolderKindArg,
        #[arg(long)]
        env_path: String,
        #[arg(long, value_enum)]
        mode: ModeArg,
    },
    List,
    Remove {
        name: String,
    },
    Grant {
        holder: String,
        credential: String,
        #[arg(long, value_enum, default_value = "render")]
        mode: ModeArg,
    },
    Revoke {
        holder: String,
        credential: String,
    },
    Inventory,
    EnrollCode {
        #[arg(value_enum)]
        kind: PrincipalKindArg,
        name: String,
    },
    Principals {
        #[command(subcommand)]
        command: PrincipalsCommand,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum PrincipalsCommand {
    List,
    Confirm {
        id: String,
        #[arg(allow_hyphen_values = true)]
        fingerprint: String,
    },
    Revoke {
        id: String,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolderKindArg {
    Profile,
    Service,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeArg {
    Render,
    Exec,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKindArg {
    Holder,
    Admin,
    Proxy,
}

impl From<HolderKindArg> for HolderKind {
    fn from(arg: HolderKindArg) -> Self {
        match arg {
            HolderKindArg::Profile => HolderKind::Profile,
            HolderKindArg::Service => HolderKind::Service,
        }
    }
}

impl From<ModeArg> for DeliveryMode {
    fn from(arg: ModeArg) -> Self {
        match arg {
            ModeArg::Render => DeliveryMode::Render,
            ModeArg::Exec => DeliveryMode::Exec,
        }
    }
}

impl From<PrincipalKindArg> for PrincipalKind {
    fn from(arg: PrincipalKindArg) -> Self {
        match arg {
            PrincipalKindArg::Holder => PrincipalKind::Holder,
            PrincipalKindArg::Admin => PrincipalKind::Admin,
            PrincipalKindArg::Proxy => PrincipalKind::Proxy,
        }
    }
}

fn holder_name(s: &str) -> Result<HolderName, CliError> {
    HolderName::parse(s).map_err(|_| CliError::Input("invalid holder name".into()))
}

fn credential_name(s: &str) -> Result<CredentialName, CliError> {
    CredentialName::parse(s).map_err(|_| CliError::Input("invalid credential name".into()))
}

fn principal_id(s: &str) -> Result<PrincipalId, CliError> {
    PrincipalId::parse(s).map_err(|_| CliError::Input("invalid principal id".into()))
}

fn holder_kind_text(kind: HolderKind) -> &'static str {
    match kind {
        HolderKind::Profile => "profile",
        HolderKind::Service => "service",
    }
}

fn mode_text(mode: DeliveryMode) -> &'static str {
    match mode {
        DeliveryMode::Render => "render",
        DeliveryMode::Exec => "exec",
    }
}

/// `import-env holder=<h> env_path=<p>` (no `env_path` when an older agent sent none), `manual` or `unknown`.
fn source_text(source: &CredentialSource) -> String {
    match source {
        CredentialSource::ImportEnv { holder, env_path } => match env_path {
            Some(path) => format!("import-env holder={} env_path={path}", holder.as_str()),
            None => format!("import-env holder={}", holder.as_str()),
        },
        CredentialSource::Manual => "manual".to_string(),
        CredentialSource::Unknown => "unknown".to_string(),
    }
}

fn principal_kind_text(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::Admin => "admin",
        PrincipalKind::Holder => "holder",
        PrincipalKind::Proxy => "proxy",
    }
}

fn status_text(status: EnrollStatus) -> &'static str {
    match status {
        EnrollStatus::Pending => "pending",
        EnrollStatus::Confirmed => "confirmed",
        EnrollStatus::Revoked => "revoked",
    }
}

pub async fn run_holders(
    client: &mut AdminClient,
    args: HoldersArgs,
    out: &mut dyn std::io::Write,
    _input: &mut dyn std::io::BufRead,
) -> Result<(), CliError> {
    match args.command {
        HoldersCommand::Add {
            name,
            host,
            kind,
            env_path,
            mode,
        } => {
            let name = holder_name(&name)?;
            let record = HolderRecord {
                name: name.clone(),
                host,
                kind: kind.into(),
                env_path,
                mode: mode.into(),
                reload_cmd: None,
                health_cmd: None,
                principal_id: None,
            };
            let _: Value = client
                .request(Method::POST, "/admin/v1/holders", Some(&record))
                .await?;
            writeln!(out, "added holder {}", name.as_str())?;
        }
        HoldersCommand::List => {
            let mut records: Vec<HolderRecord> = client
                .request(Method::GET, "/admin/v1/holders", None::<&()>)
                .await?;
            records.sort_by(|a, b| a.name.cmp(&b.name));
            for r in &records {
                let principal = r.principal_id.as_ref().map_or("-", PrincipalId::as_str);
                writeln!(
                    out,
                    "{} {} {} {} {} principal={}",
                    r.name.as_str(),
                    r.host,
                    holder_kind_text(r.kind),
                    mode_text(r.mode),
                    r.env_path,
                    principal
                )?;
            }
        }
        HoldersCommand::Remove { name } => {
            let name = holder_name(&name)?;
            let path = format!("/admin/v1/holders/{}", name.as_str());
            let _: Value = client.request(Method::DELETE, &path, None::<&()>).await?;
            writeln!(out, "removed holder {}", name.as_str())?;
        }
        HoldersCommand::Grant {
            holder,
            credential,
            mode,
        } => {
            let holder = holder_name(&holder)?;
            let credential = credential_name(&credential)?;
            let request = GrantRequest {
                holder: holder.clone(),
                credential: credential.clone(),
                mode: mode.into(),
            };
            let _: Value = client
                .request(Method::POST, "/admin/v1/grants", Some(&request))
                .await?;
            writeln!(out, "granted {} to {}", credential.as_str(), holder.as_str())?;
        }
        HoldersCommand::Revoke { holder, credential } => {
            let holder = holder_name(&holder)?;
            let credential = credential_name(&credential)?;
            let path = format!("/admin/v1/grants/{}/{}", holder.as_str(), credential.as_str());
            let response: Value = client.request(Method::DELETE, &path, None::<&()>).await?;
            writeln!(out, "revoked {} from {}", credential.as_str(), holder.as_str())?;
            if response.get("rotate_recommended").and_then(Value::as_bool) == Some(true) {
                writeln!(out, "rotate recommended: {}", credential.as_str())?;
            }
        }
        HoldersCommand::Inventory => {
            let mut rows: Vec<InventoryRow> = client
                .request(Method::GET, "/admin/v1/inventory?detail=true", None::<&()>)
                .await?;
            rows.sort_by(|a, b| a.holder.cmp(&b.holder));
            for row in &rows {
                let names: Vec<&str> = row.credentials.iter().map(CredentialName::as_str).collect();
                let joined = if names.is_empty() {
                    "-".to_string()
                } else {
                    names.join(",")
                };
                writeln!(
                    out,
                    "{} readable={} {}",
                    row.holder.as_str(),
                    row.readable_count,
                    joined
                )?;
                for entry in &row.entries {
                    writeln!(
                        out,
                        "  {} mode={} source={}",
                        entry.credential.as_str(),
                        mode_text(entry.mode),
                        source_text(&entry.source)
                    )?;
                }
            }
        }
        HoldersCommand::EnrollCode { kind, name } => {
            let name = holder_name(&name)?;
            let kind: PrincipalKind = kind.into();
            let body = json!({"kind": principal_kind_text(kind), "name": name.as_str()});
            let code: EnrollmentCodeResponse = client
                .request(Method::POST, "/admin/v1/principals/codes", Some(&body))
                .await?;
            writeln!(out, "code {}", code.code)?;
            writeln!(out, "expires {}", code.expires_at)?;
        }
        HoldersCommand::Principals { command } => run_principals(client, command, out).await?,
    }
    Ok(())
}

async fn run_principals(
    client: &mut AdminClient,
    command: PrincipalsCommand,
    out: &mut dyn std::io::Write,
) -> Result<(), CliError> {
    match command {
        PrincipalsCommand::List => {
            let mut rows: Vec<PrincipalSummary> = client
                .request(Method::GET, "/admin/v1/principals", None::<&()>)
                .await?;
            rows.sort_by(|a, b| a.id.cmp(&b.id));
            for p in &rows {
                writeln!(
                    out,
                    "{} {} {} {} {} {}",
                    p.id.as_str(),
                    principal_kind_text(p.kind),
                    p.name,
                    p.host,
                    status_text(p.status),
                    p.fingerprint
                )?;
            }
        }
        PrincipalsCommand::Confirm { id, fingerprint } => {
            let id = principal_id(&id)?;
            let path = format!("/admin/v1/principals/{}/confirm", id.as_str());
            let body = json!({"fingerprint": fingerprint});
            let _: Value = client.request(Method::POST, &path, Some(&body)).await?;
            writeln!(out, "confirmed {}", id.as_str())?;
        }
        PrincipalsCommand::Revoke { id } => {
            let id = principal_id(&id)?;
            let path = format!("/admin/v1/principals/{}/revoke", id.as_str());
            let _: Value = client.request(Method::POST, &path, None::<&()>).await?;
            writeln!(out, "revoked {}", id.as_str())?;
        }
    }
    Ok(())
}
