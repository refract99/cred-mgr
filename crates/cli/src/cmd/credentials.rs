//! `cmd::credentials`: put, list, rotate, rollback, disable, enable and status.
use cred_mgr_protocol::api::{
    CredentialSummary, Direction, EntryKind, PutCredentialRequest, RotateRequest, RotationStatusRow,
};
use cred_mgr_protocol::ids::CredentialName;
use reqwest::Method;
use std::io::IsTerminal;

use crate::client::{AdminClient, CliError};
use crate::commands::read_secret;

#[derive(clap::Args, Debug)]
pub struct CredentialsArgs {
    #[command(subcommand)]
    pub command: CredentialsCommand,
}

#[derive(clap::Subcommand, Debug)]
pub enum CredentialsCommand {
    Put {
        name: String,
        #[arg(long, value_enum, default_value_t = KindArg::Secret)]
        kind: KindArg,
        #[arg(long, value_enum, default_value_t = DirectionArg::Outbound)]
        direction: DirectionArg,
        #[arg(long)]
        max_age_days: Option<u32>,
    },
    List,
    Rotate {
        name: String,
    },
    Rollback {
        name: String,
    },
    Disable {
        name: String,
    },
    Enable {
        name: String,
    },
    Status {
        name: String,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum KindArg {
    Secret,
    Setting,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectionArg {
    Outbound,
    Inbound,
}

impl From<KindArg> for EntryKind {
    fn from(kind: KindArg) -> EntryKind {
        match kind {
            KindArg::Secret => EntryKind::Secret,
            KindArg::Setting => EntryKind::Setting,
        }
    }
}

impl From<DirectionArg> for Direction {
    fn from(direction: DirectionArg) -> Direction {
        match direction {
            DirectionArg::Outbound => Direction::Outbound,
            DirectionArg::Inbound => Direction::Inbound,
        }
    }
}

fn kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Secret => "secret",
        EntryKind::Setting => "setting",
    }
}

fn direction_label(direction: Direction) -> &'static str {
    match direction {
        Direction::Outbound => "outbound",
        Direction::Inbound => "inbound",
    }
}

fn parse_name(name: &str) -> Result<CredentialName, CliError> {
    CredentialName::parse(name).map_err(|_| CliError::Input("invalid credential name".into()))
}

/// Writes the one-line hidden-input prompt when stdin is a terminal; never sees the value.
pub fn write_value_prompt(
    err: &mut dyn std::io::Write,
    name: &str,
    stdin_is_terminal: bool,
) -> std::io::Result<()> {
    if stdin_is_terminal {
        write!(err, "Value for {name} (input hidden): ")?;
        err.flush()?;
    }
    Ok(())
}

async fn post_empty(client: &mut AdminClient, name: &str, action: &str) -> Result<(), CliError> {
    let path = format!("/admin/v1/credentials/{name}/{action}");
    client
        .request::<serde_json::Value, ()>(Method::POST, &path, None::<&()>)
        .await?;
    Ok(())
}

pub async fn run_credentials(
    client: &mut AdminClient,
    args: CredentialsArgs,
    out: &mut dyn std::io::Write,
    input: &mut dyn std::io::BufRead,
) -> Result<(), CliError> {
    match args.command {
        CredentialsCommand::Put {
            name,
            kind,
            direction,
            max_age_days,
        } => {
            let parsed = parse_name(&name)?;
            write_value_prompt(&mut std::io::stderr(), &name, std::io::stdin().is_terminal())?;
            let value = read_secret(input).map_err(|e| match e {
                CliError::Input(_) => CliError::Input("empty value; nothing stored".into()),
                other => other,
            })?;
            let request = PutCredentialRequest {
                name: parsed,
                kind: kind.into(),
                direction: direction.into(),
                value: value.to_string(),
                max_age_days,
            };
            client
                .request::<serde_json::Value, _>(Method::POST, "/admin/v1/credentials", Some(&request))
                .await?;
            writeln!(out, "stored {name}")?;
        }
        CredentialsCommand::List => {
            let mut rows: Vec<CredentialSummary> = client
                .request(Method::GET, "/admin/v1/credentials", None::<&()>)
                .await?;
            rows.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
            for row in rows {
                writeln!(
                    out,
                    "{} {} {} v{} rotated={} holders={}",
                    row.name.as_str(),
                    kind_label(row.kind),
                    direction_label(row.direction),
                    row.version,
                    row.rotated,
                    row.holders.len()
                )?;
            }
        }
        CredentialsCommand::Rotate { name } => {
            parse_name(&name)?;
            let value = read_secret(input)?;
            let request = RotateRequest {
                value: value.to_string(),
            };
            let path = format!("/admin/v1/credentials/{name}/rotate");
            client
                .request::<serde_json::Value, _>(Method::POST, &path, Some(&request))
                .await?;
            writeln!(out, "rotated {name}")?;
        }
        CredentialsCommand::Rollback { name } => {
            parse_name(&name)?;
            post_empty(client, &name, "rollback").await?;
            writeln!(out, "rolled back {name}")?;
        }
        CredentialsCommand::Disable { name } => {
            parse_name(&name)?;
            post_empty(client, &name, "disable").await?;
            writeln!(out, "disabled {name}")?;
        }
        CredentialsCommand::Enable { name } => {
            parse_name(&name)?;
            post_empty(client, &name, "enable").await?;
            writeln!(out, "enabled {name}")?;
        }
        CredentialsCommand::Status { name } => {
            parse_name(&name)?;
            let path = format!("/admin/v1/rotation/{name}");
            let mut rows: Vec<RotationStatusRow> = client.request(Method::GET, &path, None::<&()>).await?;
            rows.sort_by(|a, b| a.holder.as_str().cmp(b.holder.as_str()));
            for row in rows {
                writeln!(out, "{} v{} {}", row.holder.as_str(), row.version, row.state)?;
            }
        }
    }
    Ok(())
}
