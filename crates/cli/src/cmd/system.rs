//! `cmd::system`: settings, seal, snapshot, audit, notifier and drift commands.
use crate::client::{AdminClient, CliError};
use cred_mgr_protocol::api::{
    AuditRecord, DriftReport, PendingChange, SettingType, SettingValue, SettingsChange,
};
use cred_mgr_protocol::errors::ErrorBody;
use reqwest::Method;
use serde_json::Value;

#[derive(clap::Args, Debug)]
pub struct SystemArgs {
    #[command(subcommand)]
    pub command: SystemCommand,
}

#[derive(clap::Subcommand, Debug)]
pub enum SystemCommand {
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    Seal,
    Snapshot,
    Audit {
        #[arg(long)]
        after: Option<u64>,
        #[arg(long)]
        limit: Option<u32>,
        #[command(subcommand)]
        command: Option<AuditCommand>,
    },
    Notifier {
        #[command(subcommand)]
        command: NotifierCommand,
    },
    Drift,
    Passkey,
}

#[derive(clap::Subcommand, Debug)]
pub enum SettingsCommand {
    List,
    /// Sets a setting from a plain value: text, a number, on/off, or a comma-separated list.
    Set {
        key: String,
        value: String,
    },
    Confirm {
        pending_id: String,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum AuditCommand {
    Verify,
}

#[derive(clap::Subcommand, Debug)]
pub enum NotifierCommand {
    Show,
    Set {
        #[arg(long)]
        ntfy_url: Option<String>,
        #[arg(long)]
        topic: Option<String>,
        #[arg(long)]
        webhook_url: Option<String>,
        #[arg(long)]
        token: bool,
        #[arg(long, conflicts_with = "token")]
        clear_token: bool,
    },
    Test,
}

fn list_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(",")
    }
}

fn valid_pending_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A setting's value as plain text: no JSON quotes, on/off, list items joined by commas.
fn plain_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(on) => if *on { "on" } else { "off" }.to_string(),
        Value::Array(items) => items.iter().map(plain_text).collect::<Vec<_>>().join(","),
        other => other.to_string(),
    }
}

/// Reads a plain value as the setting's type.
fn plain_value(key: &str, kind: SettingType, text: &str) -> Result<Value, CliError> {
    let wrong = || CliError::Input(format!("setting {key} takes a {kind} value"));
    Ok(match kind {
        SettingType::String => Value::String(text.to_string()),
        SettingType::Number => Value::Number(text.trim().parse().map_err(|_| wrong())?),
        SettingType::Boolean => match text.trim() {
            "on" | "true" => Value::Bool(true),
            "off" | "false" => Value::Bool(false),
            _ => return Err(wrong()),
        },
        SettingType::List => text
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| Value::String(item.to_string()))
            .collect(),
    })
}

async fn settings(
    client: &mut AdminClient,
    command: SettingsCommand,
    out: &mut dyn std::io::Write,
) -> Result<(), CliError> {
    match command {
        SettingsCommand::List => {
            let mut rows: Vec<SettingValue> = client
                .request(Method::GET, "/admin/v1/settings?types=true", None::<&()>)
                .await?;
            rows.sort_by(|a, b| a.key.cmp(&b.key));
            for row in rows {
                writeln!(out, "{}={} v{}", row.key, plain_text(&row.value), row.version)?;
            }
        }
        SettingsCommand::Set { key, value } => {
            let rows: Vec<SettingValue> = client
                .request(Method::GET, "/admin/v1/settings?types=true", None::<&()>)
                .await?;
            let kind = rows
                .iter()
                .find(|row| row.key == key)
                .and_then(|row| row.kind.or_else(|| SettingType::of(&row.value)))
                .ok_or_else(|| CliError::Input(format!("unknown setting {key}")))?;
            let change = SettingsChange {
                value: plain_value(&key, kind, &value)?,
                key: key.clone(),
            };
            let answer: Value = client
                .request(Method::POST, "/admin/v1/settings", Some(&change))
                .await?;
            match serde_json::from_value::<PendingChange>(answer) {
                Ok(pending) => writeln!(
                    out,
                    "pending {}: confirm before {}",
                    pending.id, pending.revert_at
                )?,
                Err(_) => writeln!(out, "set {key}")?,
            }
        }
        SettingsCommand::Confirm { pending_id } => {
            if !valid_pending_id(&pending_id) {
                return Err(CliError::Input("invalid pending id".into()));
            }
            let path = format!("/admin/v1/settings/pending/{pending_id}/confirm");
            let _: Value = client.request(Method::POST, &path, None::<&()>).await?;
            writeln!(out, "confirmed {pending_id}")?;
        }
    }
    Ok(())
}

async fn audit_verify(client: &mut AdminClient, out: &mut dyn std::io::Write) -> Result<(), CliError> {
    let (status, body) = client
        .request_raw(Method::POST, "/admin/v1/audit/verify", None::<&()>)
        .await?;
    if (200..300).contains(&status) {
        let count = body
            .get("verified")
            .and_then(Value::as_u64)
            .ok_or(CliError::Decode)?;
        writeln!(out, "audit chain verified: {count} entries")?;
        return Ok(());
    }
    if status == 409
        && let Some(seq) = body.get("broken_seq").and_then(Value::as_u64)
    {
        return Err(CliError::Api(ErrorBody {
            code: "audit_broken".into(),
            message: format!("audit chain broken at {seq}"),
        }));
    }
    match serde_json::from_value::<ErrorBody>(body) {
        Ok(body) => Err(CliError::Api(body)),
        Err(_) => Err(CliError::Api(ErrorBody {
            code: format!("http_{status}"),
            message: "unexpected response".into(),
        })),
    }
}

async fn audit(
    client: &mut AdminClient,
    after: Option<u64>,
    limit: Option<u32>,
    out: &mut dyn std::io::Write,
) -> Result<(), CliError> {
    let mut params = Vec::new();
    if let Some(after) = after {
        params.push(format!("after={after}"));
    }
    if let Some(limit) = limit {
        params.push(format!("limit={limit}"));
    }
    let path = if params.is_empty() {
        "/admin/v1/audit".to_string()
    } else {
        format!("/admin/v1/audit?{}", params.join("&"))
    };
    let records: Vec<AuditRecord> = client.request(Method::GET, &path, None::<&()>).await?;
    for r in records {
        let mut line = format!("{} {} {} {} {}", r.seq, r.time, r.actor, r.action, r.outcome);
        if let Some(credential) = &r.credential {
            line.push_str(&format!(" credential={credential}"));
        }
        if let Some(holder) = &r.holder {
            line.push_str(&format!(" holder={holder}"));
        }
        writeln!(out, "{line}")?;
    }
    Ok(())
}

async fn notifier(
    client: &mut AdminClient,
    command: NotifierCommand,
    out: &mut dyn std::io::Write,
    input: &mut dyn std::io::BufRead,
) -> Result<(), CliError> {
    match command {
        NotifierCommand::Show => {
            let answer: Value = client
                .request(Method::GET, "/admin/v1/notifier", None::<&()>)
                .await?;
            let object = answer.as_object().ok_or(CliError::Decode)?;
            let mut keys: Vec<&String> = object.keys().filter(|k| k.as_str() != "token").collect();
            keys.sort();
            for key in keys {
                let value = serde_json::to_string(&object[key]).map_err(|_| CliError::Decode)?;
                writeln!(out, "{key}={value}")?;
            }
        }
        NotifierCommand::Set {
            ntfy_url,
            topic,
            webhook_url,
            token,
            clear_token,
        } => {
            let mut body = serde_json::Map::new();
            for (name, value) in [
                ("ntfy_url", ntfy_url),
                ("topic", topic),
                ("webhook_url", webhook_url),
            ] {
                if let Some(value) = value {
                    body.insert(name.into(), Value::String(value));
                }
            }
            if token {
                let secret = crate::commands::read_secret(input)?;
                body.insert("token".into(), Value::String(secret.to_string()));
            } else if clear_token {
                body.insert("token".into(), Value::String(String::new()));
            }
            if body.is_empty() {
                return Err(CliError::Input("nothing to set".into()));
            }
            let _: Value = client
                .request(Method::POST, "/admin/v1/notifier", Some(&Value::Object(body)))
                .await?;
            writeln!(out, "notifier updated")?;
        }
        NotifierCommand::Test => {
            let _: Value = client
                .request(Method::POST, "/admin/v1/notifier/test", None::<&()>)
                .await?;
            writeln!(out, "test notification sent")?;
        }
    }
    Ok(())
}

pub async fn run_system(
    client: &mut AdminClient,
    args: SystemArgs,
    out: &mut dyn std::io::Write,
    input: &mut dyn std::io::BufRead,
) -> Result<(), CliError> {
    match args.command {
        SystemCommand::Settings { command } => settings(client, command, out).await,
        SystemCommand::Seal => {
            let _: Value = client
                .request(Method::POST, "/admin/v1/seal", None::<&()>)
                .await?;
            writeln!(out, "sealed")?;
            Ok(())
        }
        SystemCommand::Snapshot => {
            let _: Value = client
                .request(Method::POST, "/admin/v1/snapshots", None::<&()>)
                .await?;
            writeln!(out, "snapshot written")?;
            Ok(())
        }
        SystemCommand::Audit {
            command: Some(AuditCommand::Verify),
            ..
        } => audit_verify(client, out).await,
        SystemCommand::Audit {
            after,
            limit,
            command: None,
        } => audit(client, after, limit, out).await,
        SystemCommand::Notifier { command } => notifier(client, command, out, input).await,
        SystemCommand::Passkey => {
            let answer = client
                .request::<Value, ()>(Method::POST, "/admin/v1/webauthn/register/start", None)
                .await?;
            let url = answer
                .as_object()
                .and_then(|o| o.get("url"))
                .and_then(Value::as_str)
                .filter(|u| u.starts_with("https://") && u.contains("#register="))
                .ok_or(CliError::Decode)?;
            writeln!(
                out,
                "open this link within 5 minutes to register a passkey: {url}"
            )?;
            writeln!(
                out,
                "the link works once; anyone who has it before you use it can register a key to your admin"
            )?;
            Ok(())
        }
        SystemCommand::Drift => {
            let mut reports: Vec<DriftReport> = client
                .request(Method::GET, "/admin/v1/drift", None::<&()>)
                .await?;
            reports.sort_by(|a, b| a.holder.as_str().cmp(b.holder.as_str()));
            for r in reports {
                writeln!(
                    out,
                    "{} missing={} unexpected={} changed={} unmanaged={}",
                    r.holder.as_str(),
                    list_or_dash(&r.missing),
                    list_or_dash(&r.unexpected),
                    list_or_dash(&r.changed),
                    list_or_dash(&r.unmanaged_copies)
                )?;
            }
            Ok(())
        }
    }
}
