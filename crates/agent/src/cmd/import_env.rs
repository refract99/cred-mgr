//! `cmd::import_env`: import an env file into the vault.
use std::path::Path;

use cred_mgr_protocol::api::{EntryKind, ImportEntry, ImportRequest, ImportResult};

use crate::config::AgentError;
use crate::identity::HolderContext;
use crate::scan::parse_dotenv;

const SECRET_MARKERS: [&str; 8] = [
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASS",
    "AUTH",
    "CREDENTIAL",
    "PRIVATE",
];

pub fn classify_key(key: &str) -> EntryKind {
    let upper = key.to_ascii_uppercase();
    if SECRET_MARKERS.iter().any(|m| upper.contains(m)) {
        EntryKind::Secret
    } else {
        EntryKind::Setting
    }
}

pub const SECRET_VALUE_PREFIXES: [&str; 11] = [
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "AKIA",
    "-----BEGIN",
];

pub fn value_looks_secret(value: &str) -> bool {
    if let Ok(url) = url::Url::parse(value)
        && url.password().is_some_and(|p| !p.is_empty())
    {
        return true;
    }
    if SECRET_VALUE_PREFIXES.iter().any(|p| value.starts_with(p)) {
        return true;
    }
    value.len() >= 32
        && !value.starts_with(['/', '.'])
        && value.chars().any(|c| c.is_ascii_alphabetic())
        && value.chars().any(|c| c.is_ascii_digit())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-.".contains(c))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct KindOverrides {
    pub secret: Vec<String>,
    pub setting: Vec<String>,
}

pub fn classify_entry(key: &str, value: &str, overrides: &KindOverrides) -> EntryKind {
    if overrides.setting.iter().any(|k| k == key) {
        EntryKind::Setting
    } else if overrides.secret.iter().any(|k| k == key)
        || classify_key(key) == EntryKind::Secret
        || value_looks_secret(value)
    {
        EntryKind::Secret
    } else {
        EntryKind::Setting
    }
}

pub async fn run_import_env(
    ctx: &HolderContext,
    path: &Path,
    out: &mut (dyn std::io::Write + Send),
) -> Result<ImportResult, AgentError> {
    run_import_env_with(ctx, path, &KindOverrides::default(), out).await
}

pub async fn run_import_env_with(
    ctx: &HolderContext,
    path: &Path,
    overrides: &KindOverrides,
    out: &mut (dyn std::io::Write + Send),
) -> Result<ImportResult, AgentError> {
    let text = std::fs::read_to_string(path)?;
    let parsed = parse_dotenv(&text);
    if let Some(key) = overrides.secret.iter().find(|k| overrides.setting.contains(k)) {
        return Err(AgentError::Config(format!(
            "{key} is in both --secret and --setting"
        )));
    }
    if let Some(key) = overrides
        .secret
        .iter()
        .chain(&overrides.setting)
        .find(|k| !parsed.iter().any(|(name, _)| name == *k))
    {
        return Err(AgentError::Config(format!(
            "override {key} is not in {}",
            path.display()
        )));
    }
    let entries: Vec<ImportEntry> = parsed
        .into_iter()
        .map(|(name, value)| ImportEntry {
            kind: classify_entry(&name, &value, overrides),
            name,
            value,
        })
        .collect();
    if entries.is_empty() {
        return Ok(ImportResult {
            created: Vec::new(),
            deduped: Vec::new(),
            conflicts: Vec::new(),
        });
    }
    let holder = ctx.identity.holder.as_str();
    let request = ImportRequest { entries };
    let env_path = std::path::absolute(path)?;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("env_path", &env_path.to_string_lossy())
        .finish();
    let result: ImportResult = ctx
        .client
        .post(
            &ctx.identity,
            &format!("/v1/holders/{holder}/import?{query}"),
            &request,
        )
        .await?;
    for entry in &request.entries {
        let kind = match entry.kind {
            EntryKind::Secret => "secret",
            EntryKind::Setting => "setting",
        };
        writeln!(out, "{} {kind}", entry.name)?;
    }
    writeln!(
        out,
        "created: {}, deduped: {}, conflicts: {}",
        result.created.len(),
        result.deduped.len(),
        result.conflicts.len()
    )?;
    for name in &result.conflicts {
        writeln!(out, "conflict: {name}")?;
    }
    Ok(result)
}
