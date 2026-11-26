//! `envfile`: format, atomically write and parse the holder's `.env` file.
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use cred_mgr_protocol::api::HolderBundle;

use crate::config::AgentError;

fn is_bare(value: &str) -> bool {
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_./:@%+,=-".contains(c))
}

fn push_line(out: &mut String, name: &str, value: &str) {
    out.push_str(name);
    out.push('=');
    if is_bare(value) {
        out.push_str(value);
    } else {
        out.push('"');
        for c in value.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '$' => out.push_str("\\$"),
                '\n' => out.push_str("\\n"),
                other => out.push(other),
            }
        }
        out.push('"');
    }
    out.push('\n');
}

pub fn format_env(bundle: &HolderBundle) -> String {
    let mut out = String::from("# managed by cred-mgr\n");
    for entry in &bundle.entries {
        push_line(&mut out, &entry.name, &entry.value);
    }
    for (key, value) in &bundle.env {
        if !bundle.entries.iter().any(|e| &e.name == key) {
            push_line(&mut out, key, value);
        }
    }
    out
}

pub fn write_env_file(path: &Path, bundle: &HolderBundle) -> Result<(), AgentError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(format_env(bundle).as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| AgentError::Io(e.error))?;
    Ok(())
}

fn unquote(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw[1..raw.len() - 1].chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

pub fn parse_env_file(text: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((name, raw)) = line.split_once('=') else {
            continue;
        };
        let value = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
            unquote(raw)
        } else {
            raw.to_string()
        };
        pairs.push((name.to_string(), value));
    }
    pairs
}
