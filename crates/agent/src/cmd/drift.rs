//! `cmd::drift`: report drift between the vault and the holder's env file.
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_protocol::api::{DriftReport, HolderBundle};

use crate::config::AgentError;
use crate::identity::HolderContext;
use crate::scan::{parse_dotenv, scan_unmanaged};

fn expected_pairs(bundle: &HolderBundle) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = bundle
        .entries
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    for (key, value) in &bundle.env {
        if !bundle.entries.iter().any(|e| &e.name == key) {
            pairs.push((key.clone(), value.clone()));
        }
    }
    pairs
}

fn joined(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

pub async fn run_drift(
    ctx: &HolderContext,
    out: &mut (dyn std::io::Write + Send),
) -> Result<DriftReport, AgentError> {
    let holder = ctx.identity.holder.clone();
    let bundle: HolderBundle = ctx
        .client
        .get(&ctx.identity, &format!("/v1/holders/{}/bundle", holder.as_str()))
        .await?;
    let expected = expected_pairs(&bundle);
    let live = match std::fs::read_to_string(&ctx.holder.env_path) {
        Ok(text) => parse_dotenv(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(AgentError::Io(e)),
    };

    let key = DataKey::generate();
    let mut missing = Vec::new();
    let mut changed = Vec::new();
    for (name, want) in &expected {
        match live.iter().find(|(k, _)| k == name) {
            None => missing.push(name.clone()),
            Some((_, have)) => {
                let a = keyed_hash(&key, want.as_bytes());
                let b = keyed_hash(&key, have.as_bytes());
                if !constant_time_eq(&a, &b) {
                    changed.push(name.clone());
                }
            }
        }
    }
    let mut unexpected: Vec<String> = live
        .iter()
        .filter(|(k, _)| !expected.iter().any(|(name, _)| name == k))
        .map(|(k, _)| k.clone())
        .collect();
    let managed: Vec<_> = ctx.agent.holders.iter().map(|h| h.env_path.clone()).collect();
    let mut unmanaged_copies: Vec<String> = scan_unmanaged(&ctx.agent.scan_roots, &managed)
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    missing.sort();
    unexpected.sort();
    changed.sort();
    unmanaged_copies.sort();

    let report = DriftReport {
        holder: holder.clone(),
        missing,
        unexpected,
        changed,
        unmanaged_copies,
    };
    ctx.client
        .post::<(), _>(
            &ctx.identity,
            &format!("/v1/holders/{}/drift", holder.as_str()),
            &report,
        )
        .await?;
    writeln!(out, "missing: {}", joined(&report.missing))?;
    writeln!(out, "unexpected: {}", joined(&report.unexpected))?;
    writeln!(out, "changed: {}", joined(&report.changed))?;
    writeln!(out, "unmanaged: {}", joined(&report.unmanaged_copies))?;
    Ok(report)
}
