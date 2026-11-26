//! Start-time checks of the `kek-file` provider's key file: warnings only, the vault always starts.
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::audit::AuditLog;
use crate::notify::{Event, EventKind, Severity};
use crate::server::local_entry;
use crate::settings::KeyProviderConfig;
use crate::state::{AppState, now};

use super::KeyError;

/// `statfs` magic numbers of the in-memory filesystems a key file belongs on.
pub const TMPFS_MAGIC: u32 = 0x0102_1994;
pub const RAMFS_MAGIC: u32 = 0x8584_58f6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KekFileWarning {
    GroupOrOtherAccess,
    NotInMemory,
}

impl KekFileWarning {
    pub fn reason(self) -> &'static str {
        match self {
            KekFileWarning::GroupOrOtherAccess => "readable or writable by group or others",
            KekFileWarning::NotInMemory => "not on tmpfs or ramfs",
        }
    }
}

/// The warnings a key file with permission bits `mode` on a filesystem with `statfs` magic `fs_magic` earns.
pub fn kek_file_warnings(mode: u32, fs_magic: u32) -> Vec<KekFileWarning> {
    let mut warnings = Vec::new();
    if mode & 0o066 != 0 {
        warnings.push(KekFileWarning::GroupOrOtherAccess);
    }
    if fs_magic != TMPFS_MAGIC && fs_magic != RAMFS_MAGIC {
        warnings.push(KekFileWarning::NotInMemory);
    }
    warnings
}

fn inspect_kek_file(path: &Path) -> Result<Vec<KekFileWarning>, KeyError> {
    let mode = std::fs::metadata(path)?.permissions().mode();
    let stat = rustix::fs::statfs(path).map_err(std::io::Error::from)?;
    // Filesystem magic numbers are 32-bit; `f_type`'s width differs by target.
    Ok(kek_file_warnings(mode, stat.f_type as u32))
}

/// Log, audit and notify each warning about the configured `kek-file` key file.
pub async fn warn_on_kek_file(state: AppState) {
    let KeyProviderConfig::KekFile { kek_path } = &state.0.bootstrap.key_provider else {
        return;
    };
    let warnings = match inspect_kek_file(kek_path) {
        Ok(warnings) => warnings,
        Err(e) => {
            tracing::warn!("key file {} not checked: {e}", kek_path.display());
            return;
        }
    };
    for warning in warnings {
        let text = format!("{}: {}", kek_path.display(), warning.reason());
        tracing::warn!("key file {text}");
        {
            let conn = state.0.db.lock().await;
            let mut entry = local_entry("system", "keys.kek_file_warning", None);
            entry.destination = Some(text);
            let log = AuditLog::new(&conn, &state.0.chain_key, state.0.vault_signer.as_ref(), 0);
            if let Err(e) = log.append(&entry, now()) {
                tracing::warn!("key file warning audit failed: {e}");
            }
        }
        let event = Event::new(EventKind::KeyFileExposed, Severity::Warn);
        for e in state.0.notifier.send(&event).await {
            tracing::warn!("key file notification failed: {e}");
        }
    }
}
