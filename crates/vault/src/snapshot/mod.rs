//! `snapshot`: encrypted store snapshots with a keyslot header, passphrase restore, schedule and pre-migration copy.
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cred_mgr_crypto::aead::{DataKey, open, seal};
use cred_mgr_crypto::kdf::KdfParams;
use cred_mgr_crypto::secret::SecretBytes;
use rusqlite::Connection;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use crate::keys::{KeyError, KeyProvider, PassphraseProvider};
use crate::settings::{SNAPSHOT_DIR_KEY, Settings, valid_snapshot_setting};
use crate::store::{SqliteStore, StoreBackend, StoreError};

pub const SNAPSHOT_MAGIC: &[u8] = b"CMGRSNAP1\n";
pub const SNAPSHOT_AAD: &[u8] = b"cmgr-snapshot-v1";

const MIN_BODY: usize = 40;

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("snapshot io: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("snapshot store: {0}")]
    Store(#[from] StoreError),
    #[error("snapshot key: {0}")]
    Key(#[from] KeyError),
    #[error("snapshot file is malformed")]
    Format,
    #[error("store has no keyslots")]
    NoKeyslots,
    #[error("snapshot has no keyslot for this key provider")]
    NoMatchingKeyslot,
    #[error("restore destination already exists")]
    DestExists,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotKeyslot {
    pub provider: String,
    pub wrapped: String,
    pub salt: Option<String>,
    pub kdf: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotHeader {
    pub format: u32,
    pub created: String,
    pub keyslots: Vec<SnapshotKeyslot>,
}

fn stamp(now: OffsetDateTime) -> String {
    let t = now.to_offset(UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn parse(bytes: &[u8]) -> Result<(SnapshotHeader, &[u8]), SnapshotError> {
    let rest = bytes.strip_prefix(SNAPSHOT_MAGIC).ok_or(SnapshotError::Format)?;
    let end = rest
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(SnapshotError::Format)?;
    let header: SnapshotHeader = serde_json::from_slice(&rest[..end]).map_err(|_| SnapshotError::Format)?;
    if header.format != 1 {
        return Err(SnapshotError::Format);
    }
    Ok((header, &rest[end + 1..]))
}

fn backup_bytes(conn: &Connection, dest_dir: &Path) -> Result<Vec<u8>, SnapshotError> {
    let tmp = dest_dir.join(format!(".cmgr-snap-{}.tmp", ulid::Ulid::generate()));
    let result = conn
        .backup(rusqlite::MAIN_DB, &tmp, None)
        .map_err(SnapshotError::from)
        .and_then(|()| std::fs::read(&tmp).map_err(SnapshotError::from));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return result.and(Err(SnapshotError::Io(e))),
    }
    result
}

fn write_named(
    conn: &Connection,
    data_key: &DataKey,
    dest_dir: &Path,
    file_name: &str,
    now: OffsetDateTime,
) -> Result<PathBuf, SnapshotError> {
    let keyslots = SqliteStore::new(conn, data_key).keyslots()?;
    if keyslots.is_empty() {
        return Err(SnapshotError::NoKeyslots);
    }
    let header = SnapshotHeader {
        format: 1,
        created: now.format(&Rfc3339).map_err(|_| SnapshotError::Format)?,
        keyslots: keyslots
            .into_iter()
            .map(|slot| SnapshotKeyslot {
                provider: slot.provider,
                wrapped: STANDARD.encode(&slot.wrapped),
                salt: slot.salt.map(|s| STANDARD.encode(s)),
                kdf: slot.kdf,
            })
            .collect(),
    };
    let header_line = serde_json::to_vec(&header).map_err(|_| SnapshotError::Format)?;
    let plain = backup_bytes(conn, dest_dir)?;
    let sealed = seal(data_key, &plain, SNAPSHOT_AAD);
    let path = dest_dir.join(file_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(SNAPSHOT_MAGIC)?;
    file.write_all(&header_line)?;
    file.write_all(b"\n")?;
    file.write_all(&sealed)?;
    file.sync_all()?;
    Ok(path)
}

pub fn write_snapshot(
    conn: &Connection,
    data_key: &DataKey,
    dest_dir: &Path,
    now: OffsetDateTime,
) -> Result<PathBuf, SnapshotError> {
    write_named(
        conn,
        data_key,
        dest_dir,
        &format!("cmgr-{}.snap", stamp(now)),
        now,
    )
}

pub fn pre_migration_snapshot(
    conn: &Connection,
    data_key: &DataKey,
    dir: &Path,
    from_version: i64,
    now: OffsetDateTime,
) -> Result<PathBuf, SnapshotError> {
    let name = format!("cmgr-premigrate-v{from_version}-{}.snap", stamp(now));
    write_named(conn, data_key, dir, &name, now)
}

pub fn read_header(snapshot: &Path) -> Result<SnapshotHeader, SnapshotError> {
    let bytes = std::fs::read(snapshot)?;
    Ok(parse(&bytes)?.0)
}

pub fn passphrase_provider_for(
    header: &SnapshotHeader,
    passphrase: SecretBytes,
) -> Result<PassphraseProvider, SnapshotError> {
    let slot = header
        .keyslots
        .iter()
        .find(|s| s.provider == "passphrase")
        .ok_or(SnapshotError::NoMatchingKeyslot)?;
    let salt_text = slot.salt.as_ref().ok_or(SnapshotError::Format)?;
    let salt_bytes = STANDARD.decode(salt_text).map_err(|_| SnapshotError::Format)?;
    let salt: [u8; 16] = salt_bytes
        .as_slice()
        .try_into()
        .map_err(|_| SnapshotError::Format)?;
    let kdf = slot.kdf.as_ref().ok_or(SnapshotError::Format)?;
    let params: KdfParams = serde_json::from_str(kdf).map_err(|_| SnapshotError::Format)?;
    Ok(PassphraseProvider {
        passphrase,
        salt,
        params,
    })
}

pub fn restore_snapshot(
    snapshot: &Path,
    provider: &dyn KeyProvider,
    dest_db: &Path,
) -> Result<(), SnapshotError> {
    if dest_db.try_exists()? {
        return Err(SnapshotError::DestExists);
    }
    let bytes = std::fs::read(snapshot)?;
    let (header, body) = parse(&bytes)?;
    let slot = header
        .keyslots
        .iter()
        .find(|s| provider.opens_slot(&s.provider))
        .ok_or(SnapshotError::NoMatchingKeyslot)?;
    let wrapped = STANDARD
        .decode(&slot.wrapped)
        .map_err(|_| SnapshotError::Format)?;
    let key = provider.unwrap(&wrapped)?;
    if body.len() < MIN_BODY {
        return Err(SnapshotError::Format);
    }
    let plain = open(&key, body, SNAPSHOT_AAD).map_err(|_| SnapshotError::Format)?;
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest_db)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(SnapshotError::DestExists),
        Err(e) => return Err(SnapshotError::Io(e)),
    };
    let written = file.write_all(plain.expose()).and_then(|()| file.sync_all());
    if let Err(e) = written {
        std::fs::remove_file(dest_db)?;
        return Err(SnapshotError::Io(e));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotSchedule {
    pub every: std::time::Duration,
    pub keep: usize,
}

impl SnapshotSchedule {
    pub fn due(&self, last: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
        match last {
            None => true,
            Some(last) => now - last >= self.every,
        }
    }

    pub fn prune(&self, dir: &Path) -> Result<usize, SnapshotError> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let scheduled = name.ends_with(".snap")
                && name
                    .strip_prefix("cmgr-")
                    .and_then(|rest| rest.bytes().next())
                    .is_some_and(|b| b.is_ascii_digit());
            if scheduled {
                names.push(name);
            }
        }
        names.sort();
        let excess = names.len().saturating_sub(self.keep);
        for name in &names[..excess] {
            std::fs::remove_file(dir.join(name))?;
        }
        Ok(excess)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPlan {
    pub schedule: SnapshotSchedule,
    pub dir: PathBuf,
}

const DEFAULT_INTERVAL_S: u64 = 86400;
const DEFAULT_KEEP: usize = 14;

fn live_int(settings: &Settings, key: &str, default: u64) -> u64 {
    settings
        .values
        .iter()
        .find(|v| v.key == key)
        .filter(|v| valid_snapshot_setting(key, &v.value))
        .and_then(|v| v.value.as_u64())
        .unwrap_or(default)
}

pub fn snapshot_plan(data_dir: &Path, settings: &Settings) -> SnapshotPlan {
    let every = live_int(settings, "snapshot_interval_s", DEFAULT_INTERVAL_S);
    let keep = live_int(settings, "snapshot_keep", DEFAULT_KEEP as u64);
    let dir = settings
        .values
        .iter()
        .find(|v| v.key == SNAPSHOT_DIR_KEY)
        .filter(|v| valid_snapshot_setting(SNAPSHOT_DIR_KEY, &v.value))
        .and_then(|v| v.value.as_str())
        .map_or_else(|| data_dir.join("snapshots"), PathBuf::from);
    SnapshotPlan {
        schedule: SnapshotSchedule {
            every: std::time::Duration::from_secs(every),
            keep: usize::try_from(keep).unwrap_or(DEFAULT_KEEP),
        },
        dir,
    }
}
