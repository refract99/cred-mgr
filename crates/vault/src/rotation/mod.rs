//! `rotation`: rotate and roll back credentials, push change notices to holders, track per-holder status.
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::Duration;

use cred_mgr_protocol::api::{ChangeNotice, ChangeNotices, HolderStatus, RotationStatusRow, StepResult};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use rusqlite::{Connection, OptionalExtension, params};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::watch;

use crate::grants::{GrantError, GrantStore};
use crate::store::{Entry, EntryVersion, StoreBackend, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    #[error("rotation store: {0}")]
    Store(#[from] StoreError),
    #[error("rotation grants: {0}")]
    Grants(#[from] GrantError),
    #[error("rotation database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("corrupt rotation row: {0}")]
    Corrupt(String),
}

pub const SCHEMA_VERSION: i64 = 1;

/// How many untracked notices (revoke, disable, overwritten rotations) a restart replays per holder.
pub const FEED_REPLAY_PER_HOLDER: usize = 32;

pub fn migrate(conn: &Connection) -> Result<(), RotationError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_versions(module TEXT PRIMARY KEY, version INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS rotation_status(
            credential TEXT NOT NULL,
            holder TEXT NOT NULL,
            version INTEGER NOT NULL,
            state TEXT NOT NULL,
            updated TEXT NOT NULL,
            PRIMARY KEY(credential, holder));
         CREATE TABLE IF NOT EXISTS rotation_feed(
            cursor INTEGER PRIMARY KEY AUTOINCREMENT,
            credential TEXT NOT NULL,
            version INTEGER NOT NULL,
            holders TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS rotation_seq(
            id INTEGER PRIMARY KEY CHECK(id = 1),
            seq INTEGER NOT NULL);",
    )?;
    let has_seq: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('rotation_status') WHERE name = 'seq')",
        [],
        |row| row.get(0),
    )?;
    if !has_seq {
        conn.execute(
            "ALTER TABLE rotation_status ADD COLUMN seq INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES ('rotation', ?1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        params![SCHEMA_VERSION],
    )?;
    Ok(())
}

/// What one maintenance pass found and did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceReport {
    pub max_age_exceeded: Vec<CredentialName>,
    pub purged: usize,
}

/// The sequence of the latest rotation or rollback, or 0 before any.
pub fn current_seq(conn: &Connection) -> Result<u64, RotationError> {
    let seq: Option<i64> = conn
        .query_row("SELECT seq FROM rotation_seq WHERE id = 1", [], |row| row.get(0))
        .optional()?;
    u64::try_from(seq.unwrap_or(0)).map_err(|_| RotationError::Corrupt("seq".into()))
}

fn next_seq(conn: &Connection) -> Result<u64, RotationError> {
    let seq: i64 = conn.query_row(
        "INSERT INTO rotation_seq(id, seq) VALUES (1, 1)
         ON CONFLICT(id) DO UPDATE SET seq = seq + 1
         RETURNING seq",
        [],
        |row| row.get(0),
    )?;
    u64::try_from(seq).map_err(|_| RotationError::Corrupt("seq".into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationStatus {
    Pending,
    Ok,
    Failed,
}

impl RotationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            RotationStatus::Pending => "pending",
            RotationStatus::Ok => "ok",
            RotationStatus::Failed => "failed",
        }
    }

    pub fn needs_alert(&self) -> bool {
        matches!(self, RotationStatus::Failed)
    }
}

pub struct ChangeFeed {
    log: Mutex<Vec<(u64, ChangeNotice)>>,
    latest: watch::Sender<u64>,
}

impl Default for ChangeFeed {
    fn default() -> Self {
        ChangeFeed::new()
    }
}

impl ChangeFeed {
    pub fn new() -> Self {
        let (latest, _) = watch::channel(0);
        ChangeFeed {
            log: Mutex::new(Vec::new()),
            latest,
        }
    }

    /// Rebuilds the feed from the store: cursors continue from the stored maximum, every notice
    /// whose rotation is still pending is replayed, and so are each holder's newest
    /// `FEED_REPLAY_PER_HOLDER` notices that no rotation status tracks (revoke and disable notices).
    pub fn load(conn: &Connection) -> Result<ChangeFeed, RotationError> {
        migrate(conn)?;
        let latest: i64 =
            conn.query_row("SELECT COALESCE(MAX(cursor), 0) FROM rotation_feed", [], |row| {
                row.get(0)
            })?;
        let latest = u64::try_from(latest).map_err(|_| RotationError::Corrupt("cursor".into()))?;
        let mut stmt = conn.prepare(
            "SELECT f.cursor, f.credential, f.version, f.holders,
                    EXISTS (SELECT 1 FROM rotation_status s
                            WHERE s.credential = f.credential AND s.version = f.version AND s.state = 'pending'),
                    EXISTS (SELECT 1 FROM rotation_status s
                            WHERE s.credential = f.credential AND s.version = f.version)
             FROM rotation_feed f
             ORDER BY f.cursor DESC",
        )?;
        let raws = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, bool>(4)?,
                    row.get::<_, bool>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts: HashMap<HolderName, usize> = HashMap::new();
        let mut log = Vec::new();
        for (cursor, credential, version, holders, pending, tracked) in raws {
            let names = serde_json::from_str::<Vec<String>>(&holders)
                .map_err(|_| RotationError::Corrupt("holders".into()))?;
            let holders = names
                .iter()
                .map(|n| HolderName::parse(n).map_err(|_| RotationError::Corrupt("holder".into())))
                .collect::<Result<Vec<_>, _>>()?;
            let replay = if tracked {
                pending
            } else {
                let room = holders
                    .iter()
                    .any(|h| counts.get(h).copied().unwrap_or(0) < FEED_REPLAY_PER_HOLDER);
                for h in &holders {
                    *counts.entry(h.clone()).or_insert(0) += 1;
                }
                pending || room
            };
            if !replay {
                continue;
            }
            log.push((
                u64::try_from(cursor).map_err(|_| RotationError::Corrupt("cursor".into()))?,
                ChangeNotice {
                    credential: CredentialName::parse(&credential)
                        .map_err(|_| RotationError::Corrupt("credential".into()))?,
                    version: u64::try_from(version).map_err(|_| RotationError::Corrupt("version".into()))?,
                    holders,
                },
            ));
        }
        log.reverse();
        let (tx, _) = watch::channel(latest);
        Ok(ChangeFeed {
            log: Mutex::new(log),
            latest: tx,
        })
    }

    pub fn publish(&self, notice: ChangeNotice) -> u64 {
        let cursor = self.latest() + 1;
        self.publish_at(cursor, notice);
        cursor
    }

    pub fn publish_at(&self, cursor: u64, notice: ChangeNotice) {
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        log.push((cursor, notice));
        self.latest.send_replace(cursor);
    }

    pub fn latest(&self) -> u64 {
        *self.latest.borrow()
    }

    /// Returns `(newer notices, latest cursor)` for a caller at `cursor`.
    fn since(&self, cursor: u64) -> (Vec<ChangeNotice>, u64) {
        let log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        let latest = self.latest();
        let notices = log
            .iter()
            .filter(|(c, _)| cursor > latest || *c > cursor)
            .map(|(_, n)| n.clone())
            .collect();
        (notices, latest)
    }

    pub async fn wait_since(&self, cursor: u64, max_wait: Duration) -> ChangeNotices {
        let mut rx = self.latest.subscribe();
        let (notices, latest) = self.since(cursor);
        if !notices.is_empty() || cursor > latest {
            return ChangeNotices {
                cursor: latest,
                notices,
            };
        }
        let arrived = async {
            while rx.changed().await.is_ok() {
                if *rx.borrow_and_update() > cursor {
                    break;
                }
            }
        };
        if tokio::time::timeout(max_wait, arrived).await.is_err() {
            // timed out: fall through to report whatever is newer (usually nothing)
        }
        let (notices, latest) = self.since(cursor);
        ChangeNotices {
            cursor: latest,
            notices,
        }
    }
}

fn format_time(t: OffsetDateTime) -> Result<String, RotationError> {
    t.format(&Rfc3339)
        .map_err(|_| RotationError::Corrupt("time".into()))
}

fn to_i64(version: u64) -> Result<i64, RotationError> {
    i64::try_from(version).map_err(|_| RotationError::Corrupt("version".into()))
}

fn announce(
    conn: &Connection,
    feed: &ChangeFeed,
    name: &CredentialName,
    ev: EntryVersion,
    now: OffsetDateTime,
) -> Result<EntryVersion, RotationError> {
    let seq = to_i64(next_seq(conn)?)?;
    let holders = GrantStore::new(conn).holders_of(name)?;
    if holders.is_empty() {
        return Ok(ev);
    }
    let stamp = format_time(now)?;
    let version = to_i64(ev.version)?;
    for holder in &holders {
        conn.execute(
            "INSERT INTO rotation_status(credential, holder, version, state, updated, seq)
             VALUES (?1, ?2, ?3, 'pending', ?4, ?5)
             ON CONFLICT(credential, holder) DO UPDATE SET
                version = excluded.version, state = excluded.state, updated = excluded.updated,
                seq = excluded.seq",
            params![name.as_str(), holder.as_str(), version, stamp, seq],
        )?;
    }
    let names: Vec<&str> = holders.iter().map(HolderName::as_str).collect();
    let listed = serde_json::to_string(&names).map_err(|_| RotationError::Corrupt("holders".into()))?;
    conn.execute(
        "INSERT INTO rotation_feed(credential, version, holders) VALUES (?1, ?2, ?3)",
        params![name.as_str(), version, listed],
    )?;
    let cursor =
        u64::try_from(conn.last_insert_rowid()).map_err(|_| RotationError::Corrupt("cursor".into()))?;
    feed.publish_at(
        cursor,
        ChangeNotice {
            credential: name.clone(),
            version: ev.version,
            holders,
        },
    );
    Ok(ev)
}

pub fn rotate_credential(
    conn: &Connection,
    store: &dyn StoreBackend,
    feed: &ChangeFeed,
    name: &CredentialName,
    value: &[u8],
    now: OffsetDateTime,
) -> Result<EntryVersion, RotationError> {
    let ev = store.rotate(name, value, now)?;
    announce(conn, feed, name, ev, now)
}

pub fn rollback_credential(
    conn: &Connection,
    store: &dyn StoreBackend,
    feed: &ChangeFeed,
    name: &CredentialName,
    now: OffsetDateTime,
) -> Result<EntryVersion, RotationError> {
    let ev = store.rollback(name, now)?;
    announce(conn, feed, name, ev, now)
}

pub fn record_status(
    conn: &Connection,
    holder: &HolderName,
    status: &HolderStatus,
    now: OffsetDateTime,
) -> Result<RotationStatus, RotationError> {
    let failed = matches!(status.reload, StepResult::Failed { .. })
        || matches!(status.health, StepResult::Failed { .. });
    let mapped = if failed {
        RotationStatus::Failed
    } else {
        RotationStatus::Ok
    };
    conn.execute(
        "UPDATE rotation_status SET state = ?1, updated = ?2 WHERE holder = ?3 AND state = 'pending' AND seq <= ?4",
        params![
            mapped.as_str(),
            format_time(now)?,
            holder.as_str(),
            to_i64(status.version)?
        ],
    )?;
    Ok(mapped)
}

pub fn status_for(conn: &Connection, name: &CredentialName) -> Result<Vec<RotationStatusRow>, RotationError> {
    let mut stmt = conn.prepare(
        "SELECT holder, version, state FROM rotation_status WHERE credential = ?1 ORDER BY holder",
    )?;
    let raws = stmt
        .query_map(params![name.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    raws.into_iter()
        .map(|(holder, version, state)| {
            Ok(RotationStatusRow {
                holder: HolderName::parse(&holder).map_err(|_| RotationError::Corrupt("holder".into()))?,
                version: u64::try_from(version).map_err(|_| RotationError::Corrupt("version".into()))?,
                state,
            })
        })
        .collect()
}

fn max_age_due(e: &Entry, now: OffsetDateTime) -> bool {
    !e.disabled
        && e.max_age_days.is_some_and(|d| {
            e.rotated
                .checked_add(time::Duration::days(i64::from(d)))
                .is_some_and(|due| due < now)
        })
}

pub fn check_max_age(
    store: &dyn StoreBackend,
    now: OffsetDateTime,
) -> Result<Vec<CredentialName>, RotationError> {
    Ok(store
        .list()?
        .into_iter()
        .filter(|e| max_age_due(e, now))
        .map(|e| e.name)
        .collect())
}
