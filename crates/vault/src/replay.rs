//! `replay`: durable `jti` replay records, kept in the store until they expire.
use cred_mgr_protocol::assertion::ReplayGuard;
use rusqlite::{Connection, params};

pub const SCHEMA_VERSION: i64 = 1;

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_versions(module TEXT PRIMARY KEY, version INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS replay_seen(jti TEXT PRIMARY KEY, exp INTEGER NOT NULL);",
    )?;
    conn.execute(
        "INSERT INTO schema_versions(module, version) VALUES ('replay', ?1)
         ON CONFLICT(module) DO UPDATE SET version = excluded.version",
        params![SCHEMA_VERSION],
    )?;
    Ok(())
}

pub struct StoreReplay<'c> {
    conn: &'c Connection,
}

impl<'c> StoreReplay<'c> {
    pub fn new(conn: &'c Connection) -> StoreReplay<'c> {
        StoreReplay { conn }
    }

    fn record(&self, jti: &str, exp: i64, now: i64) -> rusqlite::Result<bool> {
        migrate(self.conn)?;
        self.conn
            .execute("DELETE FROM replay_seen WHERE exp <= ?1", params![now])?;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO replay_seen(jti, exp) VALUES (?1, ?2)",
            params![jti, exp],
        )?;
        Ok(inserted == 1)
    }
}

impl ReplayGuard for StoreReplay<'_> {
    fn check_and_insert(&mut self, jti: &str, exp: i64, now: i64) -> bool {
        match self.record(jti, exp, now) {
            Ok(fresh) => fresh,
            Err(err) => {
                tracing::warn!(error = %err, "replay record could not be kept; refusing");
                false
            }
        }
    }
}
