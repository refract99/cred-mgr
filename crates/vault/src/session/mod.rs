//! `session`: UI sessions (HttpOnly cookie plus CSRF token), passkey storage and WebAuthn ceremonies.
mod ceremony;
mod guard;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::keyed_hash::{constant_time_eq, keyed_hash};
use cred_mgr_protocol::ids::PrincipalId;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::settings::FrictionPolicy;

pub use ceremony::{Ceremony, CeremonyKind};
pub use guard::{require_session, session_cookie};

pub const SESSION_COOKIE: &str = "cmgr_session";
pub const CSRF_HEADER: &str = "x-csrf-token";
pub const CEREMONY_TTL_S: i64 = 300;
pub const TOUCH_FRESH_S: i64 = 60;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("session database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("session state error")]
    Json(#[from] serde_json::Error),
    #[error("no such session")]
    NotFound,
    #[error("session expired")]
    Expired,
    #[error("webauthn verification failed")]
    Webauthn,
}

pub fn migrate(conn: &Connection) -> Result<(), SessionError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS session_records(
            id_hash TEXT PRIMARY KEY, principal TEXT NOT NULL, created TEXT NOT NULL,
            last_seen TEXT NOT NULL, last_touch TEXT, csrf_hash TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS session_passkeys(
            cred_id TEXT PRIMARY KEY, principal TEXT NOT NULL, passkey TEXT NOT NULL, created TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS session_ceremonies(
            id_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, principal TEXT, options TEXT NOT NULL,
            state TEXT NOT NULL, expires_at TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS schema_versions(module TEXT PRIMARY KEY, version INTEGER NOT NULL);
         INSERT INTO schema_versions(module, version) VALUES ('session', 1)
            ON CONFLICT(module) DO UPDATE SET version = excluded.version;",
    )?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct WebSession {
    pub id_hash: String,
    pub principal: PrincipalId,
    pub created: OffsetDateTime,
    pub last_seen: OffsetDateTime,
    pub last_touch: Option<OffsetDateTime>,
    pub csrf_hash: String,
}

impl WebSession {
    pub fn touch_fresh(&self, now: OffsetDateTime) -> bool {
        self.last_touch
            .is_some_and(|touch| now >= touch && now < touch + Duration::seconds(TOUCH_FRESH_S))
    }
}

pub struct NewSession {
    pub id: String,
    pub csrf: String,
}

impl std::fmt::Debug for NewSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewSession([REDACTED])")
    }
}

pub struct SessionStore<'c> {
    conn: &'c Connection,
    hash_key: &'c DataKey,
}

pub(crate) fn fmt_time(t: OffsetDateTime) -> Result<String, SessionError> {
    t.format(&Rfc3339).map_err(|_| SessionError::NotFound)
}

pub(crate) fn parse_time(s: &str) -> Result<OffsetDateTime, SessionError> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|_| SessionError::NotFound)
}

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(DataKey::generate().expose())
}

impl<'c> SessionStore<'c> {
    pub fn open(conn: &'c Connection, hash_key: &'c DataKey) -> Result<SessionStore<'c>, SessionError> {
        migrate(conn)?;
        Ok(SessionStore { conn, hash_key })
    }

    pub(crate) fn conn(&self) -> &'c Connection {
        self.conn
    }

    pub(crate) fn hashed(&self, secret: &str) -> String {
        hex::encode(keyed_hash(self.hash_key, secret.as_bytes()))
    }

    pub(crate) fn fresh_token(&self) -> (String, String) {
        let token = random_token();
        let hash = self.hashed(&token);
        (token, hash)
    }

    pub fn create(&self, principal: &PrincipalId, now: OffsetDateTime) -> Result<NewSession, SessionError> {
        let (id, id_hash) = self.fresh_token();
        let (csrf, csrf_hash) = self.fresh_token();
        let stamp = fmt_time(now)?;
        self.conn.execute(
            "INSERT INTO session_records(id_hash, principal, created, last_seen, last_touch, csrf_hash)
             VALUES (?1, ?2, ?3, ?3, NULL, ?4)",
            params![id_hash, principal.as_str(), stamp, csrf_hash],
        )?;
        Ok(NewSession { id, csrf })
    }

    pub fn validate(
        &self,
        id: &str,
        policy: FrictionPolicy,
        now: OffsetDateTime,
    ) -> Result<WebSession, SessionError> {
        let id_hash = self.hashed(id);
        let mut session = self.load(&id_hash)?.ok_or(SessionError::NotFound)?;
        let idle_over = now >= session.last_seen + Duration::seconds(policy.ui_session_idle_s());
        let max_over = now >= session.created + Duration::seconds(policy.ui_session_max_s());
        if idle_over || max_over {
            self.conn
                .execute("DELETE FROM session_records WHERE id_hash = ?1", params![id_hash])?;
            return Err(SessionError::Expired);
        }
        self.conn.execute(
            "UPDATE session_records SET last_seen = ?1 WHERE id_hash = ?2",
            params![fmt_time(now)?, id_hash],
        )?;
        session.last_seen = now;
        Ok(session)
    }

    pub fn csrf_ok(&self, session: &WebSession, csrf: &str) -> bool {
        constant_time_eq(self.hashed(csrf).as_bytes(), session.csrf_hash.as_bytes())
    }

    pub fn mark_touch(&self, id_hash: &str, now: OffsetDateTime) -> Result<(), SessionError> {
        let changed = self.conn.execute(
            "UPDATE session_records SET last_touch = ?1 WHERE id_hash = ?2",
            params![fmt_time(now)?, id_hash],
        )?;
        if changed == 0 {
            return Err(SessionError::NotFound);
        }
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<bool, SessionError> {
        self.delete_hashed(&self.hashed(id))
    }

    pub(crate) fn delete_hashed(&self, id_hash: &str) -> Result<bool, SessionError> {
        let removed = self
            .conn
            .execute("DELETE FROM session_records WHERE id_hash = ?1", params![id_hash])?;
        Ok(removed > 0)
    }

    fn load(&self, id_hash: &str) -> Result<Option<WebSession>, SessionError> {
        let row: Option<(String, String, String, Option<String>, String)> = self
            .conn
            .query_row(
                "SELECT principal, created, last_seen, last_touch, csrf_hash
                 FROM session_records WHERE id_hash = ?1",
                params![id_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((principal, created, last_seen, last_touch, csrf_hash)) = row else {
            return Ok(None);
        };
        Ok(Some(WebSession {
            id_hash: id_hash.to_string(),
            principal: PrincipalId::parse(&principal).map_err(|_| SessionError::NotFound)?,
            created: parse_time(&created)?,
            last_seen: parse_time(&last_seen)?,
            last_touch: last_touch.as_deref().map(parse_time).transpose()?,
            csrf_hash,
        }))
    }
}
