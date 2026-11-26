//! Stored passkeys and single-use WebAuthn ceremonies.
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cred_mgr_protocol::ids::PrincipalId;
use rusqlite::{OptionalExtension, params};
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use webauthn_rs::prelude::Passkey;

use super::{CEREMONY_TTL_S, SessionError, SessionStore, fmt_time, parse_time};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyKind {
    Register,
    Login,
    Touch,
}

impl CeremonyKind {
    fn as_str(self) -> &'static str {
        match self {
            CeremonyKind::Register => "register",
            CeremonyKind::Login => "login",
            CeremonyKind::Touch => "touch",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ceremony {
    pub principal: Option<PrincipalId>,
    pub options: Value,
    pub state: Value,
}

impl SessionStore<'_> {
    pub fn save_ceremony(
        &self,
        kind: CeremonyKind,
        principal: Option<&PrincipalId>,
        options: &Value,
        state: &Value,
        now: OffsetDateTime,
    ) -> Result<String, SessionError> {
        let (id, id_hash) = self.fresh_token();
        let expires_at = fmt_time(now + Duration::seconds(CEREMONY_TTL_S))?;
        self.conn().execute(
            "INSERT INTO session_ceremonies(id_hash, kind, principal, options, state, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id_hash,
                kind.as_str(),
                principal.map(PrincipalId::as_str),
                serde_json::to_string(options)?,
                serde_json::to_string(state)?,
                expires_at,
            ],
        )?;
        Ok(id)
    }

    /// A live ceremony of this kind, left in place.
    pub fn peek_ceremony(
        &self,
        kind: CeremonyKind,
        id: &str,
        now: OffsetDateTime,
    ) -> Result<Ceremony, SessionError> {
        self.find_ceremony(kind, &self.hashed(id), now)
    }

    /// A live ceremony of this kind, deleted as it is returned (single use).
    pub fn take_ceremony(
        &self,
        kind: CeremonyKind,
        id: &str,
        now: OffsetDateTime,
    ) -> Result<Ceremony, SessionError> {
        let id_hash = self.hashed(id);
        let found = self.find_ceremony(kind, &id_hash, now);
        self.conn().execute(
            "DELETE FROM session_ceremonies WHERE id_hash = ?1 AND kind = ?2",
            params![id_hash, kind.as_str()],
        )?;
        found
    }

    fn find_ceremony(
        &self,
        kind: CeremonyKind,
        id_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Ceremony, SessionError> {
        let row: Option<(Option<String>, String, String, String)> = self
            .conn()
            .query_row(
                "SELECT principal, options, state, expires_at FROM session_ceremonies
                 WHERE id_hash = ?1 AND kind = ?2",
                params![id_hash, kind.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((principal, options, state, expires_at)) = row else {
            return Err(SessionError::NotFound);
        };
        if now >= parse_time(&expires_at)? {
            return Err(SessionError::Expired);
        }
        Ok(Ceremony {
            principal: principal
                .map(|p| PrincipalId::parse(&p).map_err(|_| SessionError::NotFound))
                .transpose()?,
            options: serde_json::from_str(&options)?,
            state: serde_json::from_str(&state)?,
        })
    }

    pub fn save_passkey(
        &self,
        principal: &PrincipalId,
        passkey: &Passkey,
        now: OffsetDateTime,
    ) -> Result<(), SessionError> {
        self.conn().execute(
            "INSERT INTO session_passkeys(cred_id, principal, passkey, created) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(cred_id) DO UPDATE SET passkey = excluded.passkey",
            params![
                URL_SAFE_NO_PAD.encode(passkey.cred_id().as_ref()),
                principal.as_str(),
                serde_json::to_string(passkey)?,
                fmt_time(now)?,
            ],
        )?;
        Ok(())
    }

    /// Every stored passkey with its owner, or only one principal's.
    pub fn passkeys(
        &self,
        principal: Option<&PrincipalId>,
    ) -> Result<Vec<(PrincipalId, Passkey)>, SessionError> {
        let mut stmt = self
            .conn()
            .prepare("SELECT principal, passkey FROM session_passkeys WHERE ?1 IS NULL OR principal = ?1 ORDER BY created, cred_id")?;
        let rows = stmt.query_map(params![principal.map(PrincipalId::as_str)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (owner, passkey) = row?;
            let owner = PrincipalId::parse(&owner).map_err(|_| SessionError::NotFound)?;
            out.push((owner, serde_json::from_str(&passkey)?));
        }
        Ok(out)
    }
}
