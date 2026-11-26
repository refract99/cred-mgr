//! `version`: protocol version and negotiation.
use crate::errors::ApiError;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

pub const CURRENT: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

pub const VERSION_HEADER: &str = "x-cmgr-protocol";

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl ProtocolVersion {
    pub fn parse(s: &str) -> Result<ProtocolVersion, ApiError> {
        let invalid = || ApiError::BadRequest("invalid protocol version".into());
        let (major, minor) = s.split_once('.').ok_or_else(invalid)?;
        let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !digits(major) || !digits(minor) {
            return Err(invalid());
        }
        Ok(ProtocolVersion {
            major: major.parse().map_err(|_| invalid())?,
            minor: minor.parse().map_err(|_| invalid())?,
        })
    }
}

pub fn negotiate(ours: ProtocolVersion, theirs: ProtocolVersion) -> Result<ProtocolVersion, ApiError> {
    if ours.major.abs_diff(theirs.major) <= 1 {
        Ok(ours.min(theirs))
    } else {
        Err(ApiError::VersionMismatch)
    }
}

/// What a client tells its user when the vault refuses its version with `version_mismatch`.
/// `vault_header` is the refusal's `x-cmgr-protocol` header, which carries the vault's own version.
pub fn mismatch_message(client: &str, vault_header: Option<&str>) -> String {
    match vault_header.and_then(|v| ProtocolVersion::parse(v).ok()) {
        Some(vault) => {
            let upgrade = if vault > CURRENT { client } else { "the vault" };
            format!(
                "{client} (protocol {CURRENT}) and the vault (protocol {vault}) are incompatible: upgrade {upgrade}"
            )
        }
        None => format!(
            "{client} (protocol {CURRENT}) and the vault are incompatible: upgrade whichever is older"
        ),
    }
}
