//! `ids`: validated principal IDs and credential and holder names.
use crate::errors::ApiError;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Admin,
    Holder,
    Proxy,
}

impl PrincipalKind {
    pub fn prefix(&self) -> &'static str {
        match self {
            PrincipalKind::Admin => "adm_",
            PrincipalKind::Holder => "hld_",
            PrincipalKind::Proxy => "prx_",
        }
    }
}

const KINDS: [PrincipalKind; 3] = [PrincipalKind::Admin, PrincipalKind::Holder, PrincipalKind::Proxy];

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PrincipalId(String);

impl PrincipalId {
    pub fn new(kind: PrincipalKind) -> Self {
        PrincipalId(format!("{}{}", kind.prefix(), ulid::Ulid::generate()))
    }

    pub fn parse(s: &str) -> Result<Self, ApiError> {
        let valid = KINDS.iter().any(|kind| {
            s.strip_prefix(kind.prefix())
                .is_some_and(|rest| ulid::Ulid::from_string(rest).is_ok())
        });
        if valid {
            Ok(PrincipalId(s.to_string()))
        } else {
            Err(ApiError::BadRequest("invalid principal id".into()))
        }
    }

    pub fn kind(&self) -> PrincipalKind {
        KINDS
            .iter()
            .copied()
            .find(|kind| self.0.starts_with(kind.prefix()))
            .unwrap_or(PrincipalKind::Admin)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PrincipalId {
    type Error = ApiError;

    fn try_from(s: String) -> Result<Self, ApiError> {
        PrincipalId::parse(&s)
    }
}

impl From<PrincipalId> for String {
    fn from(id: PrincipalId) -> String {
        id.0
    }
}

pub const USER_PREFIX: &str = "usr_";

/// The human principal's ID (`usr_` + ULID): the person every admin device and holder belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UserId(String);

impl UserId {
    pub fn new() -> Self {
        UserId(format!("{USER_PREFIX}{}", ulid::Ulid::generate()))
    }

    pub fn parse(s: &str) -> Result<Self, ApiError> {
        match s.strip_prefix(USER_PREFIX) {
            Some(rest) if ulid::Ulid::from_string(rest).is_ok() => Ok(UserId(s.to_string())),
            _ => Err(ApiError::BadRequest("invalid user id".into())),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for UserId {
    fn default() -> Self {
        UserId::new()
    }
}

impl TryFrom<String> for UserId {
    type Error = ApiError;

    fn try_from(s: String) -> Result<Self, ApiError> {
        UserId::parse(&s)
    }
}

impl From<UserId> for String {
    fn from(id: UserId) -> String {
        id.0
    }
}

fn valid_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CredentialName(String);

impl CredentialName {
    pub fn parse(s: &str) -> Result<Self, ApiError> {
        if valid_name(s) {
            Ok(CredentialName(s.to_string()))
        } else {
            Err(ApiError::BadRequest("invalid credential name".into()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CredentialName {
    type Error = ApiError;

    fn try_from(s: String) -> Result<Self, ApiError> {
        CredentialName::parse(&s)
    }
}

impl From<CredentialName> for String {
    fn from(name: CredentialName) -> String {
        name.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HolderName(String);

impl HolderName {
    pub fn parse(s: &str) -> Result<Self, ApiError> {
        if valid_name(s) {
            Ok(HolderName(s.to_string()))
        } else {
            Err(ApiError::BadRequest("invalid holder name".into()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for HolderName {
    type Error = ApiError;

    fn try_from(s: String) -> Result<Self, ApiError> {
        HolderName::parse(&s)
    }
}

impl From<HolderName> for String {
    fn from(name: HolderName) -> String {
        name.0
    }
}
