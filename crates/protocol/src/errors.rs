//! `errors`: API error type with stable codes and HTTP statuses.
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ApiError {
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("vault is sealed")]
    Sealed,
    #[error("protocol version mismatch")]
    VersionMismatch,
    #[error("internal error")]
    Internal,
    #[error("no passkey registered")]
    NoPasskey,
    #[error("page address does not match the vault's ui_url")]
    OriginMismatch,
    #[error("sign-in ceremony expired")]
    CeremonyExpired,
    #[error("credential not recognised")]
    CredentialUnknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::BadRequest(_) => "bad_request",
            ApiError::Unauthorized => "unauthorized",
            ApiError::Forbidden => "forbidden",
            ApiError::NotFound => "not_found",
            ApiError::Conflict(_) => "conflict",
            ApiError::Sealed => "sealed",
            ApiError::VersionMismatch => "version_mismatch",
            ApiError::Internal => "internal",
            ApiError::NoPasskey => "no_passkey",
            ApiError::OriginMismatch => "origin_mismatch",
            ApiError::CeremonyExpired => "ceremony_expired",
            ApiError::CredentialUnknown => "credential_unknown",
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            ApiError::BadRequest(_) => 400,
            ApiError::Unauthorized => 401,
            ApiError::Forbidden => 403,
            ApiError::NotFound => 404,
            ApiError::Conflict(_) => 409,
            ApiError::Sealed => 503,
            ApiError::VersionMismatch => 400,
            ApiError::Internal => 500,
            ApiError::NoPasskey => 404,
            ApiError::OriginMismatch => 403,
            ApiError::CeremonyExpired => 400,
            ApiError::CredentialUnknown => 401,
        }
    }

    pub fn body(&self) -> ErrorBody {
        ErrorBody {
            code: self.code().to_string(),
            message: self.to_string(),
        }
    }
}
