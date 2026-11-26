//! `version`: protocol version negotiation on the `x-cmgr-protocol` header for every request.
use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::version::{CURRENT, ProtocolVersion, VERSION_HEADER, negotiate};

use crate::auth::ApiErrorResponse;

/// The version of a client that sends no header: every client built before negotiation speaks 1.0.
const UNANNOUNCED: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

fn client_version(req: &Request) -> Result<ProtocolVersion, ApiError> {
    match req.headers().get(VERSION_HEADER) {
        None => Ok(UNANNOUNCED),
        Some(value) => value
            .to_str()
            .map_err(|_| ApiError::BadRequest("invalid protocol version".into()))
            .and_then(ProtocolVersion::parse),
    }
}

/// Answers with the negotiated version in `x-cmgr-protocol`; a refusal carries the vault's own
/// version there so the client can say which side to upgrade.
pub async fn negotiate_version(req: Request, next: Next) -> Response {
    let (mut response, answer) = match client_version(&req).and_then(|theirs| negotiate(CURRENT, theirs)) {
        Ok(agreed) => (next.run(req).await, agreed),
        Err(e) => (ApiErrorResponse(e).into_response(), CURRENT),
    };
    if let Ok(value) = HeaderValue::from_str(&answer.to_string()) {
        response.headers_mut().insert(VERSION_HEADER, value);
    }
    response
}
