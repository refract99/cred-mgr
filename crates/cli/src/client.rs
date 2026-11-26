//! `client`: the admin API client that proves its key with an RFC 7523 assertion plus DPoP.
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use cred_mgr_crypto::sign::Signer;
use cred_mgr_protocol::api::TokenResponse;
use cred_mgr_protocol::assertion::{JoseError, build_assertion};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::errors::{ApiError, ErrorBody};
use cred_mgr_protocol::ids::PrincipalId;
use cred_mgr_protocol::version::{CURRENT, VERSION_HEADER, mismatch_message};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use time::OffsetDateTime;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("config error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("{0}")]
    Jose(#[from] JoseError),
    #[error("vault error: {}: {}", .0.code, .0.message)]
    Api(ErrorBody),
    #[error("invalid response from vault")]
    Decode,
    #[error("invalid input: {0}")]
    Input(String),
    #[error("key error: {0}")]
    Key(String),
    #[error("{0}")]
    VersionMismatch(String),
}

pub struct AdminClient {
    base: String,
    http: reqwest::Client,
    signer: Box<dyn Signer>,
    principal: PrincipalId,
    token: Option<(String, OffsetDateTime)>,
}

fn is_loopback(url: &url::Url) -> bool {
    matches!(
        url.host(),
        Some(url::Host::Ipv4(Ipv4Addr::LOCALHOST))
            | Some(url::Host::Ipv6(Ipv6Addr::LOCALHOST))
            | Some(url::Host::Domain("localhost"))
    )
}

/// Validates `url` (https only, with `trust_pem`) and builds an HTTP client that trusts only `trust_pem`.
pub fn build_http_client(url: &str, trust_pem: Option<&str>) -> Result<reqwest::Client, CliError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let parsed = url::Url::parse(url).map_err(|_| CliError::Config("invalid admin_url".into()))?;
    match parsed.scheme() {
        "http" => return Err(CliError::Config("admin_url must be https".into())),
        "https" => {}
        _ => return Err(CliError::Config("invalid admin_url".into())),
    }
    let pem = trust_pem.ok_or_else(|| CliError::Config("https needs ca_pem".into()))?;
    let no_cert = || CliError::Config("ca_pem holds no usable certificate".into());
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let der = item.map_err(|_| no_cert())?;
        roots.add(der).map_err(|_| no_cert())?;
        count += 1;
    }
    if count == 0 {
        return Err(no_cert());
    }
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| CliError::Config(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_builder()?
        .tls_backend_preconfigured(config)
        .build()
        .map_err(|e| CliError::Http(e.to_string()))
}

/// Every vault request announces `x-cmgr-protocol: CURRENT` and never follows a redirect.
fn client_builder() -> Result<reqwest::ClientBuilder, CliError> {
    let version = reqwest::header::HeaderValue::from_str(&CURRENT.to_string())
        .map_err(|e| CliError::Http(e.to_string()))?;
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(VERSION_HEADER, version);
    Ok(reqwest::Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none()))
}

/// Reads a vault response. A 3xx answer is never followed: it would move the assertion or the DPoP
/// token to another address. A `version_mismatch` refusal says which side to upgrade.
pub async fn read_response(response: reqwest::Response) -> Result<(reqwest::StatusCode, Vec<u8>), CliError> {
    let status = response.status();
    if status.is_redirection() {
        return Err(CliError::Http("redirect refused".into()));
    }
    let vault_version = response
        .headers()
        .get(VERSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = response
        .bytes()
        .await
        .map_err(|e| CliError::Http(e.to_string()))?
        .to_vec();
    if !status.is_success()
        && serde_json::from_slice::<ErrorBody>(&bytes)
            .is_ok_and(|body| body.code == ApiError::VersionMismatch.code())
    {
        return Err(CliError::VersionMismatch(mismatch_message(
            "cred-mgr",
            vault_version.as_deref(),
        )));
    }
    Ok((status, bytes))
}

/// Maps a non-2xx response to `CliError::Api`.
pub fn api_error(status: u16, body: &[u8]) -> CliError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(body) => CliError::Api(body),
        Err(_) => CliError::Api(ErrorBody {
            code: format!("http_{status}"),
            message: "unexpected response".into(),
        }),
    }
}

impl AdminClient {
    pub fn with_base_url(
        url: &str,
        signer: Box<dyn Signer>,
        principal: PrincipalId,
        trust_pem: Option<&str>,
    ) -> Result<AdminClient, CliError> {
        let http = build_http_client(url, trust_pem)?;
        Ok(AdminClient {
            base: url.trim_end_matches('/').to_string(),
            http,
            signer,
            principal,
            token: None,
        })
    }

    /// Test-only: a client for an in-process fake on loopback http. Never use it outside tests.
    pub fn with_base_url_for_tests(
        url: &str,
        signer: Box<dyn Signer>,
        principal: PrincipalId,
    ) -> Result<AdminClient, CliError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let refused = || CliError::Config("test client needs loopback http".into());
        let parsed = url::Url::parse(url).map_err(|_| refused())?;
        if parsed.scheme() != "http" || !is_loopback(&parsed) {
            return Err(refused());
        }
        let http = client_builder()?
            .build()
            .map_err(|e| CliError::Http(e.to_string()))?;
        Ok(AdminClient {
            base: url.trim_end_matches('/').to_string(),
            http,
            signer,
            principal,
            token: None,
        })
    }

    pub async fn token(&mut self) -> Result<String, CliError> {
        if let Some((token, expiry)) = &self.token
            && OffsetDateTime::now_utc() < *expiry - time::Duration::seconds(30)
        {
            return Ok(token.clone());
        }
        let now = OffsetDateTime::now_utc();
        let htu = format!("{}/v1/token", self.base);
        let assertion = build_assertion(&*self.signer, &self.principal, AUD_ADMIN, now)?;
        let proof = build_dpop_proof(&*self.signer, "POST", &htu, now, None)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();
        let response = self
            .http
            .post(&htu)
            .header("DPoP", proof)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| CliError::Http(e.to_string()))?;
        let (status, bytes) = read_response(response).await?;
        if !status.is_success() {
            return Err(api_error(status.as_u16(), &bytes));
        }
        let parsed: TokenResponse = serde_json::from_slice(&bytes).map_err(|_| CliError::Decode)?;
        if parsed.token_type != "DPoP" {
            return Err(CliError::Decode);
        }
        let lifetime = i64::try_from(parsed.expires_in).unwrap_or(i64::MAX / 2);
        let expiry = now + time::Duration::seconds(lifetime);
        self.token = Some((parsed.access_token.clone(), expiry));
        Ok(parsed.access_token)
    }

    pub async fn request_raw<B: serde::Serialize>(
        &mut self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<(u16, serde_json::Value), CliError> {
        let token = self.token().await?;
        let without_query = path.split('?').next().unwrap_or(path);
        let htu = format!("{}{}", self.base, without_query);
        let proof = build_dpop_proof(
            &*self.signer,
            method.as_str(),
            &htu,
            OffsetDateTime::now_utc(),
            Some(&access_token_hash(&token)),
        )?;
        let mut req = self
            .http
            .request(method, format!("{}{}", self.base, path))
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof);
        if let Some(body) = body {
            req = req.json(body);
        }
        let response = req.send().await.map_err(|e| CliError::Http(e.to_string()))?;
        let (status, bytes) = read_response(response).await?;
        let status = status.as_u16();
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok((status, serde_json::Value::Null));
        }
        match serde_json::from_slice(&bytes) {
            Ok(value) => Ok((status, value)),
            Err(_) if !(200..300).contains(&status) => Ok((status, serde_json::Value::Null)),
            Err(_) => Err(CliError::Decode),
        }
    }

    pub async fn request<T: serde::de::DeserializeOwned, B: serde::Serialize>(
        &mut self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, CliError> {
        let (status, value) = self.request_raw(method, path, body).await?;
        if (200..300).contains(&status) {
            return serde_json::from_value::<T>(value).map_err(|_| CliError::Decode);
        }
        match serde_json::from_value::<ErrorBody>(value) {
            Ok(body) => Err(CliError::Api(body)),
            Err(_) => Err(CliError::Api(ErrorBody {
                code: format!("http_{status}"),
                message: "unexpected response".into(),
            })),
        }
    }
}
