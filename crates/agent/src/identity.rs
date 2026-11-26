//! `identity`: the holder's signing identity and the DPoP-bound vault client.
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use cred_mgr_crypto::file_signer::{FileSigner, create_key_file_with_kek};
use cred_mgr_crypto::sign::{KeyAlg, Signer};
use cred_mgr_protocol::api::{EnrollRequest, EnrollResponse, TokenResponse};
use cred_mgr_protocol::assertion::build_assertion;
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::errors::{ApiError, ErrorBody};
use cred_mgr_protocol::ids::{HolderName, PrincipalId};
use cred_mgr_protocol::version::{CURRENT, VERSION_HEADER, mismatch_message};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Write;
use time::OffsetDateTime;

use crate::config::{AgentConfig, AgentError, HolderConfig};
use crate::wrap;

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const TOKEN_MARGIN_SECS: u64 = 30;

pub struct HolderIdentity {
    pub holder: HolderName,
    pub principal: PrincipalId,
    pub signer: FileSigner,
}

impl HolderIdentity {
    pub fn open(holder: &HolderConfig) -> Result<HolderIdentity, AgentError> {
        HolderIdentity::open_with_creds(holder, None)
    }

    pub fn open_with_creds(
        holder: &HolderConfig,
        creds_bin: Option<&Path>,
    ) -> Result<HolderIdentity, AgentError> {
        let key_path = holder.key_dir.join("key.json");
        if !key_path.exists() {
            return Err(AgentError::NotEnrolled);
        }
        let wrap = wrap::load_or_create(&holder.key_dir, creds_bin)?;
        let signer = FileSigner::open_with_kek(&key_path, &wrap)?;
        let text = match std::fs::read_to_string(holder.key_dir.join("principal")) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(AgentError::NotEnrolled),
            Err(e) => return Err(AgentError::Io(e)),
        };
        let principal =
            PrincipalId::parse(text.trim()).map_err(|_| AgentError::Config("principal file".to_string()))?;
        Ok(HolderIdentity {
            holder: holder.name.clone(),
            principal,
            signer,
        })
    }
}

pub struct VaultClient {
    base: url::Url,
    http: reqwest::Client,
    tokens: Mutex<HashMap<String, (String, i64)>>,
    creds_bin: Option<PathBuf>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl VaultClient {
    pub fn with_base_url(url: &str, trust_pem: Option<&str>) -> Result<VaultClient, AgentError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let base = url::Url::parse(url).map_err(|_| AgentError::Config("vault_url".to_string()))?;
        match base.scheme() {
            "http" => {
                let loopback = matches!(
                    base.host(),
                    Some(url::Host::Ipv4(Ipv4Addr::LOCALHOST))
                        | Some(url::Host::Ipv6(Ipv6Addr::LOCALHOST))
                        | Some(url::Host::Domain("localhost"))
                );
                if !loopback {
                    return Err(AgentError::Config("vault_url must be https".to_string()));
                }
            }
            "https" if trust_pem.is_none() => {
                return Err(AgentError::Tls("https needs ca_pem".to_string()));
            }
            "https" => {}
            _ => return Err(AgentError::Config("vault_url".to_string())),
        }
        let version = reqwest::header::HeaderValue::from_str(&CURRENT.to_string())
            .map_err(|e| AgentError::Config(e.to_string()))?;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(VERSION_HEADER, version);
        let mut builder = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = trust_pem {
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(|_| no_ca())?;
                roots.add(cert).map_err(|_| no_ca())?;
            }
            if roots.is_empty() {
                return Err(no_ca());
            }
            let cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            builder = builder.tls_backend_preconfigured(cfg);
        }
        Ok(VaultClient {
            base,
            http: builder.build()?,
            tokens: Mutex::new(HashMap::new()),
            creds_bin: None,
        })
    }

    pub fn from_config(cfg: &AgentConfig) -> Result<VaultClient, AgentError> {
        let pem = match &cfg.ca_pem {
            Some(path) => Some(std::fs::read_to_string(path)?),
            None => None,
        };
        Ok(VaultClient::with_base_url(&cfg.vault_url, pem.as_deref())?
            .with_creds_bin(cfg.systemd_creds.clone()))
    }

    pub fn with_creds_bin(mut self, creds_bin: Option<PathBuf>) -> VaultClient {
        self.creds_bin = creds_bin;
        self
    }

    fn url(&self, path_and_query: &str) -> Result<url::Url, AgentError> {
        self.base
            .join(path_and_query)
            .map_err(|_| AgentError::Config("request path".to_string()))
    }

    fn htu(url: &url::Url) -> String {
        let mut bare = url.clone();
        bare.set_query(None);
        bare.set_fragment(None);
        bare.to_string()
    }

    pub async fn enroll(
        &self,
        code: &str,
        name: &HolderName,
        key_dir: &Path,
        host: &str,
    ) -> Result<EnrollResponse, AgentError> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(key_dir)?;
        let wrap = wrap::load_or_create(key_dir, self.creds_bin.as_deref())?;
        let signer = create_key_file_with_kek(&key_dir.join("key.json"), KeyAlg::EdDsa, &wrap)?;
        let request = EnrollRequest {
            code: code.to_string(),
            public_jwk: serde_json::to_value(signer.public_jwk())
                .map_err(|e| AgentError::Config(e.to_string()))?,
            host: host.to_string(),
            name: name.as_str().to_string(),
        };
        let response = self
            .http
            .post(self.url("/v1/enroll")?)
            .json(&request)
            .send()
            .await?;
        let enrolled: EnrollResponse = read_json(response).await?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(key_dir.join("principal"))?;
        writeln!(file, "{}", enrolled.principal_id.as_str())?;
        file.sync_all()?;
        println!("fingerprint: {}", enrolled.fingerprint);
        println!("confirm it with the admin CLI before use");
        Ok(enrolled)
    }

    pub async fn token(&self, id: &HolderIdentity) -> Result<String, AgentError> {
        let now = OffsetDateTime::now_utc();
        let key = id.principal.as_str();
        if let Some((token, expiry)) = lock(&self.tokens).get(key)
            && *expiry > now.unix_timestamp()
        {
            return Ok(token.clone());
        }
        let url = self.url("/v1/token")?;
        let assertion = build_assertion(&id.signer, &id.principal, AUD_AGENT, now)?;
        let proof = build_dpop_proof(&id.signer, "POST", &Self::htu(&url), now, None)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", GRANT_TYPE)
            .append_pair("assertion", &assertion)
            .finish();
        let response = self
            .http
            .post(url)
            .header("DPoP", proof)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        let parsed: TokenResponse = read_json(response).await?;
        if parsed.expires_in > TOKEN_MARGIN_SECS {
            let expiry = now.unix_timestamp() + (parsed.expires_in - TOKEN_MARGIN_SECS) as i64;
            lock(&self.tokens).insert(key.to_string(), (parsed.access_token.clone(), expiry));
        }
        Ok(parsed.access_token)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        id: &HolderIdentity,
        method: reqwest::Method,
        path_and_query: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, AgentError> {
        let token = self.token(id).await?;
        let url = self.url(path_and_query)?;
        let proof = build_dpop_proof(
            &id.signer,
            method.as_str(),
            &Self::htu(&url),
            OffsetDateTime::now_utc(),
            Some(&access_token_hash(&token)),
        )?;
        let mut request = self
            .http
            .request(method, url)
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof);
        if let Some(body) = body {
            request = request.header("Content-Type", "application/json").body(body);
        }
        let response = request.send().await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            lock(&self.tokens).remove(id.principal.as_str());
        }
        read_json(response).await
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        id: &HolderIdentity,
        path_and_query: &str,
    ) -> Result<T, AgentError> {
        self.send(id, reqwest::Method::GET, path_and_query, None).await
    }

    pub async fn post<T: DeserializeOwned, B: Serialize>(
        &self,
        id: &HolderIdentity,
        path: &str,
        body: &B,
    ) -> Result<T, AgentError> {
        let bytes = serde_json::to_vec(body).map_err(|e| AgentError::Config(e.to_string()))?;
        self.send(id, reqwest::Method::POST, path, Some(bytes)).await
    }
}

fn no_ca() -> AgentError {
    AgentError::Tls("no CA certificate in PEM".to_string())
}

async fn read_json<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, AgentError> {
    let status = response.status();
    if status.is_redirection() {
        return Err(AgentError::Api {
            status: status.as_u16(),
            code: "redirect_refused".to_string(),
        });
    }
    let vault_version = response
        .headers()
        .get(VERSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = response.bytes().await?;
    if !status.is_success() {
        let code = serde_json::from_slice::<ErrorBody>(&bytes)
            .map(|b| b.code)
            .unwrap_or_else(|_| "unknown".to_string());
        if code == ApiError::VersionMismatch.code() {
            return Err(AgentError::VersionMismatch(mismatch_message(
                "cred-mgr-agent",
                vault_version.as_deref(),
            )));
        }
        return Err(AgentError::Api {
            status: status.as_u16(),
            code,
        });
    }
    let slice: &[u8] = if bytes.is_empty() { b"null" } else { &bytes };
    serde_json::from_slice(slice).map_err(|e| AgentError::Config(format!("vault response: {e}")))
}

pub struct HolderContext {
    pub agent: AgentConfig,
    pub holder: HolderConfig,
    pub identity: HolderIdentity,
    pub client: VaultClient,
}

impl HolderContext {
    pub fn open(agent: &AgentConfig, holder: &str) -> Result<HolderContext, AgentError> {
        let holder = agent.holder(holder)?.clone();
        let identity = HolderIdentity::open_with_creds(&holder, agent.systemd_creds.as_deref())?;
        let client = VaultClient::from_config(agent)?;
        Ok(HolderContext {
            agent: agent.clone(),
            holder,
            identity,
            client,
        })
    }
}
