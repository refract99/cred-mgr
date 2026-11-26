//! `notify`: ntfy and webhook alerts that carry only event type, severity, id and a UI link.
use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use cred_mgr_crypto::aead::{self, DataKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("notifier io: {0}")]
    Io(#[from] std::io::Error),
    #[error("notifier config is invalid")]
    Config,
    #[error("http client could not be built")]
    Client,
    #[error("{sink} returned status {status}")]
    Http { sink: &'static str, status: u16 },
    #[error("{sink} request failed")]
    Send { sink: &'static str },
    #[error("notifier store: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("notifier token could not be opened")]
    Secret,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifierConfig {
    pub ntfy_url: Option<String>,
    pub topic: Option<String>,
    pub token: Option<String>,
    pub webhook_url: Option<String>,
    /// Callers always set this to the bootstrap `ui_url`; a `ui_url` key in the
    /// file is accepted (old files keep loading) and never used.
    #[serde(default)]
    pub ui_url: String,
}

impl fmt::Debug for NotifierConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token = if self.token.is_some() {
            "Some([REDACTED])"
        } else {
            "None"
        };
        f.debug_struct("NotifierConfig")
            .field("ntfy_url", &self.ntfy_url)
            .field("topic", &self.topic)
            .field("token", &format_args!("{token}"))
            .field("webhook_url", &self.webhook_url)
            .field("ui_url", &self.ui_url)
            .finish()
    }
}

impl NotifierConfig {
    pub fn load(path: &Path) -> Result<NotifierConfig, NotifyError> {
        let text = std::fs::read_to_string(path)?;
        toml::from_str(&text).map_err(|_| NotifyError::Config)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    VaultUnreachable,
    StaleRender,
    GraceExhausted,
    DriftFound,
    RotationHealthFailed,
    MaxAgeExceeded,
    AuditChainBroken,
    RateLimitHit,
    AnomalyRule,
    RevealPending,
    EnrollmentPending,
    KeyFileExposed,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::VaultUnreachable => "vault_unreachable",
            EventKind::StaleRender => "stale_render",
            EventKind::GraceExhausted => "grace_exhausted",
            EventKind::DriftFound => "drift_found",
            EventKind::RotationHealthFailed => "rotation_health_failed",
            EventKind::MaxAgeExceeded => "max_age_exceeded",
            EventKind::AuditChainBroken => "audit_chain_broken",
            EventKind::RateLimitHit => "rate_limit_hit",
            EventKind::AnomalyRule => "anomaly_rule",
            EventKind::RevealPending => "reveal_pending",
            EventKind::EnrollmentPending => "enrollment_pending",
            EventKind::KeyFileExposed => "key_file_exposed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Critical => "critical",
        }
    }

    pub fn ntfy_priority(&self) -> u8 {
        match self {
            Severity::Info => 3,
            Severity::Warn => 4,
            Severity::Critical => 5,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: EventKind,
    pub severity: Severity,
    pub id: String,
}

impl Event {
    pub fn new(kind: EventKind, severity: Severity) -> Event {
        let ulid = ulid::Ulid::generate().to_string().to_lowercase();
        let id = ulid[ulid.len() - 8..].to_string();
        Event { kind, severity, id }
    }
}

pub fn render_message(event: &Event, ui_url: &str) -> String {
    format!(
        "cred-mgr: {} ({}) evt {} → {}/events/{}",
        event.kind.as_str(),
        event.severity.as_str(),
        event.id,
        ui_url.trim_end_matches('/'),
        event.id
    )
}

fn check_status(sink: &'static str, response: reqwest::Response) -> Result<(), NotifyError> {
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(NotifyError::Http {
            sink,
            status: status.as_u16(),
        })
    }
}

pub struct NtfySink {
    target: String,
    token: Option<String>,
}

impl fmt::Debug for NtfySink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtfySink")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish_non_exhaustive()
    }
}

impl NtfySink {
    pub fn new(ntfy_url: &str, topic: &str, token: Option<String>) -> NtfySink {
        NtfySink {
            target: format!("{}/{}", ntfy_url.trim_end_matches('/'), topic),
            token,
        }
    }

    pub async fn send(
        &self,
        client: &reqwest::Client,
        event: &Event,
        ui_url: &str,
    ) -> Result<(), NotifyError> {
        const SINK: &str = "ntfy";
        let mut request = client
            .post(&self.target)
            .header("Title", "cred-mgr")
            .header("Priority", event.severity.ntfy_priority().to_string())
            .header("Tags", event.kind.as_str())
            .body(render_message(event, ui_url));
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let response = request
            .send()
            .await
            .map_err(|_| NotifyError::Send { sink: SINK })?;
        check_status(SINK, response)
    }
}

#[derive(Debug)]
pub struct WebhookSink {
    url: String,
}

impl WebhookSink {
    pub fn new(url: &str) -> WebhookSink {
        WebhookSink { url: url.to_string() }
    }

    pub async fn send(
        &self,
        client: &reqwest::Client,
        event: &Event,
        ui_url: &str,
    ) -> Result<(), NotifyError> {
        const SINK: &str = "webhook";
        let body = serde_json::json!({
            "event": event.kind.as_str(),
            "severity": event.severity.as_str(),
            "id": event.id,
            "url": format!("{}/events/{}", ui_url.trim_end_matches('/'), event.id),
        });
        let response = client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|_| NotifyError::Send { sink: SINK })?;
        check_status(SINK, response)
    }
}

struct Sinks {
    config: NotifierConfig,
    client: Option<reqwest::Client>,
    ntfy: Option<NtfySink>,
    webhook: Option<WebhookSink>,
    ui_url: String,
}

pub struct Notifier {
    sinks: RwLock<Arc<Sinks>>,
}

impl Notifier {
    pub fn from_config(config: &NotifierConfig) -> Notifier {
        Notifier {
            sinks: RwLock::new(Arc::new(Sinks::from_config(config))),
        }
    }

    pub fn replace(&self, config: &NotifierConfig) {
        let sinks = Arc::new(Sinks::from_config(config));
        *self.sinks.write().unwrap_or_else(PoisonError::into_inner) = sinks;
    }

    pub fn set_token(&self, token: Option<String>) {
        let mut guard = self.sinks.write().unwrap_or_else(PoisonError::into_inner);
        let mut config = guard.config.clone();
        config.token = token;
        *guard = Arc::new(Sinks::from_config(&config));
    }

    pub async fn send(&self, event: &Event) -> Vec<NotifyError> {
        let sinks = Arc::clone(&self.sinks.read().unwrap_or_else(PoisonError::into_inner));
        sinks.send(event).await
    }
}

impl Sinks {
    fn from_config(config: &NotifierConfig) -> Sinks {
        let ntfy = match (&config.ntfy_url, &config.topic) {
            (Some(url), Some(topic)) => Some(NtfySink::new(url, topic, config.token.clone())),
            _ => None,
        };
        let webhook = config.webhook_url.as_deref().map(WebhookSink::new);
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok();
        Sinks {
            config: config.clone(),
            client,
            ntfy,
            webhook,
            ui_url: config.ui_url.clone(),
        }
    }

    async fn send(&self, event: &Event) -> Vec<NotifyError> {
        let mut errors = Vec::new();
        let Some(client) = &self.client else {
            let configured = usize::from(self.ntfy.is_some()) + usize::from(self.webhook.is_some());
            errors.extend((0..configured).map(|_| NotifyError::Client));
            return errors;
        };
        if let Some(ntfy) = &self.ntfy
            && let Err(e) = ntfy.send(client, event, &self.ui_url).await
        {
            errors.push(e);
        }
        if let Some(webhook) = &self.webhook
            && let Err(e) = webhook.send(client, event, &self.ui_url).await
        {
            errors.push(e);
        }
        errors
    }
}

pub const DEFAULT_NTFY_URL: &str = "https://ntfy.sh";

/// A sink URL is allowed when it is https, or plain http to a loopback host while no token is set.
pub fn sink_url_allowed(url: &str, token_set: bool) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    match parsed.scheme() {
        "https" => true,
        "http" => {
            !token_set
                && match parsed.host() {
                    Some(url::Host::Domain(name)) => name == "localhost",
                    Some(url::Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
                    Some(url::Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
                    None => false,
                }
        }
        _ => false,
    }
}

pub fn generate_topic() -> String {
    format!("cmgr-{}", hex::encode(cred_mgr_crypto::kdf::random_salt()))
}

pub fn ensure_notifier_config(path: &Path, ui_url: &str) -> Result<bool, NotifyError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(NotifyError::Io(e)),
    };
    let mut table = toml::Table::new();
    table.insert(
        "ntfy_url".to_string(),
        toml::Value::String(DEFAULT_NTFY_URL.to_string()),
    );
    table.insert("topic".to_string(), toml::Value::String(generate_topic()));
    table.insert("ui_url".to_string(), toml::Value::String(ui_url.to_string()));
    let text = toml::to_string(&table).map_err(|_| NotifyError::Config)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(true)
}

pub const NOTIFIER_TOKEN_KEY: &str = "notifier_token";
const NOTIFIER_TOKEN_AAD: &[u8] = b"cmgr-server-key|notifier_token";

pub fn store_token(conn: &Connection, key: &DataKey, token: Option<&str>) -> Result<(), NotifyError> {
    match token {
        Some(text) => {
            let sealed = aead::seal(key, text.as_bytes(), NOTIFIER_TOKEN_AAD);
            conn.execute(
                "INSERT OR REPLACE INTO server_keys(name, sealed) VALUES (?1, ?2)",
                params![NOTIFIER_TOKEN_KEY, sealed],
            )?;
        }
        None => {
            conn.execute(
                "DELETE FROM server_keys WHERE name = ?1",
                params![NOTIFIER_TOKEN_KEY],
            )?;
        }
    }
    Ok(())
}

pub fn load_token(conn: &Connection, key: &DataKey) -> Result<Option<String>, NotifyError> {
    let sealed: Option<Vec<u8>> = conn
        .query_row(
            "SELECT sealed FROM server_keys WHERE name = ?1",
            params![NOTIFIER_TOKEN_KEY],
            |r| r.get(0),
        )
        .optional()?;
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let opened = aead::open(key, &sealed, NOTIFIER_TOKEN_AAD).map_err(|_| NotifyError::Secret)?;
    let text = std::str::from_utf8(opened.expose()).map_err(|_| NotifyError::Secret)?;
    Ok(Some(text.to_string()))
}

pub fn write_config(path: &Path, config: &NotifierConfig) -> Result<(), NotifyError> {
    let mut table = toml::Table::new();
    let fields = [
        ("ntfy_url", &config.ntfy_url),
        ("topic", &config.topic),
        ("webhook_url", &config.webhook_url),
    ];
    for (name, value) in fields {
        if let Some(text) = value {
            table.insert(name.to_string(), toml::Value::String(text.clone()));
        }
    }
    table.insert("ui_url".to_string(), toml::Value::String(config.ui_url.clone()));
    let text = toml::to_string(&table).map_err(|_| NotifyError::Config)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
