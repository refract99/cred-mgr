//! `notify`: rate-limited ntfy notice when an agent serves a stale bundle or cannot reach the vault.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use cred_mgr_crypto::aead::DataKey;
use cred_mgr_protocol::ids::HolderName;
use time::OffsetDateTime;

use crate::config::AgentConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleNotice {
    Off,
    RateLimited,
    Sent,
    Failed,
}

pub const STALE_NOTICE_EVERY: time::Duration = time::Duration::minutes(10);

static LAST: OnceLock<Mutex<HashMap<String, OffsetDateTime>>> = OnceLock::new();

pub async fn notify_stale(cfg: &AgentConfig, holder: &HolderName) -> StaleNotice {
    notify_stale_at(cfg, holder, OffsetDateTime::now_utc()).await
}

pub async fn notify_stale_at(cfg: &AgentConfig, holder: &HolderName, now: OffsetDateTime) -> StaleNotice {
    send_notice(cfg, holder, "stale_render", now).await
}

pub async fn notify_unreachable(cfg: &AgentConfig, holder: &HolderName) -> StaleNotice {
    notify_unreachable_at(cfg, holder, OffsetDateTime::now_utc()).await
}

pub async fn notify_unreachable_at(
    cfg: &AgentConfig,
    holder: &HolderName,
    now: OffsetDateTime,
) -> StaleNotice {
    send_notice(cfg, holder, "vault_unreachable", now).await
}

async fn send_notice(
    cfg: &AgentConfig,
    holder: &HolderName,
    event: &'static str,
    now: OffsetDateTime,
) -> StaleNotice {
    let Some(notify) = &cfg.notify else {
        return StaleNotice::Off;
    };
    let key = format!("{event}/{}", holder.as_str());
    {
        let mut last = LAST
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.get(&key).is_some_and(|at| now - *at < STALE_NOTICE_EVERY) {
            return StaleNotice::RateLimited;
        }
        last.insert(key, now);
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return StaleNotice::Failed;
    };
    let url = format!("{}/{}", notify.ntfy_url.trim_end_matches('/'), notify.topic);
    let body = format!("cred-mgr: {event} (warn) evt {}", event_id());
    let sent = client
        .post(url)
        .header("Title", "cred-mgr")
        .header("Tags", event)
        .body(body)
        .send()
        .await;
    match sent {
        Ok(response) if response.status().is_success() => StaleNotice::Sent,
        Ok(_) | Err(_) => StaleNotice::Failed,
    }
}

fn event_id() -> String {
    let key = DataKey::generate();
    key.expose().iter().take(4).map(|b| format!("{b:02x}")).collect()
}
