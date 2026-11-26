use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use cred_mgr_vault::notify::{
    Event, EventKind, Notifier, NotifierConfig, NotifyError, Severity, render_message,
};

type Seen = Arc<Mutex<Vec<(Method, String, HeaderMap, Vec<u8>)>>>;

async fn fake(status: u16) -> (String, Seen) {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let app = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
        let log = log.clone();
        async move {
            log.lock()
                .unwrap()
                .push((method, uri.path().to_string(), headers, body.to_vec()));
            StatusCode::from_u16(status).unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), seen)
}

fn drift() -> Event {
    Event {
        kind: EventKind::DriftFound,
        severity: Severity::Warn,
        id: "7f3a".to_string(),
    }
}

fn config(ntfy_url: Option<String>, topic: Option<&str>, token: Option<&str>) -> NotifierConfig {
    NotifierConfig {
        ntfy_url,
        topic: topic.map(str::to_string),
        token: token.map(str::to_string),
        webhook_url: None,
        ui_url: "https://ui.example".to_string(),
    }
}

fn write_config(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("notify.toml");
    std::fs::write(&path, body).unwrap();
    (dir, path)
}

#[test]
fn render_message_trims_trailing_slash() {
    let want = "cred-mgr: drift_found (warn) evt 7f3a → https://ui.example/events/7f3a";
    assert_eq!(render_message(&drift(), "https://ui.example/"), want);
    assert_eq!(render_message(&drift(), "https://ui.example"), want);
}

#[test]
fn names_and_priority() {
    assert_eq!(EventKind::VaultUnreachable.as_str(), "vault_unreachable");
    assert_eq!(EventKind::EnrollmentPending.as_str(), "enrollment_pending");
    assert_eq!(Severity::Critical.ntfy_priority(), 5);
}

#[test]
fn event_ids_are_short_lowercase_and_distinct() {
    let a = Event::new(EventKind::StaleRender, Severity::Info);
    let b = Event::new(EventKind::StaleRender, Severity::Info);
    assert_eq!(a.id.len(), 8);
    assert!(a.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    assert_ne!(a.id, b.id);
}

#[test]
fn load_reads_all_keys() {
    let (_dir, path) = write_config(
        r#"
ntfy_url = "http://ntfy.example"
topic = "fixture-topic-1"
token = "fixture-token-1"
webhook_url = "http://hook.example/x"
ui_url = "https://ui.example"
"#,
    );
    let cfg = NotifierConfig::load(&path).unwrap();
    assert_eq!(cfg.ntfy_url.as_deref(), Some("http://ntfy.example"));
    assert_eq!(cfg.topic.as_deref(), Some("fixture-topic-1"));
    assert_eq!(cfg.token.as_deref(), Some("fixture-token-1"));
    assert_eq!(cfg.webhook_url.as_deref(), Some("http://hook.example/x"));
    assert_eq!(cfg.ui_url, "https://ui.example");
    let shown = format!("{cfg:?}");
    assert!(shown.contains("[REDACTED]"));
    assert!(!shown.contains("fixture-token-1"));
}

#[test]
fn load_errors() {
    let dir = tempfile::TempDir::new().unwrap();
    let missing = NotifierConfig::load(&dir.path().join("absent.toml"));
    assert!(matches!(missing, Err(NotifyError::Io(_))));

    let (_dir, path) = write_config("ui_url = 5\n");
    let err = NotifierConfig::load(&path).unwrap_err();
    assert!(matches!(err, NotifyError::Config));
    assert_eq!(err.to_string(), "notifier config is invalid");
}

#[tokio::test]
async fn ntfy_request_shape_with_token() {
    let (base, seen) = fake(200).await;
    let cfg = config(Some(base), Some("fixture-topic-1"), Some("fixture-token-1"));
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert!(errors.is_empty());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (method, path, headers, body) = &seen[0];
    assert_eq!(method, Method::POST);
    assert_eq!(path, "/fixture-topic-1");
    assert_eq!(
        String::from_utf8(body.clone()).unwrap(),
        render_message(&drift(), "https://ui.example")
    );
    assert_eq!(headers["title"], "cred-mgr");
    assert_eq!(headers["priority"], "4");
    assert_eq!(headers["tags"], "drift_found");
    assert_eq!(headers["authorization"], "Bearer fixture-token-1");
}

#[tokio::test]
async fn ntfy_without_token_sends_no_authorization() {
    let (base, seen) = fake(200).await;
    let cfg = config(Some(base), Some("fixture-topic-1"), None);
    let mut event = drift();
    event.severity = Severity::Critical;
    let errors = Notifier::from_config(&cfg).send(&event).await;
    assert!(errors.is_empty());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(!seen[0].2.contains_key("authorization"));
    assert_eq!(seen[0].2["priority"], "5");
}

#[tokio::test]
async fn webhook_body_is_a_pointer() {
    let (base, seen) = fake(200).await;
    let mut cfg = config(None, None, None);
    cfg.webhook_url = Some(format!("{base}/hook"));
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert!(errors.is_empty());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&seen[0].3).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "event": "drift_found",
            "severity": "warn",
            "id": "7f3a",
            "url": "https://ui.example/events/7f3a"
        })
    );
}

#[tokio::test]
async fn one_failing_sink_does_not_stop_the_other() {
    let (ntfy_base, ntfy_seen) = fake(500).await;
    let (hook_base, hook_seen) = fake(200).await;
    let mut cfg = config(Some(ntfy_base), Some("fixture-topic-1"), None);
    cfg.webhook_url = Some(hook_base);
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert_eq!(errors.len(), 1);
    assert!(matches!(
        errors[0],
        NotifyError::Http {
            sink: "ntfy",
            status: 500
        }
    ));
    assert_eq!(ntfy_seen.lock().unwrap().len(), 1);
    assert_eq!(hook_seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn ntfy_without_topic_sends_nothing() {
    let (base, seen) = fake(200).await;
    let cfg = config(Some(base), None, None);
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert!(errors.is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unreachable_webhook_reports_send_error_quickly() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mut cfg = config(None, None, None);
    cfg.webhook_url = Some(format!("http://{addr}/hook"));
    let started = Instant::now();
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(errors.len(), 1);
    assert!(matches!(errors[0], NotifyError::Send { sink: "webhook" }));
}
