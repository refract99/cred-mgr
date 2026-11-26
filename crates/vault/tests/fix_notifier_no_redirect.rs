use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use cred_mgr_vault::notify::{Event, EventKind, Notifier, NotifierConfig, NotifyError, Severity};

struct Sink {
    url: String,
    count: Arc<AtomicUsize>,
    authorized: Arc<AtomicUsize>,
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn sink() -> Sink {
    let count = Arc::new(AtomicUsize::new(0));
    let authorized = Arc::new(AtomicUsize::new(0));
    let (c, a) = (count.clone(), authorized.clone());
    let app = Router::new().fallback(move |headers: HeaderMap| {
        let (c, a) = (c.clone(), a.clone());
        async move {
            c.fetch_add(1, Ordering::SeqCst);
            if headers.contains_key(header::AUTHORIZATION) {
                a.fetch_add(1, Ordering::SeqCst);
            }
            StatusCode::OK
        }
    });
    Sink {
        url: serve(app).await,
        count,
        authorized,
    }
}

async fn redirector(status: u16, target: &str) -> String {
    let target = target.to_string();
    let app = Router::new().fallback(move |uri: Uri| {
        let location = format!("{target}{}", uri.path());
        async move {
            (
                StatusCode::from_u16(status).unwrap(),
                [(header::LOCATION, location)],
            )
        }
    });
    serve(app).await
}

fn drift() -> Event {
    Event {
        kind: EventKind::DriftFound,
        severity: Severity::Warn,
        id: "7f3a".to_string(),
    }
}

fn config(ntfy_url: Option<String>, webhook_url: Option<String>) -> NotifierConfig {
    NotifierConfig {
        ntfy_url: ntfy_url.clone(),
        topic: ntfy_url.map(|_| "fixture-topic-1".to_string()),
        token: Some("fixture-token-1".to_string()),
        webhook_url,
        ui_url: "https://ui.example".to_string(),
    }
}

#[tokio::test]
async fn ntfy_redirect_is_a_send_error() {
    for status in [301u16, 302, 303, 307, 308] {
        let sink = sink().await;
        let redirect = redirector(status, &sink.url).await;
        let cfg = config(Some(redirect), None);
        let errors = Notifier::from_config(&cfg).send(&drift()).await;
        assert_eq!(errors.len(), 1, "status {status}");
        assert!(
            matches!(&errors[0], NotifyError::Http { sink: "ntfy", status: s } if *s == status),
            "status {status}"
        );
        assert_eq!(sink.count.load(Ordering::SeqCst), 0, "status {status}");
        assert_eq!(sink.authorized.load(Ordering::SeqCst), 0, "status {status}");
    }
}

#[tokio::test]
async fn webhook_redirect_is_a_send_error() {
    let sink = sink().await;
    let redirect = redirector(307, &sink.url).await;
    let cfg = config(None, Some(format!("{redirect}/hook")));
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert_eq!(errors.len(), 1);
    assert!(matches!(
        &errors[0],
        NotifyError::Http {
            sink: "webhook",
            status: 307
        }
    ));
    assert_eq!(sink.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redirecting_sink_does_not_stop_the_other() {
    let sink = sink().await;
    let plain = self::sink().await;
    let redirect = redirector(308, &sink.url).await;
    let cfg = config(Some(redirect), Some(format!("{}/hook", plain.url)));
    let errors = Notifier::from_config(&cfg).send(&drift()).await;
    assert_eq!(errors.len(), 1);
    assert!(matches!(
        &errors[0],
        NotifyError::Http {
            sink: "ntfy",
            status: 308
        }
    ));
    assert_eq!(plain.count.load(Ordering::SeqCst), 1);
    assert_eq!(sink.count.load(Ordering::SeqCst), 0);
}
