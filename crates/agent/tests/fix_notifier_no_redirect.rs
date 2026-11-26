use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use cred_mgr_agent::config::{AgentConfig, HolderConfig, NotifyConfig};
use cred_mgr_agent::notify::{StaleNotice, notify_stale_at};
use cred_mgr_protocol::api::DeliveryMode;
use cred_mgr_protocol::ids::HolderName;
use time::OffsetDateTime;

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{addr}")
}

async fn sink() -> (Arc<AtomicUsize>, String) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let app = Router::new().fallback(move |_headers: HeaderMap| {
        let seen = seen.clone();
        async move {
            seen.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    });
    (count, serve(app).await)
}

async fn redirector(status: u16, sink_url: String) -> String {
    let app = Router::new().fallback(move |uri: Uri| {
        let location = format!("{sink_url}{}", uri.path());
        async move {
            let response: Response = (
                StatusCode::from_u16(status).expect("status"),
                [(header::LOCATION, location)],
            )
                .into_response();
            response
        }
    });
    serve(app).await
}

fn config(base: &str, ntfy_url: Option<&str>, holder: &HolderConfig) -> AgentConfig {
    AgentConfig {
        vault_url: base.to_string(),
        ca_pem: None,
        systemd_creds: None,
        notify: ntfy_url.map(|u| NotifyConfig {
            ntfy_url: u.to_string(),
            topic: "fixture-topic".into(),
        }),
        holders: vec![holder.clone()],
        scan_roots: Vec::new(),
    }
}

fn holder_config(dir: &Path, name: &HolderName) -> HolderConfig {
    HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join("app/.env"),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        health_listen: None,
    }
}

#[tokio::test]
async fn stale_notice_redirect_is_not_followed() {
    for status in [302u16, 307, 308] {
        let (count, sink_url) = sink().await;
        let redirect_url = redirector(status, sink_url).await;
        let name = HolderName::parse(&format!("j3-{status}")).expect("name");
        let holder = holder_config(Path::new("/nonexistent"), &name);
        let cfg = config("http://127.0.0.1:1", Some(&redirect_url), &holder);
        let got = notify_stale_at(&cfg, &name, OffsetDateTime::now_utc()).await;
        assert_eq!(got, StaleNotice::Failed, "status {status}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "status {status}");
    }
}
