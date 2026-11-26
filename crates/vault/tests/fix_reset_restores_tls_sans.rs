use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_vault::server::listeners::{effective_network, reset_admin_listener};
use cred_mgr_vault::server::{open_with_passphrase, run_init, run_reissue_ca, run_serve};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig, SettingsStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::tls::client_config;
use rustls::pki_types::ServerName;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";
const RESET_DESTINATION: &str = "reset:admin_listen,allowed_networks,tls_sans";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn local(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn config(dir: &Path, provider: KeyProviderConfig) -> BootstrapConfig {
    BootstrapConfig {
        admin_listen: local(free_port()),
        agent_listen: local(free_port()),
        data_dir: dir.join("data"),
        key_provider: provider,
        notifier_config: dir.join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    }
}

fn port_of(addr: &str) -> u16 {
    addr.parse::<SocketAddr>().unwrap().port()
}

async fn status(connector: &TlsConnector, port: u16, name: &str) -> Option<u16> {
    let name = ServerName::try_from(name.to_string()).unwrap();
    let connector = connector.clone();
    let attempt = async move {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        let mut tls = connector.connect(name, tcp).await.ok()?;
        tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: vault\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await;
        let text = String::from_utf8_lossy(&raw).into_owned();
        text.lines()
            .next()?
            .split_whitespace()
            .nth(1)?
            .parse::<u16>()
            .ok()
    };
    tokio::time::timeout(Duration::from_secs(2), attempt)
        .await
        .ok()
        .flatten()
}

struct Served {
    _dir: TempDir,
    connector: TlsConnector,
    admin: u16,
    data_dir: std::path::PathBuf,
    task: tokio::task::JoinHandle<()>,
}

async fn serve_with_overrides(reset: bool) -> Served {
    let dir = TempDir::new().unwrap();
    let kek = dir.path().join("kek.bin");
    std::fs::write(&kek, [7u8; 32]).unwrap();
    let cfg = config(dir.path(), KeyProviderConfig::KekFile { kek_path: kek });
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    {
        let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
        let conn = state.0.db.lock().await;
        let store = SettingsStore::new(&conn);
        let change = store
            .propose_change("tls_sans", json!(["localhost"]), false, now())
            .unwrap();
        store.confirm(&change.id, now()).unwrap();
    }
    run_reissue_ca(&cfg, PASSPHRASE, now()).unwrap();
    let trust = std::fs::read_to_string(cfg.data_dir.join("ca.pem")).unwrap();
    let connector = TlsConnector::from(Arc::new(client_config(&trust).unwrap()));
    let admin = port_of(&cfg.admin_listen);
    let data_dir = cfg.data_dir.clone();
    let task = tokio::spawn(async move {
        let _ = run_serve(cfg, reset).await;
    });
    Served {
        _dir: dir,
        connector,
        admin,
        data_dir,
        task,
    }
}

async fn poll(served: &Served, port: u16, name: &str, want: Option<u16>) -> bool {
    for _ in 0..60 {
        if status(&served.connector, port, name).await == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

fn reset_destinations(data_dir: &Path) -> Vec<Option<String>> {
    let conn = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
    let mut stmt = conn
        .prepare("SELECT destination FROM audit_entries WHERE action = 'settings.reset_admin_listener'")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, Option<String>>(0))
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
}

#[test]
fn reset_drops_a_stored_tls_sans() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.blocking_lock();
    let store = SettingsStore::new(&conn);
    let change = store
        .propose_change("tls_sans", json!(["vault.example"]), false, now())
        .unwrap();
    store.confirm(&change.id, now()).unwrap();
    assert!(store.get("tls_sans").unwrap().is_some());

    reset_admin_listener(&conn).unwrap();

    assert!(store.get("tls_sans").unwrap().is_none());
    let history = store.history("tls_sans").unwrap();
    assert!(history.iter().any(|v| v.value == json!(["vault.example"])));
    let network = effective_network(&state.0.bootstrap, &store.all().unwrap()).unwrap();
    assert_eq!(network.tls_sans, vec!["127.0.0.1".to_string()]);
}

#[test]
fn reset_cancels_a_pending_tls_sans() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.blocking_lock();
    SettingsStore::new(&conn)
        .propose_change("tls_sans", json!(["vault.example"]), false, now())
        .unwrap();

    reset_admin_listener(&conn).unwrap();

    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM settings_pending WHERE key = 'tls_sans' AND state = 'pending'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0);
    let state_text: String = conn
        .query_row(
            "SELECT state FROM settings_pending WHERE key = 'tls_sans'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state_text, "reset");
}

#[test]
fn reset_keeps_agent_listen() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let conn = state.0.db.blocking_lock();
    let store = SettingsStore::new(&conn);
    let change = store
        .propose_change("agent_listen", json!("127.0.0.1:7002"), false, now())
        .unwrap();
    store.confirm(&change.id, now()).unwrap();

    reset_admin_listener(&conn).unwrap();

    assert_eq!(
        store.get("agent_listen").unwrap().map(|v| v.value),
        Some(json!("127.0.0.1:7002"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_serves_the_bootstrap_names() {
    let served = serve_with_overrides(true).await;
    assert!(poll(&served, served.admin, "127.0.0.1", Some(200)).await);
    assert_eq!(
        reset_destinations(&served.data_dir),
        vec![Some(RESET_DESTINATION.to_string())]
    );
    served.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn without_reset_the_stored_names_are_served() {
    let served = serve_with_overrides(false).await;
    assert!(poll(&served, served.admin, "localhost", Some(200)).await);
    assert_eq!(status(&served.connector, served.admin, "127.0.0.1").await, None);
    served.task.abort();
}
