use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_vault::server::listeners::{
    IpNetwork, check_network_value, effective_network, network_allows, parse_network, serve_live,
};
use cred_mgr_vault::server::{open_with_passphrase, run_init, run_serve};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig, SettingValue, Settings, SettingsStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::tls::{client_config, client_trust_pem, init_ca};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";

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

fn net(text: &str) -> IpNetwork {
    parse_network(text).unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn parse_network_accepts_cidr_and_bare_addresses() {
    assert_eq!(
        parse_network("10.0.0.0/8"),
        Some(IpNetwork {
            addr: ip("10.0.0.0"),
            prefix: 8
        })
    );
    assert_eq!(parse_network("10.1.2.3").unwrap().prefix, 32);
    assert_eq!(parse_network("fd00::/8").unwrap().prefix, 8);
    assert_eq!(parse_network("::1").unwrap().prefix, 128);
    assert_eq!(parse_network("0.0.0.0/0").unwrap().prefix, 0);
    assert_eq!(parse_network("10.0.0.0/32").unwrap().prefix, 32);
    assert_eq!(parse_network("fd00::/128").unwrap().prefix, 128);
}

#[test]
fn parse_network_rejects_malformed_text() {
    for bad in [
        "10.0.0.0/33",
        "fd00::/129",
        "10.0.0.0/",
        "/8",
        "",
        "nonsense",
        "10.0.0.0/+8",
        "10.0.0/8",
    ] {
        assert_eq!(parse_network(bad), None, "{bad}");
    }
}

#[test]
fn contains_matches_within_one_family() {
    let ten = net("10.0.0.0/8");
    assert!(ten.contains(ip("10.255.0.1")));
    assert!(!ten.contains(ip("11.0.0.1")));
    assert!(!ten.contains(ip("fd00::1")));
    assert!(net("127.0.0.0/8").contains(ip("::ffff:127.0.0.1")));
    assert!(net("0.0.0.0/0").contains(ip("203.0.113.9")));
    assert!(!net("0.0.0.0/0").contains(ip("::1")));
    assert!(net("::/0").contains(ip("fd00::1")));
    assert!(net("10.0.0.7/32").contains(ip("10.0.0.7")));
    assert!(!net("10.0.0.7/32").contains(ip("10.0.0.8")));
    assert!(net("fd00::/8").contains(ip("fd12::1")));
    assert!(!net("fd00::/8").contains(ip("fe80::1")));
}

#[test]
fn an_empty_list_allows_everyone() {
    assert!(network_allows(&[], ip("203.0.113.9")));
    let list = [net("10.0.0.0/8"), net("127.0.0.0/8")];
    assert!(network_allows(&list, ip("127.0.0.1")));
    assert!(!network_allows(&list, ip("192.168.1.1")));
}

#[test]
fn check_network_value_validates_each_key() {
    assert!(check_network_value("admin_listen", &json!("127.0.0.1:7001")));
    assert!(!check_network_value("admin_listen", &json!("nonsense")));
    assert!(!check_network_value("agent_listen", &json!(7001)));
    assert!(check_network_value("tls_sans", &json!(["vault.local"])));
    assert!(!check_network_value("tls_sans", &json!([])));
    assert!(!check_network_value("tls_sans", &json!([""])));
    assert!(!check_network_value("tls_sans", &json!("vault.local")));
    assert!(check_network_value("allowed_networks", &json!([])));
    assert!(check_network_value("allowed_networks", &json!(["100.64.0.0/10"])));
    assert!(!check_network_value(
        "allowed_networks",
        &json!(["100.64.0.0/10", "nonsense"])
    ));
    assert!(!check_network_value("allowed_networks", &json!("100.64.0.0/10")));
    assert!(check_network_value("other_key", &json!(1)));
}

fn settings(values: &[(&str, Value)]) -> Settings {
    Settings {
        values: values
            .iter()
            .map(|(key, value)| SettingValue {
                key: (*key).to_string(),
                value: value.clone(),
                version: 1,
            })
            .collect(),
    }
}

#[test]
fn effective_network_prefers_valid_stored_values() {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path(), KeyProviderConfig::Passphrase);
    let bootstrap = effective_network(&cfg, &settings(&[])).unwrap();
    assert_eq!(
        bootstrap.admin_listen,
        cfg.admin_listen.parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        bootstrap.agent_listen,
        cfg.agent_listen.parse::<SocketAddr>().unwrap()
    );
    assert_eq!(bootstrap.tls_sans, cfg.tls_sans);
    assert!(bootstrap.allowed_networks.is_empty());

    let stored = settings(&[
        ("admin_listen", json!("127.0.0.1:7001")),
        ("agent_listen", json!("nonsense")),
        ("tls_sans", json!(["vault.local"])),
        ("allowed_networks", json!(["10.0.0.0/8"])),
    ]);
    let net = effective_network(&cfg, &stored).unwrap();
    assert_eq!(net.admin_listen, "127.0.0.1:7001".parse::<SocketAddr>().unwrap());
    assert_eq!(net.agent_listen, bootstrap.agent_listen);
    assert_eq!(net.tls_sans, vec!["vault.local".to_string()]);
    assert_eq!(net.allowed_networks, vec![parse_network("10.0.0.0/8").unwrap()]);
}

struct Live {
    _dir: TempDir,
    state: AppState,
    connector: TlsConnector,
    admin: u16,
    agent: u16,
}

async fn live() -> Live {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path(), KeyProviderConfig::Passphrase);
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    let ca = init_ca("cred-mgr test CA").unwrap();
    let connector = TlsConnector::from(Arc::new(client_config(&client_trust_pem(&ca)).unwrap()));
    tokio::spawn(serve_live(state.clone(), ca));
    let admin = port_of(&cfg.admin_listen);
    let agent = port_of(&cfg.agent_listen);
    let vault = Live {
        _dir: dir,
        state,
        connector,
        admin,
        agent,
    };
    assert!(wait_status(&vault, admin, "127.0.0.1", Some(200)).await);
    assert!(wait_status(&vault, agent, "127.0.0.1", Some(200)).await);
    vault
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

async fn wait_status(vault: &Live, port: u16, name: &str, want: Option<u16>) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if status(&vault.connector, port, name).await == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn refresh(vault: &Live, conn: &rusqlite::Connection) {
    let all = SettingsStore::new(conn).all().unwrap();
    *vault.state.0.settings_cache.write().unwrap() = all;
}

async fn propose(vault: &Live, key: &str, value: Value) {
    let conn = vault.state.0.db.lock().await;
    SettingsStore::new(&conn)
        .propose_change(key, value, false, now())
        .unwrap();
    refresh(vault, &conn).await;
}

async fn revert(vault: &Live) {
    let conn = vault.state.0.db.lock().await;
    let later = now() + time::Duration::minutes(3);
    let reverted = SettingsStore::new(&conn).revert_due(later).unwrap();
    assert!(!reverted.is_empty());
    refresh(vault, &conn).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_listen_moves_and_reverts() {
    let vault = live().await;
    let (old, moved) = (vault.admin, free_port());
    propose(&vault, "admin_listen", json!(local(moved))).await;
    assert!(wait_status(&vault, moved, "127.0.0.1", Some(200)).await);
    assert!(wait_status(&vault, old, "127.0.0.1", None).await);
    assert_eq!(
        status(&vault.connector, vault.agent, "127.0.0.1").await,
        Some(200)
    );

    revert(&vault).await;
    assert!(wait_status(&vault, old, "127.0.0.1", Some(200)).await);
    assert!(wait_status(&vault, moved, "127.0.0.1", None).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_listen_moves_and_reverts() {
    let vault = live().await;
    let (old, moved) = (vault.agent, free_port());
    propose(&vault, "agent_listen", json!(local(moved))).await;
    assert!(wait_status(&vault, moved, "127.0.0.1", Some(200)).await);
    assert!(wait_status(&vault, old, "127.0.0.1", None).await);
    assert_eq!(
        status(&vault.connector, vault.admin, "127.0.0.1").await,
        Some(200)
    );

    revert(&vault).await;
    assert!(wait_status(&vault, old, "127.0.0.1", Some(200)).await);
    assert!(wait_status(&vault, moved, "127.0.0.1", None).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_sans_change_the_served_certificate() {
    let vault = live().await;
    propose(&vault, "tls_sans", json!(["localhost"])).await;
    assert!(wait_status(&vault, vault.admin, "localhost", Some(200)).await);
    assert_eq!(
        status(&vault.connector, vault.agent, "localhost").await,
        Some(200)
    );
    assert_eq!(status(&vault.connector, vault.admin, "127.0.0.1").await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn allowed_networks_are_enforced_on_both_listeners() {
    let vault = live().await;
    propose(&vault, "allowed_networks", json!(["10.0.0.0/8"])).await;
    assert!(wait_status(&vault, vault.admin, "127.0.0.1", Some(403)).await);
    assert!(wait_status(&vault, vault.agent, "127.0.0.1", Some(403)).await);

    revert(&vault).await;
    propose(&vault, "allowed_networks", json!(["10.0.0.0/8", "127.0.0.0/8"])).await;
    assert!(wait_status(&vault, vault.admin, "127.0.0.1", Some(200)).await);
    assert!(wait_status(&vault, vault.agent, "127.0.0.1", Some(200)).await);
}

struct Served {
    _dir: TempDir,
    connector: TlsConnector,
    admin: u16,
    moved: u16,
    data_dir: std::path::PathBuf,
    task: tokio::task::JoinHandle<()>,
}

async fn serve_with_overrides(reset: bool) -> Served {
    let dir = TempDir::new().unwrap();
    let kek = dir.path().join("kek.bin");
    std::fs::write(&kek, [7u8; 32]).unwrap();
    let cfg = config(dir.path(), KeyProviderConfig::KekFile { kek_path: kek });
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let moved = free_port();
    {
        let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
        let conn = state.0.db.lock().await;
        let store = SettingsStore::new(&conn);
        store
            .propose_change("admin_listen", json!(local(moved)), false, now())
            .unwrap();
        store
            .propose_change("allowed_networks", json!(["10.0.0.0/8"]), false, now())
            .unwrap();
    }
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
        moved,
        data_dir,
        task,
    }
}

async fn poll(served: &Served, port: u16, want: Option<u16>) -> bool {
    for _ in 0..60 {
        if status(&served.connector, port, "127.0.0.1").await == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn run_serve_binds_the_stored_overrides() {
    let served = serve_with_overrides(false).await;
    assert!(poll(&served, served.moved, Some(403)).await);
    assert!(poll(&served, served.admin, None).await);
    served.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_admin_listener_restores_the_bootstrap_listener() {
    let served = serve_with_overrides(true).await;
    assert!(poll(&served, served.admin, Some(200)).await);
    assert!(poll(&served, served.moved, None).await);

    let conn = rusqlite::Connection::open(served.data_dir.join("store.db")).unwrap();
    let store = SettingsStore::new(&conn);
    assert!(store.get("admin_listen").unwrap().is_none());
    assert!(store.get("allowed_networks").unwrap().is_none());
    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM settings_pending WHERE state = 'pending'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0);
    let audited: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_entries WHERE action = 'settings.reset_admin_listener'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audited, 1);
    served.task.abort();
}

#[test]
fn serve_help_lists_the_reset_flag() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cred-mgr-vault"))
        .args(["serve", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("--reset-admin-listener"));
}
