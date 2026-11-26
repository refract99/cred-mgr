use std::path::PathBuf;

use cred_mgr_agent::config::{AgentConfig, AgentError, NotifyConfig};
use cred_mgr_agent::identity::VaultClient;
use cred_mgr_vault::tls::{client_trust_pem, init_ca};

fn ca_pem() -> String {
    client_trust_pem(&init_ca("fixture CA").unwrap())
}

const STAGE1: &str = r#"
vault_url = "https://vault.example:8443"
ca_pem = "/etc/cred-mgr/ca.pem"

[[holders]]
name = "fixture"
key_dir = "/var/lib/fixture"
env_path = "/run/fixture.env"
mode = "render"
"#;

fn without_ca() -> String {
    STAGE1.replace("ca_pem = \"/etc/cred-mgr/ca.pem\"\n", "")
}

#[test]
fn https_without_pem_is_tls_error() {
    let r = VaultClient::with_base_url("https://vault.example:8443", None);
    assert!(matches!(r, Err(AgentError::Tls(_))));
}

#[test]
fn http_off_loopback_is_config_error() {
    let r = VaultClient::with_base_url("http://vault.example", None);
    assert!(matches!(r, Err(AgentError::Config(_))));
}

#[test]
fn http_loopback_hosts_are_ok() {
    for url in ["http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"] {
        assert!(VaultClient::with_base_url(url, None).is_ok(), "{url}");
    }
}

#[test]
fn http_127_0_0_2_is_refused() {
    let r = VaultClient::with_base_url("http://127.0.0.2:1", None);
    assert!(matches!(r, Err(AgentError::Config(_))));
}

#[test]
fn other_scheme_is_config_error() {
    let r = VaultClient::with_base_url("ftp://127.0.0.1", None);
    assert!(matches!(r, Err(AgentError::Config(_))));
}

#[test]
fn https_with_pem_is_ok() {
    assert!(VaultClient::with_base_url("https://vault.example", Some(&ca_pem())).is_ok());
}

#[test]
fn from_toml_stage1_example_is_ok() {
    assert!(AgentConfig::from_toml(STAGE1, None).is_ok());
}

#[test]
fn from_toml_without_ca_pem_is_refused() {
    let r = AgentConfig::from_toml(&without_ca(), None);
    assert!(matches!(r, Err(AgentError::Config(_))));
}

#[test]
fn from_toml_http_is_refused() {
    let text = STAGE1.replace("https://vault.example:8443", "http://127.0.0.1:8443");
    assert!(matches!(
        AgentConfig::from_toml(&text, None),
        Err(AgentError::Config(_))
    ));
}

#[test]
fn from_toml_ftp_is_refused() {
    let text = STAGE1.replace("https://vault.example:8443", "ftp://127.0.0.1");
    assert!(matches!(
        AgentConfig::from_toml(&text, None),
        Err(AgentError::Config(_))
    ));
}

#[test]
fn from_toml_expands_systemd_creds() {
    let text = format!("systemd_creds = \"~/bin/fake-creds\"\n{STAGE1}");
    let home = PathBuf::from("/home/fixture");
    let cfg = AgentConfig::from_toml(&text, Some(&home)).unwrap();
    assert_eq!(
        cfg.systemd_creds,
        Some(PathBuf::from("/home/fixture/bin/fake-creds"))
    );
}

#[test]
fn from_toml_reads_notify() {
    let text =
        format!("{STAGE1}\n[notify]\nntfy_url = \"https://ntfy.example\"\ntopic = \"fixture-topic\"\n");
    let cfg = AgentConfig::from_toml(&text, None).unwrap();
    assert_eq!(
        cfg.notify,
        Some(NotifyConfig {
            ntfy_url: "https://ntfy.example".to_string(),
            topic: "fixture-topic".to_string(),
        })
    );
}

#[test]
fn from_toml_optional_fields_default_to_none() {
    let cfg = AgentConfig::from_toml(STAGE1, None).unwrap();
    assert_eq!(cfg.systemd_creds, None);
    assert_eq!(cfg.notify, None);
}

#[test]
fn from_config_https_without_ca_is_tls_error() {
    let cfg = AgentConfig {
        vault_url: "https://vault.example".to_string(),
        ca_pem: None,
        systemd_creds: None,
        notify: None,
        holders: Vec::new(),
        scan_roots: Vec::new(),
    };
    assert!(matches!(VaultClient::from_config(&cfg), Err(AgentError::Tls(_))));
}
