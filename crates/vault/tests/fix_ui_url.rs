use std::path::PathBuf;

use cred_mgr_vault::settings::{check_ui_url, load_bootstrap};

const IP_TEXT: &str = "invalid setting: ui_url host must be a DNS name, not an IP address (WebAuthn cannot use an IP as its relying party id)";
const HTTPS_TEXT: &str = "invalid setting: ui_url must use https";
const ABSOLUTE_TEXT: &str = "invalid setting: ui_url must be an absolute URL";
const PATH_TEXT: &str = "invalid setting: ui_url path must end in /ui";
const USER_TEXT: &str = "invalid setting: ui_url must not carry user info, a query or a fragment";

fn load(ui_url: &str) -> Result<String, String> {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("vault.toml");
    let body = format!(
        r#"
admin_listen = "127.0.0.1:9443"
agent_listen = "127.0.0.1:9444"
data_dir = "/var/lib/cmgr"
notifier_config = "/etc/cmgr/notify.toml"
ui_url = "{ui_url}"
tls_sans = ["localhost"]

[key_provider]
kind = "tpm"
"#
    );
    std::fs::write(&path, body).unwrap();
    match load_bootstrap(&path) {
        Ok(config) => Ok(config.ui_url),
        Err(err) => Err(err.to_string()),
    }
}

fn assert_refused(ui_url: &str, text: &str) {
    assert_eq!(load(ui_url), Err(text.to_string()), "{ui_url}");
    assert_eq!(check_ui_url(ui_url).unwrap_err().to_string(), text, "{ui_url}");
}

#[test]
fn good_urls_load_unchanged() {
    for url in [
        "https://localhost:9443/ui",
        "https://localhost:9443/ui/",
        "https://vault.example.lan/ui",
        "https://vault.example.lan:8443/prefix/ui",
    ] {
        assert_eq!(load(url), Ok(url.to_string()));
        assert!(check_ui_url(url).is_ok(), "{url}");
    }
}

#[test]
fn ip_hosts_are_refused() {
    for url in [
        "https://127.0.0.1:9443/ui",
        "https://[::1]:9443/ui",
        "https://10.0.0.5/ui",
    ] {
        assert_refused(url, IP_TEXT);
    }
}

#[test]
fn non_https_and_relative_are_refused() {
    assert_refused("http://localhost:9443/ui", HTTPS_TEXT);
    assert_refused("localhost/ui", ABSOLUTE_TEXT);
}

#[test]
fn wrong_paths_are_refused() {
    for url in [
        "https://localhost:9443",
        "https://localhost:9443/",
        "https://localhost/uix",
        "https://localhost/ui/x",
    ] {
        assert_refused(url, PATH_TEXT);
    }
}

#[test]
fn user_info_query_and_fragment_are_refused() {
    for url in [
        "https://admin@localhost/ui",
        "https://localhost/ui?x=1",
        "https://localhost/ui#a",
    ] {
        assert_refused(url, USER_TEXT);
    }
}

#[test]
fn example_vault_toml_uses_a_dns_ui_url() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/examples/vault.toml");
    let config = load_bootstrap(&path).unwrap();
    assert_eq!(config.ui_url, "https://vault.example.net/ui");
    assert!(config.tls_sans.iter().any(|s| s == "vault.example.net"));
}
