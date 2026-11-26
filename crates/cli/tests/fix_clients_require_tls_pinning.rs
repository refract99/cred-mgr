use std::path::PathBuf;

use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::commands::{EnrollArgs, enroll_with_signer, run_enroll};
use cred_mgr_cli::config::CliConfig;
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::tls::{client_trust_pem, init_ca};

fn ca_pem() -> String {
    client_trust_pem(&init_ca("fixture CA").unwrap())
}

fn signer() -> Box<dyn Signer> {
    Box::new(generate_keypair(KeyAlg::EdDsa))
}

fn client(url: &str, pem: Option<&str>) -> Result<AdminClient, CliError> {
    AdminClient::with_base_url(url, signer(), PrincipalId::new(PrincipalKind::Admin), pem)
}

fn load(text: &str) -> Result<CliConfig, CliError> {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("cli.toml");
    std::fs::write(&path, text).unwrap();
    CliConfig::load(&path)
}

fn config_text(url: &str, with_ca: bool) -> String {
    let ca = if with_ca {
        "ca_pem = \"/path/ca.pem\"\n"
    } else {
        ""
    };
    format!(
        "admin_url = \"{url}\"\nprincipal = \"{}\"\n{ca}key = {{ kind = \"piv\" }}\n",
        PrincipalId::new(PrincipalKind::Admin).as_str()
    )
}

#[test]
fn client_refuses_https_without_ca() {
    assert!(matches!(
        client("https://vault.example:8443", None),
        Err(CliError::Config(_))
    ));
}

#[test]
fn client_refuses_http_off_loopback_even_with_ca() {
    assert!(matches!(
        client("http://vault.example", Some(&ca_pem())),
        Err(CliError::Config(_))
    ));
}

#[test]
fn client_refuses_http_on_loopback() {
    for url in ["http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"] {
        assert!(matches!(client(url, None), Err(CliError::Config(_))), "{url}");
    }
}

#[test]
fn client_refuses_http_on_other_127_address() {
    assert!(matches!(
        client("http://127.0.0.2:1", None),
        Err(CliError::Config(_))
    ));
}

#[test]
fn client_allows_https_with_ca() {
    assert!(client("https://vault.example", Some(&ca_pem())).is_ok());
}

#[tokio::test]
async fn enroll_with_signer_refuses_https_without_ca() {
    let signer = signer();
    let res = enroll_with_signer(
        "https://vault.example",
        None,
        "fixture-code",
        &*signer,
        "fixture-host",
    )
    .await;
    assert!(matches!(res, Err(CliError::Config(_))));
}

#[tokio::test]
async fn run_enroll_over_https_needs_ca_before_side_effects() {
    let dir = tempfile::TempDir::new().unwrap();
    let key = dir.path().join("key.json");
    let cfg = dir.path().join("cli.toml");
    let args = EnrollArgs {
        url: "https://vault.example".into(),
        ca: None,
        code: "fixture-code".into(),
        key_file: Some(key.clone()),
        piv: false,
        host: "fixture-host".into(),
    };
    let res = run_enroll(args, &cfg, &mut Vec::new()).await;
    assert!(matches!(res, Err(CliError::Config(_))));
    assert!(!key.exists());
    assert!(!cfg.exists());
}

#[test]
fn load_refuses_https_without_ca_pem() {
    assert!(matches!(
        load(&config_text("https://vault.example", false)),
        Err(CliError::Config(_))
    ));
}

#[test]
fn load_refuses_http_even_with_ca_pem() {
    assert!(matches!(
        load(&config_text("http://127.0.0.1:8443", true)),
        Err(CliError::Config(_))
    ));
}

#[test]
fn load_accepts_https_with_ca_pem() {
    let cfg = load(&config_text("https://vault.example", true)).unwrap();
    assert_eq!(cfg.ca_pem, Some(PathBuf::from("/path/ca.pem")));
}
