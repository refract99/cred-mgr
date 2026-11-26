use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::commands::{EnrollArgs, enroll_with_signer, run_enroll};
use cred_mgr_cli::config::CliConfig;
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::tls::{client_trust_pem, init_ca};

const LOOPBACK_URLS: [&str; 3] = ["http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"];

fn ca_pem() -> String {
    client_trust_pem(&init_ca("fixture CA").unwrap())
}

fn signer() -> Box<dyn Signer> {
    Box::new(generate_keypair(KeyAlg::EdDsa))
}

async fn enroll_http(ca: Option<std::path::PathBuf>, dir: &std::path::Path) -> Result<(), CliError> {
    let args = EnrollArgs {
        url: "http://127.0.0.1:1".into(),
        ca,
        code: "fixture-code".into(),
        key_file: Some(dir.join("key.json")),
        piv: false,
        host: "fixture-host".into(),
    };
    run_enroll(args, &dir.join("cli.toml"), &mut Vec::new()).await
}

#[tokio::test]
async fn run_enroll_refuses_http_loopback() {
    let dir = tempfile::TempDir::new().unwrap();
    let res = enroll_http(None, dir.path()).await;
    assert!(matches!(res, Err(CliError::Config(_))));
    assert!(!dir.path().join("key.json").exists());
    assert!(!dir.path().join("cli.toml").exists());
}

#[tokio::test]
async fn run_enroll_refuses_http_even_with_ca() {
    let dir = tempfile::TempDir::new().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, ca_pem()).unwrap();
    let res = enroll_http(Some(ca), dir.path()).await;
    assert!(matches!(res, Err(CliError::Config(_))));
    assert!(!dir.path().join("key.json").exists());
    assert!(!dir.path().join("cli.toml").exists());
}

#[tokio::test]
async fn enroll_with_signer_refuses_http_loopback() {
    let signer = signer();
    let res = enroll_with_signer(
        "http://127.0.0.1:1",
        None,
        "fixture-code",
        &*signer,
        "fixture-host",
    )
    .await;
    assert!(matches!(res, Err(CliError::Config(_))));
}

#[test]
fn with_base_url_refuses_http_loopback() {
    let pem = ca_pem();
    for url in LOOPBACK_URLS {
        for trust in [None, Some(pem.as_str())] {
            let res =
                AdminClient::with_base_url(url, signer(), PrincipalId::new(PrincipalKind::Admin), trust);
            assert!(matches!(res, Err(CliError::Config(_))), "{url}");
        }
    }
}

#[test]
fn test_constructor_accepts_loopback_http_only() {
    let make = |url: &str| {
        AdminClient::with_base_url_for_tests(url, signer(), PrincipalId::new(PrincipalKind::Admin))
    };
    for url in LOOPBACK_URLS {
        assert!(make(url).is_ok(), "{url}");
    }
    for url in [
        "http://vault.example",
        "http://127.0.0.2:1",
        "https://127.0.0.1:1",
        "not a url",
    ] {
        assert!(matches!(make(url), Err(CliError::Config(_))), "{url}");
    }
}

#[test]
fn config_refuses_http_loopback() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("cli.toml");
    let text = format!(
        "admin_url = \"http://127.0.0.1:8443\"\nprincipal = \"{}\"\nca_pem = \"/path/ca.pem\"\nkey = {{ kind = \"piv\" }}\n",
        PrincipalId::new(PrincipalKind::Admin).as_str()
    );
    std::fs::write(&path, text).unwrap();
    assert!(matches!(CliConfig::load(&path), Err(CliError::Config(_))));
}
