use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use cred_mgr_agent::config::AgentError;
use cred_mgr_agent::identity::{HolderIdentity, VaultClient};
use cred_mgr_cli::client::AdminClient;
use cred_mgr_cli::commands::enroll_with_signer;
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::{KeyAlg, generate_keypair};
use cred_mgr_protocol::api::{EnrollResponse, EnrollStatus, TokenResponse};
use cred_mgr_protocol::errors::ApiError;
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use cred_mgr_protocol::version::{CURRENT, VERSION_HEADER};
use cred_mgr_vault::server::serve_on;
use cred_mgr_vault::tls::{client_trust_pem, init_ca, server_config};
use tempfile::TempDir;

mod common;

async fn sink_handler(State(count): State<Arc<AtomicUsize>>) -> Response {
    count.fetch_add(1, Ordering::SeqCst);
    axum::Json(token_response()).into_response()
}

fn token_response() -> TokenResponse {
    TokenResponse {
        access_token: "tok-fixture-1".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    }
}

#[derive(Clone)]
struct Redirector {
    status: StatusCode,
    sink_port: u16,
    serve_token: bool,
}

async fn redirect_handler(State(r): State<Redirector>, method: Method, uri: Uri) -> Response {
    if r.serve_token && method == Method::POST && uri.path() == "/v1/token" {
        return axum::Json(token_response()).into_response();
    }
    let location = format!("http://127.0.0.1:{}{}", r.sink_port, uri.path());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::LOCATION,
        HeaderValue::from_str(&location).expect("location"),
    );
    (r.status, headers).into_response()
}

async fn serve(app: Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    port
}

async fn fakes(status: StatusCode, serve_token: bool) -> (String, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let sink_port = serve(Router::new().fallback(sink_handler).with_state(count.clone())).await;
    let redirector = Redirector {
        status,
        sink_port,
        serve_token,
    };
    let port = serve(Router::new().fallback(redirect_handler).with_state(redirector)).await;
    (format!("http://127.0.0.1:{port}"), count)
}

fn identity(dir: &Path) -> HolderIdentity {
    HolderIdentity {
        holder: HolderName::parse("h1").expect("name"),
        principal: PrincipalId::new(PrincipalKind::Holder),
        signer: create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key"),
    }
}

fn expect_refused(result: Result<serde_json::Value, AgentError>, status: u16) {
    match result {
        Err(AgentError::Api { status: s, code }) => {
            assert_eq!(s, status);
            assert_eq!(code, "redirect_refused");
        }
        _ => panic!("expected a refused redirect"),
    }
}

#[tokio::test]
async fn token_redirect_is_refused() {
    for status in [StatusCode::TEMPORARY_REDIRECT, StatusCode::PERMANENT_REDIRECT] {
        let (base, count) = fakes(status, false).await;
        let dir = TempDir::new().expect("dir");
        let id = identity(dir.path());
        let client = VaultClient::with_base_url(&base, None).expect("client");
        match client.token(&id).await {
            Err(AgentError::Api { status: s, code }) => {
                assert_eq!(s, status.as_u16());
                assert_eq!(code, "redirect_refused");
            }
            _ => panic!("expected a refused redirect"),
        }
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn get_and_post_redirect_are_refused() {
    let (base, count) = fakes(StatusCode::TEMPORARY_REDIRECT, true).await;
    let dir = TempDir::new().expect("dir");
    let id = identity(dir.path());
    let client = VaultClient::with_base_url(&base, None).expect("client");
    expect_refused(
        client.get::<serde_json::Value>(&id, "/v1/changes?after=0").await,
        307,
    );
    expect_refused(
        client
            .post::<serde_json::Value, _>(&id, "/v1/holders/h1/status", &serde_json::json!({"version": 1}))
            .await,
        307,
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn enroll_redirect_is_refused() {
    let (base, count) = fakes(StatusCode::TEMPORARY_REDIRECT, false).await;
    let dir = TempDir::new().expect("dir");
    let h1 = HolderName::parse("h1").expect("name");
    let client = VaultClient::with_base_url(&base, None)
        .expect("client")
        .with_creds_bin(Some(common::fake_creds(dir.path())));
    match client
        .enroll("fixture-code-1", &h1, dir.path(), "fixture-host")
        .await
    {
        Err(AgentError::Api { status, .. }) => assert_eq!(status, 307),
        _ => panic!("expected a refused redirect"),
    }
    assert!(!dir.path().join("principal").exists());
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

/// Each request's path and its `x-cmgr-protocol` value ("" when absent).
type Seen = Arc<Mutex<Vec<(String, String)>>>;

#[derive(Clone)]
struct FakeVault {
    seen: Seen,
    /// The vault version a refusing fake answers with; enroll is always accepted.
    refuse_as: Option<&'static str>,
}

async fn fake_vault_handler(State(vault): State<FakeVault>, headers: HeaderMap, uri: Uri) -> Response {
    let sent = headers
        .get(VERSION_HEADER)
        .map_or("", |v| v.to_str().expect("ascii header"));
    vault
        .seen
        .lock()
        .expect("seen")
        .push((uri.path().to_string(), sent.to_string()));
    match (uri.path(), vault.refuse_as) {
        ("/v1/enroll", _) => axum::Json(EnrollResponse {
            principal_id: PrincipalId::new(PrincipalKind::Holder),
            fingerprint: "fixture-fingerprint".to_string(),
            status: EnrollStatus::Pending,
        })
        .into_response(),
        (_, Some(version)) => {
            let body = axum::Json(ApiError::VersionMismatch.body());
            let mut refusal = (StatusCode::BAD_REQUEST, body).into_response();
            refusal
                .headers_mut()
                .insert(VERSION_HEADER, HeaderValue::from_static(version));
            refusal
        }
        ("/v1/token", None) => axum::Json(token_response()).into_response(),
        _ => axum::Json(serde_json::Value::Null).into_response(),
    }
}

/// A TLS fake vault: its base URL, the CA to trust and what it saw.
async fn fake_vault(refuse_as: Option<&'static str>) -> (String, String, Seen) {
    let ca = init_ca("cred-mgr d3 CA").expect("ca");
    let tls = server_config(&ca, &["127.0.0.1".to_string()]).expect("tls");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = Seen::default();
    let vault = FakeVault {
        seen: seen.clone(),
        refuse_as,
    };
    let app = Router::new().fallback(fake_vault_handler).with_state(vault);
    tokio::spawn(serve_on(listener, app, tls));
    (format!("https://127.0.0.1:{port}"), client_trust_pem(&ca), seen)
}

#[derive(Debug)]
enum Call {
    CliEnroll,
    CliRequest,
    AgentEnroll,
    AgentGet,
    AgentPost,
}

/// Runs one client call against the fake; the error's text when it fails.
async fn call(call: &Call, base: &str, trust: &str, dir: &Path) -> Result<(), String> {
    let h1 = HolderName::parse("h1").expect("name");
    let agent = || VaultClient::with_base_url(base, Some(trust)).expect("agent client");
    let shown = |e: &dyn std::fmt::Display| e.to_string();
    match call {
        Call::CliEnroll => {
            let key = generate_keypair(KeyAlg::EdDsa);
            enroll_with_signer(base, Some(trust), "fixture-code-1", &key, "fixture-host")
                .await
                .map(drop)
                .map_err(|e| shown(&e))
        }
        Call::CliRequest => {
            let key = Box::new(generate_keypair(KeyAlg::EdDsa));
            let principal = PrincipalId::new(PrincipalKind::Admin);
            let mut client =
                AdminClient::with_base_url(base, key, principal, Some(trust)).expect("cli client");
            client
                .request::<serde_json::Value, ()>(reqwest::Method::GET, "/v1/holders", None)
                .await
                .map(drop)
                .map_err(|e| shown(&e))
        }
        Call::AgentEnroll => agent()
            .with_creds_bin(Some(common::fake_creds(dir)))
            .enroll("fixture-code-1", &h1, &dir.join("key"), "fixture-host")
            .await
            .map(drop)
            .map_err(|e| shown(&e)),
        Call::AgentGet => agent()
            .get::<serde_json::Value>(&identity(dir), "/v1/changes?cursor=0")
            .await
            .map(drop)
            .map_err(|e| shown(&e)),
        Call::AgentPost => agent()
            .post::<serde_json::Value, _>(&identity(dir), "/v1/holders/h1/status", &serde_json::json!({}))
            .await
            .map(drop)
            .map_err(|e| shown(&e)),
    }
}

#[tokio::test]
async fn d3_1_clients_send_the_protocol_version_on_every_request() {
    // (client call, the paths the vault sees in order)
    let cases: [(Call, &[&str]); 5] = [
        (Call::CliEnroll, &["/v1/enroll"]),
        (Call::CliRequest, &["/v1/token", "/v1/holders"]),
        (Call::AgentEnroll, &["/v1/enroll"]),
        (Call::AgentGet, &["/v1/token", "/v1/changes"]),
        (Call::AgentPost, &["/v1/token", "/v1/holders/h1/status"]),
    ];
    for (client_call, paths) in cases {
        let (base, trust, seen) = fake_vault(None).await;
        let dir = TempDir::new().expect("dir");
        let _ = call(&client_call, &base, &trust, dir.path()).await;
        let expected: Vec<(String, String)> = paths
            .iter()
            .map(|path| (path.to_string(), CURRENT.to_string()))
            .collect();
        assert_eq!(*seen.lock().expect("seen"), expected, "{client_call:?}");
    }
}

/// Runs the agent binary for an enrolled holder against `base`: (success, stderr).
async fn agent_binary(base: &str, trust: &str, dir: &Path, args: &[&str]) -> (bool, String) {
    let creds = common::fake_creds(dir);
    let h1 = HolderName::parse("h1").expect("name");
    VaultClient::with_base_url(base, Some(trust))
        .expect("agent client")
        .with_creds_bin(Some(creds.clone()))
        .enroll("fixture-code-1", &h1, &dir.join("key"), "fixture-host")
        .await
        .expect("enroll");
    std::fs::write(dir.join("ca.pem"), trust).expect("ca");
    let config = format!(
        "vault_url = \"{base}\"\nca_pem = \"{d}/ca.pem\"\nsystemd_creds = \"{c}\"\n\n[[holders]]\nname = \"h1\"\nkey_dir = \"{d}/key\"\nenv_path = \"{d}/app.env\"\nmode = \"render\"\n",
        d = dir.display(),
        c = creds.display(),
    );
    std::fs::write(dir.join("agent.toml"), config).expect("config");
    let run = tokio::process::Command::new(env!("CARGO_BIN_EXE_cred-mgr-agent"))
        .arg("--config")
        .arg(dir.join("agent.toml"))
        .args(args)
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("the agent exits")
        .expect("run agent");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn d3_4_clients_refused_for_version_exit_nonzero_naming_the_side_to_upgrade() {
    // (client, agent arguments, the vault's version in its refusal, side to upgrade)
    let cases: [(&str, &[&str], &'static str, &str); 5] = [
        ("cred-mgr", &[], "3.0", "cred-mgr"),
        ("cred-mgr", &[], "0.9", "the vault"),
        (
            "cred-mgr-agent",
            &["render", "--holder", "h1"],
            "3.0",
            "cred-mgr-agent",
        ),
        (
            "cred-mgr-agent",
            &["exec", "--holder", "h1", "--", "true"],
            "0.9",
            "the vault",
        ),
        (
            "cred-mgr-agent",
            &["watch", "--holder", "h1"],
            "3.0",
            "cred-mgr-agent",
        ),
    ];
    for (client, args, vault, upgrade) in cases {
        let (base, trust, _) = fake_vault(Some(vault)).await;
        let dir = TempDir::new().expect("dir");
        let message = format!(
            "{client} (protocol {CURRENT}) and the vault (protocol {vault}) are incompatible: upgrade {upgrade}"
        );
        if client == "cred-mgr" {
            // `cred-mgr` prints any error as `cred-mgr: <error>` and exits non-zero.
            let refused = call(&Call::CliRequest, &base, &trust, dir.path()).await;
            assert_eq!(refused, Err(message), "{client} against {vault}");
        } else {
            let (ok, stderr) = agent_binary(&base, &trust, dir.path(), args).await;
            assert!(!ok, "{args:?} must exit non-zero");
            assert!(
                stderr.contains(&format!("cred-mgr-agent: {message}\n")),
                "{args:?}: {stderr}"
            );
        }
    }
}
