use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use clap::Parser;
use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::commands::{Cli, Command};
use cred_mgr_crypto::sign::{KeyAlg, generate_keypair};
use cred_mgr_protocol::api::TokenResponse;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use serde_json::{Value, json};

type Recorded = Vec<(String, String, Value)>;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Recorded>>,
}

async fn token() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "fixture-at-1".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

fn canned() -> Response {
    (StatusCode::OK, Json(json!({}))).into_response()
}

async fn fallback(State(s): State<Fake>, method: Method, uri: Uri, body: Bytes) -> Response {
    let parsed = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    let path_and_query = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    if let Ok(mut seen) = s.seen.lock() {
        seen.push((method.to_string(), path_and_query, parsed));
    }
    canned()
}

struct Fixture {
    client: AdminClient,
    seen: Arc<Mutex<Recorded>>,
}

async fn fixture() -> Fixture {
    let state = Fake {
        seen: Arc::new(Mutex::new(Vec::new())),
    };
    let seen = state.seen.clone();
    let app = Router::new()
        .route("/v1/token", post(token))
        .fallback(fallback)
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = AdminClient::with_base_url_for_tests(
        &base,
        Box::new(generate_keypair(KeyAlg::EdDsa)),
        PrincipalId::new(PrincipalKind::Admin),
    )
    .unwrap();
    Fixture { client, seen }
}

async fn run_with(f: &mut Fixture, args: &[&str], input: &[u8]) -> (Result<(), CliError>, String) {
    let mut argv = vec!["cred-mgr", "system"];
    argv.extend_from_slice(args);
    let Command::System(parsed) = Cli::try_parse_from(argv).unwrap().command else {
        panic!("not a system command");
    };
    let mut out = Vec::new();
    let mut input = std::io::Cursor::new(input.to_vec());
    let result = cred_mgr_cli::cmd::system::run_system(&mut f.client, parsed, &mut out, &mut input).await;
    (result, String::from_utf8(out).unwrap())
}

fn recorded(f: &Fixture) -> Recorded {
    f.seen.lock().unwrap().clone()
}

fn entry(method: &str, path: &str, body: Value) -> (String, String, Value) {
    (method.to_string(), path.to_string(), body)
}

#[tokio::test]
async fn token_comes_from_stdin() {
    let mut f = fixture().await;
    let (r, out) = run_with(&mut f, &["notifier", "set", "--token"], b"fixture-token-1\n").await;
    r.unwrap();
    assert_eq!(out, "notifier updated\n");
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/notifier",
            json!({"token": "fixture-token-1"})
        )]
    );
}

#[tokio::test]
async fn token_with_topic() {
    let mut f = fixture().await;
    let (r, out) = run_with(
        &mut f,
        &["notifier", "set", "--topic", "t2", "--token"],
        b"fixture-token-1\n",
    )
    .await;
    r.unwrap();
    assert_eq!(out, "notifier updated\n");
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/notifier",
            json!({"topic": "t2", "token": "fixture-token-1"})
        )]
    );
}

#[test]
fn token_never_on_argv() {
    let parsed = Cli::try_parse_from([
        "cred-mgr",
        "system",
        "notifier",
        "set",
        "--token",
        "fixture-token-1",
    ]);
    assert!(parsed.is_err());
}

#[tokio::test]
async fn empty_token_refused() {
    let mut f = fixture().await;
    let (r, out) = run_with(&mut f, &["notifier", "set", "--token"], b"\n").await;
    assert!(matches!(r, Err(CliError::Input(_))));
    assert!(out.is_empty());
    assert!(recorded(&f).is_empty());
}

#[tokio::test]
async fn clear_token_sends_empty() {
    let mut f = fixture().await;
    let (r, out) = run_with(&mut f, &["notifier", "set", "--clear-token"], b"").await;
    r.unwrap();
    assert_eq!(out, "notifier updated\n");
    assert_eq!(
        recorded(&f),
        vec![entry("POST", "/admin/v1/notifier", json!({"token": ""}))]
    );
    let parsed = Cli::try_parse_from([
        "cred-mgr",
        "system",
        "notifier",
        "set",
        "--token",
        "--clear-token",
    ]);
    assert!(parsed.is_err());
}
