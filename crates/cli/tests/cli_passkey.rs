use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use clap::Parser;
use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::commands::{Cli, run_command};
use cred_mgr_crypto::sign::{KeyAlg, generate_keypair};
use cred_mgr_protocol::api::TokenResponse;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use serde_json::{Value, json};

#[derive(Clone)]
struct Fake {
    status: StatusCode,
    reply: Value,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

async fn token() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "fixture-at-1".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

async fn start(State(s): State<Fake>, method: Method, headers: HeaderMap) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    s.calls.lock().unwrap().push((method.to_string(), auth));
    (s.status, Json(s.reply.clone())).into_response()
}

async fn run(status: StatusCode, reply: Value) -> (Result<(), CliError>, String, Vec<(String, String)>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let state = Fake {
        status,
        reply,
        calls: calls.clone(),
    };
    let app = Router::new()
        .route("/v1/token", post(token))
        .route("/admin/v1/webauthn/register/start", post(start))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut client = AdminClient::with_base_url_for_tests(
        &format!("http://{addr}"),
        Box::new(generate_keypair(KeyAlg::EdDsa)),
        PrincipalId::new(PrincipalKind::Admin),
    )
    .unwrap();
    let cli = <Cli as Parser>::try_parse_from(["cred-mgr", "system", "passkey"]).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let mut input: &[u8] = &[];
    let result = run_command(cli.command, &mut client, &mut out, &mut input).await;
    let seen = calls.lock().unwrap().clone();
    (result, String::from_utf8(out).unwrap(), seen)
}

#[tokio::test]
async fn prints_link_and_warning() {
    let reply = json!({"ceremony": "c1", "options": {}, "url": "https://vault.example/ui#register=c1"});
    let (r, out, seen) = run(StatusCode::OK, reply).await;
    r.unwrap();
    assert_eq!(
        out,
        "open this link within 5 minutes to register a passkey: https://vault.example/ui#register=c1\nthe link works once; anyone who has it before you use it can register a key to your admin\n"
    );
    assert_eq!(seen, vec![("POST".to_string(), "DPoP fixture-at-1".to_string())]);
}

#[tokio::test]
async fn non_https_url_is_decode_error() {
    let (r, out, _) = run(
        StatusCode::OK,
        json!({"url": "http://vault.example/ui#register=c1"}),
    )
    .await;
    assert!(matches!(r, Err(CliError::Decode)));
    assert!(out.is_empty());
}

#[tokio::test]
async fn missing_url_is_decode_error() {
    let (r, out, _) = run(StatusCode::OK, json!({"ceremony": "c1"})).await;
    assert!(matches!(r, Err(CliError::Decode)));
    assert!(out.is_empty());
}

#[tokio::test]
async fn forbidden_is_api_error() {
    let (r, out, _) = run(
        StatusCode::FORBIDDEN,
        json!({"code": "forbidden", "message": "forbidden"}),
    )
    .await;
    let Err(CliError::Api(b)) = r else {
        panic!("expected CliError::Api");
    };
    assert_eq!(b.code, "forbidden");
    assert!(out.is_empty());
}

#[test]
fn extra_argument_is_rejected() {
    assert!(<Cli as Parser>::try_parse_from(["cred-mgr", "system", "passkey", "extra"]).is_err());
}
