use std::io::Cursor;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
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

type Recorded = Arc<Mutex<Vec<(String, String, Value)>>>;

async fn token() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "fixture-at-1".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

async fn fallback(recorded: Recorded, method: Method, uri: Uri, body: Bytes) -> Response {
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    let path = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    recorded
        .lock()
        .unwrap()
        .push((method.to_string(), path.clone(), value));
    match (method.as_str(), path.as_str()) {
        ("GET", "/admin/v1/credentials") => Json(json!([
            {"name": "web", "kind": "setting", "direction": "inbound", "version": 1,
             "created": "2026-10-01T00:00:00Z", "rotated": "2026-10-01T00:00:00Z",
             "max_age_days": null, "holders": [], "disabled": false},
            {"name": "db", "kind": "secret", "direction": "outbound", "version": 3,
             "created": "2026-10-01T00:00:00Z", "rotated": "2026-10-20T12:00:00Z",
             "max_age_days": 90, "holders": ["api", "worker"], "disabled": false}
        ]))
        .into_response(),
        ("GET", "/admin/v1/rotation/db") => Json(json!([
            {"holder": "worker", "version": 3, "state": "pending"},
            {"holder": "api", "version": 3, "state": "ok"}
        ]))
        .into_response(),
        ("POST", "/admin/v1/credentials/missing/rotate") => (
            StatusCode::NOT_FOUND,
            Json(json!({"code": "not_found", "message": "not found"})),
        )
            .into_response(),
        _ => Json(json!({})).into_response(),
    }
}

async fn fixture() -> (AdminClient, Recorded) {
    let recorded: Recorded = Arc::new(Mutex::new(Vec::new()));
    let state = recorded.clone();
    let app = Router::new()
        .route("/v1/token", post(token))
        .fallback(move |method: Method, uri: Uri, body: Bytes| fallback(state.clone(), method, uri, body));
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
    (client, recorded)
}

async fn run(client: &mut AdminClient, argv: &[&str], stdin: &str) -> (Result<(), CliError>, String) {
    let mut full = vec!["cred-mgr", "credentials"];
    full.extend_from_slice(argv);
    let Command::Credentials(args) = Cli::try_parse_from(full).unwrap().command else {
        panic!("not a credentials command");
    };
    let mut out: Vec<u8> = Vec::new();
    let mut input = Cursor::new(stdin.as_bytes().to_vec());
    let result = cred_mgr_cli::cmd::credentials::run_credentials(client, args, &mut out, &mut input).await;
    (result, String::from_utf8(out).unwrap())
}

fn requests(recorded: &Recorded) -> Vec<(String, String, Value)> {
    recorded
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, path, _)| path.starts_with("/admin/"))
        .cloned()
        .collect()
}

#[tokio::test]
async fn put_posts_the_credential() {
    let (mut client, recorded) = fixture().await;
    let argv = [
        "put",
        "db",
        "--kind",
        "secret",
        "--direction",
        "outbound",
        "--max-age-days",
        "90",
    ];
    let (result, out) = run(&mut client, &argv, "fixture-secret-1\n").await;
    result.unwrap();
    assert_eq!(out, "stored db\n");
    assert!(!out.contains("fixture-secret-1"));
    assert_eq!(
        requests(&recorded),
        vec![(
            "POST".to_string(),
            "/admin/v1/credentials".to_string(),
            json!({"name": "db", "kind": "secret", "direction": "outbound",
                   "value": "fixture-secret-1", "max_age_days": 90})
        )]
    );
}

#[tokio::test]
async fn put_without_max_age_sends_null() {
    let (mut client, recorded) = fixture().await;
    let argv = ["put", "db", "--kind", "secret", "--direction", "outbound"];
    let (result, _) = run(&mut client, &argv, "fixture-secret-1\n").await;
    result.unwrap();
    let sent = requests(&recorded);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2["max_age_days"], Value::Null);
}

#[tokio::test]
async fn put_rejects_a_positional_value() {
    let parsed = Cli::try_parse_from([
        "cred-mgr",
        "credentials",
        "put",
        "db",
        "fixture-secret-1",
        "--kind",
        "secret",
        "--direction",
        "outbound",
    ]);
    assert!(parsed.is_err());
}

#[tokio::test]
async fn put_rejects_an_empty_value() {
    let (mut client, recorded) = fixture().await;
    let argv = ["put", "db", "--kind", "secret", "--direction", "outbound"];
    let (result, _) = run(&mut client, &argv, "\n").await;
    assert!(matches!(result, Err(CliError::Input(_))));
    assert!(requests(&recorded).is_empty());
}

#[tokio::test]
async fn put_rejects_a_bad_name() {
    let (mut client, recorded) = fixture().await;
    let argv = ["put", "Bad Name", "--kind", "secret", "--direction", "outbound"];
    let (result, _) = run(&mut client, &argv, "fixture-secret-1\n").await;
    assert!(matches!(result, Err(CliError::Input(_))));
    assert!(requests(&recorded).is_empty());
}

#[tokio::test]
async fn list_prints_sorted_rows() {
    let (mut client, _) = fixture().await;
    let (result, out) = run(&mut client, &["list"], "").await;
    result.unwrap();
    assert_eq!(
        out,
        "db secret outbound v3 rotated=2026-10-20T12:00:00Z holders=2\nweb setting inbound v1 rotated=2026-10-01T00:00:00Z holders=0\n"
    );
}

#[tokio::test]
async fn rotate_posts_the_new_value() {
    let (mut client, recorded) = fixture().await;
    let (result, out) = run(&mut client, &["rotate", "db"], "fixture-secret-3\n").await;
    result.unwrap();
    assert_eq!(out, "rotated db\n");
    assert_eq!(
        requests(&recorded),
        vec![(
            "POST".to_string(),
            "/admin/v1/credentials/db/rotate".to_string(),
            json!({"value": "fixture-secret-3"})
        )]
    );
}

#[tokio::test]
async fn rotate_missing_returns_the_api_error() {
    let (mut client, _) = fixture().await;
    let (result, _) = run(&mut client, &["rotate", "missing"], "fixture-secret-3\n").await;
    assert!(matches!(result, Err(CliError::Api(ref b)) if b.code == "not_found"));
}

async fn bodiless(action: &str, expected: &str) {
    let (mut client, recorded) = fixture().await;
    let (result, out) = run(&mut client, &[action, "db"], "").await;
    result.unwrap();
    assert_eq!(out, expected);
    assert_eq!(
        requests(&recorded),
        vec![(
            "POST".to_string(),
            format!("/admin/v1/credentials/db/{action}"),
            Value::Null
        )]
    );
}

#[tokio::test]
async fn rollback_posts_without_a_body() {
    bodiless("rollback", "rolled back db\n").await;
}

#[tokio::test]
async fn disable_posts_without_a_body() {
    bodiless("disable", "disabled db\n").await;
}

#[tokio::test]
async fn enable_posts_without_a_body() {
    bodiless("enable", "enabled db\n").await;
}

#[tokio::test]
async fn status_prints_sorted_rows() {
    let (mut client, _) = fixture().await;
    let (result, out) = run(&mut client, &["status", "db"], "").await;
    result.unwrap();
    assert_eq!(out, "api v3 ok\nworker v3 pending\n");
}
