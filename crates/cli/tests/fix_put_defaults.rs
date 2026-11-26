use std::io::Cursor;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::http::{Method, Uri};
use axum::routing::post;
use clap::{CommandFactory, Parser};
use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::cmd::credentials::write_value_prompt;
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

async fn fallback(recorded: Recorded, method: Method, uri: Uri, body: Bytes) -> Json<Value> {
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    recorded
        .lock()
        .unwrap()
        .push((method.to_string(), uri.path().to_string(), value));
    Json(json!({}))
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
async fn put_with_only_a_name_stores_an_outbound_secret() {
    let (mut client, recorded) = fixture().await;
    let (result, out) = run(&mut client, &["put", "db"], "fixture-secret-k5\n").await;
    result.unwrap();
    assert_eq!(out, "stored db\n");
    assert!(!out.contains("fixture-secret-k5"));
    assert_eq!(
        requests(&recorded),
        vec![(
            "POST".to_string(),
            "/admin/v1/credentials".to_string(),
            json!({"name": "db", "kind": "secret", "direction": "outbound",
                   "value": "fixture-secret-k5", "max_age_days": null})
        )]
    );
}

#[tokio::test]
async fn explicit_kind_and_direction_still_win() {
    let (mut client, recorded) = fixture().await;
    let argv = ["put", "log_level", "--kind", "setting", "--direction", "inbound"];
    let (result, _) = run(&mut client, &argv, "debug\n").await;
    result.unwrap();
    let sent = requests(&recorded);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2["kind"], "setting");
    assert_eq!(sent[0].2["direction"], "inbound");
}

#[tokio::test]
async fn an_empty_value_is_refused_and_nothing_is_sent() {
    for stdin in ["\n", "", "\r\n"] {
        let (mut client, recorded) = fixture().await;
        let (result, out) = run(&mut client, &["put", "db"], stdin).await;
        let Err(err) = result else {
            panic!("an empty value was accepted");
        };
        assert_eq!(err.to_string(), "invalid input: empty value; nothing stored");
        let CliError::Input(m) = err else {
            panic!("not an input error");
        };
        assert_eq!(m, "empty value; nothing stored");
        assert!(out.is_empty());
        assert!(requests(&recorded).is_empty());
    }
}

#[test]
fn the_prompt_is_one_line_and_only_on_a_terminal() {
    let mut buf: Vec<u8> = Vec::new();
    write_value_prompt(&mut buf, "db", true).unwrap();
    assert_eq!(buf, b"Value for db (input hidden): ");

    let mut quiet: Vec<u8> = Vec::new();
    write_value_prompt(&mut quiet, "db", false).unwrap();
    assert!(quiet.is_empty());
}

#[test]
fn put_help_shows_the_defaults() {
    let mut cli = Cli::command();
    let credentials = cli.find_subcommand_mut("credentials").unwrap();
    let put = credentials.find_subcommand_mut("put").unwrap();
    let defaults = |id: &str| -> Vec<String> {
        put.get_arguments()
            .find(|a| a.get_id().as_str() == id)
            .unwrap()
            .get_default_values()
            .iter()
            .map(|v| v.to_string_lossy().into_owned())
            .collect()
    };
    assert_eq!(defaults("kind"), vec!["secret".to_string()]);
    assert_eq!(defaults("direction"), vec!["outbound".to_string()]);
}
