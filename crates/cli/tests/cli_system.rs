use std::sync::atomic::{AtomicBool, Ordering};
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
    broken: Arc<AtomicBool>,
}

async fn token() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "fixture-at-1".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

fn canned(method: &str, path: &str, body: &Value, broken: bool) -> Response {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    match (method, path) {
        ("GET", "/admin/v1/settings") => ok(json!([
            {"key": "b.key", "value": 2, "version": 4, "type": "number"},
            {"key": "a.key", "value": "x", "version": 1, "type": "string"},
            {"key": "c.key", "value": true, "version": 1, "type": "boolean"},
            {"key": "d.key", "value": ["a.example", "b.example"], "version": 2, "type": "list"},
            {"key": "network.admin_addr", "value": "127.0.0.1:8443", "version": 0, "type": "string"},
            {"key": "e.key", "value": 7, "version": 1}
        ])),
        ("POST", "/admin/v1/settings") => {
            let key = body.get("key").and_then(Value::as_str).unwrap_or("");
            if key.starts_with("network.") {
                ok(json!({"id": "p9", "key": key, "revert_at": "2026-10-21T10:00:00Z"}))
            } else {
                ok(json!({"key": key, "value": body["value"], "version": 2}))
            }
        }
        ("GET", "/admin/v1/audit") => ok(json!([
            {"seq": 1, "time": "t1", "principal": null, "actor": "admin", "action": "seal",
             "credential": null, "holder": null, "outcome": "ok"},
            {"seq": 2, "time": "t2", "principal": null, "actor": "admin", "action": "read",
             "credential": "db", "holder": "web", "outcome": "ok"}
        ])),
        ("POST", "/admin/v1/audit/verify") => {
            if broken {
                (StatusCode::CONFLICT, Json(json!({"broken_seq": 7}))).into_response()
            } else {
                ok(json!({"verified": 12}))
            }
        }
        ("GET", "/admin/v1/notifier") => ok(json!({
            "ntfy_url": "https://ntfy.example",
            "topic": "t1",
            "token": "fixture-secret-9"
        })),
        ("GET", "/admin/v1/drift") => ok(json!([
            {"holder": "web", "missing": ["a", "b"], "unexpected": [], "changed": ["c"],
             "unmanaged_copies": []},
            {"holder": "api", "missing": [], "unexpected": ["z"], "changed": [],
             "unmanaged_copies": ["u", "v"]}
        ])),
        _ => ok(json!({})),
    }
}

async fn fallback(State(s): State<Fake>, method: Method, uri: Uri, body: Bytes) -> Response {
    let parsed = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    let path_and_query = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    if let Ok(mut seen) = s.seen.lock() {
        seen.push((method.to_string(), path_and_query, parsed.clone()));
    }
    let path = uri.path().to_string();
    canned(method.as_str(), &path, &parsed, s.broken.load(Ordering::SeqCst))
}

struct Fixture {
    client: AdminClient,
    seen: Arc<Mutex<Recorded>>,
}

async fn fixture(broken: bool) -> Fixture {
    let state = Fake {
        seen: Arc::new(Mutex::new(Vec::new())),
        broken: Arc::new(AtomicBool::new(broken)),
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

async fn run(f: &mut Fixture, args: &[&str]) -> (Result<(), CliError>, String) {
    let mut argv = vec!["cred-mgr", "system"];
    argv.extend_from_slice(args);
    let Command::System(parsed) = Cli::try_parse_from(argv).unwrap().command else {
        panic!("not a system command");
    };
    let mut out = Vec::new();
    let mut input = std::io::Cursor::new(Vec::new());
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
async fn d6_2_settings_set_takes_and_list_prints_plain_values() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["settings", "list"]).await;
    r.unwrap();
    assert_eq!(
        out,
        "a.key=x v1\nb.key=2 v4\nc.key=on v1\nd.key=a.example,b.example v2\ne.key=7 v1\n\
         network.admin_addr=127.0.0.1:8443 v0\n"
    );
    // (key, plain value, JSON sent; None when the CLI refuses it and sends nothing)
    for (key, plain, sent) in [
        ("a.key", "hello world", Some(json!("hello world"))),
        ("b.key", "30", Some(json!(30))),
        ("c.key", "off", Some(json!(false))),
        (
            "d.key",
            "a.example, c.example",
            Some(json!(["a.example", "c.example"])),
        ),
        ("e.key", "8", Some(json!(8))),
        ("b.key", "thirty", None),
        ("c.key", "maybe", None),
        ("z.key", "1", None),
    ] {
        f.seen.lock().unwrap().clear();
        let (r, out) = run(&mut f, &["settings", "set", key, plain]).await;
        let posted: Recorded = recorded(&f).into_iter().filter(|(m, ..)| m == "POST").collect();
        match sent {
            Some(value) => {
                r.unwrap();
                assert_eq!(out, format!("set {key}\n"));
                let body = json!({ "key": key, "value": value });
                assert_eq!(posted, vec![entry("POST", "/admin/v1/settings", body)]);
            }
            None => {
                assert!(matches!(r, Err(CliError::Input(_))), "{key} {plain}");
                assert!(posted.is_empty(), "{key} {plain}");
            }
        }
    }
    let (r, out) = run(&mut f, &["settings", "set", "network.admin_addr", "0.0.0.0:8443"]).await;
    r.unwrap();
    assert!(out.starts_with("pending "));
}

#[tokio::test]
async fn settings_confirm() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["settings", "confirm", "p1"]).await;
    r.unwrap();
    assert_eq!(out, "confirmed p1\n");
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/settings/pending/p1/confirm",
            Value::Null
        )]
    );
}

#[tokio::test]
async fn seal_and_snapshot() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["seal"]).await;
    r.unwrap();
    assert_eq!(out, "sealed\n");
    let (r, out) = run(&mut f, &["snapshot"]).await;
    r.unwrap();
    assert_eq!(out, "snapshot written\n");
    assert_eq!(
        recorded(&f),
        vec![
            entry("POST", "/admin/v1/seal", Value::Null),
            entry("POST", "/admin/v1/snapshots", Value::Null)
        ]
    );
}

#[tokio::test]
async fn audit_with_and_without_flags() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["audit", "--after", "3", "--limit", "10"]).await;
    r.unwrap();
    assert_eq!(
        out,
        "1 t1 admin seal ok\n2 t2 admin read ok credential=db holder=web\n"
    );
    let (r, _) = run(&mut f, &["audit"]).await;
    r.unwrap();
    assert_eq!(
        recorded(&f),
        vec![
            entry("GET", "/admin/v1/audit?after=3&limit=10", Value::Null),
            entry("GET", "/admin/v1/audit", Value::Null)
        ]
    );
}

#[tokio::test]
async fn audit_verify_ok() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["audit", "verify"]).await;
    r.unwrap();
    assert_eq!(out, "audit chain verified: 12 entries\n");
}

#[tokio::test]
async fn audit_verify_broken() {
    let mut f = fixture(true).await;
    let (r, out) = run(&mut f, &["audit", "verify"]).await;
    assert!(out.is_empty());
    let Err(CliError::Api(b)) = r else {
        panic!("expected api error");
    };
    assert_eq!(b.code, "audit_broken");
    assert_eq!(b.message, "audit chain broken at 7");
}

#[tokio::test]
async fn settings_confirm_invalid_id() {
    let mut f = fixture(false).await;
    let (r, _) = run(&mut f, &["settings", "confirm", "../x"]).await;
    assert!(matches!(r, Err(CliError::Input(_))));
    assert!(recorded(&f).is_empty());
}

#[tokio::test]
async fn notifier_show_hides_token() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["notifier", "show"]).await;
    r.unwrap();
    assert_eq!(out, "ntfy_url=\"https://ntfy.example\"\ntopic=\"t1\"\n");
    assert!(!out.contains("fixture-secret-9"));
}

#[tokio::test]
async fn notifier_set_and_test() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["notifier", "set", "--topic", "t2"]).await;
    r.unwrap();
    assert_eq!(out, "notifier updated\n");
    let (r, out) = run(&mut f, &["notifier", "test"]).await;
    r.unwrap();
    assert_eq!(out, "test notification sent\n");
    assert_eq!(
        recorded(&f),
        vec![
            entry("POST", "/admin/v1/notifier", json!({"topic": "t2"})),
            entry("POST", "/admin/v1/notifier/test", Value::Null)
        ]
    );
}

#[tokio::test]
async fn notifier_set_nothing() {
    let mut f = fixture(false).await;
    let (r, _) = run(&mut f, &["notifier", "set"]).await;
    assert!(matches!(r, Err(CliError::Input(_))));
    assert!(recorded(&f).is_empty());
}

#[tokio::test]
async fn drift_sorted_with_dashes() {
    let mut f = fixture(false).await;
    let (r, out) = run(&mut f, &["drift"]).await;
    r.unwrap();
    assert_eq!(
        out,
        "api missing=- unexpected=z changed=- unmanaged=u,v\nweb missing=a,b unexpected=- changed=c unmanaged=-\n"
    );
}
