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
    rotate: Arc<AtomicBool>,
    api_principal: String,
    adm_id: String,
    hld_id: String,
}

async fn token() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "fixture-at-1".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

fn canned(s: &Fake, method: &str, path: &str) -> Response {
    let ok = |v: Value| (StatusCode::OK, Json(v)).into_response();
    match (method, path) {
        ("GET", "/admin/v1/holders") => ok(json!([
            {"name": "worker", "host": "h2", "kind": "profile", "env_path": "/home/w/.env",
             "mode": "exec", "reload_cmd": null, "health_cmd": null, "principal_id": null},
            {"name": "api", "host": "h1", "kind": "service", "env_path": "/srv/api/.env",
             "mode": "render", "reload_cmd": null, "health_cmd": null,
             "principal_id": s.api_principal}
        ])),
        ("DELETE", "/admin/v1/holders/missing") => (
            StatusCode::NOT_FOUND,
            Json(json!({"code": "not_found", "message": "not found"})),
        )
            .into_response(),
        ("DELETE", "/admin/v1/grants/api/db") => {
            ok(json!({"rotate_recommended": s.rotate.load(Ordering::SeqCst)}))
        }
        ("GET", "/admin/v1/inventory") => ok(json!([
            {"holder": "worker", "readable_count": 0, "credentials": []},
            {"holder": "api", "readable_count": 2, "credentials": ["db", "cache"], "entries": [
                {"credential": "db", "mode": "render",
                 "source": {"kind": "import-env", "holder": "api", "env_path": "/srv/api/.env"}},
                {"credential": "cache", "mode": "exec", "source": {"kind": "manual"}}
            ]}
        ])),
        ("POST", "/admin/v1/principals/codes") => {
            ok(json!({"code": "fixture-code-1", "expires_at": "2026-10-21T13:00:00Z"}))
        }
        ("GET", "/admin/v1/principals") => ok(json!([
            {"id": s.hld_id, "kind": "holder", "name": "api", "host": "h1",
             "fingerprint": "fp-b", "status": "pending"},
            {"id": s.adm_id, "kind": "admin", "name": "root", "host": "h0",
             "fingerprint": "fp-a", "status": "confirmed"}
        ])),
        _ => ok(json!({})),
    }
}

async fn fallback(State(s): State<Fake>, method: Method, uri: Uri, body: Bytes) -> Response {
    let parsed = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
    if let Ok(mut seen) = s.seen.lock() {
        seen.push((method.to_string(), uri.path().to_string(), parsed));
    }
    canned(&s, method.as_str(), uri.path())
}

struct Fixture {
    client: AdminClient,
    seen: Arc<Mutex<Recorded>>,
    api_principal: String,
    adm_id: String,
    hld_id: String,
}

async fn fixture(rotate: bool) -> Fixture {
    let state = Fake {
        seen: Arc::new(Mutex::new(Vec::new())),
        rotate: Arc::new(AtomicBool::new(rotate)),
        api_principal: PrincipalId::new(PrincipalKind::Holder).as_str().to_string(),
        adm_id: PrincipalId::new(PrincipalKind::Admin).as_str().to_string(),
        hld_id: PrincipalId::new(PrincipalKind::Holder).as_str().to_string(),
    };
    let seen = state.seen.clone();
    let (api_principal, adm_id, hld_id) = (
        state.api_principal.clone(),
        state.adm_id.clone(),
        state.hld_id.clone(),
    );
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
    Fixture {
        client,
        seen,
        api_principal,
        adm_id,
        hld_id,
    }
}

async fn run(f: &mut Fixture, args: &[&str]) -> (Result<(), CliError>, String) {
    let mut argv = vec!["cred-mgr", "holders"];
    argv.extend_from_slice(args);
    let Command::Holders(parsed) = Cli::try_parse_from(argv).unwrap().command else {
        panic!("not a holders command");
    };
    let mut out = Vec::new();
    let mut input = std::io::Cursor::new(Vec::new());
    let result = cred_mgr_cli::cmd::holders::run_holders(&mut f.client, parsed, &mut out, &mut input).await;
    (result, String::from_utf8(out).unwrap())
}

fn recorded(f: &Fixture) -> Recorded {
    f.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, path, _)| path != "/v1/token")
        .cloned()
        .collect()
}

fn entry(method: &str, path: &str, body: Value) -> (String, String, Value) {
    (method.to_string(), path.to_string(), body)
}

#[tokio::test]
async fn add_posts_holder_record() {
    let mut f = fixture(false).await;
    let (result, out) = run(
        &mut f,
        &[
            "add",
            "api",
            "--host",
            "h1",
            "--kind",
            "service",
            "--env-path",
            "/srv/api/.env",
            "--mode",
            "render",
        ],
    )
    .await;
    result.unwrap();
    assert_eq!(out, "added holder api\n");
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/holders",
            json!({"name": "api", "host": "h1", "kind": "service", "env_path": "/srv/api/.env",
                   "mode": "render", "reload_cmd": null, "health_cmd": null,
                   "principal_id": null})
        )]
    );
}

#[tokio::test]
async fn add_rejects_bad_name_without_request() {
    let mut f = fixture(false).await;
    let (result, out) = run(
        &mut f,
        &[
            "add",
            "Bad Name",
            "--host",
            "h1",
            "--kind",
            "profile",
            "--env-path",
            "/x",
            "--mode",
            "exec",
        ],
    )
    .await;
    assert!(matches!(result, Err(CliError::Input(_))));
    assert_eq!(out, "");
    assert!(recorded(&f).is_empty());
}

#[tokio::test]
async fn list_sorts_by_name() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["list"]).await;
    result.unwrap();
    assert_eq!(
        out,
        format!(
            "api h1 service render /srv/api/.env principal={}\nworker h2 profile exec /home/w/.env principal=-\n",
            f.api_principal
        )
    );
    assert_eq!(recorded(&f), vec![entry("GET", "/admin/v1/holders", Value::Null)]);
}

#[tokio::test]
async fn remove_deletes_holder() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["remove", "api"]).await;
    result.unwrap();
    assert_eq!(out, "removed holder api\n");
    assert_eq!(
        recorded(&f),
        vec![entry("DELETE", "/admin/v1/holders/api", Value::Null)]
    );
}

#[tokio::test]
async fn remove_missing_returns_api_error() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["remove", "missing"]).await;
    let Err(CliError::Api(body)) = result else {
        panic!("expected api error");
    };
    assert_eq!(body.code, "not_found");
    assert_eq!(out, "");
}

#[tokio::test]
async fn grant_defaults_to_render() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["grant", "api", "db"]).await;
    result.unwrap();
    assert_eq!(out, "granted db to api\n");
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/grants",
            json!({"holder": "api", "credential": "db", "mode": "render"})
        )]
    );
}

#[tokio::test]
async fn grant_exec_mode() {
    let mut f = fixture(false).await;
    let (result, _) = run(&mut f, &["grant", "api", "db", "--mode", "exec"]).await;
    result.unwrap();
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/grants",
            json!({"holder": "api", "credential": "db", "mode": "exec"})
        )]
    );
}

#[tokio::test]
async fn grant_rejects_bad_credential_name() {
    let mut f = fixture(false).await;
    let (result, _) = run(&mut f, &["grant", "api", "Bad Name"]).await;
    assert!(matches!(result, Err(CliError::Input(_))));
    assert!(recorded(&f).is_empty());
}

#[tokio::test]
async fn revoke_recommends_rotation() {
    let mut f = fixture(true).await;
    let (result, out) = run(&mut f, &["revoke", "api", "db"]).await;
    result.unwrap();
    assert_eq!(out, "revoked db from api\nrotate recommended: db\n");
    assert_eq!(
        recorded(&f),
        vec![entry("DELETE", "/admin/v1/grants/api/db", Value::Null)]
    );
}

#[tokio::test]
async fn revoke_without_rotation() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["revoke", "api", "db"]).await;
    result.unwrap();
    assert_eq!(out, "revoked db from api\n");
}

#[tokio::test]
async fn inventory_sorts_by_holder() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["inventory"]).await;
    result.unwrap();
    assert_eq!(
        out,
        "api readable=2 db,cache\n  db mode=render source=import-env holder=api env_path=/srv/api/.env\n  \
         cache mode=exec source=manual\nworker readable=0 -\n"
    );
}

#[tokio::test]
async fn enroll_code_posts_kind_and_name() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["enroll-code", "holder", "api"]).await;
    result.unwrap();
    assert_eq!(out, "code fixture-code-1\nexpires 2026-10-21T13:00:00Z\n");
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            "/admin/v1/principals/codes",
            json!({"kind": "holder", "name": "api"})
        )]
    );
}

#[tokio::test]
async fn enroll_code_rejects_bad_name() {
    let mut f = fixture(false).await;
    let (result, _) = run(&mut f, &["enroll-code", "admin", "Bad Name"]).await;
    assert!(matches!(result, Err(CliError::Input(_))));
    assert!(recorded(&f).is_empty());
}

#[tokio::test]
async fn enroll_code_unknown_kind_fails_to_parse() {
    assert!(Cli::try_parse_from(["cred-mgr", "holders", "enroll-code", "robot", "x"]).is_err());
}

#[tokio::test]
async fn principals_list_sorts_by_id() {
    let mut f = fixture(false).await;
    let (result, out) = run(&mut f, &["principals", "list"]).await;
    result.unwrap();
    let mut lines = [
        format!("{} holder api h1 pending fp-b", f.hld_id),
        format!("{} admin root h0 confirmed fp-a", f.adm_id),
    ];
    lines.sort();
    assert_eq!(out, format!("{}\n{}\n", lines[0], lines[1]));
}

#[tokio::test]
async fn principals_confirm_posts_fingerprint() {
    let mut f = fixture(false).await;
    let id = f.adm_id.clone();
    let (result, out) = run(&mut f, &["principals", "confirm", &id, "fp1"]).await;
    result.unwrap();
    assert_eq!(out, format!("confirmed {id}\n"));
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            &format!("/admin/v1/principals/{id}/confirm"),
            json!({"fingerprint": "fp1"})
        )]
    );
}

#[tokio::test]
async fn principals_revoke_posts_without_body() {
    let mut f = fixture(false).await;
    let id = f.hld_id.clone();
    let (result, out) = run(&mut f, &["principals", "revoke", &id]).await;
    result.unwrap();
    assert_eq!(out, format!("revoked {id}\n"));
    assert_eq!(
        recorded(&f),
        vec![entry(
            "POST",
            &format!("/admin/v1/principals/{id}/revoke"),
            Value::Null
        )]
    );
}

#[tokio::test]
async fn principals_revoke_rejects_bad_id() {
    let mut f = fixture(false).await;
    let (result, _) = run(&mut f, &["principals", "revoke", "adm_bad"]).await;
    assert!(matches!(result, Err(CliError::Input(_))));
    assert!(recorded(&f).is_empty());
}
