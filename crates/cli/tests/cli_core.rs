use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::CommandFactory;
use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::commands::{Cli, enroll_with_signer, read_secret};
use cred_mgr_cli::config::{CliConfig, KeyConfig, default_config_path};
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::jwk::{PublicJwk, jwk_thumbprint};
use cred_mgr_crypto::sign::{KeyAlg, Signer, generate_keypair};
use cred_mgr_protocol::api::{EnrollResponse, EnrollStatus, TokenResponse};
use cred_mgr_protocol::assertion::{ReplayCache, verify_assertion};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, verify_dpop_proof};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::server::serve_on;
use cred_mgr_vault::tls::{client_trust_pem, init_ca, server_config};
use serde_json::{Value, json};
use time::OffsetDateTime;

#[derive(Clone)]
struct Fake {
    base: String,
    jwk: PublicJwk,
    principal: PrincipalId,
    cache: Arc<Mutex<ReplayCache>>,
    tokens: Arc<AtomicUsize>,
    expires_in: u64,
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"code": "unauthorized", "message": "unauthorized"})),
    )
        .into_response()
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

async fn token(
    State(s): State<Fake>,
    headers: HeaderMap,
    Form(form): Form<std::collections::HashMap<String, String>>,
) -> Response {
    let now = OffsetDateTime::now_utc();
    let grant_ok =
        form.get("grant_type").map(String::as_str) == Some("urn:ietf:params:oauth:grant-type:jwt-bearer");
    let assertion = form.get("assertion").cloned().unwrap_or_default();
    let Ok(mut cache) = s.cache.lock() else {
        return unauthorized();
    };
    let proof = verify_dpop_proof(
        header(&headers, "dpop"),
        "POST",
        &format!("{}/v1/token", s.base),
        now,
        &mut cache,
        None,
    );
    let claims = verify_assertion(&assertion, &s.jwk, AUD_ADMIN, now, &mut cache);
    let proof_ok = proof.is_ok_and(|t| t == jwk_thumbprint(&s.jwk));
    let sub_ok = claims.is_ok_and(|c| c.sub == s.principal.as_str());
    if !(grant_ok && proof_ok && sub_ok) {
        return unauthorized();
    }
    s.tokens.fetch_add(1, Ordering::SeqCst);
    Json(TokenResponse {
        access_token: "fixture-at-1".into(),
        token_type: "DPoP".into(),
        expires_in: s.expires_in,
    })
    .into_response()
}

async fn ping(State(s): State<Fake>, headers: HeaderMap) -> Response {
    let Ok(mut cache) = s.cache.lock() else {
        return unauthorized();
    };
    let proof = verify_dpop_proof(
        header(&headers, "dpop"),
        "GET",
        &format!("{}/admin/v1/ping", s.base),
        OffsetDateTime::now_utc(),
        &mut cache,
        Some(&access_token_hash("fixture-at-1")),
    );
    if header(&headers, "authorization") != "DPoP fixture-at-1" || proof.is_err() {
        return unauthorized();
    }
    Json(json!({"ok": true})).into_response()
}

async fn echo(Json(v): Json<Value>) -> Json<Value> {
    Json(v)
}

async fn missing() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"code": "not_found", "message": "not found"})),
    )
        .into_response()
}

async fn teapot() -> Response {
    (StatusCode::IM_A_TEAPOT, "nope").into_response()
}

async fn conflict() -> Response {
    (StatusCode::CONFLICT, Json(json!({"broken_seq": 7}))).into_response()
}

async fn empty() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn spawn(router: impl FnOnce(&str) -> Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = router(&base);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

struct Fixture {
    base: String,
    client: AdminClient,
    tokens: Arc<AtomicUsize>,
}

async fn fixture(expires_in: u64) -> Fixture {
    let key = generate_keypair(KeyAlg::EdDsa);
    let jwk = key.public_jwk();
    let principal = PrincipalId::new(PrincipalKind::Admin);
    let tokens = Arc::new(AtomicUsize::new(0));
    let counter = tokens.clone();
    let p = principal.clone();
    let base = spawn(move |base| {
        let state = Fake {
            base: base.to_string(),
            jwk,
            principal: p,
            cache: Arc::new(Mutex::new(ReplayCache::new())),
            tokens: counter,
            expires_in,
        };
        Router::new()
            .route("/v1/token", post(token))
            .route("/admin/v1/ping", get(ping))
            .route("/admin/v1/echo", post(echo))
            .route("/admin/v1/missing", get(missing))
            .route("/admin/v1/teapot", get(teapot))
            .route("/admin/v1/conflict", post(conflict))
            .route("/admin/v1/empty", post(empty))
            .with_state(state)
    })
    .await;
    let client = AdminClient::with_base_url_for_tests(&base, Box::new(key), principal).unwrap();
    Fixture { base, client, tokens }
}

#[tokio::test]
async fn token_is_fetched_and_cached() {
    let mut f = fixture(3600).await;
    assert_eq!(f.client.token().await.unwrap(), "fixture-at-1");
    for _ in 0..2 {
        let v: Value = f
            .client
            .request::<Value, ()>(reqwest::Method::GET, "/admin/v1/ping", None)
            .await
            .unwrap();
        assert_eq!(v, json!({"ok": true}));
    }
    assert_eq!(f.tokens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn short_lived_token_is_refetched() {
    let mut f = fixture(20).await;
    for _ in 0..2 {
        let v: Value = f
            .client
            .request::<Value, ()>(reqwest::Method::GET, "/admin/v1/ping", None)
            .await
            .unwrap();
        assert_eq!(v, json!({"ok": true}));
    }
    assert_eq!(f.tokens.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn trailing_slash_in_base_is_removed() {
    let f = fixture(3600).await;
    let key = generate_keypair(KeyAlg::EdDsa);
    let url = format!("{}/", f.base);
    let mut client =
        AdminClient::with_base_url_for_tests(&url, Box::new(key), PrincipalId::new(PrincipalKind::Admin))
            .unwrap();
    assert!(matches!(client.token().await, Err(CliError::Api(_))));
}

#[tokio::test]
async fn requests_map_bodies_and_errors() {
    let mut f = fixture(3600).await;
    let echoed: Value = f
        .client
        .request(reqwest::Method::POST, "/admin/v1/echo", Some(&json!({"a": 1})))
        .await
        .unwrap();
    assert_eq!(echoed, json!({"a": 1}));

    let err = f
        .client
        .request::<Value, ()>(reqwest::Method::GET, "/admin/v1/missing", None)
        .await;
    assert!(matches!(err, Err(CliError::Api(ref b)) if b.code == "not_found"));

    let err = f
        .client
        .request::<Value, ()>(reqwest::Method::GET, "/admin/v1/teapot", None)
        .await;
    assert!(matches!(err, Err(CliError::Api(ref b)) if b.code == "http_418"));

    let unit = f
        .client
        .request::<(), ()>(reqwest::Method::POST, "/admin/v1/empty", None)
        .await;
    assert!(unit.is_ok());

    let raw = f
        .client
        .request_raw::<()>(reqwest::Method::POST, "/admin/v1/conflict", None)
        .await
        .unwrap();
    assert_eq!(raw, (409, json!({"broken_seq": 7})));
}

#[tokio::test]
async fn unknown_key_is_unauthorized() {
    let f = fixture(3600).await;
    let other = generate_keypair(KeyAlg::EdDsa);
    let mut client = AdminClient::with_base_url_for_tests(
        &f.base,
        Box::new(other),
        PrincipalId::new(PrincipalKind::Admin),
    )
    .unwrap();
    let err = client.token().await;
    assert!(matches!(err, Err(CliError::Api(ref b)) if b.code == "unauthorized"));
}

#[test]
fn bad_url_or_pem_is_a_config_error() {
    let make = |url: &str, pem: Option<&str>| {
        AdminClient::with_base_url(
            url,
            Box::new(generate_keypair(KeyAlg::EdDsa)),
            PrincipalId::new(PrincipalKind::Admin),
            pem,
        )
    };
    assert!(matches!(
        make("http://127.0.0.1:1", Some("not a pem")),
        Err(CliError::Config(_))
    ));
    assert!(matches!(make("not a url", None), Err(CliError::Config(_))));
    assert!(matches!(
        make("ftp://host.example", None),
        Err(CliError::Config(_))
    ));
}

fn write_config(dir: &Path, text: &str) -> PathBuf {
    let path = dir.join("cli.toml");
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn config_loads_and_validates() {
    let dir = tempfile::TempDir::new().unwrap();
    let principal = PrincipalId::new(PrincipalKind::Admin);
    let full = format!(
        "admin_url = \"https://vault.example:8443\"\nprincipal = \"{}\"\nca_pem = \"/path/ca.pem\"\nkey = {{ kind = \"file\", path = \"/path/key.json\" }}\n",
        principal.as_str()
    );
    let cfg = CliConfig::load(&write_config(dir.path(), &full)).unwrap();
    assert_eq!(cfg.admin_url, "https://vault.example:8443");
    assert_eq!(cfg.principal, principal);
    assert_eq!(cfg.ca_pem, Some(PathBuf::from("/path/ca.pem")));
    assert_eq!(
        cfg.key,
        KeyConfig::File {
            path: PathBuf::from("/path/key.json")
        }
    );

    let piv = format!(
        "admin_url = \"https://vault.example\"\nprincipal = \"{}\"\nca_pem = \"/path/ca.pem\"\nkey = {{ kind = \"piv\" }}\n",
        principal.as_str()
    );
    let cfg = CliConfig::load(&write_config(dir.path(), &piv)).unwrap();
    assert_eq!(cfg.key, KeyConfig::Piv);
    assert_eq!(cfg.ca_pem, Some(PathBuf::from("/path/ca.pem")));

    let bad = [
        piv.replace("ca_pem = \"/path/ca.pem\"\n", ""),
        piv.replace("https", "http"),
        format!("{piv}extra = 1\n"),
        piv.replace(principal.as_str(), "adm_bad"),
        piv.replace("piv", "hsm"),
    ];
    for text in bad {
        let res = CliConfig::load(&write_config(dir.path(), &text));
        assert!(matches!(res, Err(CliError::Config(_))), "{text}");
    }
    let missing = CliConfig::load(&dir.path().join("absent.toml"));
    assert!(matches!(missing, Err(CliError::Config(_))));
}

#[test]
fn default_path_is_under_home() {
    assert_eq!(
        default_config_path(Path::new("/home/fixture")),
        PathBuf::from("/home/fixture/.config/cred-mgr/cli.toml")
    );
}

async fn enroll_server(status: StatusCode, expected: PublicJwk, id: PrincipalId) -> (String, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca = init_ca("fixture CA").unwrap();
    let router = {
        Router::new().route(
            "/v1/enroll",
            post(move |Json(req): Json<Value>| {
                let expected = expected.clone();
                let id = id.clone();
                async move {
                    if status != StatusCode::OK || req["public_jwk"] != json!(expected) {
                        let body = ErrorBody {
                            code: "bad_request".into(),
                            message: "bad request".into(),
                        };
                        return (StatusCode::BAD_REQUEST, Json(json!(body))).into_response();
                    }
                    Json(EnrollResponse {
                        principal_id: id,
                        fingerprint: "fp".into(),
                        status: EnrollStatus::Pending,
                    })
                    .into_response()
                }
            }),
        )
    };
    tokio::spawn(serve_on(
        listener,
        router,
        server_config(&ca, &["127.0.0.1".to_string()]).unwrap(),
    ));
    (format!("https://127.0.0.1:{port}"), client_trust_pem(&ca))
}

#[tokio::test]
async fn enroll_posts_the_public_key() {
    let key = generate_keypair(KeyAlg::EdDsa);
    let id = PrincipalId::new(PrincipalKind::Admin);
    let (base, trust) = enroll_server(StatusCode::OK, key.public_jwk(), id.clone()).await;
    let got = enroll_with_signer(&base, Some(&trust), "code-1", &key, "host-1")
        .await
        .unwrap();
    assert_eq!(
        got,
        EnrollResponse {
            principal_id: id.clone(),
            fingerprint: "fp".into(),
            status: EnrollStatus::Pending,
        }
    );

    let other = generate_keypair(KeyAlg::EdDsa);
    let res = enroll_with_signer(&base, Some(&trust), "code-1", &other, "host-1").await;
    assert!(matches!(res, Err(CliError::Api(_))));

    let (failing, failing_trust) = enroll_server(StatusCode::BAD_REQUEST, key.public_jwk(), id).await;
    let res = enroll_with_signer(&failing, Some(&failing_trust), "code-1", &key, "host-1").await;
    assert!(matches!(res, Err(CliError::Api(_))));
}

#[test]
fn read_secret_strips_one_line_ending() {
    let read = |text: &str| read_secret(&mut std::io::Cursor::new(text.as_bytes().to_vec()));
    assert_eq!(&**read("fixture-secret-1\n").unwrap(), "fixture-secret-1");
    assert_eq!(&**read("x\r\n").unwrap(), "x");
    assert!(matches!(read("\n"), Err(CliError::Input(_))));
    assert!(matches!(read(""), Err(CliError::Input(_))));
}

#[test]
fn load_signer_opens_plain_key_files() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("key.json");
    let created = create_key_file(&path, KeyAlg::EdDsa, None).unwrap();
    let signer = cred_mgr_cli::commands::load_signer(&KeyConfig::File { path: path.clone() }).unwrap();
    assert_eq!(signer.public_jwk(), created.public_jwk());

    let missing = cred_mgr_cli::commands::load_signer(&KeyConfig::File {
        path: dir.path().join("absent.json"),
    });
    assert!(matches!(missing, Err(CliError::Key(_))));
}

#[test]
fn command_tree_is_well_formed() {
    let cmd = <Cli as CommandFactory>::command();
    cmd.clone().debug_assert();
    let names: Vec<String> = cmd.get_subcommands().map(|c| c.get_name().to_string()).collect();
    for expected in ["enroll", "credentials", "holders", "system"] {
        assert!(names.iter().any(|n| n == expected), "{expected}");
    }
    assert!(<Cli as clap::Parser>::try_parse_from(["cred-mgr", "bogus"]).is_err());
}
