use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use common::fake_creds;
use cred_mgr_agent::commands::{Cli, Command, dispatch};
use cred_mgr_agent::config::{AgentConfig, AgentError, expand_tilde};
use cred_mgr_agent::identity::{HolderIdentity, VaultClient};
use cred_mgr_agent::wrap;
use cred_mgr_crypto::file_signer::{FileSigner, create_key_file};
use cred_mgr_crypto::jwk::PublicJwk;
use cred_mgr_crypto::sign::{KeyAlg, Signer};
use cred_mgr_protocol::api::{
    BundleEntry, DeliveryMode, EnrollRequest, EnrollResponse, EnrollStatus, EntryKind, HolderBundle,
    TokenResponse,
};
use cred_mgr_protocol::assertion::{ReplayCache, verify_assertion};
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{access_token_hash, verify_dpop_proof};
use cred_mgr_protocol::errors::ErrorBody;
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use serde::Deserialize;
use tempfile::TempDir;
use time::OffsetDateTime;

mod common;

const EXAMPLE_TOML: &str = r#"
vault_url = "https://127.0.0.1:8443"
ca_pem = "~/.config/cred-mgr/vault-ca.pem"

[[holders]]
name = "example"
key_dir = "~/.config/cred-mgr/holders/example"
env_path = "/srv/example/.env"
mode = "render"
reload_cmd = "systemctl --user reload example.service"
health_cmd = "systemctl --user is-active example.service"
"#;

#[derive(Default)]
struct Fake {
    enroll: Vec<EnrollRequest>,
    principal: Option<PrincipalId>,
    jwk: Option<PublicJwk>,
    token_calls: u32,
    expires_in: u64,
    replay: ReplayCache,
    addr: Option<SocketAddr>,
}

type Shared = Arc<Mutex<Fake>>;

fn lock(s: &Shared) -> std::sync::MutexGuard<'_, Fake> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unauthorized() -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorBody {
            code: "unauthorized".into(),
            message: "x".into(),
        }),
    )
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    assertion: String,
}

async fn enroll_route(State(s): State<Shared>, Json(req): Json<EnrollRequest>) -> Json<EnrollResponse> {
    let mut f = lock(&s);
    f.enroll.push(req);
    let principal_id = f
        .principal
        .clone()
        .unwrap_or_else(|| PrincipalId::new(PrincipalKind::Holder));
    Json(EnrollResponse {
        principal_id,
        fingerprint: "fp-fixture".into(),
        status: EnrollStatus::Pending,
    })
}

async fn token_route(
    State(s): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Result<Json<TokenResponse>, (StatusCode, Json<ErrorBody>)> {
    let mut f = lock(&s);
    let now = OffsetDateTime::now_utc();
    let dpop = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unauthorized)?;
    let jwk = f.jwk.clone().ok_or_else(unauthorized)?;
    let addr = f.addr.ok_or_else(unauthorized)?;
    if form.grant_type != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
        return Err(unauthorized());
    }
    let mut replay = std::mem::take(&mut f.replay);
    let ok = verify_assertion(&form.assertion, &jwk, AUD_AGENT, now, &mut replay).is_ok()
        && verify_dpop_proof(
            dpop,
            "POST",
            &format!("http://{addr}/v1/token"),
            now,
            &mut replay,
            None,
        )
        .is_ok();
    f.replay = replay;
    if !ok {
        return Err(unauthorized());
    }
    f.token_calls += 1;
    Ok(Json(TokenResponse {
        access_token: "tok-fixture-1".into(),
        token_type: "DPoP".into(),
        expires_in: f.expires_in,
    }))
}

fn fixture_bundle() -> HolderBundle {
    HolderBundle {
        version: 3,
        entries: vec![BundleEntry {
            name: "FIXTURE_KEY".into(),
            kind: EntryKind::Setting,
            value: "fixture-value".into(),
        }],
        env: BTreeMap::from([("FIXTURE_KEY".to_string(), "fixture-value".to_string())]),
    }
}

async fn bundle_route(
    State(s): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<HolderBundle>, (StatusCode, Json<ErrorBody>)> {
    let mut f = lock(&s);
    let now = OffsetDateTime::now_utc();
    let auth = headers.get("Authorization").and_then(|v| v.to_str().ok());
    let dpop = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unauthorized)?;
    let addr = f.addr.ok_or_else(unauthorized)?;
    let mut replay = std::mem::take(&mut f.replay);
    let ok = auth == Some("DPoP tok-fixture-1")
        && verify_dpop_proof(
            dpop,
            "GET",
            &format!("http://{addr}/v1/holders/h1/bundle"),
            now,
            &mut replay,
            Some(&access_token_hash("tok-fixture-1")),
        )
        .is_ok();
    f.replay = replay;
    if ok {
        Ok(Json(fixture_bundle()))
    } else {
        Err(unauthorized())
    }
}

async fn forbidden_route() -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorBody {
            code: "forbidden".into(),
            message: "x".into(),
        }),
    )
}

async fn no_content_route() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn spawn() -> (Shared, SocketAddr) {
    let shared: Shared = Arc::new(Mutex::new(Fake {
        expires_in: 300,
        ..Fake::default()
    }));
    let app = Router::new()
        .route("/v1/enroll", post(enroll_route))
        .route("/v1/token", post(token_route))
        .route("/v1/holders/h1/bundle", get(bundle_route))
        .route("/v1/forbidden", get(forbidden_route))
        .route("/v1/empty", post(no_content_route))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    lock(&shared).addr = Some(addr);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (shared, addr)
}

fn holder(name: &str) -> HolderName {
    HolderName::parse(name).expect("holder name")
}

fn identity(dir: &Path, shared: &Shared) -> HolderIdentity {
    std::fs::create_dir_all(dir).expect("mkdir");
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let principal = PrincipalId::new(PrincipalKind::Holder);
    {
        let mut f = lock(shared);
        f.jwk = Some(signer.public_jwk());
        f.principal = Some(principal.clone());
    }
    HolderIdentity {
        holder: holder("h1"),
        principal,
        signer,
    }
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
}

#[test]
fn config_parses_example_with_tilde_expansion() {
    let cfg = AgentConfig::from_toml(EXAMPLE_TOML, Some(Path::new("/home/fixture"))).expect("config");
    assert_eq!(
        cfg.ca_pem,
        Some(PathBuf::from("/home/fixture/.config/cred-mgr/vault-ca.pem"))
    );
    assert_eq!(cfg.holders.len(), 1);
    assert_eq!(cfg.holders[0].mode, DeliveryMode::Render);
    assert_eq!(
        cfg.holders[0].key_dir,
        PathBuf::from("/home/fixture/.config/cred-mgr/holders/example")
    );
    assert_eq!(cfg.holders[0].env_path, PathBuf::from("/srv/example/.env"));
    assert!(cfg.scan_roots.is_empty());
    assert!(cfg.holder("example").is_ok());
    assert!(matches!(cfg.holder("nope"), Err(AgentError::UnknownHolder(n)) if n == "nope"));
}

#[test]
fn config_rejects_invalid_input() {
    let bad_name = EXAMPLE_TOML.replace("name = \"example\"", "name = \"Bad Name\"");
    assert!(matches!(
        AgentConfig::from_toml(&bad_name, None),
        Err(AgentError::Config(_))
    ));
    let no_url = EXAMPLE_TOML.replace("vault_url = \"https://127.0.0.1:8443\"", "");
    assert!(matches!(
        AgentConfig::from_toml(&no_url, None),
        Err(AgentError::Config(_))
    ));
}

#[test]
fn expand_tilde_cases() {
    let home = Some(Path::new("/home/fixture"));
    assert_eq!(
        expand_tilde(Path::new("~/.config/x"), home),
        PathBuf::from("/home/fixture/.config/x")
    );
    assert_eq!(expand_tilde(Path::new("/etc/x"), home), PathBuf::from("/etc/x"));
    assert_eq!(expand_tilde(Path::new("~/x"), None), PathBuf::from("~/x"));
}

#[tokio::test]
async fn enroll_writes_key_and_principal() {
    let (shared, addr) = spawn().await;
    let tmp = TempDir::new().expect("tmp");
    let fake = fake_creds(tmp.path());
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None)
        .expect("client")
        .with_creds_bin(Some(fake.clone()));
    let dir = tmp.path().join("h1");
    let name = holder("h1");
    let resp = client
        .enroll("fixture-code-1", &name, &dir, "fixture-host")
        .await
        .expect("enroll");
    let recorded = lock(&shared).enroll[0].clone();
    assert_eq!(recorded.code, "fixture-code-1");
    assert_eq!(recorded.name, "h1");
    assert_eq!(recorded.host, "fixture-host");
    let signer = FileSigner::open_with_kek(
        &dir.join("key.json"),
        &wrap::load_or_create(&dir, Some(&fake)).expect("wrap"),
    )
    .expect("open");
    assert_eq!(
        recorded.public_jwk,
        serde_json::to_value(signer.public_jwk()).expect("json")
    );
    assert_eq!(mode_of(&dir.join("key.json")), 0o600);
    assert_eq!(mode_of(&dir.join("principal")), 0o600);
    assert_eq!(mode_of(&dir), 0o700);
    let text = std::fs::read_to_string(dir.join("principal")).expect("principal");
    assert_eq!(text, format!("{}\n", resp.principal_id.as_str()));
    let cfg = cred_mgr_agent::config::HolderConfig {
        name,
        key_dir: dir,
        env_path: tmp.path().join(".env"),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        health_listen: None,
    };
    let id = HolderIdentity::open_with_creds(&cfg, Some(&fake)).expect("identity");
    assert_eq!(id.principal, resp.principal_id);
}

#[tokio::test]
async fn enroll_twice_keeps_existing_key() {
    let (_shared, addr) = spawn().await;
    let tmp = TempDir::new().expect("tmp");
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None)
        .expect("client")
        .with_creds_bin(Some(fake_creds(tmp.path())));
    let dir = tmp.path().join("h1");
    let name = holder("h1");
    client.enroll("c", &name, &dir, "h").await.expect("first");
    let before = std::fs::read(dir.join("key.json")).expect("read");
    let err = client.enroll("c", &name, &dir, "h").await.expect_err("second");
    assert!(matches!(
        err,
        AgentError::Key(cred_mgr_crypto::file_signer::FileSignerError::Io(ref e))
            if e.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(std::fs::read(dir.join("key.json")).expect("read"), before);
}

#[tokio::test]
async fn token_is_cached_until_expiry_margin() {
    let (shared, addr) = spawn().await;
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None).expect("client");
    let tmp = TempDir::new().expect("tmp");
    let id = identity(&tmp.path().join("h1"), &shared);
    let a = client.token(&id).await.expect("first");
    let b = client.token(&id).await.expect("second");
    assert_eq!(a, "tok-fixture-1");
    assert_eq!(a, b);
    assert_eq!(lock(&shared).token_calls, 1);
}

#[tokio::test]
async fn short_lived_token_is_never_cached() {
    let (shared, addr) = spawn().await;
    lock(&shared).expires_in = 10;
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None).expect("client");
    let tmp = TempDir::new().expect("tmp");
    let id = identity(&tmp.path().join("h1"), &shared);
    client.token(&id).await.expect("first");
    client.token(&id).await.expect("second");
    assert_eq!(lock(&shared).token_calls, 2);
}

#[tokio::test]
async fn get_sends_dpop_bound_request() {
    let (shared, addr) = spawn().await;
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None).expect("client");
    let tmp = TempDir::new().expect("tmp");
    let id = identity(&tmp.path().join("h1"), &shared);
    let bundle: HolderBundle = client.get(&id, "/v1/holders/h1/bundle?x=1").await.expect("get");
    assert_eq!(bundle, fixture_bundle());
}

#[tokio::test]
async fn api_errors_and_empty_bodies() {
    let (shared, addr) = spawn().await;
    let client = VaultClient::with_base_url(&format!("http://{addr}"), None).expect("client");
    let tmp = TempDir::new().expect("tmp");
    let id = identity(&tmp.path().join("h1"), &shared);
    let err = client.get::<()>(&id, "/v1/forbidden").await.expect_err("403");
    assert!(matches!(err, AgentError::Api { status: 403, ref code } if code == "forbidden"));
    client
        .post::<(), _>(&id, "/v1/empty", &serde_json::json!({}))
        .await
        .expect("204");
}

#[test]
fn cli_parses_subcommands() {
    let cli = Cli::try_parse_from(["cred-mgr-agent", "watch", "--config", "/c.toml", "--holder", "h1"])
        .expect("watch");
    assert_eq!(cli.config, Some(PathBuf::from("/c.toml")));
    assert_eq!(cli.command, Command::Watch { holder: "h1".into() });
    let cli = Cli::try_parse_from(["cred-mgr-agent", "exec", "--holder", "h1", "--", "/bin/echo", "a"])
        .expect("exec");
    assert_eq!(
        cli.command,
        Command::Exec {
            holder: "h1".into(),
            command: vec!["/bin/echo".into(), "a".into()]
        }
    );
    let cli =
        Cli::try_parse_from(["cred-mgr-agent", "import-env", "--holder", "h1", "/x/.env"]).expect("import");
    assert_eq!(
        cli.command,
        Command::ImportEnv {
            holder: "h1".into(),
            path: PathBuf::from("/x/.env"),
            secret: vec![],
            setting: vec![]
        }
    );
    assert!(Cli::try_parse_from(["cred-mgr-agent", "exec", "--holder", "h1"]).is_err());
}

#[tokio::test]
async fn dispatch_unknown_holder() {
    let tmp = TempDir::new().expect("tmp");
    let path = tmp.path().join("agent.toml");
    std::fs::write(&path, EXAMPLE_TOML).expect("write");
    let cli = Cli::try_parse_from([
        "cred-mgr-agent",
        "render",
        "--config",
        path.to_str().expect("utf8"),
        "--holder",
        "nope",
    ])
    .expect("parse");
    assert!(matches!(dispatch(cli).await, Err(AgentError::UnknownHolder(_))));
}
