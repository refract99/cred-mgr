use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{RawQuery, State};
use axum::routing::post;
use axum::{Json, Router};
use clap::Parser;
use cred_mgr_agent::cmd::import_env::{
    KindOverrides, classify_entry, run_import_env, run_import_env_with, value_looks_secret,
};
use cred_mgr_agent::commands::{Cli, Command};
use cred_mgr_agent::config::{AgentConfig, AgentError, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{DeliveryMode, EntryKind, ImportRequest, ImportResult, TokenResponse};
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;

type Shared = Arc<Mutex<Vec<ImportRequest>>>;

static QUERIES: Mutex<Vec<String>> = Mutex::new(Vec::new());

async fn token_route() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-2".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

async fn import_route(
    State(s): State<Shared>,
    RawQuery(query): RawQuery,
    Json(req): Json<ImportRequest>,
) -> Json<ImportResult> {
    QUERIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(query.unwrap_or_default());
    s.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(req);
    Json(ImportResult {
        created: Vec::new(),
        deduped: Vec::new(),
        conflicts: Vec::new(),
    })
}

async fn start() -> (Shared, String) {
    let shared: Shared = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route("/v1/holders/h2/import", post(import_route))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (shared, format!("http://{addr}"))
}

fn context(dir: &Path, base: &str) -> HolderContext {
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h2").expect("name");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join("live/.env"),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        health_listen: None,
    };
    HolderContext {
        agent: AgentConfig {
            vault_url: base.to_string(),
            ca_pem: None,
            systemd_creds: None,
            notify: None,
            holders: vec![holder.clone()],
            scan_roots: Vec::new(),
        },
        holder,
        identity: HolderIdentity {
            holder: name,
            principal: PrincipalId::new(PrincipalKind::Holder),
            signer,
        },
        client: VaultClient::with_base_url(base, None).expect("client"),
    }
}

const ENV_TEXT: &str =
    "DATABASE_URL=postgres://u:fixture-pw@h/db\nPORT=8080\nSERVICE_URL=https://example.test/x\n";

fn names(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn posted_kinds(shared: &Shared) -> Vec<EntryKind> {
    let reqs = shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    reqs.iter()
        .flat_map(|r| r.entries.iter().map(|e| e.kind))
        .collect()
}

#[test]
fn value_looks_secret_hard_cases() {
    for value in [
        "postgres://u:fixture-pw@h/db",
        "redis://:fixture-pw@h:6379",
        "sk-fixture",
        "ghp_fixture",
        "xoxb-fixture",
        "AKIAFIXTURE",
        "-----BEGIN PRIVATE KEY-----",
        "Fx7aB9kQ2mZ8pL4vR6tY1wE3sD5gH0jN",
    ] {
        assert!(value_looks_secret(value), "{value}");
    }
    for value in [
        "8080",
        "debug",
        "https://example.test/path",
        "postgres://u@h/db",
        "/var/lib/fixture/data/store/0123456789",
        "true",
        "",
    ] {
        assert!(!value_looks_secret(value), "{value}");
    }
}

#[test]
fn classify_entry_hard_cases() {
    let default = KindOverrides::default();
    assert_eq!(
        classify_entry("DATABASE_URL", "postgres://u:fixture-pw@h/db", &default),
        EntryKind::Secret
    );
    assert_eq!(
        classify_entry("DATABASE_HOST", "db.example.test", &default),
        EntryKind::Setting
    );
    assert_eq!(classify_entry("API_KEY", "x", &default), EntryKind::Secret);
    let overrides = KindOverrides {
        secret: names(&["PORT"]),
        setting: names(&["DATABASE_URL", "API_KEY"]),
    };
    assert_eq!(
        classify_entry("DATABASE_URL", "postgres://u:fixture-pw@h/db", &overrides),
        EntryKind::Setting
    );
    assert_eq!(classify_entry("API_KEY", "x", &overrides), EntryKind::Setting);
    assert_eq!(classify_entry("PORT", "8080", &overrides), EntryKind::Secret);
}

#[tokio::test]
async fn import_classifies_by_value() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base);
    let src = dir.path().join("src.env");
    std::fs::write(&src, ENV_TEXT).expect("write");
    let mut out: Vec<u8> = Vec::new();
    run_import_env(&ctx, &src, &mut out).await.expect("import");
    assert_eq!(
        posted_kinds(&shared),
        vec![EntryKind::Secret, EntryKind::Setting, EntryKind::Setting]
    );
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.starts_with("DATABASE_URL secret\nPORT setting\nSERVICE_URL setting\n"));
    assert!(!text.contains("fixture-pw"));
}

#[tokio::test]
async fn import_sends_absolute_env_path() {
    let (_shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base);
    let src = dir.path().join("with space.env");
    std::fs::write(&src, ENV_TEXT).expect("write");
    let mut out: Vec<u8> = Vec::new();
    run_import_env(&ctx, &src, &mut out).await.expect("import");
    let want = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("env_path", &src.to_string_lossy())
        .finish();
    assert!(want.contains("with+space.env"));
    let queries = QUERIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(queries.contains(&want), "{queries:?}");
}

#[tokio::test]
async fn import_applies_overrides() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base);
    let src = dir.path().join("src.env");
    std::fs::write(&src, ENV_TEXT).expect("write");
    let overrides = KindOverrides {
        secret: names(&["SERVICE_URL"]),
        setting: names(&["DATABASE_URL"]),
    };
    let mut out: Vec<u8> = Vec::new();
    run_import_env_with(&ctx, &src, &overrides, &mut out)
        .await
        .expect("import");
    assert_eq!(
        posted_kinds(&shared),
        vec![EntryKind::Setting, EntryKind::Setting, EntryKind::Secret]
    );
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.starts_with("DATABASE_URL setting\nPORT setting\nSERVICE_URL secret\n"));
}

#[tokio::test]
async fn import_rejects_bad_overrides_before_any_request() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base);
    let src = dir.path().join("src.env");
    std::fs::write(&src, ENV_TEXT).expect("write");

    let both = KindOverrides {
        secret: names(&["PORT"]),
        setting: names(&["PORT"]),
    };
    let mut out: Vec<u8> = Vec::new();
    let err = run_import_env_with(&ctx, &src, &both, &mut out).await;
    assert!(matches!(
        &err,
        Err(AgentError::Config(m)) if m == "PORT is in both --secret and --setting"
    ));
    assert!(out.is_empty());

    let missing = KindOverrides {
        secret: names(&["NOPE"]),
        setting: Vec::new(),
    };
    let err = run_import_env_with(&ctx, &src, &missing, &mut out).await;
    assert!(matches!(
        &err,
        Err(AgentError::Config(m)) if *m == format!("override NOPE is not in {}", src.display())
    ));
    assert!(out.is_empty());
    assert!(posted_kinds(&shared).is_empty());
}

#[test]
fn cli_parses_import_overrides() {
    let cli = Cli::try_parse_from([
        "cred-mgr-agent",
        "import-env",
        "--holder",
        "h2",
        "--setting",
        "DATABASE_URL",
        "--secret",
        "PORT",
        "--secret",
        "LOG_LEVEL",
        "/x/.env",
    ])
    .expect("parse");
    assert_eq!(
        cli.command,
        Command::ImportEnv {
            holder: "h2".into(),
            path: "/x/.env".into(),
            secret: names(&["PORT", "LOG_LEVEL"]),
            setting: names(&["DATABASE_URL"]),
        }
    );
}
