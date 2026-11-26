use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cred_mgr_agent::cmd::drift::run_drift;
use cred_mgr_agent::cmd::import_env::{classify_key, run_import_env};
use cred_mgr_agent::config::{AgentConfig, AgentError, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, HolderIdentity, VaultClient};
use cred_mgr_agent::scan::{parse_dotenv, scan_unmanaged};
use cred_mgr_crypto::file_signer::create_key_file;
use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::api::{
    BundleEntry, DeliveryMode, EntryKind, HolderBundle, ImportRequest, ImportResult, TokenResponse,
};
use cred_mgr_protocol::ids::{HolderName, PrincipalId, PrincipalKind};
use tempfile::TempDir;

#[derive(Default)]
struct Fake {
    imports: Vec<ImportRequest>,
    drift_bodies: Vec<String>,
    bundle: Option<HolderBundle>,
}

type Shared = Arc<Mutex<Fake>>;

fn lock(s: &Shared) -> std::sync::MutexGuard<'_, Fake> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn token_route() -> Json<TokenResponse> {
    Json(TokenResponse {
        access_token: "tok-fixture-1".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    })
}

async fn import_route(State(s): State<Shared>, Json(req): Json<ImportRequest>) -> Json<ImportResult> {
    lock(&s).imports.push(req);
    Json(served_result())
}

async fn bundle_route(State(s): State<Shared>) -> Json<HolderBundle> {
    Json(lock(&s).bundle.clone().expect("bundle"))
}

async fn drift_route(State(s): State<Shared>, body: String) -> StatusCode {
    lock(&s).drift_bodies.push(body);
    StatusCode::NO_CONTENT
}

fn served_result() -> ImportResult {
    ImportResult {
        created: vec!["DB_PASSWORD".into()],
        deduped: vec!["PORT".into()],
        conflicts: vec!["API_KEY".into()],
    }
}

async fn start() -> (Shared, String) {
    let shared: Shared = Arc::new(Mutex::new(Fake::default()));
    let app = Router::new()
        .route("/v1/token", post(token_route))
        .route("/v1/holders/h1/import", post(import_route))
        .route("/v1/holders/h1/bundle", get(bundle_route))
        .route("/v1/holders/h1/drift", post(drift_route))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (shared, format!("http://{addr}"))
}

fn context(dir: &Path, base: &str, scan_roots: Vec<PathBuf>) -> HolderContext {
    let signer = create_key_file(&dir.join("key.json"), KeyAlg::EdDsa, None).expect("key");
    let name = HolderName::parse("h1").expect("name");
    let holder = HolderConfig {
        name: name.clone(),
        key_dir: dir.to_path_buf(),
        env_path: dir.join("roots/live/.env"),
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
            scan_roots,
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

fn fixture_bundle() -> HolderBundle {
    let entry = |name: &str, value: &str| BundleEntry {
        name: name.into(),
        kind: EntryKind::Secret,
        value: value.into(),
    };
    HolderBundle {
        version: 1,
        entries: vec![
            entry("A", "fixture-secret-1"),
            entry("B", "fixture-secret-2"),
            entry("TOKEN", "fixture-secret-2"),
        ],
        env: BTreeMap::from([("PORT".to_string(), "8080".to_string())]),
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, text).expect("write");
}

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn classify_key_hard_cases() {
    for key in [
        "DATABASE_PASSWORD",
        "api_key",
        "GITHUB_TOKEN",
        "Private_Pem",
        "BASIC_AUTH",
    ] {
        assert_eq!(classify_key(key), EntryKind::Secret, "{key}");
    }
    for key in ["PORT", "LOG_LEVEL", "DATABASE_HOST"] {
        assert_eq!(classify_key(key), EntryKind::Setting, "{key}");
    }
}

#[test]
fn parse_dotenv_hard_case() {
    let text = "export A=1\nB='x $y'\nC=\"q\\\"r\\$s\"\nD=plain # note\n# c\n\nnoeq\nA=2\n";
    let want: Vec<(String, String)> = vec![
        ("A".into(), "2".into()),
        ("B".into(), "x $y".into()),
        ("C".into(), "q\"r$s".into()),
        ("D".into(), "plain".into()),
    ];
    assert_eq!(parse_dotenv(text), want);
}

#[tokio::test]
async fn import_posts_entries_and_reports_by_name() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base, Vec::new());
    let src = dir.path().join("src.env");
    write(
        &src,
        "DB_PASSWORD=fixture-secret-1\nPORT=8080\nAPI_KEY=fixture-secret-3\n",
    );
    let mut out: Vec<u8> = Vec::new();
    let result = run_import_env(&ctx, &src, &mut out).await.expect("import");
    assert_eq!(result, served_result());
    let recorded: Vec<(String, EntryKind, String)> = lock(&shared).imports[0]
        .entries
        .iter()
        .map(|e| (e.name.clone(), e.kind, e.value.clone()))
        .collect();
    assert_eq!(
        recorded,
        vec![
            ("DB_PASSWORD".into(), EntryKind::Secret, "fixture-secret-1".into()),
            ("PORT".into(), EntryKind::Setting, "8080".into()),
            ("API_KEY".into(), EntryKind::Secret, "fixture-secret-3".into()),
        ]
    );
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(
        text,
        "DB_PASSWORD secret\nPORT setting\nAPI_KEY secret\ncreated: 1, deduped: 1, conflicts: 1\nconflict: API_KEY\n"
    );
    assert!(!text.contains("fixture-secret-"));
    assert!(src.exists());
}

#[tokio::test]
async fn import_empty_file_posts_nothing() {
    let (shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base, Vec::new());
    let src = dir.path().join("empty.env");
    write(&src, "# nothing\n\n");
    let mut out: Vec<u8> = Vec::new();
    let result = run_import_env(&ctx, &src, &mut out).await.expect("import");
    assert!(result.created.is_empty() && result.deduped.is_empty() && result.conflicts.is_empty());
    assert!(lock(&shared).imports.is_empty());
}

#[tokio::test]
async fn import_missing_path_is_io_error() {
    let (_shared, base) = start().await;
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base, Vec::new());
    let mut out: Vec<u8> = Vec::new();
    let err = run_import_env(&ctx, &dir.path().join("absent.env"), &mut out).await;
    assert!(matches!(err, Err(AgentError::Io(_))));
}

#[tokio::test]
async fn drift_reports_names_only() {
    let (shared, base) = start().await;
    lock(&shared).bundle = Some(fixture_bundle());
    let dir = TempDir::new().expect("tmp");
    let roots = dir.path().join("roots");
    let ctx = context(dir.path(), &base, vec![roots.clone()]);
    write(
        &ctx.holder.env_path,
        "A=fixture-secret-1\nB=fixture-secret-9\nTOKEN=\"fixture-secret-2\"\nEXTRA=1\n",
    );
    write(&roots.join("app/.env"), "X=fixture-secret-4\n");
    write(&roots.join(".git/.env"), "X=fixture-secret-5\n");
    let mut out: Vec<u8> = Vec::new();
    let report = run_drift(&ctx, &mut out).await.expect("drift");
    assert_eq!(report.holder.as_str(), "h1");
    assert_eq!(report.missing, strs(&["PORT"]));
    assert_eq!(report.unexpected, strs(&["EXTRA"]));
    assert_eq!(report.changed, strs(&["B"]));
    assert_eq!(
        report.unmanaged_copies,
        vec![roots.join("app/.env").display().to_string()]
    );
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("missing: PORT\n"));
    assert!(text.contains("unexpected: EXTRA\n"));
    assert!(text.contains("changed: B\n"));
    assert!(!text.contains("fixture-secret-"));
    let bodies = lock(&shared).drift_bodies.clone();
    assert_eq!(bodies.len(), 1);
    assert!(!bodies[0].contains("fixture-secret-"));
}

#[tokio::test]
async fn drift_missing_live_file_misses_everything() {
    let (shared, base) = start().await;
    lock(&shared).bundle = Some(fixture_bundle());
    let dir = TempDir::new().expect("tmp");
    let ctx = context(dir.path(), &base, Vec::new());
    let mut out: Vec<u8> = Vec::new();
    let report = run_drift(&ctx, &mut out).await.expect("drift");
    assert_eq!(report.missing, strs(&["A", "B", "PORT", "TOKEN"]));
    assert!(report.unexpected.is_empty() && report.changed.is_empty());
    assert!(
        String::from_utf8(out)
            .expect("utf8")
            .contains("unexpected: none\n")
    );
}

#[test]
fn scan_depth_limits_names_and_symlinks() {
    let dir = TempDir::new().expect("tmp");
    let root = dir.path().join("root");
    let d6 = root.join("d1/d2/d3/d4/d5/d6");
    write(&d6.join(".env"), "A=1\n");
    let d7 = d6.join("d7");
    write(&d7.join(".env"), "A=1\n");
    write(&root.join("x/.env.example"), "A=1\n");
    let outside = dir.path().join("outside");
    write(&outside.join(".env"), "A=1\n");
    std::os::unix::fs::symlink(&outside, root.join("link")).expect("symlink");
    write(&root.join("a/.env"), "A=1\n");
    let found = scan_unmanaged(&[root.clone(), root.clone()], &[]);
    assert_eq!(found, vec![root.join("a/.env"), d6.join(".env")]);
    let managed = scan_unmanaged(std::slice::from_ref(&root), &[root.join("a/../a/.env")]);
    assert_eq!(managed, vec![d6.join(".env")]);
    assert!(scan_unmanaged(&[dir.path().join("nope")], &[]).is_empty());
}
