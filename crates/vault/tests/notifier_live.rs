use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request as AxumRequest, State};
use axum::http::{Request, StatusCode};
use axum::routing::any;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::notify::{
    DEFAULT_NTFY_URL, Event, EventKind, Notifier, NotifierConfig, Severity, ensure_notifier_config,
    generate_topic,
};
use cred_mgr_vault::principals::{confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig};
use cred_mgr_vault::state::{AppState, now};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

type Seen = Arc<Mutex<Vec<(String, String)>>>;

async fn record(State(seen): State<Seen>, request: AxumRequest) -> StatusCode {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.unwrap();
    seen.lock().unwrap().push((
        parts.uri.path().to_string(),
        String::from_utf8_lossy(&bytes).into_owned(),
    ));
    StatusCode::OK
}

async fn fake_sink() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new().fallback(any(record)).with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (base, seen)
}

struct Admin {
    token: String,
    key: SoftwareKey,
}

async fn admin_for(state: &AppState) -> Admin {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let conn = state.0.db.lock().await;
        let code = issue_enrollment_code(
            &conn,
            &state.0.hash_key,
            PrincipalKind::Admin,
            "operator",
            now(),
            900,
        )
        .unwrap();
        let pending = enroll(
            &conn,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            "node1",
            now(),
        )
        .unwrap();
        confirm_fingerprint(&conn, &pending.id, &pending.fingerprint, now()).unwrap()
    };
    let iat = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: AUD_ADMIN.to_string(),
        iat,
        exp: iat + 600,
        jti: ulid::Ulid::generate().to_string(),
        act: Act {
            sub: principal.id.clone(),
        },
        cmgr_kind: principal.kind,
        cmgr_host: principal.host.clone(),
        cnf: Cnf {
            jkt: jwk_thumbprint(&key.public_jwk()),
        },
    };
    let token = issue_access_token(state.0.vault_signer.as_ref(), &claims).unwrap();
    Admin { token, key }
}

async fn post_notifier(state: &AppState, admin: &Admin, body: Value) -> StatusCode {
    let proof = build_dpop_proof(
        &admin.key,
        "POST",
        "https://vault.test/admin/v1/notifier",
        now(),
        Some(&access_token_hash(&admin.token)),
    )
    .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/admin/v1/notifier")
        .header("host", "vault.test")
        .header("authorization", format!("DPoP {}", admin.token))
        .header("dpop", proof)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    build_admin_router(state.clone())
        .oneshot(request)
        .await
        .unwrap()
        .status()
}

fn paths(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().iter().map(|(p, _)| p.clone()).collect()
}

async fn fire(state: &AppState, seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().clear();
    let errors = state
        .0
        .notifier
        .send(&Event::new(EventKind::DriftFound, Severity::Warn))
        .await;
    assert!(errors.is_empty());
    paths(seen)
}

#[tokio::test]
async fn a_notifier_change_applies_at_once() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = admin_for(&state).await;
    let (base, seen) = fake_sink().await;
    assert!(fire(&state, &seen).await.is_empty());

    let update = json!({"ntfy_url": base, "topic": "fixture-topic-2"});
    assert_eq!(post_notifier(&state, &admin, update).await, StatusCode::OK);
    assert_eq!(fire(&state, &seen).await, vec!["/fixture-topic-2"]);

    let update = json!({"webhook_url": format!("{base}/hook")});
    assert_eq!(post_notifier(&state, &admin, update).await, StatusCode::OK);
    assert_eq!(fire(&state, &seen).await, vec!["/fixture-topic-2", "/hook"]);
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|(_, b)| !b.contains("fixture-topic-2"))
    );

    assert_eq!(
        post_notifier(&state, &admin, json!({"ntfy_url": ""})).await,
        StatusCode::OK
    );
    assert_eq!(fire(&state, &seen).await, vec!["/hook"]);
}

#[tokio::test]
async fn a_rejected_update_keeps_the_live_notifier() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let admin = admin_for(&state).await;
    let (base, seen) = fake_sink().await;
    let update = json!({"ntfy_url": base, "topic": "fixture-topic-3"});
    assert_eq!(post_notifier(&state, &admin, update).await, StatusCode::OK);
    let bad = json!({"webhook_url": "ftp://example.test"});
    assert_eq!(post_notifier(&state, &admin, bad).await, StatusCode::BAD_REQUEST);
    assert_eq!(fire(&state, &seen).await, vec!["/fixture-topic-3"]);
}

#[tokio::test]
async fn replace_swaps_the_sinks_of_a_built_notifier() {
    let (base, seen) = fake_sink().await;
    let mut config = NotifierConfig {
        ntfy_url: None,
        topic: None,
        token: None,
        webhook_url: None,
        ui_url: "https://vault.test/ui".to_string(),
    };
    let notifier = Notifier::from_config(&config);
    config.ntfy_url = Some(base);
    config.topic = Some("fixture-topic-4".to_string());
    notifier.replace(&config);
    let errors = notifier
        .send(&Event::new(EventKind::DriftFound, Severity::Warn))
        .await;
    assert!(errors.is_empty());
    assert_eq!(paths(&seen), vec!["/fixture-topic-4"]);
}

fn config_in(dir: &Path) -> BootstrapConfig {
    BootstrapConfig {
        admin_listen: "127.0.0.1:0".to_string(),
        agent_listen: "127.0.0.1:0".to_string(),
        data_dir: dir.to_path_buf(),
        key_provider: KeyProviderConfig::Passphrase,
        notifier_config: dir.join("etc").join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    }
}

fn init(cfg: &BootstrapConfig) {
    cred_mgr_vault::server::run_init(cfg, b"fixture-passphrase-1", &KDF_TEST, now()).unwrap();
}

#[test]
fn init_writes_a_random_private_topic_config() {
    assert_eq!(DEFAULT_NTFY_URL, "https://ntfy.sh");
    let (first, second) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let cfg = config_in(first.path());
    init(&cfg);
    let mode = std::fs::metadata(&cfg.notifier_config)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let loaded = NotifierConfig::load(&cfg.notifier_config).unwrap();
    assert_eq!(loaded.ntfy_url.as_deref(), Some(DEFAULT_NTFY_URL));
    let topic = loaded.topic.unwrap();
    let digits = topic.strip_prefix("cmgr-").unwrap();
    assert_eq!(digits.len(), 32);
    assert!(digits.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    assert!(loaded.token.is_none() && loaded.webhook_url.is_none());
    assert_eq!(loaded.ui_url, cfg.ui_url);

    let other = config_in(second.path());
    init(&other);
    let other_topic = NotifierConfig::load(&other.notifier_config)
        .unwrap()
        .topic
        .unwrap();
    assert_ne!(topic, other_topic);
}

#[test]
fn init_leaves_an_existing_notifier_config_alone() {
    let dir = TempDir::new().unwrap();
    let cfg = config_in(dir.path());
    std::fs::create_dir_all(cfg.notifier_config.parent().unwrap()).unwrap();
    let text =
        "ntfy_url = \"http://127.0.0.1:1\"\ntopic = \"fixture-topic-5\"\nui_url = \"https://x.test\"\n";
    std::fs::write(&cfg.notifier_config, text).unwrap();
    init(&cfg);
    assert_eq!(std::fs::read_to_string(&cfg.notifier_config).unwrap(), text);
}

#[test]
fn ensure_notifier_config_writes_once() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("etc").join("notifier.toml");
    assert!(ensure_notifier_config(&path, "https://vault.test/ui").unwrap());
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!ensure_notifier_config(&path, "https://other.test").unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert_ne!(generate_topic(), generate_topic());
}

#[test]
fn test_vaults_have_no_notifier_config() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    assert!(!state.0.bootstrap.notifier_config.exists());
}
