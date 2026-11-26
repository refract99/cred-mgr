use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use axum::routing::get;
use axum::{Router, body};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::EnrollStatus;
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::errors::{ApiError, ErrorBody};
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind, UserId};
use cred_mgr_protocol::version::VERSION_HEADER;
use cred_mgr_vault::audit;
use cred_mgr_vault::auth::{Authenticated, require_kind};
use cred_mgr_vault::principals::{
    CODE_LEN, ENROLL_CODE_TTL_S, Principal, PrincipalStore, confirm_fingerprint, enroll, human_id,
    issue_enrollment_code, revoke_principal,
};
use cred_mgr_vault::router::{build_admin_router, build_agent_router};
use cred_mgr_vault::server::{
    ServerError, open_with_passphrase, run_confirm_local, run_init, run_recover_admin, serve_on,
};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use cred_mgr_vault::tls::{client_config, client_trust_pem, init_ca, server_config};
use rustls::pki_types::ServerName;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tower::ServiceExt;

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";

fn kek_file_config(dir: &Path) -> BootstrapConfig {
    let kek = dir.join("kek.bin");
    std::fs::write(&kek, [7u8; 32]).unwrap();
    BootstrapConfig {
        admin_listen: "127.0.0.1:0".to_string(),
        agent_listen: "127.0.0.1:0".to_string(),
        data_dir: dir.join("data"),
        key_provider: KeyProviderConfig::KekFile { kek_path: kek },
        notifier_config: dir.join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    }
}

async fn error_code(response: Response<Body>) -> String {
    let bytes = body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    serde_json::from_slice::<ErrorBody>(&bytes).unwrap().code
}

async fn body_text(response: Response<Body>) -> String {
    let bytes = body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn enrolled(state: &AppState, kind: PrincipalKind, key: &SoftwareKey, confirm: bool) -> Principal {
    let db = state.0.db.lock().await;
    let code =
        issue_enrollment_code(&db, &state.0.hash_key, kind, "tester", now(), ENROLL_CODE_TTL_S).unwrap();
    let principal = enroll(
        &db,
        &state.0.hash_key,
        &code.code,
        &key.public_jwk(),
        "host-a",
        now(),
    )
    .unwrap();
    if confirm {
        return confirm_fingerprint(&db, &principal.id, &principal.fingerprint, now()).unwrap();
    }
    principal
}

fn token_as(
    state: &AppState,
    sub: &UserId,
    act: &PrincipalId,
    kind: PrincipalKind,
    key: &SoftwareKey,
) -> String {
    let iat = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: sub.clone(),
        aud: AUD_AGENT.to_string(),
        iat,
        exp: iat + 300,
        jti: ulid::Ulid::generate().to_string(),
        act: Act { sub: act.clone() },
        cmgr_kind: kind,
        cmgr_host: "host-a".to_string(),
        cnf: Cnf {
            jkt: jwk_thumbprint(&key.public_jwk()),
        },
    };
    issue_access_token(&*state.0.vault_signer, &claims).unwrap()
}

fn token_for(state: &AppState, principal: &Principal, key: &SoftwareKey) -> String {
    token_as(state, &principal.human, &principal.id, principal.kind, key)
}

fn dummy_request(token: Option<&str>, proof_key: &SoftwareKey, proof_for: &str) -> Request<Body> {
    let mut builder = Request::builder().uri("/dummy").header("host", "vault.test");
    if let Some(token) = token {
        let proof = build_dpop_proof(
            proof_key,
            "GET",
            "https://vault.test/dummy",
            now(),
            Some(&access_token_hash(proof_for)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", proof);
    }
    builder.body(Body::empty()).unwrap()
}

fn dummy_router(state: &AppState) -> Router {
    Router::new()
        .route(
            "/dummy",
            get(|a: Authenticated| async move { a.principal.id.as_str().to_string() }),
        )
        .with_state(state.clone())
}

#[tokio::test]
async fn init_then_open_then_init_again() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    let out = run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    assert_eq!(out.admin_code.code.len(), CODE_LEN);
    let mode = std::fs::metadata(cfg.data_dir.join("store.db"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(cfg.data_dir.join("ca.pem")).unwrap(),
        out.ca_pem
    );

    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    assert!(!state.0.unseal.read().await.is_sealed());
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let key = unseal.key().unwrap();
        let providers: Vec<String> = SqliteStore::new(&db, key)
            .keyslots()
            .unwrap()
            .into_iter()
            .map(|s| s.provider)
            .collect();
        assert_eq!(providers, ["kek-file", "passphrase"]);
    }

    let again = run_init(&cfg, PASSPHRASE, &KDF_TEST, now());
    assert!(matches!(again, Err(ServerError::AlreadyInitialized)));
    assert!(open_with_passphrase(&cfg, PASSPHRASE).is_ok());
}

#[tokio::test]
async fn d4_1_init_creates_one_human_principal_and_enrollments_link_to_it() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let (humans, human) = {
        let conn = rusqlite::Connection::open(cfg.data_dir.join("store.db")).unwrap();
        let humans: i64 = conn
            .query_row("SELECT COUNT(*) FROM principals_humans", [], |r| r.get(0))
            .unwrap();
        (humans, human_id(&conn).unwrap().unwrap())
    };
    assert_eq!(humans, 1);
    assert!(human.as_str().starts_with("usr_"));

    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    let cases = [
        (PrincipalKind::Admin, true),
        (PrincipalKind::Admin, false),
        (PrincipalKind::Holder, true),
        (PrincipalKind::Holder, false),
    ];
    for (kind, confirm) in cases {
        let key = generate_keypair(KeyAlg::EdDsa);
        let principal = enrolled(&state, kind, &key, confirm).await;
        assert_eq!(principal.human, human, "{kind:?} confirmed={confirm}");
        let stored = PrincipalStore::new(&*state.0.db.lock().await)
            .get(&principal.id)
            .unwrap();
        assert_eq!(stored.human, human, "{kind:?} confirmed={confirm}");
    }
}

#[tokio::test]
async fn d4_5_requests_are_authenticated_by_act_sub() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let human = human_id(&*state.0.db.lock().await).unwrap().unwrap();
    let key = generate_keypair(KeyAlg::EdDsa);
    let active = enrolled(&state, PrincipalKind::Holder, &key, true).await;
    let pending = enrolled(&state, PrincipalKind::Holder, &key, false).await;
    let revoked = enrolled(&state, PrincipalKind::Holder, &key, true).await;
    revoke_principal(&*state.0.db.lock().await, &revoked.id, now()).unwrap();
    let unknown = PrincipalId::new(PrincipalKind::Holder);
    let other_human = UserId::new();

    let cases = [
        ("active caller", &human, &active.id, StatusCode::OK),
        ("unknown caller", &human, &unknown, StatusCode::UNAUTHORIZED),
        ("revoked caller", &human, &revoked.id, StatusCode::UNAUTHORIZED),
        ("pending caller", &human, &pending.id, StatusCode::UNAUTHORIZED),
        (
            "another human",
            &other_human,
            &active.id,
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (case, sub, act, want) in cases {
        let token = token_as(&state, sub, act, PrincipalKind::Holder, &key);
        let response = dummy_router(&state)
            .oneshot(dummy_request(Some(&token), &key, &token))
            .await
            .unwrap();
        assert_eq!(response.status(), want, "{case}");
        if want == StatusCode::OK {
            assert_eq!(body_text(response).await, act.as_str(), "{case}");
        }
    }
}

#[tokio::test]
async fn empty_passphrase_creates_nothing() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    let result = run_init(&cfg, b"", &KDF_TEST, now());
    assert!(matches!(result, Err(ServerError::Other(_))));
    assert!(!cfg.data_dir.exists());
}

#[tokio::test]
async fn opening_an_uninitialised_or_wrongly_unlocked_vault_fails() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    assert!(matches!(
        open_with_passphrase(&cfg, PASSPHRASE),
        Err(ServerError::NotInitialized)
    ));
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    assert!(matches!(
        open_with_passphrase(&cfg, b"not-the-passphrase"),
        Err(ServerError::Key(_))
    ));
}

#[tokio::test]
async fn healthz_reports_ok_then_sealed() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let router = build_agent_router(state.clone());

    let ok = router
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(body_text(ok).await, r#"{"status":"ok"}"#);

    state.0.unseal.write().await.seal();

    let sealed = router
        .clone()
        .oneshot(Request::get("/v1/holders/x/bundle").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(sealed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error_code(sealed).await, "sealed");

    let health = router
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(body_text(health).await, r#"{"status":"sealed"}"#);

    let metrics = router
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(metrics.status(), StatusCode::OK);
    assert!(body_text(metrics).await.contains("cmgr_sealed 1"));
}

#[tokio::test]
async fn authenticated_accepts_a_bound_token() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let key = generate_keypair(KeyAlg::EdDsa);
    let holder = enrolled(&state, PrincipalKind::Holder, &key, true).await;
    let token = token_for(&state, &holder, &key);

    let response = dummy_router(&state)
        .oneshot(dummy_request(Some(&token), &key, &token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, holder.id.as_str());
}

#[tokio::test]
async fn authenticated_rejects_missing_foreign_and_revoked() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let key = generate_keypair(KeyAlg::EdDsa);
    let holder = enrolled(&state, PrincipalKind::Holder, &key, true).await;
    let token = token_for(&state, &holder, &key);
    let router = dummy_router(&state);

    let missing = router
        .clone()
        .oneshot(dummy_request(None, &key, &token))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(missing).await, "unauthorized");

    let other_key = generate_keypair(KeyAlg::EdDsa);
    let foreign = router
        .clone()
        .oneshot(dummy_request(Some(&token), &other_key, &token))
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(foreign).await, "unauthorized");

    {
        let db = state.0.db.lock().await;
        revoke_principal(&db, &holder.id, now()).unwrap();
    }
    let revoked = router
        .oneshot(dummy_request(Some(&token), &key, &token))
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(revoked).await, "unauthorized");
}

#[tokio::test]
async fn authenticated_is_sealed_when_the_vault_is_sealed() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let key = generate_keypair(KeyAlg::EdDsa);
    let holder = enrolled(&state, PrincipalKind::Holder, &key, true).await;
    let token = token_for(&state, &holder, &key);
    state.0.unseal.write().await.seal();

    let response = dummy_router(&state)
        .oneshot(dummy_request(Some(&token), &key, &token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error_code(response).await, "sealed");
}

#[tokio::test]
async fn require_kind_rejects_the_wrong_kind() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let key = generate_keypair(KeyAlg::EdDsa);
    let holder = enrolled(&state, PrincipalKind::Holder, &key, true).await;
    let token = token_for(&state, &holder, &key);
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: holder.human.clone(),
        aud: AUD_AGENT.to_string(),
        iat: 0,
        exp: 0,
        jti: token,
        act: Act {
            sub: holder.id.clone(),
        },
        cmgr_kind: PrincipalKind::Holder,
        cmgr_host: holder.host.clone(),
        cnf: Cnf {
            jkt: holder.fingerprint.clone(),
        },
    };
    let auth = Authenticated {
        principal: holder,
        claims,
    };
    assert_eq!(
        require_kind(&auth, PrincipalKind::Admin),
        Err(ApiError::Forbidden)
    );
    assert_eq!(require_kind(&auth, PrincipalKind::Holder), Ok(()));
}

#[tokio::test]
async fn tls_listener_serves_healthz() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let ca = init_ca("cred-mgr test CA").unwrap();
    let tls = server_config(&ca, &["127.0.0.1".to_string()]).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_on(listener, build_agent_router(state), tls));

    let connector = TlsConnector::from(Arc::new(client_config(&client_trust_pem(&ca)).unwrap()));
    let name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let text = tokio::time::timeout(Duration::from_secs(2), async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await;
        String::from_utf8_lossy(&raw).into_owned()
    })
    .await
    .unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains(r#"{"status":"ok"}"#), "{text}");
}

#[tokio::test]
async fn confirm_local_bootstraps_the_first_admin() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    let out = run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    let key = generate_keypair(KeyAlg::EdDsa);
    let admin = {
        let db = state.0.db.lock().await;
        enroll(
            &db,
            &state.0.hash_key,
            &out.admin_code.code,
            &key.public_jwk(),
            "host-a",
            now(),
        )
        .unwrap()
    };
    assert_eq!(admin.status, EnrollStatus::Pending);

    let wrong = run_confirm_local(&cfg, PASSPHRASE, &admin.id, "wrong-fingerprint", now());
    assert!(matches!(
        wrong,
        Err(ServerError::Principal(
            cred_mgr_vault::principals::PrincipalError::FingerprintMismatch
        ))
    ));
    {
        let db = state.0.db.lock().await;
        assert_eq!(
            PrincipalStore::new(&db).get(&admin.id).unwrap().status,
            EnrollStatus::Pending
        );
    }

    run_confirm_local(&cfg, PASSPHRASE, &admin.id, &admin.fingerprint, now()).unwrap();
    let db = state.0.db.lock().await;
    assert_eq!(
        PrincipalStore::new(&db).get(&admin.id).unwrap().status,
        EnrollStatus::Confirmed
    );
    let entries = audit::list(&db, 0, 100).unwrap();
    assert!(entries.iter().any(|e| e.entry.action == "principal.confirm"));
    drop(db);

    let holder_key = generate_keypair(KeyAlg::EdDsa);
    let holder = enrolled(&state, PrincipalKind::Holder, &holder_key, false).await;
    let refused = run_confirm_local(&cfg, PASSPHRASE, &holder.id, &holder.fingerprint, now());
    assert!(refused.is_err());
}

#[tokio::test]
async fn recover_admin_revokes_admins_and_issues_a_code() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    let out = run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    let key = generate_keypair(KeyAlg::EdDsa);
    let admin = {
        let db = state.0.db.lock().await;
        let admin = enroll(
            &db,
            &state.0.hash_key,
            &out.admin_code.code,
            &key.public_jwk(),
            "host-a",
            now(),
        )
        .unwrap();
        confirm_fingerprint(&db, &admin.id, &admin.fingerprint, now()).unwrap()
    };

    let wrong = run_recover_admin(&cfg, b"not-the-passphrase", now());
    assert!(matches!(wrong, Err(ServerError::Key(_))));
    {
        let db = state.0.db.lock().await;
        assert_eq!(
            PrincipalStore::new(&db).get(&admin.id).unwrap().status,
            EnrollStatus::Confirmed
        );
    }

    let code = run_recover_admin(&cfg, PASSPHRASE, now()).unwrap();
    assert_eq!(code.len(), CODE_LEN);
    let db = state.0.db.lock().await;
    assert_eq!(
        PrincipalStore::new(&db).get(&admin.id).unwrap().status,
        EnrollStatus::Revoked
    );
    let new_key = generate_keypair(KeyAlg::EdDsa);
    let fresh = enroll(
        &db,
        &state.0.hash_key,
        &code,
        &new_key.public_jwk(),
        "host-b",
        now(),
    )
    .unwrap();
    assert_eq!(fresh.kind, PrincipalKind::Admin);
    let entries = audit::list(&db, 0, 100).unwrap();
    assert!(entries.iter().any(|e| e.entry.action == "admin.recover"));
}

#[tokio::test]
async fn store_file_never_holds_the_passphrase() {
    let dir = TempDir::new().unwrap();
    let cfg = kek_file_config(dir.path());
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let contains = |bytes: &[u8]| bytes.windows(PASSPHRASE.len()).any(|w| w == PASSPHRASE);
    assert!(!contains(&std::fs::read(cfg.data_dir.join("store.db")).unwrap()));
    run_recover_admin(&cfg, PASSPHRASE, now()).unwrap();
    assert!(!contains(&std::fs::read(cfg.data_dir.join("store.db")).unwrap()));
}

/// One request on the admin or the agent router: (status, answered version, error code or "").
async fn versioned(
    state: &AppState,
    admin: bool,
    path: &str,
    header: Option<&str>,
) -> (StatusCode, String, String) {
    let router = if admin {
        build_admin_router(state.clone())
    } else {
        build_agent_router(state.clone())
    };
    let mut request = Request::get(path);
    if let Some(version) = header {
        request = request.header(VERSION_HEADER, version);
    }
    let response = router
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let answer = response
        .headers()
        .get(VERSION_HEADER)
        .map_or("", |v| v.to_str().unwrap())
        .to_string();
    let bytes = body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let code = serde_json::from_slice::<ErrorBody>(&bytes).map_or_else(|_| String::new(), |b| b.code);
    (status, answer, code)
}

#[tokio::test]
async fn d3_2_vault_negotiates_one_major_and_refuses_two() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let refused = ApiError::VersionMismatch.code();
    // (admin listener, path, client version, status, answered version, error code)
    let cases = [
        (false, "/healthz", "1.0", StatusCode::OK, "1.0", ""),
        (false, "/healthz", "1.4", StatusCode::OK, "1.0", ""),
        (false, "/healthz", "2.0", StatusCode::OK, "1.0", ""),
        (true, "/healthz", "0.3", StatusCode::OK, "0.3", ""),
        (false, "/healthz", "3.0", StatusCode::BAD_REQUEST, "1.0", refused),
        (true, "/healthz", "9.2", StatusCode::BAD_REQUEST, "1.0", refused),
        (
            false,
            "/v1/holders/x/bundle",
            "3.0",
            StatusCode::BAD_REQUEST,
            "1.0",
            refused,
        ),
        (
            false,
            "/v1/holders/x/bundle",
            "2.1",
            StatusCode::UNAUTHORIZED,
            "1.0",
            "unauthorized",
        ),
    ];
    for (admin, path, client, status, answer, code) in cases {
        let got = versioned(&state, admin, path, Some(client)).await;
        assert_eq!(
            got,
            (status, answer.to_string(), code.to_string()),
            "{path} at {client}"
        );
    }
}

#[tokio::test]
async fn d3_3_vault_treats_a_request_without_the_header_as_1_0() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    // (admin listener, path, status, error code)
    let cases = [
        (false, "/healthz", StatusCode::OK, ""),
        (true, "/healthz", StatusCode::OK, ""),
        (
            false,
            "/v1/holders/x/bundle",
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
    ];
    for (admin, path, status, code) in cases {
        let got = versioned(&state, admin, path, None).await;
        assert_eq!(got, (status, "1.0".to_string(), code.to_string()), "{path}");
    }
}
