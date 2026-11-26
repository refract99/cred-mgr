use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::sign::{KeyAlg, SoftwareKey, generate_keypair};
use cred_mgr_protocol::api::{DeliveryMode, EnrollResponse, HolderKind, HolderRecord, TokenResponse};
use cred_mgr_protocol::assertion::{JoseError, ReplayCache};
use cred_mgr_protocol::claims::AUD_AGENT;
use cred_mgr_protocol::dpop::{DPOP_MAX_SKEW_S, access_token_hash, build_dpop_proof, verify_dpop_proof};
use cred_mgr_protocol::ids::{HolderName, PrincipalKind};
use cred_mgr_vault::grants::HolderStore;
use cred_mgr_vault::principals::{confirm_fingerprint, issue_enrollment_code};
use cred_mgr_vault::replay::StoreReplay;
use cred_mgr_vault::router::build_agent_router;
use cred_mgr_vault::server::open_with_passphrase;
use cred_mgr_vault::state::{AppState, now};
use rusqlite::Connection;
use tempfile::TempDir;
use time::OffsetDateTime;
use tower::ServiceExt;

use cred_mgr_protocol::assertion::{ReplayGuard, build_assertion};

const HOST: &str = "vault.test";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const TOKEN_URL: &str = "https://vault.test/v1/token";
const CHANGES_URL: &str = "https://vault.test/v1/changes";

async fn send(router: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

fn token_request(assertion: &str, proof: &str) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", GRANT)
        .append_pair("assertion", assertion)
        .finish();
    Request::post("/v1/token")
        .header("Host", HOST)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(body))
        .unwrap()
}

fn changes_request(token: &str, proof: &str) -> Request<Body> {
    Request::get("/v1/changes?cursor=0&wait=0")
        .header("Host", HOST)
        .header("Authorization", format!("DPoP {token}"))
        .header("DPoP", proof)
        .body(Body::empty())
        .unwrap()
}

struct Client {
    key: SoftwareKey,
    enrolled: EnrollResponse,
}

impl Client {
    fn assertion(&self) -> String {
        build_assertion(&self.key, &self.enrolled.principal_id, AUD_AGENT, now()).unwrap()
    }

    fn token_proof(&self) -> String {
        build_dpop_proof(&self.key, "POST", TOKEN_URL, now(), None).unwrap()
    }

    fn get_proof(&self, token: &str) -> String {
        build_dpop_proof(
            &self.key,
            "GET",
            CHANGES_URL,
            now(),
            Some(&access_token_hash(token)),
        )
        .unwrap()
    }
}

async fn enrolled_client(state: &AppState, router: &Router) -> Client {
    let hn = HolderName::parse("h1").unwrap();
    let key = generate_keypair(KeyAlg::EdDsa);
    let code = {
        let db = state.0.db.lock().await;
        HolderStore::new(&db)
            .add(
                &HolderRecord {
                    name: hn,
                    host: HOST.into(),
                    kind: HolderKind::Service,
                    env_path: "/srv/fixture/.env".into(),
                    mode: DeliveryMode::Render,
                    reload_cmd: None,
                    health_cmd: None,
                    principal_id: None,
                },
                now(),
            )
            .unwrap();
        issue_enrollment_code(&db, &state.0.hash_key, PrincipalKind::Holder, "h1", now(), 900)
            .unwrap()
            .code
    };
    let body = serde_json::json!({
        "code": code,
        "public_jwk": cred_mgr_crypto::sign::Signer::public_jwk(&key),
        "host": HOST,
        "name": "h1",
    });
    let req = Request::post("/v1/enroll")
        .header("Host", HOST)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, bytes) = send(router, req).await;
    assert_eq!(status, StatusCode::OK);
    let enrolled: EnrollResponse = serde_json::from_slice(&bytes).unwrap();
    {
        let db = state.0.db.lock().await;
        confirm_fingerprint(&db, &enrolled.principal_id, &enrolled.fingerprint, now()).unwrap();
        HolderStore::new(&db)
            .set_principal(&HolderName::parse("h1").unwrap(), &enrolled.principal_id)
            .unwrap();
    }
    Client { key, enrolled }
}

#[tokio::test]
async fn assertion_and_proof_records_survive_a_restart() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let router = build_agent_router(state.clone());
    let client = enrolled_client(&state, &router).await;

    let a = client.assertion();
    let p = client.token_proof();
    let (status, body) = send(&router, token_request(&a, &p)).await;
    assert_eq!(status, StatusCode::OK);
    let token: TokenResponse = serde_json::from_slice(&body).unwrap();
    let g = client.get_proof(&token.access_token);
    let (status, _) = send(&router, changes_request(&token.access_token, &g)).await;
    assert_eq!(status, StatusCode::OK);

    let cfg = state.0.bootstrap.clone();
    drop(router);
    drop(state);
    let state = open_with_passphrase(&cfg, b"fixture-passphrase-1").unwrap();
    let router = build_agent_router(state);

    let (status, _) = send(&router, token_request(&a, &client.token_proof())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&router, token_request(&client.assertion(), &p)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&router, token_request(&client.assertion(), &client.token_proof())).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&router, changes_request(&token.access_token, &g)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let fresh = client.get_proof(&token.access_token);
    let (status, _) = send(&router, changes_request(&token.access_token, &fresh)).await;
    assert_eq!(status, StatusCode::OK);
}

#[test]
fn proof_replay_is_refused_through_the_last_accepted_second() {
    let iat = 1_800_000_000;
    let at = |t: i64| OffsetDateTime::from_unix_timestamp(t).unwrap();
    let key = generate_keypair(KeyAlg::EdDsa);
    let proof = build_dpop_proof(&key, "POST", TOKEN_URL, at(iat), None).unwrap();
    let mut cache = ReplayCache::new();
    assert!(verify_dpop_proof(&proof, "POST", TOKEN_URL, at(iat), &mut cache, None).is_ok());
    assert_eq!(
        verify_dpop_proof(&proof, "POST", TOKEN_URL, at(iat + 60), &mut cache, None),
        Err(JoseError::Replay)
    );
    assert_eq!(
        verify_dpop_proof(&proof, "POST", TOKEN_URL, at(iat + 61), &mut cache, None),
        Err(JoseError::Expired)
    );

    let mut fresh = ReplayCache::new();
    assert!(verify_dpop_proof(&proof, "POST", TOKEN_URL, at(iat + 60), &mut fresh, None).is_ok());
    assert_eq!(
        verify_dpop_proof(&proof, "POST", TOKEN_URL, at(iat + 60), &mut fresh, None),
        Err(JoseError::Replay)
    );
    assert_eq!(DPOP_MAX_SKEW_S, 60);
}

#[test]
fn store_replay_is_shared_across_connections_and_prunes_on_expiry() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("replay.db");
    let first = Connection::open(&path).unwrap();
    let mut guard = StoreReplay::new(&first);
    assert!(guard.check_and_insert("j", 100, 0));
    assert!(!guard.check_and_insert("j", 100, 0));

    let second = Connection::open(&path).unwrap();
    let mut guard = StoreReplay::new(&second);
    assert!(!guard.check_and_insert("j", 100, 99));
    assert!(guard.check_and_insert("j", 200, 100));
    assert!(guard.check_and_insert("k", 300, 100));
    let rows: i64 = second
        .query_row("SELECT COUNT(*) FROM replay_seen", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 2);
}
