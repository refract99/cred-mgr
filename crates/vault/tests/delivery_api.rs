use std::path::Path;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{
    BundleEntry, ChangeNotices, CredentialSource, DeliveryMode, Direction, DriftReport, EntryKind,
    HolderBundle, HolderKind, HolderRecord, HolderStatus, ImportEntry, ImportRequest, ImportResult,
    StepResult,
};
use cred_mgr_protocol::claims::{AUD_ADMIN, AUD_AGENT};
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalKind};
use cred_mgr_vault::api::delivery::{delivery_routes, latest_drift};
use cred_mgr_vault::audit;
use cred_mgr_vault::grants::{Grant, GrantStore, HolderStore};
use cred_mgr_vault::principals::{ENROLL_CODE_TTL_S, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::rotation::rotate_credential;
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend, source};
use tempfile::TempDir;
use tower::ServiceExt;

const SHARED_1: &str = "fixture-secret-shared-1";
const SHARED_2: &str = "fixture-secret-shared-2";

struct Caller {
    key: SoftwareKey,
    token: String,
}

fn cn(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

async fn enrolled(state: &AppState, kind: PrincipalKind, name: &str) -> Caller {
    enrolled_for(state, kind, name, AUD_AGENT).await
}

async fn enrolled_for(state: &AppState, kind: PrincipalKind, name: &str, aud: &str) -> Caller {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let db = state.0.db.lock().await;
        let code =
            issue_enrollment_code(&db, &state.0.hash_key, kind, name, now(), ENROLL_CODE_TTL_S).unwrap();
        let principal = enroll(
            &db,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            "host-a",
            now(),
        )
        .unwrap();
        let confirmed = confirm_fingerprint(&db, &principal.id, &principal.fingerprint, now()).unwrap();
        if kind == PrincipalKind::Holder {
            HolderStore::new(&db)
                .set_principal(&hn(name), &confirmed.id)
                .unwrap();
        }
        confirmed
    };
    let iat = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: aud.to_string(),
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
    Caller { key, token }
}

async fn add_holder(state: &AppState, name: &str) -> Caller {
    {
        let db = state.0.db.lock().await;
        let record = HolderRecord {
            name: hn(name),
            host: "host-a".to_string(),
            kind: HolderKind::Service,
            env_path: "/tmp/fixture.env".to_string(),
            mode: DeliveryMode::Render,
            reload_cmd: None,
            health_cmd: None,
            principal_id: None,
        };
        HolderStore::new(&db).add(&record, now()).unwrap();
    }
    enrolled(state, PrincipalKind::Holder, name).await
}

async fn put_and_grant(state: &AppState, holder: &str, name: &str, kind: EntryKind, value: &str) {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    let existing = store.get(&cn(name)).unwrap();
    if existing.is_none() {
        store
            .put(
                &cn(name),
                kind,
                Direction::Outbound,
                value.as_bytes(),
                None,
                &CredentialSource::Manual,
                now(),
            )
            .unwrap();
    }
    let grant = Grant {
        holder: hn(holder),
        credential: cn(name),
        mode: DeliveryMode::Render,
        destinations: vec![],
        created: now(),
    };
    GrantStore::new(&db).grant(&grant, now()).unwrap();
}

fn request(
    method: &str,
    path: &str,
    query: &str,
    caller: Option<&Caller>,
    body: Option<Vec<u8>>,
) -> Request<Body> {
    let uri = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "vault.test")
        .header("content-type", "application/json");
    if let Some(caller) = caller {
        let proof = build_dpop_proof(
            &caller.key,
            method,
            &format!("https://vault.test{path}"),
            now(),
            Some(&access_token_hash(&caller.token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {}", caller.token))
            .header("dpop", proof);
    }
    builder.body(Body::from(body.unwrap_or_default())).unwrap()
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Bytes) {
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, bytes)
}

fn router(state: &AppState) -> Router {
    delivery_routes().with_state(state.clone())
}

async fn import(app: &Router, holder: &str, caller: &Caller, entries: &[(&str, &str)]) -> ImportResult {
    let body = ImportRequest {
        entries: entries
            .iter()
            .map(|(name, value)| ImportEntry {
                name: (*name).to_string(),
                kind: EntryKind::Secret,
                value: (*value).to_string(),
            })
            .collect(),
    };
    let req = request(
        "POST",
        &format!("/v1/holders/{holder}/import"),
        "",
        Some(caller),
        Some(serde_json::to_vec(&body).unwrap()),
    );
    let (status, bytes) = call(app, req).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&bytes).unwrap()
}

fn drift_report(holder: &str, missing: &[&str]) -> DriftReport {
    DriftReport {
        holder: hn(holder),
        missing: missing.iter().map(|s| (*s).to_string()).collect(),
        unexpected: vec![],
        changed: vec![],
        unmanaged_copies: vec![],
    }
}

fn files_under(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[tokio::test]
async fn bundle_holds_only_the_callers_granted_entries() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    add_holder(&state, "hooks").await;
    put_and_grant(&state, "blog", "fixture_a", EntryKind::Secret, "fixture-value-a").await;
    put_and_grant(&state, "blog", "fixture_b", EntryKind::Setting, "fixture-value-b").await;
    put_and_grant(&state, "hooks", "fixture_c", EntryKind::Secret, "fixture-value-c").await;

    let app = router(&state);
    let (status, bytes) = call(
        &app,
        request("GET", "/v1/holders/blog/bundle", "", Some(&blog), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bundle: HolderBundle = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bundle.version, 0);
    assert!(bundle.env.is_empty());
    assert_eq!(
        bundle.entries,
        vec![
            BundleEntry {
                name: "FIXTURE_A".to_string(),
                kind: EntryKind::Secret,
                value: "fixture-value-a".to_string(),
            },
            BundleEntry {
                name: "FIXTURE_B".to_string(),
                kind: EntryKind::Setting,
                value: "fixture-value-b".to_string(),
            },
        ]
    );
    assert!(bundle.entries.iter().all(|e| e.name != "FIXTURE_C"));
}

#[tokio::test]
async fn another_holders_bundle_is_forbidden() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    add_holder(&state, "hooks").await;
    let app = router(&state);
    let (status, _) = call(
        &app,
        request("GET", "/v1/holders/hooks/bundle", "", Some(&blog), None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_token_is_forbidden() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    add_holder(&state, "hooks").await;
    let admin = enrolled(&state, PrincipalKind::Admin, "fixture-admin").await;
    let app = router(&state);
    let (status, _) = call(
        &app,
        request("GET", "/v1/holders/hooks/bundle", "", Some(&admin), None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn missing_authorization_is_unauthorized() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    add_holder(&state, "hooks").await;
    let app = router(&state);
    let (status, _) = call(&app, request("GET", "/v1/holders/hooks/bundle", "", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn import_normalises_names() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    let result = import(&app, "blog", &blog, &[("FIXTURE_API-KEY.v2", "fixture-value-k")]).await;
    assert_eq!(result.created, vec!["fixture_api-key_v2".to_string()]);
    assert!(result.deduped.is_empty());
    assert!(result.conflicts.is_empty());
}

#[tokio::test]
async fn import_dedups_equal_values_and_conflicts_on_different_ones() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    let cassie = add_holder(&state, "cassie").await;
    let app = router(&state);

    let first = import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    assert_eq!(first.created, vec!["fixture_shared".to_string()]);
    let second = import(&app, "hooks", &hooks, &[("FIXTURE_SHARED", SHARED_1)]).await;
    assert_eq!(second.deduped, vec!["fixture_shared".to_string()]);
    assert!(second.created.is_empty());
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        assert_eq!(store.list().unwrap().len(), 1);
        assert_eq!(
            GrantStore::new(&db).holders_of(&cn("fixture_shared")).unwrap(),
            vec![hn("blog"), hn("hooks")]
        );
    }

    let third = import(&app, "cassie", &cassie, &[("FIXTURE_SHARED", SHARED_2)]).await;
    assert_eq!(third.conflicts, vec!["fixture_shared".to_string()]);
    assert!(third.created.is_empty());
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    assert_eq!(
        GrantStore::new(&db)
            .holders_of(&cn("fixture_shared"))
            .unwrap()
            .len(),
        2
    );
    let (_, value) = store.read_value(&cn("fixture_shared")).unwrap().unwrap();
    assert_eq!(value.expose(), SHARED_1.as_bytes());
}

#[tokio::test]
async fn imported_values_never_reach_disk_in_plaintext() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    let app = router(&state);
    import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    import(&app, "hooks", &hooks, &[("FIXTURE_SHARED", SHARED_1)]).await;

    let mut files = Vec::new();
    files_under(dir.path(), &mut files);
    assert!(!files.is_empty());
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        assert!(!bytes.windows(SHARED_1.len()).any(|w| w == SHARED_1.as_bytes()));
    }
}

#[tokio::test]
async fn long_poll_wakes_on_rotation_for_granted_holders_only() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    put_and_grant(&state, "blog", "fixture_a", EntryKind::Secret, "fixture-value-a").await;
    let app = router(&state);

    let started = Instant::now();
    let req = request("GET", "/v1/changes", "cursor=0&wait=5", Some(&blog), None);
    let poll_app = app.clone();
    let poll = tokio::spawn(async move { call(&poll_app, req).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        rotate_credential(
            &db,
            &store,
            &state.0.change_feed,
            &cn("fixture_a"),
            b"fixture-value-a2",
            now(),
        )
        .unwrap();
    }
    let (status, bytes) = poll.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(status, StatusCode::OK);
    let notices: ChangeNotices = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(notices.notices.len(), 1);
    assert_eq!(notices.notices[0].credential, cn("fixture_a"));
    assert_eq!(notices.notices[0].version, 2);
    assert_eq!(notices.notices[0].holders, vec![hn("blog")]);

    let (status, bytes) = call(
        &app,
        request("GET", "/v1/changes", "cursor=0&wait=0", Some(&hooks), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let notices: ChangeNotices = serde_json::from_slice(&bytes).unwrap();
    assert!(notices.notices.is_empty());
}

#[tokio::test]
async fn non_numeric_change_params_are_bad_requests() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    let (status, _) = call(
        &app,
        request("GET", "/v1/changes", "cursor=abc", Some(&blog), None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn failed_status_is_accepted_with_no_content() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    let body = HolderStatus {
        version: 1,
        reload: StepResult::Ok,
        health: StepResult::Failed {
            message: "fixture failure".to_string(),
        },
    };
    let (status, bytes) = call(
        &app,
        request(
            "POST",
            "/v1/holders/blog/status",
            "",
            Some(&blog),
            Some(serde_json::to_vec(&body).unwrap()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn drift_reports_replace_each_other_and_must_name_the_caller() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    add_holder(&state, "hooks").await;
    let app = router(&state);
    let send = |report: &DriftReport| {
        request(
            "POST",
            "/v1/holders/blog/drift",
            "",
            Some(&blog),
            Some(serde_json::to_vec(report).unwrap()),
        )
    };

    let first = drift_report("blog", &["FIXTURE_X"]);
    let (status, bytes) = call(&app, send(&first)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(bytes.is_empty());
    assert_eq!(drift_now(&state).await, vec![first]);

    let second = drift_report("blog", &["FIXTURE_Y"]);
    let (status, _) = call(&app, send(&second)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(drift_now(&state).await, vec![second.clone()]);

    let (status, _) = call(&app, send(&drift_report("hooks", &["FIXTURE_X"]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(drift_now(&state).await, vec![second]);
}

#[tokio::test]
async fn audit_rows_exist_and_hold_no_values() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let app = router(&state);
    import(&app, "blog", &blog, &[("FIXTURE_SHARED", SHARED_1)]).await;
    let report = drift_report("blog", &["FIXTURE_X"]);
    let (status, _) = call(
        &app,
        request(
            "POST",
            "/v1/holders/blog/drift",
            "",
            Some(&blog),
            Some(serde_json::to_vec(&report).unwrap()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let db = state.0.db.lock().await;
    let rows = audit::list(&db, 0, 1000).unwrap();
    assert!(rows.iter().any(|r| r.entry.action == "credential.import"));
    assert!(rows.iter().any(|r| r.entry.action == "holder.drift"));
    for row in rows {
        assert!(!format!("{row:?}").contains(SHARED_1));
    }
}

async fn drift_now(state: &AppState) -> Vec<DriftReport> {
    let db = state.0.db.lock().await;
    latest_drift(&db).unwrap()
}

enum Step<'a> {
    Import(&'a str, &'a Caller, &'a str),
    Put,
    Rotate,
}

#[tokio::test]
async fn d7_1_first_store_records_the_source_and_later_changes_keep_it() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let alpha = add_holder(&state, "alpha").await;
    let beta = add_holder(&state, "beta").await;
    let admin = enrolled_for(&state, PrincipalKind::Admin, "fixture-admin", AUD_ADMIN).await;
    let agent = router(&state);
    let admin_app = build_admin_router(state.clone());
    let imported = |holder: &str, env_path: Option<&str>| CredentialSource::ImportEnv {
        holder: hn(holder),
        env_path: env_path.map(str::to_string),
    };
    let alpha_a = imported("alpha", Some("/srv/alpha/.env"));
    // (credential, step, source afterwards)
    let cases = [
        (
            "fixture_a",
            Step::Import("alpha", &alpha, "env_path=/srv/alpha/.env"),
            alpha_a.clone(),
        ),
        (
            "fixture_b",
            Step::Import("alpha", &alpha, ""),
            imported("alpha", None),
        ),
        ("fixture_c", Step::Put, CredentialSource::Manual),
        (
            "fixture_a",
            Step::Import("beta", &beta, "env_path=/srv/beta/.env"),
            alpha_a.clone(),
        ),
        (
            "fixture_a",
            Step::Import("alpha", &alpha, "env_path=/srv/moved/.env"),
            alpha_a.clone(),
        ),
        ("fixture_a", Step::Rotate, alpha_a.clone()),
        ("fixture_c", Step::Rotate, CredentialSource::Manual),
    ];
    for (i, (name, step, expected)) in cases.into_iter().enumerate() {
        let value = format!("fixture-value-{name}");
        match step {
            Step::Import(holder, caller, query) => {
                let body = ImportRequest {
                    entries: vec![ImportEntry {
                        name: name.to_string(),
                        kind: EntryKind::Secret,
                        value,
                    }],
                };
                let req = request(
                    "POST",
                    &format!("/v1/holders/{holder}/import"),
                    query,
                    Some(caller),
                    Some(serde_json::to_vec(&body).unwrap()),
                );
                assert_eq!(call(&agent, req).await.0, StatusCode::OK, "case {i}");
            }
            Step::Put => {
                let body = serde_json::json!({
                    "name": name, "kind": "secret", "direction": "outbound", "value": value,
                });
                let req = request(
                    "POST",
                    "/admin/v1/credentials",
                    "",
                    Some(&admin),
                    Some(body.to_string().into_bytes()),
                );
                assert_eq!(call(&admin_app, req).await.0, StatusCode::CREATED, "case {i}");
            }
            Step::Rotate => {
                let db = state.0.db.lock().await;
                let unseal = state.0.unseal.read().await;
                let store = SqliteStore::new(&db, unseal.key().unwrap());
                rotate_credential(
                    &db,
                    &store,
                    &state.0.change_feed,
                    &cn(name),
                    b"fixture-rotated",
                    now(),
                )
                .unwrap();
            }
        }
        let db = state.0.db.lock().await;
        assert_eq!(source(&db, &cn(name)).unwrap(), Some(expected), "case {i}");
    }
}
