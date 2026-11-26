use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::api::{CredentialSource, Direction, EntryKind};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use cred_mgr_vault::audit;
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const SECRET: &str = "fixture-secret-1";

struct Actor {
    id: PrincipalId,
    token: String,
    key: SoftwareKey,
}

fn token_for(state: &AppState, principal: &Principal, key: &SoftwareKey) -> String {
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
    issue_access_token(state.0.vault_signer.as_ref(), &claims).unwrap()
}

async fn actor(state: &AppState, kind: PrincipalKind) -> Actor {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let conn = state.0.db.lock().await;
        let code = issue_enrollment_code(&conn, &state.0.hash_key, kind, "operator", now(), 900).unwrap();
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
    let token = token_for(state, &principal, &key);
    Actor {
        id: principal.id,
        token,
        key,
    }
}

async fn admin(state: &AppState) -> Actor {
    actor(state, PrincipalKind::Admin).await
}

async fn call_with(
    state: &AppState,
    credentials: Option<(&str, &SoftwareKey)>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "vault.test");
    if let Some((token, key)) = credentials {
        let proof = build_dpop_proof(
            key,
            method,
            &format!("https://vault.test{}", path.split('?').next().unwrap()),
            now(),
            Some(&access_token_hash(token)),
        )
        .unwrap();
        builder = builder
            .header("authorization", format!("DPoP {token}"))
            .header("dpop", proof);
    }
    let request = match body {
        Some(value) => builder
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = build_admin_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

async fn call(
    state: &AppState,
    who: &Actor,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call_with(state, Some((&who.token, &who.key)), method, path, body).await
}

fn holder_json(name: &str) -> Value {
    json!({
        "name": name,
        "host": "node2",
        "kind": "service",
        "env_path": "/srv/blog/.env",
        "mode": "render",
        "reload_cmd": null,
        "health_cmd": null,
        "principal_id": null,
    })
}

async fn put_credential(state: &AppState, name: &str) {
    put_from(state, name, &CredentialSource::Manual).await;
}

async fn put_from(state: &AppState, name: &str, source: &CredentialSource) {
    let unseal = state.0.unseal.read().await;
    let key = unseal.key().unwrap();
    let conn = state.0.db.lock().await;
    SqliteStore::new(&conn, key)
        .put(
            &CredentialName::parse(name).unwrap(),
            EntryKind::Secret,
            Direction::Outbound,
            SECRET.as_bytes(),
            None,
            source,
            now(),
        )
        .unwrap();
}

async fn add_blog_with_grant(state: &AppState, who: &Actor) {
    let (status, _) = call(state, who, "POST", "/admin/v1/holders", Some(holder_json("blog"))).await;
    assert_eq!(status, StatusCode::CREATED);
    put_credential(state, "fixture_db").await;
    let grant = json!({"holder": "blog", "credential": "fixture_db", "mode": "render"});
    let (status, _) = call(state, who, "POST", "/admin/v1/grants", Some(grant)).await;
    assert_eq!(status, StatusCode::CREATED);
}

async fn inventory_len(state: &AppState, who: &Actor) -> usize {
    let (status, body) = call(state, who, "GET", "/admin/v1/inventory", None).await;
    assert_eq!(status, StatusCode::OK);
    body.as_array().unwrap().len()
}

#[tokio::test]
async fn holder_grant_lifecycle() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;

    let (status, created) = call(
        &state,
        &who,
        "POST",
        "/admin/v1/holders",
        Some(holder_json("blog")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created, holder_json("blog"));

    let (status, listed) = call(&state, &who, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed, json!([holder_json("blog")]));

    put_credential(&state, "fixture_db").await;
    let grant = json!({"holder": "blog", "credential": "fixture_db", "mode": "render"});
    let (status, echoed) = call(&state, &who, "POST", "/admin/v1/grants", Some(grant.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(echoed, grant);

    let (status, rows) = call(&state, &who, "GET", "/admin/v1/inventory", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        rows,
        json!([{"holder": "blog", "readable_count": 1, "credentials": ["fixture_db"]}])
    );

    let (status, _) = call(&state, &who, "DELETE", "/admin/v1/holders/blog", None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, revoked) = call(&state, &who, "DELETE", "/admin/v1/grants/blog/fixture_db", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked, json!({"rotate_recommended": true}));

    let (status, _) = call(&state, &who, "DELETE", "/admin/v1/holders/blog", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, listed) = call(&state, &who, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed, json!([]));
}

#[tokio::test]
async fn enrollment_code_flow() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    let (status, _) = call(
        &state,
        &who,
        "POST",
        "/admin/v1/holders",
        Some(holder_json("blog")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let request = json!({"kind": "holder", "name": "blog"});
    let (status, issued) = call(&state, &who, "POST", "/admin/v1/principals/codes", Some(request)).await;
    assert_eq!(status, StatusCode::CREATED);
    let code = issued["code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 24);
    assert!(issued["expires_at"].as_str().unwrap().contains('T'));

    let holder_key = generate_keypair(KeyAlg::EdDsa);
    let pending = {
        let conn = state.0.db.lock().await;
        enroll(
            &conn,
            &state.0.hash_key,
            &code,
            &holder_key.public_jwk(),
            "node2",
            now(),
        )
        .unwrap()
    };

    let (status, listed) = call(&state, &who, "GET", "/admin/v1/principals", None).await;
    assert_eq!(status, StatusCode::OK);
    let row = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == pending.id.as_str())
        .unwrap();
    assert_eq!(row["status"], "pending");
    assert_eq!(row["kind"], "holder");
    assert_eq!(row["name"], "blog");

    let path = format!("/admin/v1/principals/{}/confirm", pending.id.as_str());
    let (status, confirmed) = call(
        &state,
        &who,
        "POST",
        &path,
        Some(json!({"fingerprint": pending.fingerprint})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(confirmed["status"], "confirmed");

    let (_, holders) = call(&state, &who, "GET", "/admin/v1/holders", None).await;
    assert_eq!(holders[0]["principal_id"], pending.id.as_str());
}

#[tokio::test]
async fn bad_code_name_is_rejected() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    let request = json!({"kind": "holder", "name": "Bad Name"});
    let (status, _) = call(&state, &who, "POST", "/admin/v1/principals/codes", Some(request)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn grant_for_unknown_credential_stores_nothing() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    let (status, _) = call(
        &state,
        &who,
        "POST",
        "/admin/v1/holders",
        Some(holder_json("blog")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let grant = json!({"holder": "blog", "credential": "nope", "mode": "render"});
    let (status, _) = call(&state, &who, "POST", "/admin/v1/grants", Some(grant)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, rows) = call(&state, &who, "GET", "/admin/v1/inventory", None).await;
    assert_eq!(
        rows,
        json!([{"holder": "blog", "readable_count": 0, "credentials": []}])
    );
}

#[tokio::test]
async fn grant_for_unknown_holder_is_not_found() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    put_credential(&state, "fixture_db").await;
    let grant = json!({"holder": "ghost", "credential": "fixture_db", "mode": "render"});
    let (status, _) = call(&state, &who, "POST", "/admin/v1/grants", Some(grant)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(inventory_len(&state, &who).await, 0);
}

#[tokio::test]
async fn duplicate_grant_conflicts() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    add_blog_with_grant(&state, &who).await;
    let grant = json!({"holder": "blog", "credential": "fixture_db", "mode": "render"});
    let (status, _) = call(&state, &who, "POST", "/admin/v1/grants", Some(grant)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn holder_with_grant_cannot_be_removed() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    add_blog_with_grant(&state, &who).await;
    let (status, _) = call(&state, &who, "DELETE", "/admin/v1/holders/blog", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, listed) = call(&state, &who, "GET", "/admin/v1/holders", None).await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn revoking_a_render_grant_recommends_rotation_once() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    add_blog_with_grant(&state, &who).await;
    let path = "/admin/v1/grants/blog/fixture_db";
    let (status, body) = call(&state, &who, "DELETE", path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"rotate_recommended": true}));
    let (status, _) = call(&state, &who, "DELETE", path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wrong_fingerprint_keeps_principal_pending() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    let request = json!({"kind": "holder", "name": "blog"});
    let (_, issued) = call(&state, &who, "POST", "/admin/v1/principals/codes", Some(request)).await;
    let code = issued["code"].as_str().unwrap().to_string();
    let pending = {
        let conn = state.0.db.lock().await;
        let key = generate_keypair(KeyAlg::EdDsa);
        enroll(&conn, &state.0.hash_key, &code, &key.public_jwk(), "node2", now()).unwrap()
    };
    let path = format!("/admin/v1/principals/{}/confirm", pending.id.as_str());
    let (status, _) = call(&state, &who, "POST", &path, Some(json!({"fingerprint": "wrong"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, listed) = call(&state, &who, "GET", "/admin/v1/principals", None).await;
    let row = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == pending.id.as_str())
        .unwrap();
    assert_eq!(row["status"], "pending");
}

#[tokio::test]
async fn second_admin_is_cut_off_after_revocation() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let first = admin(&state).await;

    let request = json!({"kind": "admin", "name": "second"});
    let (status, issued) = call(
        &state,
        &first,
        "POST",
        "/admin/v1/principals/codes",
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let code = issued["code"].as_str().unwrap().to_string();
    let key = generate_keypair(KeyAlg::EdDsa);
    let pending = {
        let conn = state.0.db.lock().await;
        enroll(&conn, &state.0.hash_key, &code, &key.public_jwk(), "node1", now()).unwrap()
    };
    let confirm = format!("/admin/v1/principals/{}/confirm", pending.id.as_str());
    let (status, _) = call(
        &state,
        &first,
        "POST",
        &confirm,
        Some(json!({"fingerprint": pending.fingerprint})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let second = Actor {
        token: token_for(&state, &pending, &key),
        id: pending.id.clone(),
        key,
    };
    let (status, _) = call(&state, &second, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::OK);

    let revoke = format!("/admin/v1/principals/{}/revoke", second.id.as_str());
    let (status, revoked) = call(&state, &first, "POST", &revoke, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["status"], "revoked");

    let (status, _) = call(&state, &second, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mutations_are_audited_without_secrets() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    add_blog_with_grant(&state, &who).await;
    let (status, _) = call(&state, &who, "DELETE", "/admin/v1/grants/blog/fixture_db", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&state, &who, "DELETE", "/admin/v1/holders/blog", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let request = json!({"kind": "holder", "name": "other"});
    let (_, issued) = call(&state, &who, "POST", "/admin/v1/principals/codes", Some(request)).await;
    let code = issued["code"].as_str().unwrap().to_string();
    let key = generate_keypair(KeyAlg::EdDsa);
    let pending = {
        let conn = state.0.db.lock().await;
        enroll(&conn, &state.0.hash_key, &code, &key.public_jwk(), "node2", now()).unwrap()
    };
    let base = format!("/admin/v1/principals/{}", pending.id.as_str());
    let (status, _) = call(
        &state,
        &who,
        "POST",
        &format!("{base}/confirm"),
        Some(json!({"fingerprint": pending.fingerprint})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&state, &who, "POST", &format!("{base}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);

    let conn = state.0.db.lock().await;
    let entries = audit::list(&conn, 0, 1000).unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.entry.action.as_str()).collect();
    for expected in [
        "holder.add",
        "grant.add",
        "grant.revoke",
        "holder.remove",
        "principal.code",
        "principal.confirm",
        "principal.revoke",
    ] {
        assert!(actions.contains(&expected), "missing audit action {expected}");
    }
    let grant_revoke = entries.iter().find(|e| e.entry.action == "grant.revoke").unwrap();
    assert_eq!(grant_revoke.entry.credential.as_deref(), Some("fixture_db"));
    assert_eq!(grant_revoke.entry.holder.as_deref(), Some("blog"));
    assert_eq!(grant_revoke.entry.actor, who.id.as_str());
    let dump = format!("{:?}", entries);
    assert!(!dump.contains(&code));
    assert!(!dump.contains(SECRET));
}

#[tokio::test]
async fn holder_token_is_forbidden_and_missing_token_unauthorized() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let holder = actor(&state, PrincipalKind::Holder).await;
    let (status, _) = call(&state, &holder, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call_with(&state, None, "GET", "/admin/v1/holders", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn d7_3_inventory_shows_source_and_grant_mode_without_values() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    for holder in ["blog", "hooks"] {
        let (status, _) = call(
            &state,
            &who,
            "POST",
            "/admin/v1/holders",
            Some(holder_json(holder)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let imported = CredentialSource::ImportEnv {
        holder: HolderName::parse("blog").unwrap(),
        env_path: Some("/srv/blog/.env".into()),
    };
    put_from(&state, "fixture_manual", &CredentialSource::Manual).await;
    put_from(&state, "fixture_imported", &imported).await;
    put_from(&state, "fixture_old", &CredentialSource::Unknown).await;
    let imported = json!({"kind": "import-env", "holder": "blog", "env_path": "/srv/blog/.env"});
    // (holder, credential, grant mode, source shown)
    let cases = [
        ("blog", "fixture_imported", "render", imported.clone()),
        ("blog", "fixture_manual", "exec", json!({"kind": "manual"})),
        ("hooks", "fixture_imported", "exec", imported),
        ("hooks", "fixture_old", "render", json!({"kind": "unknown"})),
    ];
    for (holder, credential, mode, _) in &cases {
        let grant = json!({"holder": holder, "credential": credential, "mode": mode});
        let (status, _) = call(&state, &who, "POST", "/admin/v1/grants", Some(grant)).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    // Without `detail` an older client gets the older row shape, which its deny_unknown_fields DTO parses.
    let (status, plain) = call(&state, &who, "GET", "/admin/v1/inventory", None).await;
    assert_eq!(status, StatusCode::OK);
    for row in plain.as_array().unwrap() {
        let mut keys: Vec<&String> = row.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["credentials", "holder", "readable_count"]);
    }

    let (status, rows) = call(&state, &who, "GET", "/admin/v1/inventory?detail=true", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!rows.to_string().contains(SECRET));
    for (i, (holder, credential, mode, source)) in cases.into_iter().enumerate() {
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["holder"] == holder)
            .unwrap();
        let entry = row["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["credential"] == credential);
        assert_eq!(
            entry,
            Some(&json!({"credential": credential, "mode": mode, "source": source})),
            "case {i}"
        );
    }

    let js = include_str!("../web/holders.js");
    for needle in [
        "/admin/v1/inventory?detail=true",
        "(row.entries || [])",
        "e.mode",
        "sourceText(e.source)",
        "source.holder",
        "source.env_path",
    ] {
        assert!(js.contains(needle), "holders.js lacks {needle}");
    }
}
