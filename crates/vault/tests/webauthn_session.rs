use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::{AUD_ADMIN, AUD_AGENT};
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind, UserId};
use cred_mgr_vault::auth::{Audience, Authenticated};
use cred_mgr_vault::principals::{confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::session::{CSRF_HEADER, CeremonyKind, SESSION_COOKIE, SessionError, SessionStore};
use cred_mgr_vault::settings::FrictionPolicy;
use cred_mgr_vault::state::{AppState, now};
use rusqlite::Connection;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softtoken::SoftToken;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

const HOST: &str = "vault.test";
const ORIGIN: &str = "https://vault.test";
const BASE: &str = "/admin/v1/webauthn";

struct Env {
    _dir: tempfile::TempDir,
    state: AppState,
    router: Router,
    admin: PrincipalId,
    human: UserId,
    key: SoftwareKey,
}

type Authenticator = WebauthnAuthenticator<SoftToken>;

async fn env() -> Env {
    let dir = tempfile::TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let key = generate_keypair(KeyAlg::EdDsa);
    let (admin, human) = {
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
        let principal = enroll(
            &conn,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            HOST,
            now(),
        )
        .unwrap();
        confirm_fingerprint(&conn, &principal.id, &principal.fingerprint, now()).unwrap();
        (principal.id, principal.human)
    };
    let router = build_admin_router(state.clone());
    Env {
        _dir: dir,
        state,
        router,
        admin,
        human,
        key,
    }
}

fn authenticator() -> Authenticator {
    WebauthnAuthenticator::new(SoftToken::new(true).expect("softtoken").0)
}

fn origin() -> Url {
    Url::parse(ORIGIN).unwrap()
}

async fn send(router: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, headers, bytes.to_vec())
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn post(path: &str) -> axum::http::request::Builder {
    Request::post(format!("{BASE}/{path}"))
        .header("Host", HOST)
        .header("Content-Type", "application/json")
}

async fn dpop_register_start(env: &Env, with_auth: bool) -> (StatusCode, Value) {
    let url = format!("{ORIGIN}{BASE}/register/start");
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: env.human.clone(),
        aud: AUD_ADMIN.to_string(),
        iat: now().unix_timestamp(),
        exp: now().unix_timestamp() + 300,
        jti: "test-jti".to_string(),
        act: Act {
            sub: env.admin.clone(),
        },
        cmgr_kind: PrincipalKind::Admin,
        cmgr_host: HOST.to_string(),
        cnf: Cnf {
            jkt: jwk_thumbprint(&env.key.public_jwk()),
        },
    };
    let token = issue_access_token(env.state.0.vault_signer.as_ref(), &claims).unwrap();
    let proof = build_dpop_proof(&env.key, "POST", &url, now(), Some(&access_token_hash(&token))).unwrap();
    let mut builder = Request::post(format!("{BASE}/register/start")).header("Host", HOST);
    if with_auth {
        builder = builder
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof);
    }
    let (status, _, body) = send(&env.router, builder.body(Body::empty()).unwrap()).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn finish(
    env: &Env,
    path: &str,
    ceremony: &str,
    credential: &Value,
    extra: &[(&str, String)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let body = json!({ "ceremony": ceremony, "credential": credential });
    let mut builder = post(path);
    for (name, value) in extra {
        builder = builder.header(*name, value);
    }
    send(&env.router, builder.body(Body::from(body.to_string())).unwrap()).await
}

async fn register(env: &Env, auth: &mut Authenticator) {
    let (status, started) = dpop_register_start(env, true).await;
    assert_eq!(status, StatusCode::OK);
    let ceremony = started["ceremony"].as_str().unwrap().to_string();
    assert!(
        started["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("#register={ceremony}"))
    );

    let (status, _, fetched) = send(
        &env.router,
        Request::get(format!("{BASE}/register/{ceremony}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_of(&fetched)["options"], started["options"]);

    let options: CreationChallengeResponse = serde_json::from_value(started["options"].clone()).unwrap();
    let credential = auth.do_registration(origin(), options).expect("registration");
    let credential = serde_json::to_value(&credential).unwrap();
    let (status, _, _) = finish(env, "register/finish", &ceremony, &credential, &[]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = finish(env, "register/finish", &ceremony, &credential, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send(
        &env.router,
        Request::get(format!("{BASE}/register/{ceremony}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

async fn authenticate(
    env: &Env,
    auth: &mut Authenticator,
    start: Request<Body>,
    path: &str,
    extra: &[(&str, String)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let (status, _, started) = send(&env.router, start).await;
    assert_eq!(status, StatusCode::OK);
    let started = json_of(&started);
    let options: RequestChallengeResponse = serde_json::from_value(started["options"].clone()).unwrap();
    let credential = auth.do_authentication(origin(), options).expect("authentication");
    let credential = serde_json::to_value(&credential).unwrap();
    finish(
        env,
        path,
        started["ceremony"].as_str().unwrap(),
        &credential,
        extra,
    )
    .await
}

struct Login {
    cookie: String,
    csrf: String,
    headers: HeaderMap,
}

async fn login(env: &Env, auth: &mut Authenticator) -> Login {
    let start = post("login/start").body(Body::from("{}")).unwrap();
    let (status, headers, body) = authenticate(env, auth, start, "login/finish", &[]).await;
    assert_eq!(status, StatusCode::OK);
    let body = json_of(&body);
    assert_eq!(body["principal"], env.admin.as_str());
    let set_cookie = headers.get("set-cookie").unwrap().to_str().unwrap().to_string();
    let cookie = set_cookie
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .and_then(|rest| rest.split(';').next())
        .unwrap()
        .to_string();
    Login {
        cookie,
        csrf: body["csrf"].as_str().unwrap().to_string(),
        headers,
    }
}

async fn probe(
    state: &AppState,
    audience: &'static str,
    method: Method,
    cookie: &str,
    csrf: Option<&str>,
) -> (StatusCode, String) {
    async fn handler(a: Authenticated) -> String {
        a.principal.id.as_str().to_string()
    }
    let router = Router::new()
        .route("/admin/v1/probe", get(handler).post(handler))
        .layer(Extension(Audience(audience)))
        .with_state(state.clone());
    let mut builder = Request::builder()
        .method(method)
        .uri("/admin/v1/probe")
        .header("Cookie", format!("{SESSION_COOKIE}={cookie}"));
    if let Some(csrf) = csrf {
        builder = builder.header("X-CSRF-Token", csrf);
    }
    let (status, _, body) = send(&router, builder.body(Body::empty()).unwrap()).await;
    (status, String::from_utf8(body).unwrap())
}

fn logged_in_post(path: &str, login: &Login) -> Request<Body> {
    Request::post(format!("{BASE}/{path}"))
        .header("Host", HOST)
        .header("Content-Type", "application/json")
        .header("Cookie", format!("{SESSION_COOKIE}={}", login.cookie))
        .header("X-CSRF-Token", &login.csrf)
        .body(Body::from("{}"))
        .unwrap()
}

#[tokio::test]
async fn register_requires_authorization() {
    let env = env().await;
    let (status, _) = dpop_register_start(&env, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = finish(&env, "register/finish", "unknown", &json!({}), &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send(
        &env.router,
        Request::get(format!("{BASE}/register/unknown"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let start = post("login/start").body(Body::from("{}")).unwrap();
    let (status, _, _) = send(&env.router, start).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn login_sets_a_hardened_cookie_and_session_authenticates_admin_routes() {
    let env = env().await;
    let mut auth = authenticator();
    register(&env, &mut auth).await;
    let session = login(&env, &mut auth).await;

    let set_cookie = session.headers.get("set-cookie").unwrap().to_str().unwrap();
    for part in [
        &format!("{SESSION_COOKIE}="),
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
    ] {
        assert!(set_cookie.contains(part), "{set_cookie}");
    }
    assert!(!session.csrf.is_empty());

    let (status, body) = probe(
        &env.state,
        AUD_ADMIN,
        Method::POST,
        &session.cookie,
        Some(&session.csrf),
    )
    .await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, env.admin.as_str()));
    let (status, _) = probe(&env.state, AUD_ADMIN, Method::POST, &session.cookie, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = probe(
        &env.state,
        AUD_ADMIN,
        Method::POST,
        &session.cookie,
        Some("wrong"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = probe(&env.state, AUD_ADMIN, Method::GET, &session.cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = probe(&env.state, AUD_AGENT, Method::GET, &session.cookie, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let conn = env.state.0.db.lock().await;
    let mut stmt = conn.prepare("SELECT * FROM session_records").unwrap();
    let columns = stmt.column_count();
    let rows: Vec<Vec<String>> = stmt
        .query_map([], |row| {
            (0..columns)
                .map(|i| Ok(row.get::<_, Option<String>>(i)?.unwrap_or_default()))
                .collect()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 1);
    for value in &rows[0] {
        assert_ne!(value, &session.cookie);
        assert_ne!(value, &session.csrf);
    }
}

#[tokio::test]
async fn touch_marks_the_session_fresh() {
    let env = env().await;
    let mut auth = authenticator();
    register(&env, &mut auth).await;
    let session = login(&env, &mut auth).await;
    let extra = [
        ("Cookie", format!("{SESSION_COOKIE}={}", session.cookie)),
        ("X-CSRF-Token", session.csrf.clone()),
    ];
    let (status, _, _) = authenticate(
        &env,
        &mut auth,
        logged_in_post("touch/start", &session),
        "touch/finish",
        &extra,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let conn = env.state.0.db.lock().await;
    let store = SessionStore::open(&conn, &env.state.0.hash_key).unwrap();
    let validated = store
        .validate(&session.cookie, FrictionPolicy::Relaxed, now())
        .unwrap();
    assert!(validated.last_touch.is_some());
    assert!(validated.touch_fresh(now()));
}

#[tokio::test]
async fn logout_clears_the_cookie_and_ends_the_session() {
    let env = env().await;
    let mut auth = authenticator();
    register(&env, &mut auth).await;
    let session = login(&env, &mut auth).await;
    let (status, headers, _) = send(&env.router, logged_in_post("logout", &session)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        headers
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let (status, _) = probe(&env.state, AUD_ADMIN, Method::GET, &session.cookie, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

#[test]
fn relaxed_lifetimes() {
    let conn = Connection::open_in_memory().unwrap();
    let key = DataKey::generate();
    let store = SessionStore::open(&conn, &key).unwrap();
    let created = store
        .create(&PrincipalId::new(PrincipalKind::Admin), t0())
        .unwrap();
    let last = t0() + Duration::seconds(43199);
    assert!(store.validate(&created.id, FrictionPolicy::Relaxed, last).is_ok());
    let result = store.validate(
        &created.id,
        FrictionPolicy::Relaxed,
        last + Duration::seconds(43200),
    );
    assert!(matches!(result, Err(SessionError::Expired)));
    let again = store.validate(&created.id, FrictionPolicy::Relaxed, last);
    assert!(matches!(again, Err(SessionError::NotFound)));
}

#[test]
fn strict_lifetimes() {
    let conn = Connection::open_in_memory().unwrap();
    let key = DataKey::generate();
    let store = SessionStore::open(&conn, &key).unwrap();
    let admin = PrincipalId::new(PrincipalKind::Admin);

    let idle = store.create(&admin, t0()).unwrap();
    let last = t0() + Duration::seconds(899);
    assert!(store.validate(&idle.id, FrictionPolicy::Strict, last).is_ok());
    let result = store.validate(&idle.id, FrictionPolicy::Strict, last + Duration::seconds(900));
    assert!(matches!(result, Err(SessionError::Expired)));

    let busy = store.create(&admin, t0()).unwrap();
    for step in 1..48 {
        let at = t0() + Duration::seconds(600 * step);
        assert!(store.validate(&busy.id, FrictionPolicy::Strict, at).is_ok());
    }
    let result = store.validate(&busy.id, FrictionPolicy::Strict, t0() + Duration::seconds(28800));
    assert!(matches!(result, Err(SessionError::Expired)));
}

#[test]
fn csrf_checks_and_debug_redaction() {
    let conn = Connection::open_in_memory().unwrap();
    let key = DataKey::generate();
    let store = SessionStore::open(&conn, &key).unwrap();
    let created = store
        .create(&PrincipalId::new(PrincipalKind::Admin), t0())
        .unwrap();
    let session = store
        .validate(&created.id, FrictionPolicy::Relaxed, t0())
        .unwrap();
    assert!(store.csrf_ok(&session, &created.csrf));
    assert!(!store.csrf_ok(&session, &created.id));
    let shown = format!("{created:?}");
    assert!(!shown.contains(&created.id));
    assert!(!shown.contains(&created.csrf));
    assert_eq!(CSRF_HEADER, "x-csrf-token");
}

const APP_JS: &str = include_str!("../web/app.js");

/// One login whose assertion is made on `page`, its credential then changed by `edit`.
async fn login_from(
    env: &Env,
    auth: &mut Authenticator,
    page: &str,
    edit: fn(&mut Value),
) -> (StatusCode, Vec<u8>) {
    let start = post("login/start").body(Body::from("{}")).unwrap();
    let (status, _, started) = send(&env.router, start).await;
    assert_eq!(status, StatusCode::OK);
    let started = json_of(&started);
    let options: RequestChallengeResponse = serde_json::from_value(started["options"].clone()).unwrap();
    let credential = auth
        .do_authentication(Url::parse(page).unwrap(), options)
        .expect("authentication");
    let mut credential = serde_json::to_value(&credential).unwrap();
    edit(&mut credential);
    let ceremony = started["ceremony"].as_str().unwrap();
    let (status, _, body) = finish(env, "login/finish", ceremony, &credential, &[]).await;
    (status, body)
}

#[tokio::test]
async fn d5_1_sign_in_refusals_name_their_cause() {
    let empty = env().await;
    let env = env().await;
    let mut auth = authenticator();
    register(&env, &mut auth).await;
    let wrong_page = "page address does not match the vault's ui_url";
    let cases = [
        (
            "no passkey",
            StatusCode::NOT_FOUND,
            "no_passkey",
            "no passkey registered",
        ),
        (
            "page at start",
            StatusCode::FORBIDDEN,
            "origin_mismatch",
            wrong_page,
        ),
        (
            "page at finish",
            StatusCode::FORBIDDEN,
            "origin_mismatch",
            wrong_page,
        ),
        (
            "expired",
            StatusCode::BAD_REQUEST,
            "ceremony_expired",
            "sign-in ceremony expired",
        ),
        (
            "unknown",
            StatusCode::UNAUTHORIZED,
            "credential_unknown",
            "credential not recognised",
        ),
    ];
    for (case, status, code, message) in cases {
        let (got, body) = match case {
            "no passkey" => {
                let start = post("login/start").body(Body::from("{}")).unwrap();
                let (got, _, body) = send(&empty.router, start).await;
                (got, body)
            }
            "page at start" => {
                let start = post("login/start")
                    .header("Origin", "https://elsewhere.test")
                    .body(Body::from("{}"))
                    .unwrap();
                let (got, _, body) = send(&env.router, start).await;
                (got, body)
            }
            "page at finish" => login_from(&env, &mut auth, "https://vault.test:9443", |_| {}).await,
            "expired" => {
                let ceremony = {
                    let conn = env.state.0.db.lock().await;
                    let store = SessionStore::open(&conn, &env.state.0.hash_key).unwrap();
                    let begun = now() - Duration::seconds(301);
                    store
                        .save_ceremony(CeremonyKind::Login, None, &json!({}), &json!({}), begun)
                        .unwrap()
                };
                let (got, _, body) = finish(&env, "login/finish", &ceremony, &json!({}), &[]).await;
                (got, body)
            }
            _ => {
                login_from(&env, &mut auth, ORIGIN, |credential| {
                    let unknown = json!("AAAAAAAAAAAAAAAAAAAAAA");
                    credential["id"] = unknown.clone();
                    credential["rawId"] = unknown;
                })
                .await
            }
        };
        let body = json_of(&body);
        assert_eq!((got, body["code"].as_str()), (status, Some(code)), "{case}");
        assert_eq!(
            body["message"], message,
            "{case}: a fixed message, no credential value"
        );
    }
    for needle in [
        "no_passkey",
        "origin_mismatch",
        "ceremony_expired",
        "credential_unknown",
        "NotAllowedError",
    ] {
        assert!(APP_JS.contains(needle), "app.js names no cause for {needle}");
    }
}
