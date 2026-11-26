use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_crypto::sign::{KeyAlg, generate_keypair};
use cred_mgr_protocol::api::TokenResponse;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use serde_json::json;

fn token_ok() -> Response {
    axum::Json(TokenResponse {
        access_token: "tok-fixture-1".to_string(),
        token_type: "DPoP".to_string(),
        expires_in: 300,
    })
    .into_response()
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Starts the sink, which counts every request and answers 200 with a token.
async fn sink() -> (String, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .fallback(|State(c): State<Arc<AtomicUsize>>| async move {
            c.fetch_add(1, Ordering::SeqCst);
            token_ok()
        })
        .with_state(count.clone());
    (serve(app).await, count)
}

#[derive(Clone)]
struct Redirector {
    sink: String,
    status: StatusCode,
    serve_token: bool,
}

/// Starts a redirector that answers with `status` and a `Location` on the sink.
async fn redirector(sink: &str, status: StatusCode, serve_token: bool) -> String {
    let state = Redirector {
        sink: sink.to_string(),
        status,
        serve_token,
    };
    let app = Router::new()
        .fallback(|State(s): State<Redirector>, uri: Uri| async move {
            if s.serve_token && uri.path() == "/v1/token" {
                return token_ok();
            }
            let mut headers = HeaderMap::new();
            let location = format!("{}{}", s.sink, uri.path());
            headers.insert("Location", location.parse().unwrap());
            (s.status, headers).into_response()
        })
        .with_state(state);
    serve(app).await
}

fn client(url: &str) -> AdminClient {
    AdminClient::with_base_url_for_tests(
        url,
        Box::new(generate_keypair(KeyAlg::EdDsa)),
        PrincipalId::new(PrincipalKind::Admin),
    )
    .unwrap()
}

fn assert_refused<T: std::fmt::Debug>(result: Result<T, CliError>) {
    match result {
        Err(CliError::Http(m)) => assert_eq!(m, "redirect refused"),
        other => panic!("expected redirect refused, got {other:?}"),
    }
}

#[tokio::test]
async fn token_redirect_is_refused() {
    for code in [302u16, 303, 307, 308] {
        let (sink_url, count) = sink().await;
        let url = redirector(&sink_url, StatusCode::from_u16(code).unwrap(), false).await;
        let mut c = client(&url);
        assert_refused(c.token().await);
        assert_eq!(count.load(Ordering::SeqCst), 0, "status {code}");
    }
}

#[tokio::test]
async fn request_redirect_is_refused() {
    let (sink_url, count) = sink().await;
    let url = redirector(&sink_url, StatusCode::TEMPORARY_REDIRECT, true).await;
    let mut c = client(&url);
    assert_refused(
        c.request_raw::<()>(reqwest::Method::GET, "/admin/v1/holders", None)
            .await,
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn post_redirect_is_refused() {
    let (sink_url, count) = sink().await;
    let url = redirector(&sink_url, StatusCode::TEMPORARY_REDIRECT, true).await;
    let mut c = client(&url);
    assert_refused(
        c.request_raw(
            reqwest::Method::POST,
            "/admin/v1/credentials",
            Some(&json!({"name": "fixture_a"})),
        )
        .await,
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}
