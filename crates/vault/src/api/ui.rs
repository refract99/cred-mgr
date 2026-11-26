//! `api::ui`: static admin UI shell served from the admin listener.
use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::state::AppState;

pub const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";

fn with_security_headers(
    content_type: Option<&'static str>,
    status: StatusCode,
    body: &'static str,
) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    if let Some(content_type) = content_type {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    } else {
        headers.remove(header::CONTENT_TYPE);
    }
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn index() -> Response {
    with_security_headers(Some(HTML), StatusCode::OK, include_str!("../../web/index.html"))
}

async fn index_route() -> Response {
    index()
}

async fn file_route(Path(file): Path<String>) -> Response {
    let (content_type, body) = match file.as_str() {
        "index.html" => (HTML, include_str!("../../web/index.html")),
        "app.js" => (JS, include_str!("../../web/app.js")),
        "app.css" => (CSS, include_str!("../../web/app.css")),
        "credentials.js" => (JS, include_str!("../../web/credentials.js")),
        "holders.js" => (JS, include_str!("../../web/holders.js")),
        "system.js" => (JS, include_str!("../../web/system.js")),
        _ => return with_security_headers(None, StatusCode::NOT_FOUND, ""),
    };
    with_security_headers(Some(content_type), StatusCode::OK, body)
}

pub fn ui_routes() -> Router<AppState> {
    Router::new()
        .route("/ui", get(index_route))
        .route("/ui/", get(index_route))
        .route("/ui/{file}", get(file_route))
        .fallback_service(get(|| async {
            with_security_headers(None, StatusCode::NOT_FOUND, "")
        }))
}
