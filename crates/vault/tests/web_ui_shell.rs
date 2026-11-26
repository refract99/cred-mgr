use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use cred_mgr_vault::api::ui::{CSP_HEADER, ui_routes};
use cred_mgr_vault::state::AppState;
use tower::ServiceExt;

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
const CREDENTIALS_JS: &str = include_str!("../web/credentials.js");
const HOLDERS_JS: &str = include_str!("../web/holders.js");
const SYSTEM_JS: &str = include_str!("../web/system.js");

async fn get(path: &str) -> Response<Body> {
    let dir = tempfile::TempDir::new().unwrap();
    ui_routes()
        .with_state(AppState::for_test(dir.path()))
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn header<'a>(response: &'a Response<Body>, name: &str) -> &'a str {
    response.headers().get(name).unwrap().to_str().unwrap()
}

fn assert_security_headers(response: &Response<Body>) {
    assert_eq!(header(response, "content-security-policy"), CSP_HEADER);
    assert_eq!(header(response, "x-content-type-options"), "nosniff");
    assert_eq!(header(response, "referrer-policy"), "no-referrer");
    assert_eq!(header(response, "cache-control"), "no-store");
}

async fn body_text(response: Response<Body>) -> String {
    String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn index_served_at_ui_and_ui_slash() {
    let mut bodies = Vec::new();
    for path in ["/ui", "/ui/"] {
        let response = get(path).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(header(&response, "content-type").starts_with("text/html"));
        assert_security_headers(&response);
        let body = body_text(response).await;
        assert!(body.contains("<script type=\"module\" src=\"/ui/app.js\"></script>"));
        bodies.push(body);
    }
    assert_eq!(bodies[0], bodies[1]);
}

#[tokio::test]
async fn files_have_content_types_and_security_headers() {
    let cases = [
        ("/ui/index.html", "text/html; charset=utf-8"),
        ("/ui/app.js", "text/javascript; charset=utf-8"),
        ("/ui/credentials.js", "text/javascript; charset=utf-8"),
        ("/ui/holders.js", "text/javascript; charset=utf-8"),
        ("/ui/system.js", "text/javascript; charset=utf-8"),
        ("/ui/app.css", "text/css; charset=utf-8"),
    ];
    for (path, content_type) in cases {
        let response = get(path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(header(&response, "content-type"), content_type, "{path}");
        assert_security_headers(&response);
    }
}

#[tokio::test]
async fn other_names_are_404_with_csp() {
    for path in ["/ui/secret.txt", "/ui/web/app.js"] {
        let response = get(path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert_security_headers(&response);
        assert!(body_text(response).await.is_empty());
    }
}

#[test]
fn static_files_have_no_forbidden_constructs() {
    let forbidden = [
        "http://",
        "https://",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "localStorage",
        "sessionStorage",
    ];
    for (name, text) in [
        ("index.html", INDEX),
        ("app.js", APP_JS),
        ("app.css", APP_CSS),
        ("credentials.js", CREDENTIALS_JS),
        ("holders.js", HOLDERS_JS),
        ("system.js", SYSTEM_JS),
    ] {
        for needle in forbidden {
            assert!(!text.contains(needle), "{name} contains {needle}");
        }
    }
}

#[test]
fn index_html_is_free_of_inline_code() {
    for needle in ["<style", "style=", "onclick", "onload"] {
        assert!(!INDEX.contains(needle), "index.html contains {needle}");
    }
    let mut scripts = 0;
    for (at, _) in INDEX.match_indices("<script") {
        let rest = &INDEX[at..];
        let close = rest.find('>').unwrap();
        assert!(rest[close + 1..].starts_with("</script>"));
        scripts += 1;
    }
    assert_eq!(scripts, 1);
}

#[test]
fn app_js_has_required_pieces() {
    for needle in [
        "navigator.credentials.get",
        "navigator.credentials.create",
        "same-origin",
        "X-CSRF-Token",
        "/admin/v1/webauthn/login/start",
        "/admin/v1/webauthn/login/finish",
        "/admin/v1/webauthn/register/finish",
        "/admin/v1/webauthn/logout",
        "import('./credentials.js')",
        "import('./holders.js')",
        "import('./system.js')",
        "textContent",
    ] {
        assert!(APP_JS.contains(needle), "app.js lacks {needle}");
    }
    assert!(!APP_JS.contains("document.cookie"));
}

#[test]
fn css_and_tab_modules() {
    assert!(APP_CSS.contains("prefers-color-scheme: dark"));
    assert!(APP_CSS.contains("max-width: 480px"));
    for text in [CREDENTIALS_JS, HOLDERS_JS, SYSTEM_JS] {
        assert!(text.contains("export function render"));
    }
}
