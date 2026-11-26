const JS: &str = include_str!("../web/holders.js");

#[test]
fn uses_the_holder_routes() {
    for needle in [
        "/admin/v1/holders",
        "/admin/v1/grants",
        "/admin/v1/inventory",
        "/admin/v1/principals/codes",
        "/admin/v1/principals",
        "/confirm",
        "/revoke",
        "rotate_recommended",
        "Rotate recommended",
        "can read",
    ] {
        assert!(JS.contains(needle), "holders.js lacks {needle}");
    }
}

#[test]
fn avoids_other_tabs_routes() {
    for needle in [
        "/admin/v1/credentials",
        "/reveal",
        "/admin/v1/audit",
        "/admin/v1/settings",
        "/admin/v1/seal",
        "/admin/v1/snapshots",
        "/admin/v1/notifier",
    ] {
        assert!(!JS.contains(needle), "holders.js contains {needle}");
    }
}

#[test]
fn exports_render_and_confirms_destructive_actions() {
    assert!(JS.contains("export async function render"));
    assert!(JS.contains("confirm("));
    assert!(!JS.contains("type: 'password'"));
}

#[test]
fn has_no_unsafe_dom_or_storage() {
    for needle in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "eval(",
        "new Function",
        "http://",
        "https://",
        "console.",
        "localStorage",
        "sessionStorage",
    ] {
        assert!(!JS.contains(needle), "holders.js contains {needle}");
    }
}
