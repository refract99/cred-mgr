const JS: &str = include_str!("../web/system.js");

#[test]
fn uses_required_routes_and_behaviour() {
    for needle in [
        "/admin/v1/settings",
        "/admin/v1/settings/pending/",
        "/confirm",
        "confirm_public=true",
        "/admin/v1/seal",
        "/admin/v1/snapshots",
        "/admin/v1/audit",
        "/admin/v1/audit/verify",
        "broken_seq",
        "/admin/v1/notifier",
        "/admin/v1/notifier/test",
        "/admin/v1/drift",
        "revert_at",
        "setInterval(",
        "clearInterval(",
        "0.0.0.0",
        "[::]",
        "admin_listen",
        "agent_listen",
    ] {
        assert!(JS.contains(needle), "system.js lacks {needle}");
    }
}

#[test]
fn avoids_other_tabs_routes() {
    for needle in [
        "/admin/v1/credentials",
        "/reveal",
        "/admin/v1/holders",
        "/admin/v1/grants",
        "/admin/v1/principals",
    ] {
        assert!(!JS.contains(needle), "system.js contains {needle}");
    }
}

#[test]
fn exports_async_render() {
    assert!(JS.contains("export async function render"));
}

#[test]
fn free_of_unsafe_constructs() {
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
        assert!(!JS.contains(needle), "system.js contains {needle}");
    }
}
