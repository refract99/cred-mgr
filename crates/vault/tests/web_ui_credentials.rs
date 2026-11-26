const JS: &str = include_str!("../web/credentials.js");

#[test]
fn uses_the_credential_routes() {
    for needle in [
        "/admin/v1/credentials",
        "/rotate",
        "/rollback",
        "/disable",
        "/enable",
        "/reveal",
        "/admin/v1/rotation/",
        "/admin/v1/settings",
        "admin_reveal_display_s",
    ] {
        assert!(JS.contains(needle), "credentials.js lacks {needle}");
    }
}

#[test]
fn stays_off_other_tabs_routes() {
    for needle in [
        "/admin/v1/holders",
        "/admin/v1/grants",
        "/admin/v1/principals",
        "/admin/v1/audit",
        "/admin/v1/seal",
        "/admin/v1/snapshots",
        "/admin/v1/notifier",
    ] {
        assert!(!JS.contains(needle), "credentials.js contains {needle}");
    }
}

#[test]
fn value_inputs_are_write_only() {
    assert!(JS.matches("type: 'password', autocomplete: 'off'").count() >= 2);
    assert!(JS.contains(".value = ''"));
}

#[test]
fn reveal_is_masked_and_timed() {
    assert!(JS.contains("'••••••••'"));
    assert!(JS.contains("setTimeout("));
    assert!(JS.contains("export async function render"));
}

#[test]
fn contains_no_unsafe_sinks() {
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
        assert!(!JS.contains(needle), "credentials.js contains {needle}");
    }
}
