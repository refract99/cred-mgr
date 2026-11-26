//! Build identity shared by the three binaries' `--version` output.
use std::sync::LazyLock;

pub const COMMIT: &str = match option_env!("CRED_MGR_GIT_SHA") {
    Some(sha) => sha,
    None => "unknown",
};

static VERSION_TEXT: LazyLock<String> = LazyLock::new(|| format!("{} ({COMMIT})", env!("CARGO_PKG_VERSION")));

pub fn version_text() -> &'static str {
    VERSION_TEXT.as_str()
}
