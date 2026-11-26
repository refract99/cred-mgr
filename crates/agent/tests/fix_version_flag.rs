use std::process::Command;

fn expected() -> String {
    let commit = option_env!("CRED_MGR_GIT_SHA").unwrap_or("unknown");
    format!("cred-mgr-agent {} ({commit})\n", env!("CARGO_PKG_VERSION"))
}

fn run(flag: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_cred-mgr-agent"))
        .env_clear()
        .arg(flag)
        .output()
        .expect("run binary");
    assert!(out.status.success());
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[test]
fn long_version_flag_prints_name_version_and_commit() {
    let stdout = run("--version");
    assert!(stdout.starts_with(concat!("cred-mgr-agent ", env!("CARGO_PKG_VERSION"), " (")));
    assert_eq!(stdout, expected());
}

#[test]
fn short_version_flag_matches_long() {
    assert_eq!(run("-V"), expected());
}
