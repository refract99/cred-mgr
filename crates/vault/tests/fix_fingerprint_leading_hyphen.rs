use std::process::{Command, Stdio};

#[test]
fn confirm_accepts_fingerprint_with_leading_hyphen() {
    let output = Command::new(env!("CARGO_BIN_EXE_cred-mgr-vault"))
        .args([
            "confirm",
            "--config",
            "/nonexistent/vault.toml",
            "--id",
            "adm_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--fingerprint",
            "-7abc",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run cred-mgr-vault");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        !stderr.contains("unexpected argument"),
        "fingerprint was rejected by the argument parser: {stderr}"
    );
}
