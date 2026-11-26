use std::path::Path;
use std::process::{Command, Output};

use cred_mgr_crypto::sign::KeyAlg;
use cred_mgr_protocol::ids::{PrincipalId, PrincipalKind};
use cred_mgr_vault::tls::{client_trust_pem, init_ca};
use tempfile::TempDir;

mod common;

use common::fake_creds;

fn fixture(tmp: &Path) {
    let fake = fake_creds(tmp);
    let dir = tmp.join("h1");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let wrap = cred_mgr_agent::wrap::load_or_create(&dir, Some(&fake)).expect("wrap");
    cred_mgr_crypto::file_signer::create_key_file_with_kek(&dir.join("key.json"), KeyAlg::EdDsa, &wrap)
        .expect("key");
    std::fs::write(
        dir.join("principal"),
        format!("{}\n", PrincipalId::new(PrincipalKind::Holder).as_str()),
    )
    .expect("principal");
    let ca = init_ca("fixture CA").expect("ca");
    std::fs::write(tmp.join("ca.pem"), client_trust_pem(&ca)).expect("ca.pem");
    let t = tmp.display();
    let config = format!(
        "vault_url = \"https://127.0.0.1:1\"\nca_pem = \"{t}/ca.pem\"\nsystemd_creds = \"{}\"\n\n[[holders]]\nname = \"h1\"\nkey_dir = \"{t}/h1\"\nenv_path = \"{t}/h1.env\"\nmode = \"render\"\n",
        fake.display()
    );
    std::fs::write(tmp.join("agent.toml"), config).expect("config");
}

fn run_render(tmp: &Path, rust_log: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cred-mgr-agent"));
    cmd.arg("--config")
        .arg(tmp.join("agent.toml"))
        .args(["render", "--holder", "h1"])
        .env("HOME", tmp);
    match rust_log {
        Some(value) => cmd.env("RUST_LOG", value),
        None => cmd.env_remove("RUST_LOG"),
    };
    cmd.output().expect("run agent")
}

#[test]
fn rust_log_warn_prints_the_stale_warning_to_stderr() {
    let tmp = TempDir::new().expect("tmp");
    fixture(tmp.path());
    let out = run_render(tmp.path(), Some("warn"));
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("render served stale"));
    assert!(stderr.contains("WARN"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("render served stale"));
}

#[test]
fn default_level_shows_warnings() {
    let tmp = TempDir::new().expect("tmp");
    fixture(tmp.path());
    let out = run_render(tmp.path(), None);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("render served stale"));
}

#[test]
fn rust_log_error_hides_the_warning() {
    let tmp = TempDir::new().expect("tmp");
    fixture(tmp.path());
    let out = run_render(tmp.path(), Some("error"));
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("render served stale"));
}
