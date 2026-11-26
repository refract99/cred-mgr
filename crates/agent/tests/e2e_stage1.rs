use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use clap::Parser;
use cred_mgr_agent::cmd::drift::run_drift;
use cred_mgr_agent::cmd::render::{RenderOutcome, run_render};
use cred_mgr_agent::cmd::watch::run_watch;
use cred_mgr_agent::config::{AgentConfig, HolderConfig};
use cred_mgr_agent::identity::{HolderContext, VaultClient};
use cred_mgr_cli::client::{AdminClient, CliError};
use cred_mgr_cli::commands::{Cli, enroll_with_signer, run_command};
use cred_mgr_crypto::file_signer::{FileSigner, create_key_file};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer};
use cred_mgr_protocol::api::DeliveryMode;
use cred_mgr_protocol::ids::HolderName;
use cred_mgr_vault::router::{build_admin_router, build_agent_router};
use cred_mgr_vault::server::{open_with_passphrase, run_confirm_local, run_init, serve_on};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig};
use cred_mgr_vault::state::now;
use cred_mgr_vault::tls::{client_trust_pem, init_ca, server_config};
use tempfile::TempDir;

mod common;

use common::fake_creds;

const SECRET_1: &str = "fixture-secret-e2e-1";
const SECRET_2: &str = "fixture-secret-e2e-2";
const SECRET_3: &str = "fixture-secret-e2e-3";
const SETTING: &str = "fixture-setting-e2e";
const PASSPHRASE: &[u8] = b"fixture-passphrase-e2e";

async fn cli(client: &mut AdminClient, args: &[&str], input: &str) -> Result<String, CliError> {
    let argv = std::iter::once("cred-mgr").chain(args.iter().copied());
    let parsed = Cli::try_parse_from(argv).expect("command line parses");
    let mut out: Vec<u8> = Vec::new();
    run_command(
        parsed.command,
        client,
        &mut out,
        &mut Cursor::new(input.to_string()),
    )
    .await?;
    Ok(String::from_utf8(out).expect("CLI output is UTF-8"))
}

fn collect_files(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_files(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn contains_window(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_secret(text: &str) {
    for secret in [SECRET_1, SECRET_2, SECRET_3] {
        assert!(!text.contains(secret), "a CLI output leaked a secret");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stage1_end_to_end() {
    tokio::time::timeout(Duration::from_secs(20), scenario())
        .await
        .expect("scenario finished inside the timeout");
}

async fn scenario() {
    let vault_dir = TempDir::new().expect("vault dir");
    let admin_dir = TempDir::new().expect("admin dir");
    let agent_dir = TempDir::new().expect("agent dir");

    // 1. Vault and TLS.
    let cfg = BootstrapConfig {
        admin_listen: "127.0.0.1:0".to_string(),
        agent_listen: "127.0.0.1:0".to_string(),
        data_dir: vault_dir.path().join("data"),
        key_provider: KeyProviderConfig::Passphrase,
        notifier_config: vault_dir.path().join("notifier.toml"),
        ui_url: "https://127.0.0.1/ui".to_string(),
        tls_sans: vec!["127.0.0.1".to_string()],
    };
    let init = run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).expect("init vault");
    let state = open_with_passphrase(&cfg, PASSPHRASE).expect("open vault");
    let ca = init_ca("cred-mgr e2e CA").expect("ca");
    let trust = client_trust_pem(&ca);
    let ca_path = agent_dir.path().join("ca.pem");
    std::fs::write(&ca_path, &trust).expect("write ca");

    let agent_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind agent");
    let admin_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind admin");
    let agent_port = agent_listener.local_addr().expect("agent addr").port();
    let admin_port = admin_listener.local_addr().expect("admin addr").port();
    let sans = vec!["127.0.0.1".to_string()];
    tokio::spawn(serve_on(
        agent_listener,
        build_agent_router(state.clone()),
        server_config(&ca, &sans).expect("agent tls"),
    ));
    tokio::spawn(serve_on(
        admin_listener,
        build_admin_router(state.clone()),
        server_config(&ca, &sans).expect("admin tls"),
    ));
    let agent_base = format!("https://127.0.0.1:{agent_port}");
    let admin_base = format!("https://127.0.0.1:{admin_port}");

    // 2. Admin enrolls through the bootstrap path.
    let key_path = admin_dir.path().join("key.json");
    let admin_key = create_key_file(&key_path, KeyAlg::EdDsa, None).expect("admin key");
    let refused = enroll_with_signer(
        &agent_base,
        Some(&trust),
        &init.admin_code.code,
        &admin_key,
        "fixture-admin-host",
    )
    .await;
    assert!(refused.is_err(), "the agent listener refuses an admin code");
    let resp = enroll_with_signer(
        &admin_base,
        Some(&trust),
        &init.admin_code.code,
        &admin_key,
        "fixture-admin-host",
    )
    .await
    .expect("admin enroll");
    assert_eq!(resp.fingerprint, jwk_thumbprint(&admin_key.public_jwk()));
    assert!(resp.principal_id.as_str().starts_with("adm_"));
    run_confirm_local(&cfg, PASSPHRASE, &resp.principal_id, &resp.fingerprint, now()).expect("confirm admin");

    // 3. Admin client.
    let signer = FileSigner::open(&key_path, None).expect("open admin key");
    let mut client = AdminClient::with_base_url(
        &admin_base,
        Box::new(signer),
        resp.principal_id.clone(),
        Some(&trust),
    )
    .expect("admin client");
    let mut outputs: Vec<String> = Vec::new();

    // 4. Credentials.
    let put_secret = |name: &'static str| {
        [
            "credentials",
            "put",
            name,
            "--kind",
            "secret",
            "--direction",
            "outbound",
        ]
    };
    let out = cli(&mut client, &put_secret("db_password"), &format!("{SECRET_1}\n"))
        .await
        .expect("put db_password");
    assert_eq!(out, "stored db_password\n");
    outputs.push(out);
    let out = cli(&mut client, &put_secret("api_token"), &format!("{SECRET_2}\n"))
        .await
        .expect("put api_token");
    assert_eq!(out, "stored api_token\n");
    outputs.push(out);
    let out = cli(
        &mut client,
        &[
            "credentials",
            "put",
            "log_level",
            "--kind",
            "setting",
            "--direction",
            "outbound",
        ],
        &format!("{SETTING}\n"),
    )
    .await
    .expect("put log_level");
    assert_eq!(out, "stored log_level\n");
    outputs.push(out);

    let duplicate = cli(&mut client, &put_secret("db_password"), &format!("{SECRET_1}\n")).await;
    match duplicate {
        Err(CliError::Api(body)) => assert_eq!(body.code, "conflict"),
        _ => panic!("a second put of db_password must be a conflict"),
    }

    // 5. Holder and grants.
    let app_dir = agent_dir.path().join("app");
    std::fs::create_dir_all(&app_dir).expect("app dir");
    let env_path = app_dir.join(".env");
    let env_arg = env_path.to_string_lossy().into_owned();
    let out = cli(
        &mut client,
        &[
            "holders",
            "add",
            "h1",
            "--host",
            "fixture-host",
            "--kind",
            "service",
            "--env-path",
            &env_arg,
            "--mode",
            "render",
        ],
        "",
    )
    .await
    .expect("add holder");
    assert_eq!(out, "added holder h1\n");
    outputs.push(out);
    for name in ["api_token", "db_password", "log_level"] {
        let out = cli(&mut client, &["holders", "grant", "h1", name], "")
            .await
            .expect("grant");
        outputs.push(out);
    }

    // 6. Holder enrolls; hard case: unconfirmed holder gets no token.
    let out = cli(&mut client, &["holders", "enroll-code", "holder", "h1"], "")
        .await
        .expect("enroll code");
    let code = out
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("code "))
        .expect("code line")
        .to_string();
    assert!(out.lines().nth(1).is_some_and(|l| l.starts_with("expires ")));
    outputs.push(out);

    let holder = HolderName::parse("h1").expect("holder name");
    let key_dir = agent_dir.path().join("h1");
    let fake = fake_creds(agent_dir.path());
    let enrolled = VaultClient::with_base_url(&agent_base, Some(&trust))
        .expect("agent client")
        .with_creds_bin(Some(fake.clone()))
        .enroll(&code, &holder, &key_dir, "fixture-host")
        .await
        .expect("holder enroll");

    let agent_cfg = AgentConfig {
        vault_url: agent_base.clone(),
        ca_pem: Some(ca_path.clone()),
        systemd_creds: Some(fake),
        notify: None,
        holders: vec![HolderConfig {
            name: holder.clone(),
            key_dir: key_dir.clone(),
            env_path: env_path.clone(),
            mode: DeliveryMode::Render,
            reload_cmd: Some("true".to_string()),
            health_cmd: Some("true".to_string()),
            health_listen: None,
        }],
        scan_roots: vec![],
    };
    let ctx = HolderContext::open(&agent_cfg, "h1").expect("holder context");
    assert_eq!(
        run_render(&ctx).await.expect("render before confirm"),
        RenderOutcome::Stale
    );
    assert!(!env_path.exists(), "no env file before the holder is confirmed");

    let out = cli(
        &mut client,
        &[
            "holders",
            "principals",
            "confirm",
            enrolled.principal_id.as_str(),
            &enrolled.fingerprint,
        ],
        "",
    )
    .await
    .expect("confirm holder");
    assert_eq!(out, format!("confirmed {}\n", enrolled.principal_id.as_str()));
    outputs.push(out);

    // 7. Render.
    assert!(matches!(
        run_render(&ctx).await.expect("render"),
        RenderOutcome::Fresh(_)
    ));
    let text = std::fs::read_to_string(&env_path).expect("env file");
    assert_eq!(
        text,
        format!("# managed by cred-mgr\nAPI_TOKEN={SECRET_2}\nDB_PASSWORD={SECRET_1}\nLOG_LEVEL={SETTING}\n")
    );
    let mode = std::fs::metadata(&env_path)
        .expect("env meta")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // 8. Rotation and watch.
    let out = cli(
        &mut client,
        &["credentials", "rotate", "db_password"],
        &format!("{SECRET_3}\n"),
    )
    .await
    .expect("rotate");
    assert_eq!(out, "rotated db_password\n");
    outputs.push(out);
    let out = cli(&mut client, &["credentials", "status", "db_password"], "")
        .await
        .expect("status pending");
    assert_eq!(out, "h1 v2 pending\n");
    outputs.push(out);
    run_watch(&ctx, Some(1)).await.expect("watch");
    let text = std::fs::read_to_string(&env_path).expect("env file after watch");
    assert_eq!(
        text,
        format!("# managed by cred-mgr\nAPI_TOKEN={SECRET_2}\nDB_PASSWORD={SECRET_3}\nLOG_LEVEL={SETTING}\n")
    );
    let out = cli(&mut client, &["credentials", "status", "db_password"], "")
        .await
        .expect("status ok");
    assert_eq!(out, "h1 v2 ok\n");
    outputs.push(out);

    // 9. Inventory.
    let out = cli(&mut client, &["holders", "inventory"], "")
        .await
        .expect("inventory");
    assert_eq!(
        out,
        "h1 readable=3 api_token,db_password,log_level\n  api_token mode=render source=manual\n  \
         db_password mode=render source=manual\n  log_level mode=render source=manual\n"
    );
    outputs.push(out);

    // 10. Revoke and drift.
    let out = cli(&mut client, &["holders", "revoke", "h1", "api_token"], "")
        .await
        .expect("revoke");
    assert_eq!(out, "revoked api_token from h1\nrotate recommended: api_token\n");
    outputs.push(out);
    let report = run_drift(&ctx, &mut Vec::<u8>::new()).await.expect("drift");
    assert_eq!(report.unexpected, vec!["API_TOKEN".to_string()]);
    assert!(report.missing.is_empty());
    assert!(report.changed.is_empty());
    assert!(report.unmanaged_copies.is_empty());
    assert!(matches!(
        run_render(&ctx).await.expect("render after revoke"),
        RenderOutcome::Fresh(_)
    ));
    let text = std::fs::read_to_string(&env_path).expect("env file after revoke");
    assert!(!text.lines().any(|line| line.starts_with("API_TOKEN")));
    let report = run_drift(&ctx, &mut Vec::<u8>::new()).await.expect("drift again");
    assert!(report.missing.is_empty());
    assert!(report.unexpected.is_empty());
    assert!(report.changed.is_empty());
    assert!(report.unmanaged_copies.is_empty());
    let out = cli(&mut client, &["holders", "inventory"], "")
        .await
        .expect("inventory after revoke");
    assert_eq!(
        out,
        "h1 readable=2 db_password,log_level\n  db_password mode=render source=manual\n  \
         log_level mode=render source=manual\n"
    );
    outputs.push(out);

    // 11. Audit chain.
    let out = cli(&mut client, &["system", "audit", "verify"], "")
        .await
        .expect("audit verify");
    let count = out
        .strip_prefix("audit chain verified: ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse::<u64>().ok())
        .expect("audit verify output");
    assert!(count > 0);
    outputs.push(out);

    // 12. No secret at rest in the vault, none in any CLI output.
    let mut files = Vec::new();
    collect_files(vault_dir.path(), &mut files);
    assert!(!files.is_empty());
    for path in files {
        let bytes = std::fs::read(&path).expect("read vault file");
        for secret in [SECRET_1, SECRET_2, SECRET_3] {
            assert!(
                !contains_window(&bytes, secret.as_bytes()),
                "a secret sits in plaintext in the vault directory"
            );
        }
    }
    for output in &outputs {
        assert_no_secret(output);
    }
}
