use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::secret::SecretBytes;
use cred_mgr_vault::keys::{
    KekFileProvider, KekFileWarning, KeyError, KeyProvider, PassphraseProvider, RAMFS_MAGIC, TMPFS_MAGIC,
    TpmProvider, UnsealState, kek_file_warnings, unseal_with,
};
use cred_mgr_vault::server::run_init;
use cred_mgr_vault::settings::{BootstrapConfig, load_bootstrap};
use cred_mgr_vault::state::now;
use rusqlite::Connection;
use tempfile::TempDir;

const SALT: [u8; 16] = [3u8; 16];

fn passphrase(pass: &str) -> PassphraseProvider {
    PassphraseProvider {
        passphrase: SecretBytes::new(pass.as_bytes().to_vec()),
        salt: SALT,
        params: KDF_TEST,
    }
}

fn has_window(haystack: &[u8], needle: &[u8; 32]) -> bool {
    haystack.windows(32).any(|w| w == needle)
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn kek_file_with(dir: &Path, contents: &[u8]) -> KekFileProvider {
    let kek_path = dir.join("kek");
    std::fs::write(&kek_path, contents).unwrap();
    KekFileProvider { kek_path }
}

#[test]
fn fake_tpm() {
    let dir = tempfile::TempDir::new().unwrap();
    let ok = write_script(
        dir.path(),
        "ok.sh",
        "#!/bin/sh\ncase \"$1\" in encrypt) exec base64 ;; decrypt) exec base64 -d ;; esac\n",
    );
    let failing = write_script(
        dir.path(),
        "fail.sh",
        "#!/bin/sh\ncat >/dev/null; echo \"tpm2: device not found\" >&2; exit 1\n",
    );
    let key = DataKey::from_bytes([7u8; 32]);

    let provider = TpmProvider { systemd_creds: ok };
    let wrapped = provider.wrap(&key).unwrap();
    assert!(!has_window(&wrapped, key.expose()));
    assert_eq!(provider.unwrap(&wrapped).unwrap().expose(), key.expose());

    let provider = TpmProvider {
        systemd_creds: failing,
    };
    let err = provider.wrap(&key).unwrap_err();
    let text = err.to_string();
    assert!(!text.as_bytes().windows(32).any(|w| w == key.expose()));
    assert!(!text.contains(&hex::encode(key.expose())));
    match err {
        KeyError::Provider(m) => assert_eq!(m, "tpm2: device not found"),
        other => panic!("unexpected error: {other}"),
    }

    let provider = TpmProvider {
        systemd_creds: dir.path().join("missing.sh"),
    };
    assert!(matches!(provider.wrap(&key), Err(KeyError::Io(_))));
}

#[test]
fn tpm_from_env_and_name() {
    let expected = std::env::var_os("CMGR_SYSTEMD_CREDS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/systemd-creds"));
    let provider = TpmProvider::from_env();
    assert_eq!(provider.systemd_creds, expected);
    assert_eq!(provider.name(), "tpm");
}

#[test]
fn kek_file_round_trip_and_base64() {
    let dir = tempfile::TempDir::new().unwrap();
    let kek = [9u8; 32];
    let raw = kek_file_with(dir.path(), &kek);
    let key = DataKey::generate();
    let wrapped = raw.wrap(&key).unwrap();
    assert!(!has_window(&wrapped, key.expose()));
    assert_eq!(raw.unwrap(&wrapped).unwrap().expose(), key.expose());

    let dir_b64 = tempfile::TempDir::new().unwrap();
    let encoded = format!("{}\n", STANDARD.encode(kek));
    let b64 = kek_file_with(dir_b64.path(), encoded.as_bytes());
    assert_eq!(b64.unwrap(&wrapped).unwrap().expose(), key.expose());
    assert_eq!(raw.name(), "kek-file");
}

#[test]
fn kek_file_bad_kek_and_missing() {
    let dir = tempfile::TempDir::new().unwrap();
    let key = DataKey::from_bytes([7u8; 32]);
    let short = kek_file_with(dir.path(), &[1u8; 31]);
    assert!(matches!(short.wrap(&key), Err(KeyError::BadKek)));

    let not_b64 = kek_file_with(dir.path(), "!".repeat(44).as_bytes());
    assert!(matches!(not_b64.wrap(&key), Err(KeyError::BadKek)));

    let missing = KekFileProvider {
        kek_path: dir.path().join("absent"),
    };
    assert!(matches!(missing.wrap(&key), Err(KeyError::Io(_))));
}

#[test]
fn passphrase_round_trip_and_wrong_passphrase() {
    let key = DataKey::generate();
    let a = passphrase("fixture-pass-a");
    let wrapped = a.wrap(&key).unwrap();
    assert!(!has_window(&wrapped, key.expose()));
    assert_eq!(a.unwrap(&wrapped).unwrap().expose(), key.expose());
    assert_eq!(a.name(), "passphrase");
    assert!(!format!("{a:?}").contains("fixture-pass-a"));

    let b = passphrase("fixture-pass-b");
    assert!(matches!(b.unwrap(&wrapped), Err(KeyError::Crypto(_))));
}

#[test]
fn unseal_and_seal() {
    let key = DataKey::from_bytes([7u8; 32]);
    let provider = passphrase("fixture-pass-a");
    let wrapped = provider.wrap(&key).unwrap();
    let mut state = unseal_with(&provider, &wrapped).unwrap();
    assert!(!state.is_sealed());
    assert_eq!(state.key().unwrap().expose(), key.expose());
    state.seal();
    assert!(state.is_sealed());
    assert!(state.key().is_none());
    assert!(matches!(state, UnsealState::Sealed));
    assert!(unseal_with(&provider, &[0u8; 10]).is_err());
}

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";
const KEK: [u8; 32] = [9u8; 32];
const ACCESS: &str = "readable or writable by group or others";
const NOT_IN_MEMORY: &str = "not on tmpfs or ramfs";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Write `vault.toml` for a `kind` key-file provider, with fresh loopback listeners.
fn write_vault_toml(dir: &Path, kind: &str, kek_path: &Path) -> (PathBuf, BootstrapConfig) {
    let path = dir.join("vault.toml");
    let text = format!(
        "admin_listen = \"127.0.0.1:{}\"\nagent_listen = \"127.0.0.1:{}\"\ndata_dir = \"{}\"\n\
         notifier_config = \"{}\"\nui_url = \"https://vault.test/ui\"\ntls_sans = [\"127.0.0.1\"]\n\n\
         [key_provider]\nkind = \"{kind}\"\nkek_path = \"{}\"\n",
        free_port(),
        free_port(),
        dir.join("data").display(),
        dir.join("notifier.toml").display(),
        kek_path.display(),
    );
    std::fs::write(&path, text).unwrap();
    (path.clone(), load_bootstrap(&path).unwrap())
}

/// Notices the vault sent to a fake ntfy server.
type Notices = Arc<Mutex<Vec<String>>>;

async fn fake_ntfy() -> (u16, Notices) {
    let seen = Notices::default();
    let record = seen.clone();
    let app = axum::Router::new().fallback(move |body: String| {
        let record = record.clone();
        async move { record.lock().unwrap().push(body) }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, seen)
}

fn in_memory(dir: &Path) -> bool {
    let magic = rustix::fs::statfs(dir).unwrap().f_type as u32;
    magic == TMPFS_MAGIC || magic == RAMFS_MAGIC
}

/// A fresh directory under the first writable candidate that is (or is not) on tmpfs or ramfs.
fn scratch_dir(candidates: &[Option<PathBuf>], memory: bool) -> Option<TempDir> {
    candidates
        .iter()
        .flatten()
        .filter(|dir| dir.is_dir() && in_memory(dir) == memory)
        .find_map(|dir| TempDir::new_in(dir).ok())
}

/// A running `cred-mgr-vault serve`, killed on drop.
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Run {
    started: bool,
    stderr: String,
    audited: Vec<String>,
    notices: Vec<String>,
}

/// Serve the vault at `config` until it listens and `want` key-file warnings are audited and notified
/// (or a short grace when none are wanted), then stop it.
async fn serve(config: &Path, cfg: &BootstrapConfig, notices: &Notices, want: usize) -> Run {
    let mut vault = Serving(
        Command::new(env!("CARGO_BIN_EXE_cred-mgr-vault"))
            .arg("serve")
            .arg("--config")
            .arg(config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let audited = || -> Vec<String> {
        let Ok(conn) = Connection::open(cfg.data_dir.join("store.db")) else {
            return Vec::new();
        };
        let mut stmt = conn
            .prepare(
                "SELECT destination FROM audit_entries WHERE action = 'keys.kek_file_warning' ORDER BY seq",
            )
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut started = false;
    while Instant::now() < deadline {
        started = started || std::net::TcpStream::connect(&cfg.admin_listen).is_ok();
        if started && audited().len() >= want && notices.lock().unwrap().len() >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if started && want == 0 {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    vault.0.kill().unwrap();
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut vault.0.stderr.take().unwrap(), &mut stderr).unwrap();
    let notices = notices.lock().unwrap().drain(..).collect();
    Run {
        started,
        stderr,
        audited: audited(),
        notices,
    }
}

/// A vault initialised with a `kind` key-file provider whose key file has `mode` and lives in `kek_dir`,
/// with notices going to a fake ntfy server.
async fn kek_file_vault(
    dir: &Path,
    kind: &str,
    kek_dir: &Path,
    mode: u32,
) -> (PathBuf, BootstrapConfig, Notices) {
    let kek_path = kek_dir.join("kek");
    std::fs::write(&kek_path, KEK).unwrap();
    std::fs::set_permissions(&kek_path, std::fs::Permissions::from_mode(mode)).unwrap();
    let (config, cfg) = write_vault_toml(dir, kind, &kek_path);
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let (port, notices) = fake_ntfy().await;
    std::fs::write(
        &cfg.notifier_config,
        format!("ntfy_url = \"http://127.0.0.1:{port}\"\ntopic = \"fixture\"\nui_url = \"https://vault.test/ui\"\n"),
    )
    .unwrap();
    (config, cfg, notices)
}

#[tokio::test(flavor = "multi_thread")]
async fn d1_1_kek_file_and_legacy_name_share_one_meaning_and_one_store() {
    // (kind at init, kind at serve, keyslot named as before the rename)
    let cases = [
        ("kek-file", "k8s-secret", false),
        ("k8s-secret", "kek-file", false),
        ("k8s-secret", "kek-file", true),
    ];
    for (init_kind, serve_kind, legacy_slot) in cases {
        let dir = TempDir::new().unwrap();
        let (_, created, notices) = kek_file_vault(dir.path(), init_kind, dir.path(), 0o600).await;
        if legacy_slot {
            Connection::open(created.data_dir.join("store.db"))
                .unwrap()
                .execute(
                    "UPDATE store_keyslots SET provider = 'k8s-secret' WHERE provider = 'kek-file'",
                    [],
                )
                .unwrap();
        }
        let kek_path = dir.path().join("kek");
        let (config, cfg) = write_vault_toml(dir.path(), serve_kind, &kek_path);
        assert_eq!(
            cfg.key_provider, created.key_provider,
            "{init_kind} -> {serve_kind}"
        );
        let run = serve(&config, &cfg, &notices, 0).await;
        assert!(run.started, "{init_kind} -> {serve_kind}: {}", run.stderr);
        assert!(
            !run.stderr.contains("sealed"),
            "{init_kind} -> {serve_kind}: {}",
            run.stderr
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn d1_2_group_or_other_access_warns_and_starts() {
    // (key file mode, warned)
    let cases = [
        (0o600, false),
        (0o400, false),
        (0o640, true),
        (0o620, true),
        (0o604, true),
        (0o602, true),
    ];
    for (mode, warned) in cases {
        let dir = TempDir::new().unwrap();
        let (config, cfg, notices) = kek_file_vault(dir.path(), "kek-file", dir.path(), mode).await;
        let path = dir.path().join("kek").display().to_string();
        let want = usize::from(warned) + usize::from(!in_memory(dir.path()));
        let run = serve(&config, &cfg, &notices, want).await;
        assert!(run.started, "{mode:o}: {}", run.stderr);
        let logged = run
            .stderr
            .lines()
            .any(|l| l.contains(&path) && l.contains(ACCESS));
        let audited = run.audited.contains(&format!("{path}: {ACCESS}"));
        assert_eq!((logged, audited), (warned, warned), "{mode:o}: {}", run.stderr);
        assert_eq!((run.audited.len(), run.notices.len()), (want, want), "{mode:o}");
        assert!(
            run.notices.iter().all(|n| n.contains("key_file_exposed")),
            "{mode:o}"
        );
        assert!(
            run.notices.iter().all(|n| n.contains("key_file_exposed")),
            "{mode:o}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn d1_3_key_file_off_tmpfs_warns_and_starts() {
    const EXT4_MAGIC: u32 = 0xEF53;
    use KekFileWarning::{GroupOrOtherAccess, NotInMemory};
    // (key file mode, filesystem magic, warnings)
    let decisions = [
        (0o600, TMPFS_MAGIC, vec![]),
        (0o400, RAMFS_MAGIC, vec![]),
        (0o600, EXT4_MAGIC, vec![NotInMemory]),
        (0o640, TMPFS_MAGIC, vec![GroupOrOtherAccess]),
        (0o604, EXT4_MAGIC, vec![GroupOrOtherAccess, NotInMemory]),
    ];
    for (mode, magic, want) in decisions {
        assert_eq!(kek_file_warnings(mode, magic), want, "{mode:o} {magic:x}");
    }

    let disk = [
        Some(PathBuf::from(env!("CARGO_TARGET_TMPDIR"))),
        Some(PathBuf::from("/var/tmp")),
        std::env::var_os("HOME").map(PathBuf::from),
    ];
    let memory = [
        Some(PathBuf::from("/dev/shm")),
        Some(PathBuf::from("/tmp")),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
    ];
    // (directory holding an owner-only key file, warned)
    let cases = [
        (scratch_dir(&disk, false), true),
        (scratch_dir(&memory, true), false),
    ];
    for (kek_dir, warned) in cases {
        let Some(kek_dir) = kek_dir else { continue };
        let dir = TempDir::new().unwrap();
        let (config, cfg, notices) = kek_file_vault(dir.path(), "kek-file", kek_dir.path(), 0o600).await;
        let path = kek_dir.path().join("kek").display().to_string();
        let run = serve(&config, &cfg, &notices, usize::from(warned)).await;
        assert!(run.started, "{path}: {}", run.stderr);
        let logged = run
            .stderr
            .lines()
            .any(|l| l.contains(&path) && l.contains(NOT_IN_MEMORY));
        assert_eq!(logged, warned, "{path}: {}", run.stderr);
        let audited: Vec<String> = if warned {
            vec![format!("{path}: {NOT_IN_MEMORY}")]
        } else {
            vec![]
        };
        assert_eq!(run.audited, audited, "{path}");
        assert_eq!(run.notices.len(), usize::from(warned), "{path}");
        assert!(
            run.notices.iter().all(|n| n.contains("key_file_exposed")),
            "{path}"
        );
    }
}

fn source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            source_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn d1_4_crate_sources_name_no_kubernetes() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).unwrap() {
        let src = krate.unwrap().path().join("src");
        if src.is_dir() {
            source_files(&src, &mut files);
        }
    }
    assert!(files.iter().any(|f| f.ends_with("keys/mod.rs")));
    // (banned word, lines naming it apart from the legacy provider name)
    let mut found: Vec<(&str, Vec<String>)> = ["k8s", "kube", "k3s"].map(|w| (w, Vec::new())).into();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap().to_lowercase();
        for (n, line) in text.lines().enumerate() {
            let rest = line.replace("k8s-secret", "");
            for (word, hits) in &mut found {
                if rest.contains(*word) {
                    hits.push(format!("{}:{}", file.display(), n + 1));
                }
            }
        }
    }
    for (word, hits) in found {
        assert!(hits.is_empty(), "{word}: {hits:?}");
    }
}
