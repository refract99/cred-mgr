use std::path::{Path, PathBuf};

use cred_mgr_vault::settings::{KeyProviderConfig, load_bootstrap};

fn deploy_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(deploy_dir().join(rel)).unwrap()
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn count_trimmed(text: &str, wanted: &str) -> usize {
    text.lines().filter(|l| l.trim() == wanted).count()
}

#[test]
fn example_vault_toml_loads() {
    let config = load_bootstrap(&deploy_dir().join("examples/vault.toml")).unwrap();
    assert_eq!(config.admin_listen, "127.0.0.1:9443");
    assert_eq!(config.key_provider, KeyProviderConfig::Tpm);
}

#[test]
fn example_agent_toml_parses() {
    toml::from_str::<toml::Value>(&read("examples/agent.toml")).unwrap();
}

fn exec_start_line(text: &str) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("ExecStart=")).collect();
    assert_eq!(lines.len(), 1);
    lines[0].to_string()
}

#[test]
fn unit_files_have_one_exec_start() {
    let vault = exec_start_line(&read("systemd/cred-mgr-vault.service"));
    assert!(vault.contains("cred-mgr-vault"));
    assert!(vault.contains("--config"));
    let agent = exec_start_line(&read("systemd/cred-mgr-agent@.service"));
    assert!(agent.contains("cred-mgr-agent"));
    assert!(agent.contains("--config"));
    assert!(agent.contains("%i"));
}

#[test]
fn k8s_manifests_have_expected_shape() {
    let mut all = String::new();
    for path in files_under(&deploy_dir().join("k8s")) {
        all.push_str(&std::fs::read_to_string(path).unwrap());
        all.push('\n');
    }
    assert_eq!(count_trimmed(&all, "kind: Deployment"), 1);
    assert_eq!(count_trimmed(&all, "kind: Service"), 2);
    assert_eq!(count_trimmed(&all, "kind: PersistentVolumeClaim"), 1);
    assert!(all.contains("/healthz"));
    assert_eq!(count_trimmed(&all, "type: ClusterIP"), 2);
    assert!(!all.contains("LoadBalancer"));
    assert!(!all.contains("NodePort"));
    assert!(all.contains("secretName: cred-mgr-vault-kek"));
    // fsGroup makes Secret files group-readable, so the Deployment serves the
    // key from an owner-only copy on a memory-backed emptyDir.
    let deployment = read("k8s/deployment.yaml");
    assert!(deployment.contains("initContainers:"));
    assert!(
        deployment.contains(
            r#"["install", "-m", "0400", "/run/secrets/kek-src/kek", "/run/secrets/cred-mgr/kek"]"#
        )
    );
    assert_eq!(count_trimmed(&deployment, "medium: Memory"), 1);
}

#[test]
fn service_account_line_is_not_a_service() {
    let text = "kind: Service\n---\n  kind: ServiceAccount\n";
    assert_eq!(count_trimmed(text, "kind: Service"), 1);
}

#[test]
fn containerfile_is_safe() {
    let text = read("Containerfile");
    for line in text.lines() {
        assert!(!(line.contains("curl") && line.contains("| sh")));
        assert!(!(line.contains("wget") && line.contains("| sh")));
    }
    assert!(text.lines().any(|l| {
        let t = l.trim();
        t.starts_with("USER ") && t != "USER root" && t != "USER 0"
    }));
}

fn is_ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

#[test]
fn deploy_files_have_no_addresses_or_hosts() {
    let root = deploy_dir();
    for path in files_under(&root) {
        let text = std::fs::read_to_string(&path).unwrap();
        let in_examples_toml = path.parent().is_some_and(|p| p.ends_with("examples"))
            && path.extension().is_some_and(|e| e == "toml");
        for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            if is_ipv4(token) {
                assert!(
                    in_examples_toml && token == "127.0.0.1",
                    "address literal in {}",
                    path.display()
                );
            }
        }
        for banned in [".ts.net", "localhost"] {
            assert!(!text.contains(banned), "{banned} in {}", path.display());
        }
    }
}

#[test]
fn readme_covers_install_modes() {
    let text = read("README.md");
    for word in ["systemd", "k3s", "Containerfile", "ops"] {
        assert!(text.contains(word), "{word}");
    }
}

#[test]
fn d1_5_docs_name_key_protection_and_use_kek_file() {
    let install = read("INSTALL.md");
    for want in ["secrets encryption", "TPM-sealed", "encrypted disk", "kek-file"] {
        assert!(install.contains(want), "INSTALL.md: {want}");
    }
    for file in ["README.md", "examples/vault.toml"] {
        let text = read(file);
        assert!(text.contains("kek-file"), "{file}: kek-file");
        assert!(!text.contains("kind = \"k8s-secret\""), "{file}: k8s-secret");
    }
}
