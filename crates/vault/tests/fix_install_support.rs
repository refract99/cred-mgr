use std::path::{Path, PathBuf};

fn deploy_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(deploy_dir().join(rel)).unwrap()
}

fn count_trimmed(text: &str, wanted: &str) -> usize {
    text.lines().filter(|l| l.trim() == wanted).count()
}

fn exec_start(text: &str) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("ExecStart=")).collect();
    assert_eq!(lines.len(), 1);
    lines[0].to_string()
}

#[test]
fn init_job_has_expected_shape() {
    let text = read("k8s/init-job.yaml");
    assert_eq!(count_trimmed(&text, "kind: Job"), 1);
    for needle in [
        "name: cred-mgr-vault-init",
        "cred-mgr-vault init --config /etc/cred-mgr/vault.toml < /run/secrets/init/passphrase",
        "secretName: cred-mgr-vault-init-passphrase",
        "secretName: cred-mgr-vault-kek",
        "claimName: cred-mgr-vault-data",
        "runAsUser: 10001",
        "restartPolicy: Never",
        "imagePullPolicy: IfNotPresent",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn deployment_does_not_pull_local_image() {
    assert!(read("k8s/deployment.yaml").contains("imagePullPolicy: IfNotPresent"));
}

#[test]
fn expose_overlays_are_tailnet_only() {
    let tailscale = read("k8s-expose/tailscale-service.yaml");
    assert!(tailscale.contains("tailnet-only"));
    assert_eq!(count_trimmed(&tailscale, "loadBalancerClass: tailscale"), 1);
    assert!(tailscale.contains("port: 8443") && tailscale.contains("port: 9443"));
    let nodeport = read("k8s-expose/nodeport-tailnet.yaml");
    assert!(nodeport.contains("tailnet-only"));
    assert!(nodeport.contains("type: NodePort"));
    assert!(nodeport.contains("firewall"));
    assert!(!deploy_dir().join("k8s/expose").exists());
}

#[test]
fn install_guide_has_all_sections() {
    let text = read("INSTALL.md");
    for heading in [
        "## Vault on a systemd host",
        "## Vault on k8s/k3s",
        "## Admin CLI on a laptop",
        "## Agent on a consumer host",
        "## Platform support",
    ] {
        assert_eq!(count_trimmed(&text, heading), 1, "{heading}");
    }
    for needle in [
        "kubectl logs",
        "kubectl cp",
        "kubectl exec",
        "--replicas=0",
        "systemd-creds --user",
        "256",
        "/usr/local/bin",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn units_run_from_home_bin() {
    let vault = exec_start(&read("systemd/cred-mgr-vault.service"));
    assert!(vault.starts_with("ExecStart=%h/.local/bin/cred-mgr-vault "));
    let agent = exec_start(&read("systemd/cred-mgr-agent@.service"));
    assert!(agent.starts_with("ExecStart=%h/.local/bin/cred-mgr-agent "));
}
