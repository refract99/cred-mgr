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

fn assert_all(text: &str, needles: &[&str]) {
    for needle in needles {
        assert!(text.contains(needle), "{needle}");
    }
}

const LAN: &str = "k8s-expose/admin-lan-loadbalancer.yaml";

#[test]
fn lan_service_has_expected_shape() {
    let text = read(LAN);
    assert_eq!(count_trimmed(&text, "kind: Service"), 1);
    assert_all(
        &text,
        &[
            "apiVersion: v1",
            "name: cred-mgr-vault-admin-lan",
            "namespace: cred-mgr",
            "metallb.universe.tf/loadBalancerIPs: \"<lan-address>\"",
            "type: LoadBalancer",
            "app: cred-mgr-vault",
            "name: admin-https",
            "port: 443",
            "targetPort: admin-api",
        ],
    );
    assert!(!text.contains("kind: Ingress"));
    assert!(!text.contains("loadBalancerClass"));
}

#[test]
fn lan_service_header_explains_the_rules() {
    let text = read(LAN);
    let header: String = text
        .lines()
        .take_while(|l| l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert_all(
        &header,
        &[
            "LAN-only",
            "WAN",
            "public DNS",
            "VPN",
            "MetalLB pool",
            "replace",
            "tls_sans",
            "ui_url",
            "/ui",
            "reissue-ca",
            "ca.pem",
            "passkey",
        ],
    );
}

#[test]
fn nodeport_overlay_still_forbids_admin() {
    let text = read("k8s-expose/nodeport-tailnet.yaml");
    assert!(text.contains("Do not expose the admin"));
}

#[test]
fn install_guide_has_new_sections() {
    let text = read("INSTALL.md");
    for heading in [
        "## YubiKey PIV first-time setup",
        "## Trusting the vault CA in a browser",
        "## Admin access paths",
    ] {
        assert_eq!(count_trimmed(&text, heading), 1, "{heading}");
    }
    assert!(!text.contains("passthrough"));
    assert!(!text.contains("ingress-nginx"));
}

#[test]
fn install_guide_covers_yubikey_setup() {
    assert_all(
        &read("INSTALL.md"),
        &[
            "ykman piv info",
            "three wrong PINs",
            "ykman piv access unblock-pin",
            "ykman piv reset",
            "ykman piv access change-pin",
            "ykman piv access change-puk",
            "ykman piv access change-management-key --generate --protect",
            "ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy CACHED 9a pubkey.pem",
            "ykman piv certificates generate --subject \"CN=cred-mgr admin\" 9a pubkey.pem",
        ],
    );
}

#[test]
fn install_guide_covers_ca_trust() {
    assert_all(
        &read("INSTALL.md"),
        &[
            "vault-ca.pem",
            "name-constrained",
            "Firefox",
            "Chromium",
            "certutil -d sql:$HOME/.pki/nssdb -A -t \"C,,\" -n cred-mgr-vault -i vault-ca.pem",
            "sudo trust anchor --store vault-ca.pem",
            "/usr/local/share/ca-certificates/cred-mgr-vault.crt",
            "update-ca-certificates",
            "reissue-ca",
        ],
    );
}

#[test]
fn install_guide_covers_access_paths() {
    assert_all(
        &read("INSTALL.md"),
        &[
            "k8s-expose/admin-lan-loadbalancer.yaml",
            "internal-only DNS",
            "VPN",
            "kubectl port-forward svc/cred-mgr-vault-admin 9443:9443",
            "systemctl --user",
            "cred-mgr-vault-tunnel.service",
            "ExecStart=/usr/bin/kubectl -n cred-mgr port-forward svc/cred-mgr-vault-admin 9443:9443",
            "Restart=always",
            "WantedBy=default.target",
            "https://<loopback-name>:9443/ui",
            "reissue-ca",
        ],
    );
}

#[test]
fn install_guide_ui_urls_end_in_ui() {
    let text = read("INSTALL.md");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("ui_url = \""))
        .collect();
    assert!(!lines.is_empty());
    for line in lines {
        let value = line.trim().strip_prefix("ui_url = \"").unwrap();
        assert!(value.starts_with("https://"), "{line}");
        assert!(value.ends_with("/ui\""), "{line}");
    }
}

#[test]
fn deploy_readme_names_the_lan_option() {
    let text = read("README.md");
    assert!(text.contains("k8s-expose/admin-lan-loadbalancer.yaml"));
    assert!(text.contains("VPN"));
}
