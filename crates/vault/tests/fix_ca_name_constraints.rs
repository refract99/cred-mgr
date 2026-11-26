use std::path::Path;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use cred_mgr_crypto::jwk::jwk_thumbprint;
use cred_mgr_crypto::kdf::KDF_TEST;
use cred_mgr_crypto::sign::{KeyAlg, Signer, SoftwareKey, generate_keypair};
use cred_mgr_protocol::access_token::{ACCESS_TOKEN_ISSUER, AccessClaims, Act, Cnf, issue_access_token};
use cred_mgr_protocol::claims::AUD_ADMIN;
use cred_mgr_protocol::dpop::{access_token_hash, build_dpop_proof};
use cred_mgr_protocol::ids::PrincipalKind;
use cred_mgr_vault::principals::{Principal, confirm_fingerprint, enroll, issue_enrollment_code};
use cred_mgr_vault::router::build_admin_router;
use cred_mgr_vault::server::{open_with_passphrase, run_init, run_reissue_ca};
use cred_mgr_vault::settings::{BootstrapConfig, KeyProviderConfig, SettingsStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::tls::{VaultCa, init_ca, init_ca_for};
use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const PASSPHRASE: &[u8] = b"fixture-passphrase-1";
const NAME_CONSTRAINTS_CRITICAL: [u8; 8] = [0x06, 0x03, 0x55, 0x1d, 0x1e, 0x01, 0x01, 0xff];
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

struct Actor {
    token: String,
    key: SoftwareKey,
}

fn token_for(state: &AppState, principal: &Principal, key: &SoftwareKey) -> String {
    let iat = now().unix_timestamp();
    let claims = AccessClaims {
        iss: ACCESS_TOKEN_ISSUER.to_string(),
        sub: principal.human.clone(),
        aud: AUD_ADMIN.to_string(),
        iat,
        exp: iat + 600,
        jti: ulid::Ulid::generate().to_string(),
        act: Act {
            sub: principal.id.clone(),
        },
        cmgr_kind: principal.kind,
        cmgr_host: principal.host.clone(),
        cnf: Cnf {
            jkt: jwk_thumbprint(&key.public_jwk()),
        },
    };
    issue_access_token(state.0.vault_signer.as_ref(), &claims).unwrap()
}

async fn admin(state: &AppState) -> Actor {
    let key = generate_keypair(KeyAlg::EdDsa);
    let principal = {
        let conn = state.0.db.lock().await;
        let code = issue_enrollment_code(
            &conn,
            &state.0.hash_key,
            PrincipalKind::Admin,
            "operator",
            now(),
            900,
        )
        .unwrap();
        let pending = enroll(
            &conn,
            &state.0.hash_key,
            &code.code,
            &key.public_jwk(),
            "node1",
            now(),
        )
        .unwrap();
        confirm_fingerprint(&conn, &pending.id, &pending.fingerprint, now()).unwrap()
    };
    let token = token_for(state, &principal, &key);
    Actor { token, key }
}

async fn post_setting(state: &AppState, who: &Actor, body: Value) -> (StatusCode, String) {
    let path = "/admin/v1/settings";
    let proof = build_dpop_proof(
        &who.key,
        "POST",
        &format!("https://vault.test{path}"),
        now(),
        Some(&access_token_hash(&who.token)),
    )
    .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "vault.test")
        .header("authorization", format!("DPoP {}", who.token))
        .header("dpop", proof)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = build_admin_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|n| n.to_string()).collect()
}

fn der_of(pem: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem.as_bytes()).unwrap().to_vec()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn spki_of(pem: &str) -> Vec<u8> {
    let der = der_of(pem);
    let at = der
        .windows(P256_SPKI_PREFIX.len())
        .position(|w| w == P256_SPKI_PREFIX)
        .expect("P-256 SPKI present");
    der[at..at + P256_SPKI_PREFIX.len() + 65].to_vec()
}

/// A leaf for one name signed by the CA's own key.
fn leaf(ca: &VaultCa, name: &str) -> CertificateDer<'static> {
    let (_, key_der) = ca.to_parts();
    let ca_key = KeyPair::try_from(key_der.as_slice()).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, ca.common_name());
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.signed_by(&leaf_key, &issuer).unwrap().der().clone()
}

fn verifies(ca: &VaultCa, cert: &CertificateDer<'static>, name: &str) -> bool {
    let (pem, _) = ca.to_parts();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
        .unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider()))
        .build()
        .unwrap();
    let server_name = ServerName::try_from(name.to_string()).unwrap();
    verifier
        .verify_server_cert(cert, &[], &server_name, &[], UnixTime::now())
        .is_ok()
}

fn accepts(ca: &VaultCa, name: &str) -> bool {
    verifies(ca, &leaf(ca, name), name)
}

fn config(dir: &Path, tls_sans: &[&str]) -> BootstrapConfig {
    BootstrapConfig {
        admin_listen: "127.0.0.1:0".to_string(),
        agent_listen: "127.0.0.1:0".to_string(),
        data_dir: dir.join("data"),
        key_provider: KeyProviderConfig::Passphrase,
        notifier_config: dir.join("notifier.toml"),
        ui_url: "https://vault.test/ui".to_string(),
        tls_sans: names(tls_sans),
    }
}

#[test]
fn init_writes_a_ca_constrained_to_the_configured_names() {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path(), &["127.0.0.1", "vault.test", "::1"]);
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let der = der_of(&std::fs::read_to_string(cfg.data_dir.join("ca.pem")).unwrap());
    assert!(contains(&der, &NAME_CONSTRAINTS_CRITICAL));
    assert!(contains(&der, b"vault.test"));
    assert!(contains(
        &der,
        &[0x87, 0x08, 0x7f, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff]
    ));
    let mut v6 = vec![0x87, 0x20];
    v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    v6.extend_from_slice(&[0xff; 16]);
    assert!(contains(&der, &v6));
    assert!(!contains(&der, b"example.com"));

    let (plain, _) = init_ca("cred-mgr test").unwrap().to_parts();
    assert!(!contains(&der_of(&plain), &NAME_CONSTRAINTS_CRITICAL));
}

#[test]
fn permitted_names_verify_and_unlisted_names_fail() {
    let ca = init_ca_for("cred-mgr test", &names(&["127.0.0.1", "vault.test"])).unwrap();
    assert!(accepts(&ca, "vault.test"));
    assert!(accepts(&ca, "127.0.0.1"));
    assert!(!accepts(&ca, "example.com"));
    assert!(!accepts(&ca, "127.0.0.2"));

    let ip_only = init_ca_for("cred-mgr test", &names(&["127.0.0.1"])).unwrap();
    assert!(!accepts(&ip_only, "example.com"));

    let dns_only = init_ca_for("cred-mgr test", &names(&["vault.test"])).unwrap();
    assert!(!accepts(&dns_only, "10.0.0.1"));
    assert!(!accepts(&dns_only, "::1"));

    let plain = init_ca("cred-mgr test").unwrap();
    assert!(accepts(&plain, "example.com"));
}

#[test]
fn reissue_keeps_the_key_and_adds_constraints() {
    let old = init_ca("cred-mgr test").unwrap();
    let new = old.reissue(&names(&["vault.test", "127.0.0.1"])).unwrap();
    let (old_pem, _) = old.to_parts();
    let (new_pem, _) = new.to_parts();
    assert_eq!(spki_of(&old_pem), spki_of(&new_pem));
    assert_eq!(old.common_name(), new.common_name());
    assert!(contains(&der_of(&new_pem), &NAME_CONSTRAINTS_CRITICAL));

    let old_leaf = leaf(&old, "vault.test");
    assert!(verifies(&new, &old_leaf, "vault.test"));
    let stray = leaf(&old, "example.com");
    assert!(verifies(&old, &stray, "example.com"));
    assert!(!verifies(&new, &stray, "example.com"));
}

#[tokio::test]
async fn tls_name_change_outside_the_constraints_is_refused() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let who = admin(&state).await;
    let (status, body) = post_setting(
        &state,
        &who,
        json!({"key": "tls_sans", "value": ["127.0.0.1", "example.com"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("example.com"), "{body}");
    assert!(body.contains("cred-mgr-vault reissue-ca"), "{body}");
    {
        let conn = state.0.db.lock().await;
        assert!(SettingsStore::new(&conn).get("tls_sans").unwrap().is_none());
    }
    let (status, body) = post_setting(&state, &who, json!({"key": "tls_sans", "value": ["127.0.0.1"]})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn reissue_ca_adds_the_stored_names_with_the_same_key() {
    let dir = TempDir::new().unwrap();
    let cfg = config(dir.path(), &["127.0.0.1"]);
    run_init(&cfg, PASSPHRASE, &KDF_TEST, now()).unwrap();
    let ca_path = cfg.data_dir.join("ca.pem");
    let before = std::fs::read_to_string(&ca_path).unwrap();
    {
        let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
        let conn = state.0.db.lock().await;
        let store = SettingsStore::new(&conn);
        let change = store
            .propose_change("tls_sans", json!(["vault.test"]), false, now())
            .unwrap();
        store.confirm(&change.id, now()).unwrap();
    }

    assert!(run_reissue_ca(&cfg, b"not-the-passphrase", now()).is_err());
    assert_eq!(std::fs::read_to_string(&ca_path).unwrap(), before);

    let written = run_reissue_ca(&cfg, PASSPHRASE, now()).unwrap();
    assert_eq!(written, ca_path);
    let after = std::fs::read_to_string(&ca_path).unwrap();
    assert_ne!(after, before);
    assert_eq!(spki_of(&before), spki_of(&after));
    let der = der_of(&after);
    assert!(contains(&der, &NAME_CONSTRAINTS_CRITICAL));
    assert!(contains(&der, b"vault.test"));
    assert!(contains(
        &der,
        &[0x87, 0x08, 0x7f, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff]
    ));

    let state = open_with_passphrase(&cfg, PASSPHRASE).unwrap();
    let who = admin(&state).await;
    let (status, body) =
        post_setting(&state, &who, json!({"key": "tls_sans", "value": ["example.com"]})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("reissue-ca"), "{body}");
    let (status, body) = post_setting(
        &state,
        &who,
        json!({"key": "tls_sans", "value": ["vault.test", "127.0.0.1"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[test]
fn help_lists_reissue_ca() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_cred-mgr-vault"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("reissue-ca"));
}
