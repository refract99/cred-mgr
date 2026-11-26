use std::path::PathBuf;

use cred_mgr_vault::settings::{
    BootstrapConfig, DEFAULTS, FrictionPolicy, KeyProviderConfig, SettingsError, SettingsStore,
    bootstrap_path_from_value, load_bootstrap, migrate, public_bind_warning,
};
use rusqlite::Connection;
use serde_json::json;
use time::{Duration, OffsetDateTime};

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_792_584_000).unwrap()
}

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    conn
}

fn write_bootstrap(body: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("vault.toml");
    std::fs::write(&path, body).unwrap();
    (dir, path)
}

const VALID: &str = r#"
admin_listen = "127.0.0.1:9443"
agent_listen = "127.0.0.1:9444"
data_dir = "/var/lib/cmgr"
notifier_config = "/etc/cmgr/notify.toml"
ui_url = "https://vault.local:9443/ui"
tls_sans = ["127.0.0.1", "vault.local"]

[key_provider]
kind = "tpm"
"#;

#[test]
fn migrate_twice_is_fine() {
    let conn = db();
    migrate(&conn).unwrap();
}

#[test]
fn defaults_listed() {
    assert_eq!(DEFAULTS.len(), 13);
    for pair in [
        ("assertion_lifetime_s", 60),
        ("holder_token_ttl_s", 600),
        ("enrollment_code_ttl_s", 900),
        ("reveal_request_ttl_s", 600),
        ("revocation_propagation_s", 5),
        ("proxy_grace_s", 43200),
        ("confirm_revert_s", 120),
        ("old_version_retention_days", 30),
        ("admin_reveal_display_s", 30),
        ("audit_retention_days", 365),
        ("audit_checkpoint_every", 1000),
        ("snapshot_interval_s", 86400),
        ("snapshot_keep", 14),
    ] {
        assert!(DEFAULTS.contains(&pair), "{pair:?}");
    }
}

#[test]
fn get_default_and_missing() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    let v = store.get("confirm_revert_s").unwrap().unwrap();
    assert_eq!(v.value, json!(120));
    assert_eq!(v.version, 0);
    assert_eq!(store.get("no_such_key").unwrap(), None);
}

#[test]
fn all_includes_defaults_and_stored() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    store.set("proxy_grace_s", json!(10), t0()).unwrap();
    let all = store.all().unwrap();
    assert_eq!(all.values.len(), 13);
    assert_eq!(all.get_i64("proxy_grace_s"), Some(10));
    assert_eq!(all.get_i64("confirm_revert_s"), Some(120));
    let keys: Vec<_> = all.values.iter().map(|v| v.key.clone()).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
}

#[test]
fn set_versions_and_history() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    assert_eq!(store.set("confirm_revert_s", json!(60), t0()).unwrap(), 1);
    assert_eq!(store.set("confirm_revert_s", json!(90), t0()).unwrap(), 2);
    let history = store.history("confirm_revert_s").unwrap();
    let versions: Vec<_> = history.iter().map(|h| h.version).collect();
    let values: Vec<_> = history.iter().map(|h| h.value.clone()).collect();
    assert_eq!(versions, vec![1, 2]);
    assert_eq!(values, vec![json!(60), json!(90)]);
    assert!(store.history("never_set").unwrap().is_empty());
}

#[test]
fn set_rejects_network_and_bad_keys() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    assert!(matches!(
        store.set("admin_listen", json!("127.0.0.1:1"), t0()),
        Err(SettingsError::ConfirmRequired(_))
    ));
    assert!(matches!(
        store.set("Bad Key", json!(1), t0()),
        Err(SettingsError::Invalid(_))
    ));
    assert!(matches!(
        store.set("friction_policy", json!("strict"), t0()),
        Err(SettingsError::Invalid(_))
    ));
}

#[test]
fn propose_applies_then_reverts() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    let change = store
        .propose_change("admin_listen", json!("127.0.0.1:9555"), false, t0())
        .unwrap();
    assert_eq!(change.revert_at, t0() + Duration::seconds(120));
    assert_eq!(
        store.get("admin_listen").unwrap().unwrap().value,
        json!("127.0.0.1:9555")
    );
    assert_eq!(store.pending().unwrap().len(), 1);
    assert!(
        store
            .revert_due(t0() + Duration::seconds(119))
            .unwrap()
            .is_empty()
    );
    let reverted = store.revert_due(t0() + Duration::seconds(120)).unwrap();
    assert_eq!(reverted, vec![change]);
    assert_eq!(store.get("admin_listen").unwrap(), None);
    assert!(store.pending().unwrap().is_empty());
}

#[test]
fn revert_restores_previous_value() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    let first = store
        .propose_change("tls_sans", json!(["a"]), false, t0())
        .unwrap();
    store.confirm(&first.id, t0()).unwrap();
    let second = store
        .propose_change("tls_sans", json!(["b"]), false, t0())
        .unwrap();
    assert_eq!(second.previous, json!(["a"]));
    store.revert_due(t0() + Duration::seconds(120)).unwrap();
    assert_eq!(store.get("tls_sans").unwrap().unwrap().value, json!(["a"]));
}

#[test]
fn confirm_keeps_value() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    let change = store
        .propose_change("admin_listen", json!("127.0.0.1:9555"), false, t0())
        .unwrap();
    store.confirm(&change.id, t0() + Duration::seconds(60)).unwrap();
    assert!(
        store
            .revert_due(t0() + Duration::seconds(600))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.get("admin_listen").unwrap().unwrap().value,
        json!("127.0.0.1:9555")
    );
}

#[test]
fn confirm_expired_and_unknown() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    let change = store
        .propose_change("admin_listen", json!("127.0.0.1:9555"), false, t0())
        .unwrap();
    assert!(matches!(
        store.confirm(&change.id, t0() + Duration::seconds(120)),
        Err(SettingsError::Expired)
    ));
    assert!(matches!(
        store.confirm("nope", t0()),
        Err(SettingsError::NotFound)
    ));
}

#[test]
fn propose_public_bind_needs_confirmation() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    assert!(matches!(
        store.propose_change("admin_listen", json!("0.0.0.0:9443"), false, t0()),
        Err(SettingsError::PublicBindNotConfirmed)
    ));
    assert!(
        store
            .propose_change("admin_listen", json!("0.0.0.0:9443"), true, t0())
            .is_ok()
    );
}

#[test]
fn propose_rejects_non_network_and_duplicates() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    assert!(matches!(
        store.propose_change("holder_token_ttl_s", json!(5), false, t0()),
        Err(SettingsError::Invalid(_))
    ));
    store
        .propose_change("agent_listen", json!("127.0.0.1:9556"), false, t0())
        .unwrap();
    assert!(matches!(
        store.propose_change("agent_listen", json!("127.0.0.1:9557"), false, t0()),
        Err(SettingsError::PendingExists(_))
    ));
}

#[test]
fn friction_relax_needs_touch() {
    let conn = db();
    let store = SettingsStore::new(&conn);
    assert_eq!(store.friction_policy().unwrap(), FrictionPolicy::Relaxed);
    store
        .set_friction_policy(FrictionPolicy::Strict, false, t0())
        .unwrap();
    assert!(matches!(
        store.set_friction_policy(FrictionPolicy::Relaxed, false, t0()),
        Err(SettingsError::TouchRequired)
    ));
    assert_eq!(store.friction_policy().unwrap(), FrictionPolicy::Strict);
    store
        .set_friction_policy(FrictionPolicy::Relaxed, true, t0())
        .unwrap();
    assert_eq!(store.friction_policy().unwrap(), FrictionPolicy::Relaxed);
}

#[test]
fn friction_policy_values() {
    let r = FrictionPolicy::Relaxed;
    let s = FrictionPolicy::Strict;
    assert_eq!((r.admin_token_ttl_s(), s.admin_token_ttl_s()), (3600, 300));
    assert_eq!((r.ui_session_idle_s(), s.ui_session_idle_s()), (43200, 900));
    assert_eq!((r.ui_session_max_s(), s.ui_session_max_s()), (43200, 28800));
    assert!(!r.touch_every_write() && s.touch_every_write());
    assert!(!r.touch_every_reveal() && s.touch_every_reveal());
}

#[test]
fn public_bind_examples() {
    assert!(public_bind_warning("0.0.0.0:9443"));
    assert!(public_bind_warning("[::]:9443"));
    assert!(public_bind_warning("0.0.0.0"));
    assert!(!public_bind_warning("127.0.0.1:9443"));
    assert!(!public_bind_warning("[::1]:9443"));
    assert!(!public_bind_warning("not an address"));
}

#[test]
fn bootstrap_round_trips() {
    let (_dir, path) = write_bootstrap(VALID);
    let config = load_bootstrap(&path).unwrap();
    assert_eq!(
        config,
        BootstrapConfig {
            admin_listen: "127.0.0.1:9443".to_string(),
            agent_listen: "127.0.0.1:9444".to_string(),
            data_dir: PathBuf::from("/var/lib/cmgr"),
            key_provider: KeyProviderConfig::Tpm,
            notifier_config: PathBuf::from("/etc/cmgr/notify.toml"),
            ui_url: "https://vault.local:9443/ui".to_string(),
            tls_sans: vec!["127.0.0.1".to_string(), "vault.local".to_string()],
        }
    );
}

#[test]
fn bootstrap_missing_field_is_parse_error() {
    let body = VALID.replace("admin_listen = \"127.0.0.1:9443\"\n", "");
    let (_dir, path) = write_bootstrap(&body);
    assert!(matches!(load_bootstrap(&path), Err(SettingsError::Parse(_))));
}

#[test]
fn bootstrap_bad_address_is_invalid() {
    let body = VALID.replace("127.0.0.1:9443\"\nagent", "nowhere\"\nagent");
    let (_dir, path) = write_bootstrap(&body);
    assert!(matches!(load_bootstrap(&path), Err(SettingsError::Invalid(_))));
}

#[test]
fn bootstrap_empty_sans_is_invalid() {
    let body = VALID.replace("[\"127.0.0.1\", \"vault.local\"]", "[]");
    let (_dir, path) = write_bootstrap(&body);
    assert!(matches!(load_bootstrap(&path), Err(SettingsError::Invalid(_))));
}

#[test]
fn bootstrap_kek_file_provider_and_legacy_alias() {
    for kind in ["kek-file", "k8s-secret"] {
        let body = VALID.replace(
            "kind = \"tpm\"",
            &format!("kind = \"{kind}\"\nkek_path = \"/run/secrets/kek\""),
        );
        let (_dir, path) = write_bootstrap(&body);
        assert_eq!(
            load_bootstrap(&path).unwrap().key_provider,
            KeyProviderConfig::KekFile {
                kek_path: PathBuf::from("/run/secrets/kek")
            }
        );
    }
}

#[test]
fn bootstrap_unknown_field_is_parse_error() {
    let body = format!("{VALID}\n");
    let body = format!("extra = 1\n{body}");
    let (_dir, path) = write_bootstrap(&body);
    assert!(matches!(load_bootstrap(&path), Err(SettingsError::Parse(_))));
}

#[test]
fn bootstrap_missing_file_is_io_error() {
    let dir = tempfile::TempDir::new().unwrap();
    assert!(matches!(
        load_bootstrap(&dir.path().join("absent.toml")),
        Err(SettingsError::Io(_))
    ));
}

#[test]
fn bootstrap_path_from_value_cases() {
    assert_eq!(bootstrap_path_from_value(None), None);
    assert_eq!(bootstrap_path_from_value(Some("".into())), None);
    assert_eq!(
        bootstrap_path_from_value(Some("/x/vault.toml".into())),
        Some(PathBuf::from("/x/vault.toml"))
    );
}
