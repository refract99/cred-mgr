use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, HolderKind, HolderRecord, InventoryCredential, InventoryRow,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use cred_mgr_vault::grants::{
    Destination, Grant, GrantError, GrantStore, HolderStore, RevokeOutcome, inventory, migrate,
    readable_count,
};
use rusqlite::Connection;
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap()
}

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    cred_mgr_vault::store::migrate(&conn).unwrap();
    conn
}

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

fn cn(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn record(name: &str) -> HolderRecord {
    HolderRecord {
        name: hn(name),
        host: "host1".into(),
        kind: HolderKind::Service,
        env_path: "/etc/fixture.env".into(),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        principal_id: None,
    }
}

fn dest(host: &str) -> Destination {
    Destination {
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        path_prefix: Some("/v1".into()),
        methods: Some(vec!["GET".into()]),
        rate_per_min: Some(60),
        route: "forward".into(),
    }
}

fn grant_of(holder: &str, credential: &str, mode: DeliveryMode, dests: Vec<Destination>) -> Grant {
    Grant {
        holder: hn(holder),
        credential: cn(credential),
        mode,
        destinations: dests,
        created: now(),
    }
}

#[test]
fn add_then_get_round_trips() {
    let conn = db();
    let store = HolderStore::new(&conn);
    let input = record("blog");
    let added = store.add(&input, now()).unwrap();
    let got = store.get(&hn("blog")).unwrap();
    assert_eq!(added, got);
    assert_eq!(got.created, now());
    assert_eq!(got.host, input.host);
    assert_eq!(got.kind, input.kind);
    assert_eq!(got.env_path, input.env_path);
    assert_eq!(got.mode, input.mode);
    assert_eq!(got.principal_id, input.principal_id);
    assert_eq!(got.to_record(), input);
}

#[test]
fn add_validates_host_and_env_path() {
    let conn = db();
    let store = HolderStore::new(&conn);
    let mut bad = record("blog");
    bad.host = String::new();
    assert!(matches!(store.add(&bad, now()), Err(GrantError::Invalid(f)) if f == "host"));
    let mut bad = record("blog");
    bad.env_path = String::new();
    assert!(matches!(store.add(&bad, now()), Err(GrantError::Invalid(f)) if f == "env_path"));
}

#[test]
fn list_is_sorted_by_name() {
    let conn = db();
    let store = HolderStore::new(&conn);
    store.add(&record("hooks"), now()).unwrap();
    store.add(&record("blog"), now()).unwrap();
    let names: Vec<HolderName> = store.list().unwrap().into_iter().map(|h| h.name).collect();
    assert_eq!(names, vec![hn("blog"), hn("hooks")]);
}

#[test]
fn update_changes_env_path_and_keeps_created() {
    let conn = db();
    let store = HolderStore::new(&conn);
    store.add(&record("blog"), now()).unwrap();
    let mut changed = record("blog");
    changed.env_path = "/etc/other.env".into();
    let updated = store.update(&changed).unwrap();
    assert_eq!(updated.env_path, "/etc/other.env");
    assert_eq!(updated.created, now());
    assert!(matches!(
        store.update(&record("ghost")),
        Err(GrantError::NotFound)
    ));
}

#[test]
fn set_principal_is_stored() {
    let conn = db();
    let store = HolderStore::new(&conn);
    store.add(&record("blog"), now()).unwrap();
    let id = PrincipalId::new(PrincipalKind::Holder);
    store.set_principal(&hn("blog"), &id).unwrap();
    assert_eq!(store.get(&hn("blog")).unwrap().principal_id, Some(id.clone()));
    assert!(matches!(
        store.set_principal(&hn("ghost"), &id),
        Err(GrantError::NotFound)
    ));
}

#[test]
fn add_twice_is_exists() {
    let conn = db();
    let store = HolderStore::new(&conn);
    store.add(&record("blog"), now()).unwrap();
    assert!(matches!(
        store.add(&record("blog"), now()),
        Err(GrantError::Exists)
    ));
}

#[test]
fn grant_with_destinations_round_trips_in_order() {
    let conn = db();
    HolderStore::new(&conn).add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    let dests = vec![dest("api.example.com"), dest("*.example.com")];
    let input = grant_of("blog", "fixture_cred_a", DeliveryMode::Render, dests.clone());
    let stored = grants.grant(&input, now()).unwrap();
    assert_eq!(stored.destinations, dests);
    let listed = grants.for_holder(&hn("blog")).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].destinations, dests);
    assert_eq!(listed[0], stored);
}

#[test]
fn holders_of_is_sorted() {
    let conn = db();
    let holders = HolderStore::new(&conn);
    holders.add(&record("hooks"), now()).unwrap();
    holders.add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    for h in ["hooks", "blog"] {
        grants
            .grant(
                &grant_of(h, "fixture_cred_a", DeliveryMode::Render, vec![]),
                now(),
            )
            .unwrap();
    }
    assert_eq!(
        grants.holders_of(&cn("fixture_cred_a")).unwrap(),
        vec![hn("blog"), hn("hooks")]
    );
}

#[test]
fn grant_for_unknown_holder() {
    let conn = db();
    let grants = GrantStore::new(&conn);
    let g = grant_of("ghost", "fixture_cred_a", DeliveryMode::Render, vec![]);
    assert!(matches!(grants.grant(&g, now()), Err(GrantError::UnknownHolder)));
}

#[test]
fn grant_twice_is_exists() {
    let conn = db();
    HolderStore::new(&conn).add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    let g = grant_of("blog", "fixture_cred_a", DeliveryMode::Render, vec![]);
    grants.grant(&g, now()).unwrap();
    assert!(matches!(grants.grant(&g, now()), Err(GrantError::Exists)));
}

#[test]
fn remove_with_grants_then_after_revoke() {
    let conn = db();
    let holders = HolderStore::new(&conn);
    holders.add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    grants
        .grant(
            &grant_of("blog", "fixture_cred_a", DeliveryMode::Render, vec![]),
            now(),
        )
        .unwrap();
    assert!(matches!(holders.remove(&hn("blog")), Err(GrantError::HasGrants)));
    grants.revoke(&hn("blog"), &cn("fixture_cred_a"), now()).unwrap();
    holders.remove(&hn("blog")).unwrap();
    assert!(matches!(holders.get(&hn("blog")), Err(GrantError::NotFound)));
    assert!(matches!(holders.remove(&hn("blog")), Err(GrantError::NotFound)));
}

#[test]
fn revoke_render_recommends_rotation() {
    let conn = db();
    HolderStore::new(&conn).add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    grants
        .grant(
            &grant_of(
                "blog",
                "fixture_cred_a",
                DeliveryMode::Render,
                vec![dest("a.example.com")],
            ),
            now(),
        )
        .unwrap();
    let outcome = grants.revoke(&hn("blog"), &cn("fixture_cred_a"), now()).unwrap();
    assert_eq!(
        outcome,
        RevokeOutcome {
            rotate_recommended: true
        }
    );
    assert!(matches!(
        grants.revoke(&hn("blog"), &cn("fixture_cred_a"), now()),
        Err(GrantError::NotFound)
    ));
    assert!(grants.for_holder(&hn("blog")).unwrap().is_empty());
}

#[test]
fn revoke_exec_recommends_rotation() {
    let conn = db();
    HolderStore::new(&conn).add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    grants
        .grant(
            &grant_of("blog", "fixture_cred_a", DeliveryMode::Exec, vec![]),
            now(),
        )
        .unwrap();
    let outcome = grants.revoke(&hn("blog"), &cn("fixture_cred_a"), now()).unwrap();
    assert_eq!(
        outcome,
        RevokeOutcome {
            rotate_recommended: true
        }
    );
}

#[test]
fn destination_hosts() {
    for ok in ["api.example.com", "*.example.com"] {
        assert!(dest(ok).validate().is_ok(), "{ok}");
    }
    for bad in ["", "a.*.example.com", "*example.com", "*.", "*.*.com"] {
        assert!(
            matches!(dest(bad).validate(), Err(GrantError::Invalid(_))),
            "{bad}"
        );
    }
}

#[test]
fn destination_other_fields() {
    let mut d = dest("api.example.com");
    d.scheme = "ftp".into();
    assert!(matches!(d.validate(), Err(GrantError::Invalid(_))));
    let mut d = dest("api.example.com");
    d.route = "tunnel".into();
    assert!(matches!(d.validate(), Err(GrantError::Invalid(_))));
    let mut d = dest("api.example.com");
    d.port = 0;
    assert!(matches!(d.validate(), Err(GrantError::Invalid(_))));
    let mut d = dest("api.example.com");
    d.path_prefix = Some("v1".into());
    assert!(matches!(d.validate(), Err(GrantError::Invalid(_))));
    let mut d = dest("api.example.com");
    d.route = "base-url".into();
    d.path_prefix = None;
    assert!(d.validate().is_ok());
}

#[test]
fn invalid_destination_stores_nothing() {
    let conn = db();
    HolderStore::new(&conn).add(&record("blog"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    let g = grant_of(
        "blog",
        "fixture_cred_a",
        DeliveryMode::Render,
        vec![dest("api.example.com"), dest("*example.com")],
    );
    assert!(matches!(grants.grant(&g, now()), Err(GrantError::Invalid(_))));
    assert!(grants.for_holder(&hn("blog")).unwrap().is_empty());
}

#[test]
fn inventory_lists_every_holder() {
    let conn = db();
    let holders = HolderStore::new(&conn);
    holders.add(&record("blog"), now()).unwrap();
    holders.add(&record("aaa"), now()).unwrap();
    let grants = GrantStore::new(&conn);
    grants
        .grant(
            &grant_of("blog", "fixture_cred_b", DeliveryMode::Render, vec![]),
            now(),
        )
        .unwrap();
    grants
        .grant(
            &grant_of("blog", "fixture_cred_a", DeliveryMode::Exec, vec![]),
            now(),
        )
        .unwrap();
    assert_eq!(
        inventory(&conn, true).unwrap(),
        vec![
            InventoryRow {
                holder: hn("aaa"),
                readable_count: 0,
                credentials: vec![],
                entries: vec![],
            },
            InventoryRow {
                holder: hn("blog"),
                readable_count: 2,
                credentials: vec![cn("fixture_cred_a"), cn("fixture_cred_b")],
                entries: vec![
                    InventoryCredential {
                        credential: cn("fixture_cred_a"),
                        mode: DeliveryMode::Exec,
                        source: CredentialSource::Unknown,
                    },
                    InventoryCredential {
                        credential: cn("fixture_cred_b"),
                        mode: DeliveryMode::Render,
                        source: CredentialSource::Unknown,
                    },
                ],
            },
        ]
    );
    grants.revoke(&hn("blog"), &cn("fixture_cred_b"), now()).unwrap();
    assert_eq!(readable_count(&conn, &hn("blog")).unwrap(), 1);
    assert_eq!(inventory(&conn, true).unwrap()[1].readable_count, 1);
}

#[test]
fn readable_count_unknown_holder() {
    let conn = db();
    assert!(matches!(
        readable_count(&conn, &hn("ghost")),
        Err(GrantError::UnknownHolder)
    ));
}

#[test]
fn migrate_twice_is_ok() {
    let conn = db();
    migrate(&conn).unwrap();
    let version: i64 = conn
        .query_row(
            "SELECT version FROM schema_versions WHERE module = 'grants'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, 1);
}
