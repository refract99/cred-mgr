use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, Direction, EntryKind, HolderKind, HolderRecord, ImportEntry,
    ImportRequest, ImportResult,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::api::delivery::{default_env_name, import_credential_names, import_entries, read_bundle};
use cred_mgr_vault::grants::{Grant, GrantStore, Holder, HolderStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use tempfile::TempDir;

fn cn(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

async fn add_holder(state: &AppState, name: &str) -> Holder {
    let db = state.0.db.lock().await;
    let record = HolderRecord {
        name: hn(name),
        host: "host-a".to_string(),
        kind: HolderKind::Service,
        env_path: "/tmp/fixture.env".to_string(),
        mode: DeliveryMode::Render,
        reload_cmd: None,
        health_cmd: None,
        principal_id: None,
    };
    HolderStore::new(&db).add(&record, now()).unwrap()
}

async fn import(state: &AppState, holder: &Holder, pairs: &[(&str, &str)]) -> ImportResult {
    let request = ImportRequest {
        entries: pairs
            .iter()
            .map(|(name, value)| ImportEntry {
                name: name.to_string(),
                kind: EntryKind::Secret,
                value: value.to_string(),
            })
            .collect(),
    };
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    import_entries(
        &db,
        state,
        unseal.key().unwrap(),
        "fixture-principal",
        holder,
        &request,
        None,
    )
    .unwrap()
}

async fn bundle_pairs(state: &AppState, holder: &Holder) -> Vec<(String, String)> {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let bundle = read_bundle(&db, unseal.key().unwrap(), &holder.name).unwrap();
    let mut pairs: Vec<(String, String)> = bundle.entries.into_iter().map(|e| (e.name, e.value)).collect();
    pairs.sort();
    pairs
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = items
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    out.sort();
    out
}

#[test]
fn credential_names_are_distinct_for_distinct_keys() {
    assert_eq!(
        import_credential_names(&["API_KEY", "api_key", "api-key", "Db_Url", "Api_Key"]),
        strings(&["api_key", "api_key-2", "api-key", "db_url", "api_key-3"])
    );
    assert_eq!(
        import_credential_names(&["A", "a", "a-2"]),
        strings(&["a", "a-3", "a-2"])
    );
    assert_eq!(import_credential_names(&["A", "A"]), strings(&["a", "a"]));
    assert_eq!(
        import_credential_names(&["FIXTURE_API-KEY.v2"]),
        strings(&["fixture_api-key_v2"])
    );
}

#[test]
fn default_env_name_uppercases_and_replaces_dashes() {
    assert_eq!(default_env_name(&cn("api-key")), "API_KEY");
}

#[tokio::test]
async fn colliding_keys_each_render_back_unchanged() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let result = import(
        &state,
        &blog,
        &[
            ("API_KEY", "fixture-value-1"),
            ("api_key", "fixture-value-2"),
            ("api-key", "fixture-value-3"),
            ("Db_Url", "fixture-value-4"),
        ],
    )
    .await;
    assert_eq!(
        result.created,
        strings(&["api_key", "api_key-2", "api-key", "db_url"])
    );
    assert!(result.deduped.is_empty());
    assert!(result.conflicts.is_empty());
    assert_eq!(
        bundle_pairs(&state, &blog).await,
        pairs(&[
            ("API_KEY", "fixture-value-1"),
            ("api_key", "fixture-value-2"),
            ("api-key", "fixture-value-3"),
            ("Db_Url", "fixture-value-4"),
        ])
    );
}

#[tokio::test]
async fn holders_keep_their_own_key_and_conflicts_write_no_name() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    let cassie = add_holder(&state, "cassie").await;

    let first = import(&state, &blog, &[("API_KEY", "fixture-value-1")]).await;
    assert_eq!(first.created, strings(&["api_key"]));
    let second = import(&state, &hooks, &[("api_key", "fixture-value-1")]).await;
    assert_eq!(second.deduped, strings(&["api_key"]));
    assert_eq!(
        bundle_pairs(&state, &blog).await,
        pairs(&[("API_KEY", "fixture-value-1")])
    );
    assert_eq!(
        bundle_pairs(&state, &hooks).await,
        pairs(&[("api_key", "fixture-value-1")])
    );

    let third = import(&state, &cassie, &[("Api_Key", "fixture-value-9")]).await;
    assert_eq!(third.conflicts, strings(&["api_key"]));
    assert!(bundle_pairs(&state, &cassie).await.is_empty());
}

#[tokio::test]
async fn grant_without_import_renders_the_default_name() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        store
            .put(
                &cn("fixture-token"),
                EntryKind::Secret,
                Direction::Outbound,
                b"fixture-value-5",
                None,
                &CredentialSource::Manual,
                now(),
            )
            .unwrap();
        let grant = Grant {
            holder: blog.name.clone(),
            credential: cn("fixture-token"),
            mode: DeliveryMode::Render,
            destinations: vec![],
            created: now(),
        };
        GrantStore::new(&db).grant(&grant, now()).unwrap();
    }
    assert_eq!(
        bundle_pairs(&state, &blog).await,
        pairs(&[("FIXTURE_TOKEN", "fixture-value-5")])
    );
}
