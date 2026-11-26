use cred_mgr_protocol::api::{
    DeliveryMode, EntryKind, HolderKind, HolderRecord, ImportEntry, ImportRequest, ImportResult,
};
use cred_mgr_protocol::ids::HolderName;
use cred_mgr_vault::api::delivery::{import_credential_names_for, import_entries, read_bundle};
use cred_mgr_vault::grants::{Holder, HolderStore};
use cred_mgr_vault::state::{AppState, now};
use tempfile::TempDir;

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn stored(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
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
    let mut out = stored(items);
    out.sort();
    out
}

#[test]
fn names_respect_the_holders_stored_names() {
    assert_eq!(
        import_credential_names_for(&["api_key"], &stored(&[("API_KEY", "api_key")])),
        strings(&["api_key-2"])
    );
    assert_eq!(
        import_credential_names_for(
            &["API_KEY", "api_key"],
            &stored(&[("API_KEY", "api_key"), ("api_key", "api_key-2")])
        ),
        strings(&["api_key", "api_key-2"])
    );
    assert_eq!(
        import_credential_names_for(&["db_url"], &stored(&[("API_KEY", "api_key")])),
        strings(&["db_url"])
    );
    assert_eq!(
        import_credential_names_for(&["A", "a"], &stored(&[("x", "a-2")])),
        strings(&["a", "a-3"])
    );
    assert_eq!(
        import_credential_names_for(&["API_KEY", "API_KEY"], &stored(&[("API_KEY", "api_key")])),
        strings(&["api_key", "api_key"])
    );
}

#[tokio::test]
async fn importing_the_same_entries_twice_gives_the_same_names() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let entries = [("API_KEY", "fixture-value-1"), ("api_key", "fixture-value-2")];
    let first = import(&state, &blog, &entries).await;
    assert_eq!(first.created, strings(&["api_key", "api_key-2"]));
    let second = import(&state, &blog, &entries).await;
    assert_eq!(second.deduped, strings(&["api_key", "api_key-2"]));
    assert!(second.created.is_empty());
    assert!(second.conflicts.is_empty());
}

#[tokio::test]
async fn split_imports_match_one_import() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let first = import(&state, &blog, &[("API_KEY", "fixture-value-1")]).await;
    assert_eq!(first.created, strings(&["api_key"]));
    let second = import(&state, &blog, &[("api_key", "fixture-value-2")]).await;
    assert_eq!(second.created, strings(&["api_key-2"]));
    assert_eq!(
        bundle_pairs(&state, &blog).await,
        pairs(&[("API_KEY", "fixture-value-1"), ("api_key", "fixture-value-2")])
    );
}

#[tokio::test]
async fn cross_holder_dedup_is_unchanged() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    let first = import(&state, &blog, &[("API_KEY", "fixture-value-1")]).await;
    assert_eq!(first.created, strings(&["api_key"]));
    let second = import(&state, &hooks, &[("api_key", "fixture-value-1")]).await;
    assert_eq!(second.deduped, strings(&["api_key"]));
}
