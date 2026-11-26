use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, Direction, EntryKind, HolderKind, HolderRecord, ImportEntry,
    ImportRequest, ImportResult,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::api::delivery::import_entries;
use cred_mgr_vault::grants::{Grant, GrantStore, Holder, HolderStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend};
use tempfile::TempDir;

const NAME: &str = "fixture_log_level";
const VALUE_1: &str = "fixture-setting-value-1";
const VALUE_2: &str = "fixture-setting-value-2";

fn cn(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn hn(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

fn contains(hay: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    hay.windows(needle.len()).any(|w| w == needle)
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

async fn import(state: &AppState, holder: &Holder, kind: EntryKind, pairs: &[(&str, &str)]) -> ImportResult {
    let request = ImportRequest {
        entries: pairs
            .iter()
            .map(|(name, value)| ImportEntry {
                name: name.to_string(),
                kind,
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

async fn store_setting(state: &AppState, versions: &[&str]) {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    store
        .put(
            &cn(NAME),
            EntryKind::Setting,
            Direction::Outbound,
            versions[0].as_bytes(),
            None,
            &CredentialSource::Manual,
            now(),
        )
        .unwrap();
    for value in &versions[1..] {
        store.rotate(&cn(NAME), value.as_bytes(), now()).unwrap();
    }
}

async fn grant(state: &AppState, holder: &Holder, name: &str) {
    let db = state.0.db.lock().await;
    let grant = Grant {
        holder: holder.name.clone(),
        credential: cn(name),
        mode: DeliveryMode::Render,
        destinations: vec![],
        created: now(),
    };
    GrantStore::new(&db).grant(&grant, now()).unwrap();
}

async fn reclassify_rows(state: &AppState) -> Vec<(String, String)> {
    let db = state.0.db.lock().await;
    let mut stmt = db
        .prepare("SELECT credential, outcome FROM audit_entries WHERE action = 'credential.reclassify' ORDER BY seq")
        .unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn raw_db(dir: &TempDir) -> Vec<u8> {
    std::fs::read(dir.path().join("store.db")).unwrap()
}

async fn kind(state: &AppState) -> EntryKind {
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());
    store.get(&cn(NAME)).unwrap().unwrap().kind
}

async fn holders(state: &AppState) -> Vec<HolderName> {
    let db = state.0.db.lock().await;
    GrantStore::new(&db).holders_of(&cn(NAME)).unwrap()
}

#[tokio::test]
async fn ungranted_holder_cannot_reclassify() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant(&state, &hooks, NAME).await;

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(result.conflicts, vec![NAME.to_string()]);
    assert!(result.deduped.is_empty());
    assert!(result.created.is_empty());
    assert_eq!(kind(&state).await, EntryKind::Setting);
    let raw = raw_db(&dir);
    assert!(contains(&raw, VALUE_1));
    assert!(contains(&raw, VALUE_2));
    assert_eq!(holders(&state).await, vec![hn("hooks")]);
    assert!(reclassify_rows(&state).await.is_empty());
}

#[tokio::test]
async fn wrong_value_changes_nothing() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant(&state, &blog, NAME).await;

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", "fixture-other-value-9")],
    )
    .await;
    assert_eq!(result.conflicts, vec![NAME.to_string()]);
    assert_eq!(kind(&state).await, EntryKind::Setting);
    let raw = raw_db(&dir);
    assert!(contains(&raw, VALUE_1));
    assert!(contains(&raw, VALUE_2));
    assert!(reclassify_rows(&state).await.is_empty());
}

#[tokio::test]
async fn revoked_holder_cannot_reclassify() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant(&state, &blog, NAME).await;
    {
        let db = state.0.db.lock().await;
        GrantStore::new(&db).revoke(&blog.name, &cn(NAME), now()).unwrap();
    }

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(result.conflicts, vec![NAME.to_string()]);
    assert_eq!(kind(&state).await, EntryKind::Setting);
    assert!(holders(&state).await.is_empty());
}

#[tokio::test]
async fn disabled_entry_is_not_reclassified() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant(&state, &blog, NAME).await;
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        store.set_disabled(&cn(NAME), true).unwrap();
    }

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(result.conflicts, vec![NAME.to_string()]);
    assert_eq!(kind(&state).await, EntryKind::Setting);
}

#[tokio::test]
async fn granted_holder_reclassifies() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant(&state, &blog, NAME).await;

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(result.deduped, vec![NAME.to_string()]);
    assert_eq!(kind(&state).await, EntryKind::Secret);
    let raw = raw_db(&dir);
    assert!(!contains(&raw, VALUE_1));
    assert!(!contains(&raw, VALUE_2));
    assert_eq!(
        reclassify_rows(&state).await,
        vec![(NAME.to_string(), "allowed".to_string())]
    );
}

#[tokio::test]
async fn setting_import_still_dedups_across_holders() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    let hooks = add_holder(&state, "hooks").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant(&state, &hooks, NAME).await;

    let result = import(
        &state,
        &blog,
        EntryKind::Setting,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(result.deduped, vec![NAME.to_string()]);
    assert_eq!(kind(&state).await, EntryKind::Setting);
    let held = holders(&state).await;
    assert!(held.contains(&hn("blog")));
    assert!(held.contains(&hn("hooks")));
}
