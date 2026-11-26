use cred_mgr_protocol::api::{
    CredentialSource, DeliveryMode, Direction, EntryKind, HolderKind, HolderRecord, ImportEntry,
    ImportRequest, ImportResult,
};
use cred_mgr_protocol::ids::{CredentialName, HolderName};
use cred_mgr_vault::api::delivery::import_entries;
use cred_mgr_vault::grants::{Grant, GrantStore, Holder, HolderStore};
use cred_mgr_vault::state::{AppState, now};
use cred_mgr_vault::store::{SqliteStore, StoreBackend, StoreError};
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

async fn grant_blog(state: &AppState, holder: &Holder) {
    let db = state.0.db.lock().await;
    let grant = Grant {
        holder: holder.name.clone(),
        credential: cn(NAME),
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

#[tokio::test]
async fn reimport_as_secret_seals_every_version() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant_blog(&state, &blog).await;
    let before = raw_db(&dir);
    assert!(contains(&before, VALUE_1));
    assert!(contains(&before, VALUE_2));

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(result.deduped, vec![NAME.to_string()]);
    assert!(result.conflicts.is_empty());

    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        assert_eq!(store.get(&cn(NAME)).unwrap().unwrap().kind, EntryKind::Secret);
        let (version, value) = store.read_value(&cn(NAME)).unwrap().unwrap();
        assert_eq!(version, 2);
        assert_eq!(value.expose(), VALUE_2.as_bytes());
        let first = store.read_version(&cn(NAME), 1).unwrap().unwrap();
        assert_eq!(first.expose(), VALUE_1.as_bytes());
    }
    let after = raw_db(&dir);
    assert!(!contains(&after, VALUE_1));
    assert!(!contains(&after, VALUE_2));
}

#[tokio::test]
async fn reclassify_is_audited_once() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant_blog(&state, &blog).await;
    let expected = vec![(NAME.to_string(), "allowed".to_string())];

    import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(reclassify_rows(&state).await, expected);
    import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", VALUE_2)],
    )
    .await;
    assert_eq!(reclassify_rows(&state).await, expected);
}

#[tokio::test]
async fn conflicting_secret_import_changes_nothing() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    grant_blog(&state, &blog).await;

    let result = import(
        &state,
        &blog,
        EntryKind::Secret,
        &[("FIXTURE_LOG_LEVEL", "fixture-other-value-9")],
    )
    .await;
    assert_eq!(result.conflicts, vec![NAME.to_string()]);
    assert!(result.deduped.is_empty());

    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        assert_eq!(store.get(&cn(NAME)).unwrap().unwrap().kind, EntryKind::Setting);
    }
    let after = raw_db(&dir);
    assert!(contains(&after, VALUE_1));
    assert!(contains(&after, VALUE_2));
    assert!(reclassify_rows(&state).await.is_empty());
}

#[tokio::test]
async fn reclassify_secret_edge_cases() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    store_setting(&state, &[VALUE_1, VALUE_2]).await;
    let db = state.0.db.lock().await;
    let unseal = state.0.unseal.read().await;
    let store = SqliteStore::new(&db, unseal.key().unwrap());

    assert!(matches!(
        store.reclassify_secret(&cn("fixture_missing"), now()),
        Err(StoreError::NotFound)
    ));
    assert_eq!(store.reclassify_secret(&cn(NAME), now()).unwrap(), 2);
    assert_eq!(store.reclassify_secret(&cn(NAME), now()).unwrap(), 0);
}

#[tokio::test]
async fn setting_import_never_downgrades() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let blog = add_holder(&state, "blog").await;
    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        store
            .put(
                &cn(NAME),
                EntryKind::Secret,
                Direction::Outbound,
                VALUE_1.as_bytes(),
                None,
                &CredentialSource::Manual,
                now(),
            )
            .unwrap();
    }

    import(
        &state,
        &blog,
        EntryKind::Setting,
        &[("FIXTURE_LOG_LEVEL", VALUE_1)],
    )
    .await;

    {
        let db = state.0.db.lock().await;
        let unseal = state.0.unseal.read().await;
        let store = SqliteStore::new(&db, unseal.key().unwrap());
        assert_eq!(store.get(&cn(NAME)).unwrap().unwrap().kind, EntryKind::Secret);
    }
    assert!(!contains(&raw_db(&dir), VALUE_1));
    assert!(reclassify_rows(&state).await.is_empty());
}
