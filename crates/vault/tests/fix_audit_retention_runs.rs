use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use cred_mgr_crypto::aead::DataKey;
use cred_mgr_crypto::sign::{KeyAlg, generate_keypair};
use cred_mgr_vault::audit::{
    ArchiveBatch, AuditEntry, AuditLog, AuditOutcome, archived_before, export_jsonl, export_unarchived,
    mark_archived, migrate, verify_chain,
};
use cred_mgr_vault::rotation::MaintenanceReport;
use cred_mgr_vault::server::{AUDIT_ARCHIVE_DIR, run_maintenance};
use cred_mgr_vault::settings::SettingsStore;
use cred_mgr_vault::state::{AppState, now};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

async fn audit_count(state: &AppState, action: &str) -> i64 {
    let db = state.0.db.lock().await;
    db.query_row(
        "SELECT COUNT(*) FROM audit_entries WHERE action = ?1",
        [action],
        |r| r.get(0),
    )
    .unwrap()
}

async fn audit_destinations(state: &AppState, action: &str) -> Vec<String> {
    let db = state.0.db.lock().await;
    let mut stmt = db
        .prepare("SELECT destination FROM audit_entries WHERE action = ?1")
        .unwrap();
    stmt.query_map([action], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

async fn total_entries(state: &AppState) -> i64 {
    let db = state.0.db.lock().await;
    db.query_row("SELECT COUNT(*) FROM audit_entries", [], |r| r.get(0))
        .unwrap()
}

async fn marker(state: &AppState) -> u64 {
    let db = state.0.db.lock().await;
    archived_before(&db).unwrap()
}

async fn set_retention(state: &AppState, days: i64) {
    let db = state.0.db.lock().await;
    let settings = SettingsStore::new(&db);
    settings.set("audit_retention_days", json!(days), now()).unwrap();
    *state.0.settings_cache.write().unwrap() = settings.all().unwrap();
}

fn archive_file(dir: &TempDir, at: OffsetDateTime) -> PathBuf {
    let d = at.date();
    dir.path().join(AUDIT_ARCHIVE_DIR).join(format!(
        "audit-{:04}-{:02}-{:02}.jsonl",
        d.year(),
        u8::from(d.month()),
        d.day()
    ))
}

fn seqs(file: &PathBuf) -> Vec<u64> {
    fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["seq"].as_u64().unwrap()
        })
        .collect()
}

#[tokio::test]
async fn old_entries_are_archived_and_the_chain_still_verifies() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let n0 = total_entries(&state).await;
    let at = now() + Duration::days(366);

    run_maintenance(&state, at).await.unwrap();

    let file = archive_file(&dir, at);
    assert_eq!(seqs(&file), (1..=n0 as u64).collect::<Vec<_>>());
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(total_entries(&state).await, n0 + 1);
    assert_eq!(
        audit_destinations(&state, "audit.archive").await,
        [format!("archived:{n0}")]
    );
    assert_eq!(marker(&state).await, n0 as u64 + 1);
    let db = state.0.db.lock().await;
    assert_eq!(
        verify_chain(&db, &state.0.chain_key, &state.0.vault_jwk).unwrap(),
        n0 as u64 + 1
    );
}

#[tokio::test]
async fn second_run_archives_only_new_rows() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    let n0 = total_entries(&state).await;
    let at = now() + Duration::days(366);

    run_maintenance(&state, at).await.unwrap();
    run_maintenance(&state, at).await.unwrap();

    assert_eq!(
        audit_destinations(&state, "audit.archive").await,
        [format!("archived:{n0}"), "archived:1".to_string()]
    );
    let all = seqs(&archive_file(&dir, at));
    assert_eq!(all.len() as i64, n0 + 1);
    assert!(all.windows(2).all(|w| w[0] < w[1]));
}

#[tokio::test]
async fn recent_entries_are_not_archived() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());

    run_maintenance(&state, now()).await.unwrap();

    assert!(!dir.path().join(AUDIT_ARCHIVE_DIR).exists());
    assert_eq!(audit_count(&state, "audit.archive").await, 0);
    assert_eq!(marker(&state).await, 1);
}

#[tokio::test]
async fn retention_setting_applies() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    set_retention(&state, 10).await;
    let n0 = total_entries(&state).await;

    run_maintenance(&state, now() + Duration::days(9)).await.unwrap();
    assert_eq!(audit_count(&state, "audit.archive").await, 0);
    assert_eq!(marker(&state).await, 1);

    run_maintenance(&state, now() + Duration::days(11)).await.unwrap();
    assert_eq!(
        audit_destinations(&state, "audit.archive").await,
        [format!("archived:{n0}")]
    );
}

#[tokio::test]
async fn huge_retention_never_panics() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    {
        let db = state.0.db.lock().await;
        db.execute(
            "INSERT OR REPLACE INTO settings_current(key, value, version) VALUES (?1, ?2, 1)",
            rusqlite::params![
                "audit_retention_days",
                serde_json::to_string(&json!(i64::MAX)).unwrap()
            ],
        )
        .unwrap();
        *state.0.settings_cache.write().unwrap() = SettingsStore::new(&db).all().unwrap();
    }

    let report = run_maintenance(&state, now() + Duration::days(366)).await;

    assert!(report.is_ok());
    assert!(!dir.path().join(AUDIT_ARCHIVE_DIR).exists());
    assert_eq!(audit_count(&state, "audit.archive").await, 0);
}

#[tokio::test]
async fn sealed_vault_does_not_archive() {
    let dir = TempDir::new().unwrap();
    let state = AppState::for_test(dir.path());
    state.0.unseal.write().await.seal();

    let report = run_maintenance(&state, now() + Duration::days(366))
        .await
        .unwrap();

    assert_eq!(report, MaintenanceReport::default());
    assert!(!dir.path().join(AUDIT_ARCHIVE_DIR).exists());
}

fn entry(n: usize) -> AuditEntry {
    AuditEntry {
        principal: Some("usr_fixture".to_string()),
        actor: "hld_fixture".to_string(),
        action: format!("action_{n}"),
        credential: Some("fixture_cred".to_string()),
        holder: None,
        destination: Some("dest_fixture".to_string()),
        outcome: AuditOutcome::Allowed,
        instance: None,
        caller: None,
    }
}

#[test]
fn marker_never_moves_back() {
    let conn = Connection::open_in_memory().unwrap();
    migrate(&conn).unwrap();
    let key = DataKey::generate();
    let signer = generate_keypair(KeyAlg::EdDsa);
    let log = AuditLog::new(&conn, &key, &signer, 1000);
    let t = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    for (n, offset) in [(1, 0), (2, 10), (3, 20)] {
        log.append(&entry(n), t + Duration::seconds(offset)).unwrap();
    }

    let batch = export_unarchived(&conn, t + Duration::seconds(15)).unwrap();
    assert_eq!(batch.count, 2);
    assert_eq!(batch.next_seq, 3);
    assert_eq!(batch.jsonl.lines().count(), 2);
    assert_eq!(
        batch,
        ArchiveBatch {
            jsonl: batch.jsonl.clone(),
            count: 2,
            next_seq: 3
        }
    );

    mark_archived(&conn, 3).unwrap();
    mark_archived(&conn, 2).unwrap();
    assert_eq!(archived_before(&conn).unwrap(), 3);
    assert_eq!(
        export_jsonl(&conn, t + Duration::seconds(15))
            .unwrap()
            .lines()
            .count(),
        2
    );
}
