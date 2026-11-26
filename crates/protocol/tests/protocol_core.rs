use cred_mgr_protocol::api::*;
use cred_mgr_protocol::errors::{ApiError, ErrorBody};
use cred_mgr_protocol::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use cred_mgr_protocol::placeholder::{parse_placeholder, placeholder_for};
use cred_mgr_protocol::version::{CURRENT, ProtocolVersion, negotiate};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;

fn roundtrip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: T) {
    let text = serde_json::to_string(&value).unwrap();
    let back: T = serde_json::from_str(&text).unwrap();
    assert_eq!(value, back);
}

fn cred(s: &str) -> CredentialName {
    CredentialName::parse(s).unwrap()
}

fn holder(s: &str) -> HolderName {
    HolderName::parse(s).unwrap()
}

fn pid(kind: PrincipalKind) -> PrincipalId {
    PrincipalId::new(kind)
}

#[test]
fn credential_name_validation() {
    assert!(matches!(
        CredentialName::parse("Bad Name"),
        Err(ApiError::BadRequest(_))
    ));
    assert!(CredentialName::parse("a").is_ok());
    assert!(CredentialName::parse(&"a".repeat(64)).is_ok());
    assert!(CredentialName::parse(&"a".repeat(65)).is_err());
    assert!(CredentialName::parse("").is_err());
    assert!(CredentialName::parse("-a").is_err());
}

#[test]
fn holder_name_validation() {
    assert!(matches!(
        HolderName::parse("Bad Name"),
        Err(ApiError::BadRequest(_))
    ));
    assert!(HolderName::parse("a").is_ok());
    assert!(HolderName::parse(&"a".repeat(64)).is_ok());
    assert!(HolderName::parse(&"a".repeat(65)).is_err());
    assert!(HolderName::parse("").is_err());
    assert!(HolderName::parse("-a").is_err());
}

#[test]
fn principal_id_parse() {
    let ok = PrincipalId::parse(&format!("hld_{}", ulid::Ulid::generate())).unwrap();
    assert_eq!(ok.kind(), PrincipalKind::Holder);
    assert!(PrincipalId::parse("xyz_01ARZ3NDEKTSV4RRFFQ69G5FAV").is_err());
    assert!(PrincipalId::parse("hld_notaulid").is_err());
}

#[test]
fn principal_id_new_roundtrips() {
    let id = PrincipalId::new(PrincipalKind::Admin);
    assert!(id.as_str().starts_with("adm_"));
    assert_eq!(PrincipalId::parse(id.as_str()), Ok(id));
}

#[test]
fn grant_request_rejects_invalid_name() {
    let bad = r#"{"holder":"h1","credential":"BAD","mode":"render"}"#;
    assert!(serde_json::from_str::<GrantRequest>(bad).is_err());
}

#[test]
fn unknown_field_rejected() {
    let bad = r#"{"holder":"h1","credential":"c1","mode":"render","extra":1}"#;
    assert!(serde_json::from_str::<GrantRequest>(bad).is_err());
}

#[test]
fn placeholder_parsing() {
    assert_eq!(parse_placeholder("cmgr:openai"), Some(cred("openai")));
    assert_eq!(parse_placeholder("cmgr:"), None);
    assert_eq!(parse_placeholder("openai"), None);
}

#[test]
fn placeholder_for_name() {
    assert_eq!(placeholder_for(&cred("openai")), "cmgr:openai");
}

#[test]
fn negotiate_versions() {
    let v = |major, minor| ProtocolVersion { major, minor };
    assert_eq!(negotiate(v(1, 0), v(2, 3)), Ok(v(1, 0)));
    assert_eq!(negotiate(v(1, 0), v(3, 0)), Err(ApiError::VersionMismatch));
    assert_eq!(negotiate(v(1, 2), v(1, 0)), Ok(v(1, 0)));
}

#[test]
fn version_text_form() {
    assert_eq!(ProtocolVersion::parse(&CURRENT.to_string()), Ok(CURRENT));
    assert_eq!(
        ProtocolVersion::parse("1.0"),
        Ok(ProtocolVersion { major: 1, minor: 0 })
    );
    assert!(ProtocolVersion::parse("1").is_err());
    assert!(ProtocolVersion::parse("a.b").is_err());
    assert!(ProtocolVersion::parse("+1.0").is_err());
}

#[test]
fn error_codes_and_statuses() {
    assert_eq!(ApiError::Sealed.status(), 503);
    assert_eq!(ApiError::Sealed.code(), "sealed");
    assert_eq!(ApiError::VersionMismatch.status(), 400);
    assert_eq!(
        ApiError::NotFound.body(),
        ErrorBody {
            code: "not_found".into(),
            message: "not found".into()
        }
    );
}

fn assert_redacted(debug: String) {
    assert!(!debug.contains("fixture-secret-1"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn debug_redacts_values() {
    assert_redacted(format!(
        "{:?}",
        BundleEntry {
            name: "K".into(),
            kind: EntryKind::Secret,
            value: "fixture-secret-1".into()
        }
    ));
    assert_redacted(format!(
        "{:?}",
        ImportEntry {
            name: "K".into(),
            kind: EntryKind::Secret,
            value: "fixture-secret-1".into()
        }
    ));
    assert_redacted(format!(
        "{:?}",
        PutCredentialRequest {
            name: cred("k"),
            kind: EntryKind::Setting,
            direction: Direction::Outbound,
            value: "fixture-secret-1".into(),
            max_age_days: None
        }
    ));
    assert_redacted(format!(
        "{:?}",
        RotateRequest {
            value: "fixture-secret-1".into()
        }
    ));
    assert_redacted(format!(
        "{:?}",
        RevealResponse {
            value: "fixture-secret-1".into()
        }
    ));
}

#[test]
fn debug_shows_setting_value() {
    let text = format!(
        "{:?}",
        BundleEntry {
            name: "K".into(),
            kind: EntryKind::Setting,
            value: "fixture-setting".into()
        }
    );
    assert!(text.contains("fixture-setting"));
}

#[test]
fn step_result_json_shape() {
    assert_eq!(
        serde_json::to_value(StepResult::Failed { message: "m".into() }).unwrap(),
        serde_json::json!({"result": "failed", "message": "m"})
    );
    assert_eq!(
        serde_json::to_value(StepResult::Ok).unwrap(),
        serde_json::json!({"result": "ok"})
    );
}

#[test]
fn dto_roundtrips() {
    roundtrip(PrincipalKind::Proxy);
    roundtrip(pid(PrincipalKind::Holder));
    roundtrip(cred("openai"));
    roundtrip(holder("h1"));
    roundtrip(CURRENT);
    roundtrip(EnrollRequest {
        code: "fixture-code".into(),
        public_jwk: serde_json::json!({"kty": "OKP"}),
        host: "host1".into(),
        name: "n1".into(),
    });
    roundtrip(EnrollStatus::Pending);
    roundtrip(EnrollStatus::Confirmed);
    roundtrip(EnrollStatus::Revoked);
    roundtrip(EnrollResponse {
        principal_id: pid(PrincipalKind::Holder),
        fingerprint: "fp".into(),
        status: EnrollStatus::Confirmed,
    });
    roundtrip(TokenResponse {
        access_token: "fixture-token".into(),
        token_type: "DPoP".into(),
        expires_in: 300,
    });
    roundtrip(EntryKind::Secret);
    roundtrip(EntryKind::Setting);
    roundtrip(Direction::Outbound);
    roundtrip(Direction::Inbound);
    roundtrip(DeliveryMode::Render);
    roundtrip(DeliveryMode::Exec);
    roundtrip(HolderKind::Profile);
    roundtrip(HolderKind::Service);
    let entry = BundleEntry {
        name: "K".into(),
        kind: EntryKind::Secret,
        value: "fixture-value".into(),
    };
    roundtrip(entry.clone());
    roundtrip(HolderBundle {
        version: 3,
        entries: vec![entry],
        env: BTreeMap::from([("A".to_string(), "b".to_string())]),
    });
    let notice = ChangeNotice {
        credential: cred("openai"),
        version: 2,
        holders: vec![holder("h1")],
    };
    roundtrip(notice.clone());
    roundtrip(ChangeNotices {
        cursor: 9,
        notices: vec![notice],
    });
    roundtrip(StepResult::Ok);
    roundtrip(StepResult::Failed { message: "m".into() });
    roundtrip(StepResult::Skipped);
    roundtrip(HolderStatus {
        version: 1,
        reload: StepResult::Ok,
        health: StepResult::Skipped,
    });
    let import = ImportEntry {
        name: "K".into(),
        kind: EntryKind::Setting,
        value: "fixture-value".into(),
    };
    roundtrip(import.clone());
    roundtrip(ImportRequest {
        entries: vec![import],
    });
    roundtrip(ImportResult {
        created: vec!["a".into()],
        deduped: vec!["b".into()],
        conflicts: vec!["c".into()],
    });
    roundtrip(DriftReport {
        holder: holder("h1"),
        missing: vec!["a".into()],
        unexpected: vec!["b".into()],
        changed: vec!["c".into()],
        unmanaged_copies: vec!["d".into()],
    });
    roundtrip(PutCredentialRequest {
        name: cred("openai"),
        kind: EntryKind::Secret,
        direction: Direction::Inbound,
        value: "fixture-value".into(),
        max_age_days: Some(90),
    });
    roundtrip(RotateRequest {
        value: "fixture-value".into(),
    });
    roundtrip(RevealResponse {
        value: "fixture-value".into(),
    });
    roundtrip(CredentialSummary {
        name: cred("openai"),
        kind: EntryKind::Secret,
        direction: Direction::Outbound,
        version: 4,
        created: "2026-10-21T00:00:00Z".into(),
        rotated: "2026-10-21T01:00:00Z".into(),
        max_age_days: None,
        holders: vec![holder("h1")],
        disabled: false,
    });
    roundtrip(HolderRecord {
        name: holder("h1"),
        host: "host1".into(),
        kind: HolderKind::Service,
        env_path: "/etc/h1.env".into(),
        mode: DeliveryMode::Exec,
        reload_cmd: Some("reload".into()),
        health_cmd: None,
        principal_id: Some(pid(PrincipalKind::Holder)),
    });
    roundtrip(GrantRequest {
        holder: holder("h1"),
        credential: cred("openai"),
        mode: DeliveryMode::Render,
    });
    roundtrip(InventoryRow {
        holder: holder("h1"),
        readable_count: 1,
        credentials: vec![cred("openai")],
        entries: vec![InventoryCredential {
            credential: cred("openai"),
            mode: DeliveryMode::Render,
            source: CredentialSource::ImportEnv {
                holder: holder("h1"),
                env_path: Some("/srv/h1/.env".into()),
            },
        }],
    });
    roundtrip(EnrollmentCodeResponse {
        code: "fixture-code".into(),
        expires_at: "2026-10-21T02:00:00Z".into(),
    });
    roundtrip(PrincipalSummary {
        id: pid(PrincipalKind::Admin),
        kind: PrincipalKind::Admin,
        name: "n".into(),
        host: "h".into(),
        fingerprint: "fp".into(),
        status: EnrollStatus::Pending,
    });
    roundtrip(AuditRecord {
        seq: 1,
        time: "2026-10-21T00:00:00Z".into(),
        principal: Some(pid(PrincipalKind::Proxy)),
        actor: "a".into(),
        action: "read".into(),
        credential: Some("openai".into()),
        holder: None,
        outcome: "ok".into(),
    });
    roundtrip(SettingValue {
        key: "k".into(),
        value: serde_json::json!(1),
        version: 1,
        kind: Some(SettingType::Number),
    });
    roundtrip(SettingsChange {
        key: "k".into(),
        value: serde_json::json!("v"),
    });
    roundtrip(PendingChange {
        id: "p1".into(),
        key: "k".into(),
        revert_at: "2026-10-21T03:00:00Z".into(),
    });
    roundtrip(RotationStatusRow {
        holder: holder("h1"),
        version: 2,
        state: "done".into(),
    });
}
