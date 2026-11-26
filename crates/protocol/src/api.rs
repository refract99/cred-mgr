//! `api`: wire DTOs for the agent and admin APIs.
use crate::ids::{CredentialName, HolderName, PrincipalId, PrincipalKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub code: String,
    pub public_jwk: serde_json::Value,
    pub host: String,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrollStatus {
    Pending,
    Confirmed,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollResponse {
    pub principal_id: PrincipalId,
    pub fingerprint: String,
    pub status: EnrollStatus,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Secret,
    Setting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryMode {
    Render,
    Exec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HolderKind {
    Profile,
    Service,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleEntry {
    pub name: String,
    pub kind: EntryKind,
    pub value: String,
}

impl fmt::Debug for BundleEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value: &str = match self.kind {
            EntryKind::Secret => "[REDACTED]",
            EntryKind::Setting => &self.value,
        };
        f.debug_struct("BundleEntry")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &format_args!("{value}"))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderBundle {
    pub version: u64,
    pub entries: Vec<BundleEntry>,
    pub env: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeNotice {
    pub credential: CredentialName,
    pub version: u64,
    pub holders: Vec<HolderName>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeNotices {
    pub cursor: u64,
    pub notices: Vec<ChangeNotice>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "lowercase")]
pub enum StepResult {
    Ok,
    Failed { message: String },
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderStatus {
    pub version: u64,
    pub reload: StepResult,
    pub health: StepResult,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportEntry {
    pub name: String,
    pub kind: EntryKind,
    pub value: String,
}

impl fmt::Debug for ImportEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value: &str = match self.kind {
            EntryKind::Secret => "[REDACTED]",
            EntryKind::Setting => &self.value,
        };
        f.debug_struct("ImportEntry")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &format_args!("{value}"))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub entries: Vec<ImportEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportResult {
    pub created: Vec<String>,
    pub deduped: Vec<String>,
    pub conflicts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftReport {
    pub holder: HolderName,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub changed: Vec<String>,
    pub unmanaged_copies: Vec<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutCredentialRequest {
    pub name: CredentialName,
    pub kind: EntryKind,
    pub direction: Direction,
    pub value: String,
    pub max_age_days: Option<u32>,
}

impl fmt::Debug for PutCredentialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutCredentialRequest")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("direction", &self.direction)
            .field("value", &format_args!("[REDACTED]"))
            .field("max_age_days", &self.max_age_days)
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    pub value: String,
}

impl fmt::Debug for RotateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateRequest")
            .field("value", &format_args!("[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealResponse {
    pub value: String,
}

impl fmt::Debug for RevealResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealResponse")
            .field("value", &format_args!("[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSummary {
    pub name: CredentialName,
    pub kind: EntryKind,
    pub direction: Direction,
    pub version: u64,
    pub created: String,
    pub rotated: String,
    pub max_age_days: Option<u32>,
    pub holders: Vec<HolderName>,
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderRecord {
    pub name: HolderName,
    pub host: String,
    pub kind: HolderKind,
    pub env_path: String,
    pub mode: DeliveryMode,
    pub reload_cmd: Option<String>,
    pub health_cmd: Option<String>,
    pub principal_id: Option<PrincipalId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    pub holder: HolderName,
    pub credential: CredentialName,
    pub mode: DeliveryMode,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryRow {
    pub holder: HolderName,
    pub readable_count: u32,
    pub credentials: Vec<CredentialName>,
    /// Sent only for `GET /admin/v1/inventory?detail=true` and never when empty, so an older client reading
    /// the plain route still parses the row; absent from an older vault's row, so it defaults to empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<InventoryCredential>,
}

/// One credential a holder is granted: that grant's delivery mode and the credential's source; never its value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryCredential {
    pub credential: CredentialName,
    pub mode: DeliveryMode,
    pub source: CredentialSource,
}

/// Where a credential was first stored from; later rotation or re-import never changes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CredentialSource {
    /// `env_path` is `None` when an older agent did not send it.
    ImportEnv {
        holder: HolderName,
        env_path: Option<String>,
    },
    Manual,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentCodeResponse {
    pub code: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalSummary {
    pub id: PrincipalId,
    pub kind: PrincipalKind,
    pub name: String,
    pub host: String,
    pub fingerprint: String,
    pub status: EnrollStatus,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub seq: u64,
    pub time: String,
    pub principal: Option<PrincipalId>,
    pub actor: String,
    pub action: String,
    pub credential: Option<String>,
    pub holder: Option<String>,
    pub outcome: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingValue {
    pub key: String,
    pub value: serde_json::Value,
    pub version: u64,
    /// The value's type; absent from vaults older than row D6.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<SettingType>,
}

/// The type of a setting's value, which the UI and CLI show and take as plain text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingType {
    String,
    Number,
    Boolean,
    List,
}

impl SettingType {
    /// The type a JSON value has, if a setting can hold it (a list holds strings).
    pub fn of(value: &serde_json::Value) -> Option<SettingType> {
        match value {
            serde_json::Value::String(_) => Some(SettingType::String),
            serde_json::Value::Number(_) => Some(SettingType::Number),
            serde_json::Value::Bool(_) => Some(SettingType::Boolean),
            serde_json::Value::Array(items) if items.iter().all(serde_json::Value::is_string) => {
                Some(SettingType::List)
            }
            _ => None,
        }
    }
}

impl fmt::Display for SettingType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SettingType::String => "string",
            SettingType::Number => "number",
            SettingType::Boolean => "boolean",
            SettingType::List => "list",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsChange {
    pub key: String,
    pub value: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingChange {
    pub id: String,
    pub key: String,
    pub revert_at: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationStatusRow {
    pub holder: HolderName,
    pub version: u64,
    pub state: String,
}
