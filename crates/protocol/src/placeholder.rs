//! `placeholder`: `cmgr:<name>` placeholders that stand in for credential values.
use crate::ids::CredentialName;

pub const PLACEHOLDER_PREFIX: &str = "cmgr:";

pub fn placeholder_for(name: &CredentialName) -> String {
    format!("{PLACEHOLDER_PREFIX}{}", name.as_str())
}

pub fn parse_placeholder(s: &str) -> Option<CredentialName> {
    CredentialName::parse(s.strip_prefix(PLACEHOLDER_PREFIX)?).ok()
}
