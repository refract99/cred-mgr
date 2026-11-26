//! `claims`: JWT claim names and audiences shared by vault, CLI and agent.
pub const CLAIM_ACT: &str = "act";
pub const CLAIM_KIND: &str = "cmgr_kind";
pub const CLAIM_HOST: &str = "cmgr_host";
pub const AUD_AGENT: &str = "cred-mgr-agent-api";
pub const AUD_ADMIN: &str = "cred-mgr-admin-api";
