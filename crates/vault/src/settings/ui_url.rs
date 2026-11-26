//! Check of the bootstrap `ui_url`, the one source for passkey and
//! notification links.
use url::{Host, Url};

use super::SettingsError;

fn invalid(text: &str) -> SettingsError {
    SettingsError::Invalid(text.to_string())
}

pub fn check_ui_url(value: &str) -> Result<(), SettingsError> {
    let url = Url::parse(value).map_err(|_| invalid("ui_url must be an absolute URL"))?;
    if url.scheme() != "https" {
        return Err(invalid("ui_url must use https"));
    }
    match url.host() {
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
            return Err(invalid(
                "ui_url host must be a DNS name, not an IP address (WebAuthn cannot use an IP as its relying party id)",
            ));
        }
        Some(Host::Domain(_)) => {}
        None => return Err(invalid("ui_url must name a host")),
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("ui_url must not carry user info, a query or a fragment"));
    }
    let path = url.path();
    if !(path.ends_with("/ui") || path.ends_with("/ui/")) {
        return Err(invalid("ui_url path must end in /ui"));
    }
    Ok(())
}
