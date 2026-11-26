//! `listeners`: live network settings, the allowed-networks guard and the admin-listener reset.
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use cred_mgr_protocol::errors::ApiError;
use rusqlite::{Connection, params};
use serde_json::Value;

use super::ServerError;
use crate::auth::ApiErrorResponse;
use crate::router::{build_admin_router, build_agent_router};
use crate::settings::{BootstrapConfig, Settings};
use crate::state::AppState;
use crate::tls::{VaultCa, server_config};

pub const NETWORK_TICK: Duration = Duration::from_secs(1);
pub const REBIND_GRACE: Duration = Duration::from_secs(5);
pub const RESET_KEYS: &[&str] = &["admin_listen", "allowed_networks", "tls_sans"];

const KEY_ADMIN: &str = "admin_listen";
const KEY_AGENT: &str = "agent_listen";
const KEY_SANS: &str = "tls_sans";
const KEY_ALLOWED: &str = "allowed_networks";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNetwork {
    pub addr: IpAddr,
    pub prefix: u8,
}

fn prefix_matches(a: u128, b: u128, bits: u8, prefix: u8) -> bool {
    if prefix > bits {
        return false;
    }
    (a ^ b).checked_shr(u32::from(bits - prefix)).unwrap_or(0) == 0
}

impl IpNetwork {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => prefix_matches(
                u128::from(u32::from(net)),
                u128::from(u32::from(ip)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_matches(u128::from(net), u128::from(ip), 128, self.prefix)
            }
            _ => false,
        }
    }
}

pub fn parse_network(text: &str) -> Option<IpNetwork> {
    let (ip_text, prefix_text) = match text.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (text, None),
    };
    let addr: IpAddr = ip_text.parse().ok()?;
    let bits: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse::<u8>().ok()?,
        Some(_) => return None,
        None => bits,
    };
    (prefix <= bits).then_some(IpNetwork { addr, prefix })
}

pub fn network_allows(allowed: &[IpNetwork], ip: IpAddr) -> bool {
    allowed.is_empty() || allowed.iter().any(|n| n.contains(ip))
}

fn strings(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

pub fn check_network_value(key: &str, value: &Value) -> bool {
    match key {
        KEY_ADMIN | KEY_AGENT => value.as_str().is_some_and(|s| s.parse::<SocketAddr>().is_ok()),
        KEY_SANS => strings(value).is_some_and(|v| !v.is_empty() && v.iter().all(|s| !s.is_empty())),
        KEY_ALLOWED => strings(value).is_some_and(|v| v.iter().all(|s| parse_network(s).is_some())),
        _ => true,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub admin_listen: SocketAddr,
    pub agent_listen: SocketAddr,
    pub tls_sans: Vec<String>,
    pub allowed_networks: Vec<IpNetwork>,
}

fn stored<'a>(settings: &'a Settings, key: &str) -> Option<&'a Value> {
    settings
        .values
        .iter()
        .find(|v| v.key == key)
        .map(|v| &v.value)
        .filter(|v| check_network_value(key, v))
}

fn listen_addr(settings: &Settings, key: &str, bootstrap: &str) -> Result<SocketAddr, ServerError> {
    match stored(settings, key).and_then(Value::as_str) {
        Some(text) => text.parse(),
        None => bootstrap.parse(),
    }
    .map_err(|_| ServerError::Other(format!("invalid {key}")))
}

pub fn effective_network(
    bootstrap: &BootstrapConfig,
    settings: &Settings,
) -> Result<NetworkConfig, ServerError> {
    let tls_sans = stored(settings, KEY_SANS)
        .and_then(strings)
        .map(|v| v.into_iter().map(str::to_string).collect())
        .unwrap_or_else(|| bootstrap.tls_sans.clone());
    let allowed_networks = stored(settings, KEY_ALLOWED)
        .and_then(strings)
        .map(|v| v.into_iter().filter_map(parse_network).collect())
        .unwrap_or_default();
    Ok(NetworkConfig {
        admin_listen: listen_addr(settings, KEY_ADMIN, &bootstrap.admin_listen)?,
        agent_listen: listen_addr(settings, KEY_AGENT, &bootstrap.agent_listen)?,
        tls_sans,
        allowed_networks,
    })
}

pub fn reset_admin_listener(conn: &Connection) -> Result<(), ServerError> {
    let tx = conn.unchecked_transaction()?;
    for key in RESET_KEYS {
        conn.execute("DELETE FROM settings_current WHERE key = ?1", params![key])?;
        conn.execute(
            "UPDATE settings_pending SET state = 'reset' WHERE key = ?1 AND state = 'pending'",
            params![key],
        )?;
    }
    tx.commit()?;
    Ok(())
}

type Allowed = Arc<RwLock<Vec<IpNetwork>>>;

async fn network_guard(State(allowed): State<Allowed>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    let permitted = peer.is_some_and(|ip| {
        let list = allowed.read().unwrap_or_else(PoisonError::into_inner);
        network_allows(&list, ip)
    });
    if !permitted {
        return ApiErrorResponse(ApiError::Forbidden).into_response();
    }
    next.run(req).await
}

/// The address a listener is bound to, attached to every request it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAddr(pub SocketAddr);

pub fn tag_local_addr(router: Router, local: SocketAddr) -> Router {
    router.layer(axum::Extension(LocalAddr(local)))
}

/// Whether a listener bound to `local` is exactly the pending address.
pub fn local_addr_matches(pending: SocketAddr, local: SocketAddr) -> bool {
    pending.port() == local.port() && pending.ip().to_canonical() == local.ip().to_canonical()
}

/// The addresses of every listener that is live right now.
#[derive(Clone, Debug, Default)]
pub struct BoundListeners(Arc<RwLock<HashSet<SocketAddr>>>);

impl BoundListeners {
    pub fn insert(&self, addr: SocketAddr) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(addr);
    }

    pub fn remove(&self, addr: SocketAddr) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&addr);
    }

    pub fn contains(&self, addr: SocketAddr) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&addr)
    }
}

pub fn tag_listener(router: Router, local: SocketAddr, bound: BoundListeners) -> Router {
    tag_local_addr(router, local).layer(axum::Extension(bound))
}

/// A pending listener move is confirmable once its listener is bound; `admin_listen` also needs
/// the request to have come in on it.
pub fn confirm_listener_check(
    key: &str,
    pending: SocketAddr,
    local: Option<SocketAddr>,
    bound: Option<&BoundListeners>,
) -> Result<(), &'static str> {
    if !bound.is_some_and(|b| b.contains(pending)) {
        return Err("new listener is not bound");
    }
    if key == KEY_ADMIN && !local.is_some_and(|l| local_addr_matches(pending, l)) {
        return Err("confirm from the new address");
    }
    Ok(())
}

/// One bound listener: the address it was configured with and the handle that stops it.
struct Live {
    configured: SocketAddr,
    local: SocketAddr,
    handle: Handle<SocketAddr>,
}

fn start(
    configured: SocketAddr,
    router: Router,
    tls: RustlsConfig,
    allowed: &Allowed,
    bound: &BoundListeners,
) -> Result<Live, ServerError> {
    let listener = std::net::TcpListener::bind(configured)?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    let handle = Handle::new();
    let server = axum_server::from_tcp_rustls(listener, tls)?.handle(handle.clone());
    let app = tag_listener(router, local, bound.clone())
        .layer(from_fn_with_state(allowed.clone(), network_guard))
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        if let Err(e) = server.serve(app).await {
            tracing::warn!("listener {configured} stopped: {e}");
        }
    });
    bound.insert(local);
    Ok(Live {
        configured,
        local,
        handle,
    })
}

fn current_network(state: &AppState) -> Result<NetworkConfig, ServerError> {
    let settings = state
        .0
        .settings_cache
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    effective_network(&state.0.bootstrap, &settings)
}

fn move_listener(
    live: &mut Live,
    wanted: SocketAddr,
    router: Router,
    tls: &RustlsConfig,
    allowed: &Allowed,
    bound: &BoundListeners,
) {
    if live.configured == wanted {
        return;
    }
    match start(wanted, router, tls.clone(), allowed, bound) {
        Ok(fresh) => {
            let old = std::mem::replace(live, fresh);
            bound.remove(old.local);
            old.handle.graceful_shutdown(Some(REBIND_GRACE));
        }
        Err(e) => tracing::warn!("cannot bind {wanted}, keeping {}: {e}", live.configured),
    }
}

pub async fn serve_live(state: AppState, ca: VaultCa) -> Result<(), ServerError> {
    serve_live_with(state, ca, BoundListeners::default()).await
}

pub async fn serve_live_with(state: AppState, ca: VaultCa, bound: BoundListeners) -> Result<(), ServerError> {
    let mut net = current_network(&state)?;
    let tls = RustlsConfig::from_config(Arc::new(server_config(&ca, &net.tls_sans)?));
    let allowed: Allowed = Arc::new(RwLock::new(net.allowed_networks.clone()));
    let mut agent = start(
        net.agent_listen,
        build_agent_router(state.clone()),
        tls.clone(),
        &allowed,
        &bound,
    )?;
    let mut admin = start(
        net.admin_listen,
        build_admin_router(state.clone()),
        tls.clone(),
        &allowed,
        &bound,
    )?;

    let mut tick = tokio::time::interval(NETWORK_TICK);
    loop {
        tick.tick().await;
        let next = match current_network(&state) {
            Ok(next) => next,
            Err(e) => {
                tracing::warn!("network settings unreadable: {e}");
                continue;
            }
        };
        if next.allowed_networks != net.allowed_networks {
            *allowed.write().unwrap_or_else(PoisonError::into_inner) = next.allowed_networks.clone();
            net.allowed_networks = next.allowed_networks.clone();
        }
        if next.tls_sans != net.tls_sans {
            match server_config(&ca, &next.tls_sans) {
                Ok(config) => {
                    tls.reload_from_config(Arc::new(config));
                    net.tls_sans = next.tls_sans.clone();
                }
                Err(e) => tracing::warn!("tls reload failed, keeping the old certificate: {e}"),
            }
        }
        move_listener(
            &mut agent,
            next.agent_listen,
            build_agent_router(state.clone()),
            &tls,
            &allowed,
            &bound,
        );
        move_listener(
            &mut admin,
            next.admin_listen,
            build_admin_router(state.clone()),
            &tls,
            &allowed,
            &bound,
        );
    }
}
