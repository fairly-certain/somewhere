//! Gateway state model, native `sw-netd` / `sw-vpnd multi` socket resolution, and bridge HTTP
//! transport helpers for [`crate::vpn_gateway::HostVpnGatewayController`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_compute::HttpRequest;
use sw_vpn_types::gateway_ledger::GATEWAY_STATE_SCHEMA_VERSION;
use sw_vpn_types::{GatewayBridgeStatus, GatewayPlacement};

fn default_gateway_schema_version() -> u32 {
    GATEWAY_STATE_SCHEMA_VERSION
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct StoredGatewayState {
    #[serde(default = "default_gateway_schema_version")]
    pub(crate) schema_version: u32,
    #[serde(default)]
    pub(crate) placement: GatewayPlacement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) active_gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) advertised_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) owned_domains: BTreeSet<String>,
    #[serde(default)]
    pub(crate) ledger_seeded: bool,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct HelperGatewayResponse {
    #[serde(default)]
    pub(crate) enabled: bool,
    #[serde(default)]
    pub(crate) tailnet_ip: Option<String>,
    #[serde(default)]
    pub(crate) auth_url: Option<String>,
    #[serde(default)]
    pub(crate) hostname: Option<String>,
    #[serde(default)]
    pub(crate) synthetic_prefix: Option<String>,
    #[serde(default)]
    pub(crate) split_dns_domains: Vec<String>,
    #[serde(default)]
    pub(crate) last_error: Option<String>,
}

impl HelperGatewayResponse {
    pub(crate) fn into_status(self) -> GatewayBridgeStatus {
        let non_empty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        GatewayBridgeStatus {
            running: self.enabled,
            tailnet_ip: non_empty(self.tailnet_ip),
            auth_url: non_empty(self.auth_url),
            hostname: non_empty(self.hostname),
            synthetic_prefix: non_empty(self.synthetic_prefix),
            last_error: non_empty(self.last_error),
        }
    }
}

pub(crate) fn apply_placement_update(
    state: &mut StoredGatewayState,
    placement: GatewayPlacement,
    target_ip: Option<String>,
    live_prefix: Option<String>,
) {
    let next_ip = if placement == GatewayPlacement::Off {
        None
    } else {
        target_ip
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let next_live_prefix = live_prefix
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let changed = state.placement != placement || state.active_gateway_ip != next_ip;
    state.schema_version = GATEWAY_STATE_SCHEMA_VERSION;
    state.placement = placement;
    state.active_gateway_ip = next_ip;
    if placement == GatewayPlacement::Off {
        state.advertised_prefix = None;
    } else if let Some(prefix) = next_live_prefix {
        state.advertised_prefix = Some(prefix);
    } else if changed {
        state.advertised_prefix = None;
    }
}

/// Candidate Split-Tunnel Gateway control sockets in privileged-first priority order:
/// 1. `root_netd_socket()` (when `allow_host_root_socket`)
/// 2. `root_multi_socket()` (when `allow_host_root_socket`)
/// 3. `user_netd_socket(home)`
/// 4. `legacy_multi_socket(home)`
pub(crate) fn gateway_socket_candidates(home: &Path, allow_host_root_socket: bool) -> Vec<PathBuf> {
    if allow_host_root_socket {
        vec![
            crate::paths::root_netd_socket(),
            crate::paths::root_multi_socket(),
            crate::paths::user_netd_socket(home),
            crate::paths::legacy_multi_socket(home),
        ]
    } else {
        vec![
            crate::paths::user_netd_socket(home),
            crate::paths::legacy_multi_socket(home),
        ]
    }
}

/// Resolves the Split-Tunnel Gateway control socket in privileged-first priority order:
/// 1. `root_netd_socket()` (if present)
/// 2. `root_multi_socket()` (if present)
/// 3. `user_netd_socket(home)` (if present)
/// 4. `legacy_multi_socket(home)` (if present)
/// 5. Installed root helper socket (`sw-netd` then `sw-vpnd multi`), else `user_netd_socket(home)`.
pub(crate) fn resolve_gateway_socket(home: &Path, allow_host_root_socket: bool) -> PathBuf {
    for sock in gateway_socket_candidates(home, allow_host_root_socket) {
        if sock.exists() {
            return sock;
        }
    }
    if allow_host_root_socket {
        if crate::paths::is_root_netd_helper_installed() {
            return crate::paths::root_netd_socket();
        }
        if crate::paths::is_root_multi_helper_installed() {
            return crate::paths::root_multi_socket();
        }
    }
    crate::paths::user_netd_socket(home)
}

/// Probes existing candidate sockets in priority order and returns the first socket that
/// answers `GET /v1/version` or `GET /v1/hello` so a stale dead socket file never shadows
/// a live lower-tier daemon.
pub(crate) async fn find_live_gateway_socket(
    http: &dyn sw_compute::UnixHttp,
    candidates: &[PathBuf],
) -> Option<PathBuf> {
    for cand in candidates {
        if !cand.exists() {
            continue;
        }
        if crate::vpn_profiles_helper::query_helper_version_response(http, cand.clone())
            .await
            .is_ok()
        {
            return Some(cand.clone());
        }
    }
    None
}

pub(crate) async fn query_bridge_raw(
    http: &dyn sw_compute::UnixHttp,
    socket: PathBuf,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
    timeout_secs: i64,
) -> Result<HelperGatewayResponse, String> {
    if !socket.exists() {
        return Err(format!(
            "multi-VPN helper socket {} is not running",
            socket.display()
        ));
    }
    let req = HttpRequest {
        socket,
        method: method.into(),
        path: path.into(),
        headers: if body.is_some() {
            vec![("content-type".into(), "application/json".into())]
        } else {
            Vec::new()
        },
        body,
        timeout: SignedDuration::from_secs(timeout_secs),
        limit: 64 << 10,
        transfer: sw_compute::Transfer::InMemory,
    };
    let resp = http
        .request(req)
        .await
        .map_err(|e| format!("multi-VPN helper {method} {path}: {e}"))?;
    if resp.status >= 400 {
        let text = String::from_utf8_lossy(&resp.body);
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
            .unwrap_or_else(|| text.trim().to_owned());
        return Err(format!(
            "multi-VPN helper returned HTTP {}: {msg}",
            resp.status
        ));
    }
    serde_json::from_slice(&resp.body).map_err(|e| format!("decode helper gateway response: {e}"))
}
