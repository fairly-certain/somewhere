//! Local Layer 1 gateway status querying (`/v1/local-gateway`), UDP DNS watchdog probing,
//! and honest `local_routing_state` / `local_routing_problem` projection for
//! [`crate::vpn_profiles::HostVpnProfileStore`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use jiff::SignedDuration;
use serde::Deserialize;
use sw_compute::{HttpRequest, Transfer};
use sw_vpn_types::{NetdClient, StoredProfileRow, VpnDriver, VpnRoutingMode};

use super::HostVpnProfileStore;
use crate::vpn_gateway_dns::{DnsExpectation, LOCAL_LAYER1_DNS_IP};

pub(crate) const LOCAL_DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const LOCAL_DNS_WATCHDOG_INTERVAL: Duration = Duration::from_secs(15);
pub(crate) const LOCAL_LAYER1_SYNTHETIC_PREFIX: &str = "198.19.0.0/16";
const LOCAL_GATEWAY_HTTP_TIMEOUT: SignedDuration = SignedDuration::from_secs(3);
const LOCAL_DNS_UNRESPONSIVE_MSG: &str =
    "SW_VPN_LOCAL_DNS_UNRESPONSIVE: local split-DNS responder did not answer";
const CAPTIVE_PORTAL_DEFAULT_MSG: &str = "SW_VPN_CAPTIVE_PORTAL: Captive portal detected on Wi-Fi; sign in to Wi-Fi before reconnecting VPN.";
const EMPTY_DOMAINS_DEGRADED_MSG: &str =
    "Connected, but no work domains are configured to route through this VPN.";
const PROBE_QNAME: &str = "health.somewhere.invalid.";

/// Result of querying `sw-netd` `GET /v1/local-gateway`, distinguishing older legacy helpers
/// (HTTP 404) from transient transport/HTTP/decode failures.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum LocalGatewayFetch {
    Ready(LocalGatewayStatus),
    UnsupportedLegacy,
    Unavailable(String),
}

/// Cached outcome from the periodic background local DNS health watchdog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalWatchdogSnapshot {
    pub(crate) fetch: LocalGatewayFetch,
    pub(crate) dns_probe: Option<Result<(), String>>,
    pub(crate) checked_at_ms: i64,
}

/// Shared watchdog cache and single-spawn guard stored on [`HostVpnProfileStore`].
#[derive(Debug, Default)]
pub(crate) struct LocalWatchdogState {
    snapshot: RwLock<Option<LocalWatchdogSnapshot>>,
    started: AtomicBool,
    task: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

impl Drop for LocalWatchdogState {
    fn drop(&mut self) {
        if let Ok(mut g) = self.task.lock()
            && let Some(h) = g.take()
        {
            h.abort();
        }
    }
}

impl LocalWatchdogState {
    pub(crate) fn latest(&self) -> Option<LocalWatchdogSnapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn store(&self, snap: LocalWatchdogSnapshot) {
        *self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snap);
    }
}

/// Wire payload returned by `sw-netd` `GET /v1/local-gateway` (`localgw.Status`).
/// All fields default so `null` or partial responses from older/newer builds decode cleanly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub(crate) struct LocalGatewayStatus {
    #[serde(default)]
    pub(crate) running: bool,
    #[serde(default)]
    pub(crate) mode: String,
    #[serde(default)]
    pub(crate) healthy: bool,
    #[serde(default)]
    pub(crate) host_ip: Option<String>,
    #[serde(default)]
    pub(crate) dns_ip: Option<String>,
    #[serde(default)]
    pub(crate) tun_name: Option<String>,
    #[serde(default)]
    pub(crate) domains: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) direct_domains: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) routes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) route_owners: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub(crate) rejected_routes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) policy_revision: u64,
    #[serde(default)]
    pub(crate) degraded_reason: Option<String>,
    #[serde(default)]
    pub(crate) last_error: Option<String>,
    #[serde(default)]
    pub(crate) active_profiles: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) recovery_state: Option<String>,
    #[serde(default)]
    pub(crate) last_recovery_reason: Option<String>,
    #[serde(default)]
    pub(crate) missing_dns_profiles: Option<Vec<String>>,
}

impl LocalGatewayStatus {
    pub(crate) fn resolved_dns_ip(&self) -> Ipv4Addr {
        self.dns_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .unwrap_or(LOCAL_LAYER1_DNS_IP)
    }

    pub(crate) fn problem_reason(&self) -> Option<String> {
        non_empty_trimmed(self.degraded_reason.as_deref())
            .or_else(|| non_empty_trimmed(self.last_error.as_deref()))
    }

    pub(crate) fn includes_active_profile(&self, profile_id: &str) -> bool {
        match self.active_profiles.as_deref() {
            None => true, // minimal/older response without active_profiles field
            Some(ids) => ids.iter().any(|id| id == profile_id),
        }
    }

    pub(crate) fn is_missing_dns_for(&self, profile_id: &str) -> bool {
        self.missing_dns_profiles
            .as_deref()
            .is_some_and(|ids| ids.iter().any(|id| id == profile_id))
    }

    pub(crate) fn is_degraded_for(&self, profile_id: &str) -> bool {
        if self.recovery_state.as_deref() == Some("captive_portal")
            || self.is_missing_dns_for(profile_id)
        {
            return true;
        }
        if self.mode == "proxy_only" {
            return false;
        }
        if self.mode == "tun" && self.healthy {
            return !self.includes_active_profile(profile_id);
        }
        match self.active_profiles.as_deref() {
            None | Some([]) => true,
            Some(ids) => ids.iter().any(|id| id == profile_id),
        }
    }
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Builds a minimal RFC 1035 DNS A query packet for `qname`.
pub(crate) fn build_dns_health_query(tx_id: u16, qname: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    // Flags: standard query with RD=1 (0x0100).
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0.
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 6]);
    for label in qname.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 63 {
            pkt.push(bytes.len() as u8);
            pkt.extend_from_slice(bytes);
        }
    }
    pkt.push(0); // Root label terminator.
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pkt
}

/// Returns true when `buf` is a DNS response matching `expected_tx_id`, regardless of RCODE
/// (so `NOERROR`, `NXDOMAIN`, and `REFUSED` all confirm a live DNS responder).
pub(crate) fn is_valid_dns_response(buf: &[u8], expected_tx_id: u16) -> bool {
    if buf.len() < 12 {
        return false;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let qr_bit = (buf[2] & 0x80) != 0;
    tx_id == expected_tx_id && qr_bit
}

/// Probes an arbitrary UDP DNS socket address for liveness.
pub(crate) async fn probe_local_dns_health_addr(
    addr: SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    let bind_addr: SocketAddr = match addr.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => return Err("local Layer 1 DNS probe expects an IPv4 address".into()),
    };
    let tx_id: u16 = 0x5744;
    let query = build_dns_health_query(tx_id, PROBE_QNAME);
    let fut = async move {
        let sock = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .map_err(|_| LOCAL_DNS_UNRESPONSIVE_MSG.to_owned())?;
        sock.send_to(&query, addr)
            .await
            .map_err(|_| LOCAL_DNS_UNRESPONSIVE_MSG.to_owned())?;
        let mut buf = [0u8; 512];
        loop {
            let (n, _from) = sock
                .recv_from(&mut buf)
                .await
                .map_err(|_| LOCAL_DNS_UNRESPONSIVE_MSG.to_owned())?;
            if is_valid_dns_response(&buf[..n], tx_id) {
                return Ok(());
            }
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(LOCAL_DNS_UNRESPONSIVE_MSG.to_owned()),
    }
}

/// Sends a lightweight UDP DNS query for `health.somewhere.invalid.` to `dns_ip:53` and accepts
/// any valid DNS response within `timeout`.
pub(crate) async fn probe_local_dns_health(
    dns_ip: Ipv4Addr,
    timeout: Duration,
) -> Result<(), String> {
    probe_local_dns_health_addr(SocketAddr::new(IpAddr::V4(dns_ip), 53), timeout).await
}

/// Formats OS DNS precedence `(ok, fix)` messages for either macOS (`is_macos = true`) or Linux.
pub(crate) fn os_dns_precedence_messages(
    expectation: DnsExpectation,
    is_macos: bool,
) -> (String, String) {
    match (expectation, is_macos) {
        (DnsExpectation::LocalLayer1 { dns_ip }, true) => (
            format!(
                "macOS `scutil --dns` routes protected split-DNS domains through local Layer 1 DNS ({dns_ip}) without competing overrides."
            ),
            format!(
                "Verify local Layer 1 split-DNS resolver configuration for {dns_ip} and disconnect any competing VPN overriding those domains."
            ),
        ),
        (DnsExpectation::LocalLayer1 { dns_ip }, false) => (
            format!(
                "Linux OS resolver routes split-DNS domains through local Layer 1 DNS ({dns_ip})."
            ),
            format!(
                "Check `resolvectl status` and `/etc/resolv.conf` so local Layer 1 DNS ({dns_ip}) exclusively serves your split-DNS domains."
            ),
        ),
        (DnsExpectation::TailscaleMagicDns, true) => (
            format!(
                "macOS `scutil --dns` routes protected DNS through Tailscale MagicDNS ({}) without lower-order or domain-specific hijacks.",
                crate::vpn_gateway_dns::TAILSCALE_MAGIC_DNS
            ),
            "Disconnect any competing full-tunnel VPN or update OpenVPN config so no unscoped global or domain-specific resolver preempts Tailscale MagicDNS (100.100.100.100).".into(),
        ),
        (DnsExpectation::TailscaleMagicDns, false) => (
            format!(
                "Linux OS resolver routes split-DNS domains through Tailscale MagicDNS ({}).",
                crate::vpn_gateway_dns::TAILSCALE_MAGIC_DNS
            ),
            "Check `resolvectl status` and `/etc/resolv.conf` so Tailscale MagicDNS (100.100.100.100) handles your split-DNS domains.".into(),
        ),
    }
}

/// Returns the synthetic IP prefix expected for native OS DNS checks under `expectation`.
pub(crate) fn expected_native_dns_prefix(
    expectation: DnsExpectation,
    advertised_prefix: Option<&str>,
) -> Option<&str> {
    match expectation {
        DnsExpectation::LocalLayer1 { .. } => Some(LOCAL_LAYER1_SYNTHETIC_PREFIX),
        DnsExpectation::TailscaleMagicDns => advertised_prefix,
    }
}

fn is_userspace_cidr_driver(driver: VpnDriver) -> bool {
    matches!(driver, VpnDriver::WireGuard | VpnDriver::OpenConnect)
}

fn canonical_ipv4_cidr(raw: &str) -> String {
    let s = raw.trim();
    if let Some((ip_s, p_s)) = s.split_once('/')
        && let (Ok(ip), Ok(p)) = (ip_s.trim().parse::<Ipv4Addr>(), p_s.trim().parse::<u8>())
        && p <= 32
    {
        let mask = if p == 0 { 0 } else { !0u32 << (32 - p) };
        return format!("{}/{p}", Ipv4Addr::from(u32::from(ip) & mask));
    }
    s.to_owned()
}

fn missing_userspace_routes(
    profile_id: &str,
    configured: &[String],
    status: &LocalGatewayStatus,
) -> Vec<String> {
    let rejected: Vec<String> = status
        .rejected_routes
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|r| canonical_ipv4_cidr(r))
        .collect();
    let owners: Option<BTreeMap<String, String>> = status.route_owners.as_ref().map(|m| {
        m.iter()
            .map(|(k, v)| (canonical_ipv4_cidr(k), v.clone()))
            .collect()
    });
    let active: Option<Vec<String>> = status
        .routes
        .as_deref()
        .map(|rs| rs.iter().map(|r| canonical_ipv4_cidr(r)).collect());
    let check_active = status.mode == "tun"
        && status.healthy
        && (owners.is_some() || active.is_some() || !rejected.is_empty());
    configured
        .iter()
        .filter_map(|raw| {
            let norm = canonical_ipv4_cidr(raw);
            let owned = match &owners {
                Some(map) => map.get(&norm).is_some_and(|owner| owner == profile_id),
                None => active.as_deref().is_some_and(|rs| rs.contains(&norm)),
            };
            let bad = !norm.is_empty()
                && (rejected.iter().any(|r| r == &norm) || (check_active && !owned));
            bad.then(|| raw.trim().to_owned())
        })
        .collect()
}

/// Pure projection of `(local_routing_state, local_routing_problem)` from `/v1/local-gateway`
/// and the UDP DNS probe.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_local_routing_health(
    profile_id: &str,
    driver: VpnDriver,
    routing_mode: VpnRoutingMode,
    domains: &[String],
    routes: &[String],
    state: &str,
    fetch: &LocalGatewayFetch,
    dns_probe: Option<&Result<(), String>>,
) -> (Option<String>, Option<String>) {
    if state != "connected" || routing_mode != VpnRoutingMode::SplitGateway {
        return (None, None);
    }
    let userspace_routes = is_userspace_cidr_driver(driver) && !routes.is_empty();
    let live_attached = matches!(
        fetch,
        LocalGatewayFetch::Ready(st)
            if st.active_profiles.as_deref().is_some_and(|ids| ids.iter().any(|id| id == profile_id))
    );
    if domains.is_empty() && !live_attached {
        if routes.is_empty() {
            return (
                Some("degraded".into()),
                Some(EMPTY_DOMAINS_DEGRADED_MSG.into()),
            );
        }
        // Kernel-TUN routes-only profiles manage their own routes rather than Layer 1 userspace CIDRs.
        if !userspace_routes
            && !matches!(fetch, LocalGatewayFetch::Ready(st)
                if st.recovery_state.as_deref() == Some("captive_portal")
                    || (st.mode != "inactive" && st.mode != "tun"))
        {
            return (None, None);
        }
    }
    let status = match fetch {
        LocalGatewayFetch::UnsupportedLegacy => return (None, None),
        LocalGatewayFetch::Unavailable(err) => {
            return (
                Some("degraded".into()),
                Some(format!("SW_VPN_LOCAL_GATEWAY_UNREACHABLE: {err}")),
            );
        }
        LocalGatewayFetch::Ready(st) => st,
    };
    if status.recovery_state.as_deref() == Some("captive_portal") {
        let msg = non_empty_trimmed(status.last_recovery_reason.as_deref())
            .or_else(|| status.problem_reason())
            .unwrap_or_else(|| CAPTIVE_PORTAL_DEFAULT_MSG.into());
        return (Some("captive_portal".into()), Some(msg));
    }
    if status.is_missing_dns_for(profile_id) {
        let msg = status.problem_reason().unwrap_or_else(|| {
            format!("SW_VPN_UPSTREAM_DNS_MISSING: profile '{profile_id}' has no corporate DNS server configured or pushed.")
        });
        return (Some("degraded".into()), Some(msg));
    }
    if status.recovery_state.as_deref() == Some("recovering") {
        return (
            Some("recovering".into()),
            non_empty_trimmed(status.last_recovery_reason.as_deref()),
        );
    }
    if status.mode == "proxy_only" {
        return (Some("proxy_only".into()), status.problem_reason());
    }
    let missing = if userspace_routes {
        missing_userspace_routes(profile_id, routes, status)
    } else {
        Vec::new()
    };
    let missing_msg = |prefix: &str| {
        format!(
            "{prefix} route(s) {} were rejected or conflict with another route.",
            missing.join(", ")
        )
    };
    if status.healthy && status.mode == "tun" {
        if !missing.is_empty() {
            let pfx = if domains.is_empty() {
                "Configured"
            } else {
                "Local split-DNS is active, but configured"
            };
            return (Some("degraded".into()), Some(missing_msg(pfx)));
        }
        if !status.includes_active_profile(profile_id) {
            if userspace_routes && domains.is_empty() {
                return (
                    Some("degraded".into()),
                    Some("Configured VPN routes are unavailable or conflict with local/other routes.".into()),
                );
            }
            return (Some("attaching".into()), None);
        }
        return match dns_probe {
            Some(Err(err)) => (Some("degraded".into()), Some(err.clone())),
            _ => (Some("ready".into()), None),
        };
    }
    if status.mode == "inactive" {
        if !missing.is_empty() {
            let msg = status
                .problem_reason()
                .unwrap_or_else(|| missing_msg("Configured"));
            return (Some("degraded".into()), Some(msg));
        }
        return match status.problem_reason() {
            Some(reason) => (Some("degraded".into()), Some(reason)),
            None => (Some("attaching".into()), None),
        };
    }
    let msg = status
        .problem_reason()
        .unwrap_or_else(|| LOCAL_DNS_UNRESPONSIVE_MSG.into());
    (Some("degraded".into()), Some(msg))
}

impl HostVpnProfileStore {
    /// Queries `GET /v1/local-gateway` from `netd`, distinguishing HTTP 404 (legacy helper)
    /// from transport, HTTP error, or JSON decode failures.
    pub(crate) async fn fetch_local_gateway_status(&self, netd: &NetdClient) -> LocalGatewayFetch {
        let resp = match netd
            .http
            .request(HttpRequest {
                socket: netd.socket.clone(),
                method: "GET".into(),
                path: "/v1/local-gateway".into(),
                headers: Vec::new(),
                body: None,
                timeout: LOCAL_GATEWAY_HTTP_TIMEOUT,
                limit: 1 << 20,
                transfer: Transfer::InMemory,
            })
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                return LocalGatewayFetch::Unavailable(format!(
                    "local gateway request failed: {err}"
                ));
            }
        };
        if resp.status == 404 {
            return LocalGatewayFetch::UnsupportedLegacy;
        }
        if !(200..300).contains(&resp.status) {
            return LocalGatewayFetch::Unavailable(format!(
                "local gateway returned HTTP {}",
                resp.status
            ));
        }
        match serde_json::from_slice::<LocalGatewayStatus>(&resp.body) {
            Ok(status) => LocalGatewayFetch::Ready(status),
            Err(err) => LocalGatewayFetch::Unavailable(format!(
                "local gateway returned invalid JSON: {err}"
            )),
        }
    }

    pub(crate) async fn fetch_local_gateway_for_active(&self) -> LocalGatewayFetch {
        match self.probe_running_backend().await {
            Some(netd) => self.fetch_local_gateway_status(&netd).await,
            None => LocalGatewayFetch::Unavailable("no running VPN backend".into()),
        }
    }

    /// Returns the active healthy Layer 1 DNS IPv4 address when `mode == "tun"`, `healthy`,
    /// and the UDP DNS health probe has succeeded.
    pub(crate) async fn active_local_layer1_dns_ip(&self) -> Option<Ipv4Addr> {
        let fresh_ms = LOCAL_DNS_WATCHDOG_INTERVAL.as_millis() as i64;
        let now_ms = self.clock.now().as_millisecond();
        let snap = match self
            .local_watchdog
            .latest()
            .filter(|s| now_ms.saturating_sub(s.checked_at_ms) <= fresh_ms)
        {
            Some(snap) => snap,
            None => self.refresh_local_watchdog().await,
        };
        if !snap.dns_probe.as_ref().is_none_or(Result::is_ok) {
            return None;
        }
        match snap.fetch {
            LocalGatewayFetch::Ready(s) if s.mode == "tun" && s.healthy => {
                Some(s.resolved_dns_ip())
            }
            _ => None,
        }
    }

    /// Fetches `/v1/local-gateway`, probes live UDP DNS when `tun` is healthy, and caches it.
    pub(crate) async fn refresh_local_watchdog(&self) -> LocalWatchdogSnapshot {
        let fetch = self.fetch_local_gateway_for_active().await;
        let dns_probe = match &fetch {
            LocalGatewayFetch::Ready(s) if s.healthy && s.mode == "tun" => {
                Some(probe_local_dns_health(s.resolved_dns_ip(), LOCAL_DNS_PROBE_TIMEOUT).await)
            }
            _ => None,
        };
        let snapshot = LocalWatchdogSnapshot {
            fetch,
            dns_probe,
            checked_at_ms: self.clock.now().as_millisecond(),
        };
        self.local_watchdog.store(snapshot.clone());
        snapshot
    }

    /// Spawns the 15s local DNS watchdog once per store; exits once the store is dropped.
    pub(crate) fn ensure_local_dns_watchdog_started(self: &Arc<Self>) {
        if self.local_watchdog.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.local_watchdog.started.store(false, Ordering::Release);
            return;
        };
        let weak = Arc::downgrade(self);
        #[expect(
            clippy::disallowed_methods,
            reason = "background local DNS watchdog owned and aborted by LocalWatchdogState::drop"
        )]
        let task = handle.spawn(async move {
            loop {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "periodic local DNS health watchdog runs on real-time 15s interval"
                )]
                tokio::time::sleep(LOCAL_DNS_WATCHDOG_INTERVAL).await;
                let Some(store) = weak.upgrade() else { break };
                let _ = store.refresh_local_watchdog().await;
            }
        });
        *self
            .local_watchdog
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task.abort_handle());
    }

    pub(super) async fn enrich_rows_with_local_health(&self, rows: &mut [StoredProfileRow]) {
        let needs_gateway = rows
            .iter()
            .any(|r| r.state == "connected" && r.routing_mode == VpnRoutingMode::SplitGateway);
        let (gw_fetch, dns_probe) = if needs_gateway {
            let snap = self.refresh_local_watchdog().await;
            (snap.fetch, snap.dns_probe)
        } else {
            (LocalGatewayFetch::UnsupportedLegacy, None)
        };
        for row in rows.iter_mut() {
            let (l_state, l_problem) = evaluate_local_routing_health(
                &row.id,
                row.driver,
                row.routing_mode,
                &row.domains,
                &row.routes,
                &row.state,
                &gw_fetch,
                dns_probe.as_ref(),
            );
            row.local_routing_state = l_state;
            row.local_routing_problem = l_problem;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_canonical_go_local_gateway_wire_payloads() {
        let tun_json = r#"{
            "running": true,
            "mode": "tun",
            "healthy": true,
            "host_ip": "198.19.252.1",
            "dns_ip": "198.19.252.2",
            "tun_name": "sw-local0",
            "domains": ["corp.example"],
            "direct_domains": ["auth.corp.example"],
            "active_profiles": ["work"],
            "policy_revision": 7
        }"#;
        let tun: LocalGatewayStatus = serde_json::from_str(tun_json).expect("decode tun");
        assert!(tun.running);
        assert_eq!(tun.mode, "tun");
        assert!(tun.healthy);
        assert_eq!(tun.host_ip.as_deref(), Some("198.19.252.1"));
        assert_eq!(tun.dns_ip.as_deref(), Some("198.19.252.2"));
        assert_eq!(tun.tun_name.as_deref(), Some("sw-local0"));
        assert_eq!(
            tun.domains.as_deref(),
            Some(&["corp.example".to_owned()][..])
        );
        assert_eq!(
            tun.direct_domains.as_deref(),
            Some(&["auth.corp.example".to_owned()][..])
        );
        assert_eq!(
            tun.active_profiles.as_deref(),
            Some(&["work".to_owned()][..])
        );
        assert_eq!(tun.policy_revision, 7);
        assert!(!tun.is_degraded_for("work"));
        assert!(tun.is_degraded_for("other"));
        assert!(tun.includes_active_profile("work"));
        assert!(!tun.includes_active_profile("other"));

        let inactive: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": false,
                "mode": "inactive",
                "healthy": false,
                "host_ip": "198.19.252.1",
                "dns_ip": "198.19.252.2",
                "domains": null,
                "direct_domains": null,
                "policy_revision": 0
            }"#,
        )
        .expect("decode inactive");
        assert!(!inactive.running);
        assert_eq!(inactive.mode, "inactive");
        assert!(!inactive.healthy);
        assert!(inactive.is_degraded_for("work"));

        let proxy_only: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": true,
                "mode": "proxy_only",
                "healthy": false,
                "host_ip": "198.19.252.1",
                "dns_ip": "198.19.252.2",
                "domains": ["corp.example"],
                "direct_domains": null,
                "policy_revision": 3,
                "degraded_reason": "non-stub resolv.conf"
            }"#,
        )
        .expect("decode proxy_only");
        assert_eq!(proxy_only.mode, "proxy_only");
        assert!(!proxy_only.is_degraded_for("work"));
        assert_eq!(
            proxy_only.problem_reason().as_deref(),
            Some("non-stub resolv.conf")
        );

        let degraded: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": true,
                "mode": "degraded",
                "healthy": false,
                "host_ip": "198.19.252.1",
                "dns_ip": "198.19.252.2",
                "tun_name": "sw-local0",
                "domains": ["corp.example"],
                "direct_domains": null,
                "active_profiles": ["work"],
                "policy_revision": 8,
                "degraded_reason": "dns listener failed",
                "last_error": "bind: address already in use"
            }"#,
        )
        .expect("decode degraded");
        assert_eq!(degraded.mode, "degraded");
        assert!(!degraded.healthy);
        assert!(degraded.is_degraded_for("work"));
        assert!(!degraded.is_degraded_for("other"));
        assert_eq!(
            degraded.problem_reason().as_deref(),
            Some("dns listener failed")
        );
    }

    #[test]
    fn empty_targets_and_non_split_modes_are_classified_accurately() {
        let (state, problem) = evaluate_local_routing_health(
            "work",
            VpnDriver::OpenVpn,
            VpnRoutingMode::SplitGateway,
            &[],
            &[],
            "connected",
            &LocalGatewayFetch::UnsupportedLegacy,
            None,
        );
        assert_eq!(state.as_deref(), Some("degraded"));
        assert!(
            problem
                .as_deref()
                .is_some_and(|p| p.contains("no work domains"))
        );

        // Kernel-TUN CIDR-only split profile with routes and no domains must NOT be falsely degraded.
        let routes = vec!["10.42.0.0/16".to_owned()];
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &LocalGatewayFetch::Unavailable("offline".into()),
                None,
            ),
            (None, None)
        );

        // ProxyOnly and FullTunnel profiles ignore Layer 1 health entirely.
        let domains = vec!["corp.example".to_owned()];
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::ProxyOnly,
                &domains,
                &[],
                "connected",
                &LocalGatewayFetch::Unavailable("offline".into()),
                None,
            ),
            (None, None)
        );
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::FullTunnel,
                &domains,
                &[],
                "connected",
                &LocalGatewayFetch::Unavailable("offline".into()),
                None,
            ),
            (None, None)
        );

        let (disc_state, disc_problem) = evaluate_local_routing_health(
            "work",
            VpnDriver::OpenVpn,
            VpnRoutingMode::SplitGateway,
            &[],
            &[],
            "disconnected",
            &LocalGatewayFetch::UnsupportedLegacy,
            None,
        );
        assert_eq!(disc_state, None);
        assert_eq!(disc_problem, None);
    }

    #[test]
    fn evaluates_ready_proxy_only_inactive_unavailable_and_degraded_local_states() {
        let domains = vec!["corp.example".to_owned()];
        let healthy_tun = LocalGatewayFetch::Ready(LocalGatewayStatus {
            mode: "tun".into(),
            healthy: true,
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &healthy_tun,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &healthy_tun,
                Some(&Err(LOCAL_DNS_UNRESPONSIVE_MSG.into())),
            ),
            (
                Some("degraded".into()),
                Some(LOCAL_DNS_UNRESPONSIVE_MSG.into())
            )
        );

        let partial_tun = LocalGatewayFetch::Ready(LocalGatewayStatus {
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["profile-a".into()]),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "profile-a",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &partial_tun,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );
        assert_eq!(
            evaluate_local_routing_health(
                "profile-b",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &partial_tun,
                Some(&Ok(())),
            ),
            (Some("attaching".into()), None)
        );

        let proxy = LocalGatewayFetch::Ready(LocalGatewayStatus {
            mode: "proxy_only".into(),
            healthy: false,
            degraded_reason: Some("non-stub resolver".into()),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &proxy,
                None,
            ),
            (Some("proxy_only".into()), Some("non-stub resolver".into()))
        );

        let inactive = LocalGatewayFetch::Ready(LocalGatewayStatus {
            mode: "inactive".into(),
            healthy: false,
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &inactive,
                None,
            ),
            (Some("attaching".into()), None)
        );
        let inactive_with_err = LocalGatewayFetch::Ready(LocalGatewayStatus {
            mode: "inactive".into(),
            healthy: false,
            last_error: Some("tun setup failed".into()),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &inactive_with_err,
                None,
            ),
            (Some("degraded".into()), Some("tun setup failed".into()))
        );

        // Pushed-only domains (empty static domains/routes, but profile present in active_profiles)
        // must evaluate as ready rather than degraded.
        assert_eq!(
            evaluate_local_routing_health(
                "profile-a",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &[],
                &[],
                "connected",
                &partial_tun,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );

        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &LocalGatewayFetch::Unavailable("connection refused".into()),
                None,
            ),
            (
                Some("degraded".into()),
                Some("SW_VPN_LOCAL_GATEWAY_UNREACHABLE: connection refused".into())
            )
        );

        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &LocalGatewayFetch::UnsupportedLegacy,
                None,
            ),
            (None, None)
        );

        let unhealthy = LocalGatewayFetch::Ready(LocalGatewayStatus {
            mode: "tun".into(),
            healthy: false,
            degraded_reason: None,
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &unhealthy,
                None,
            ),
            (
                Some("degraded".into()),
                Some(LOCAL_DNS_UNRESPONSIVE_MSG.into())
            )
        );
    }

    #[test]
    fn expected_native_dns_prefix_uses_local_pool_only_for_local_layer1() {
        assert_eq!(
            expected_native_dns_prefix(
                DnsExpectation::LocalLayer1 {
                    dns_ip: LOCAL_LAYER1_DNS_IP
                },
                Some("198.18.0.0/20")
            ),
            Some("198.19.0.0/16")
        );
        assert_eq!(
            expected_native_dns_prefix(
                DnsExpectation::LocalLayer1 {
                    dns_ip: LOCAL_LAYER1_DNS_IP
                },
                None
            ),
            Some("198.19.0.0/16")
        );
        assert_eq!(
            expected_native_dns_prefix(DnsExpectation::TailscaleMagicDns, Some("198.18.0.0/20")),
            Some("198.18.0.0/20")
        );
        assert_eq!(
            expected_native_dns_prefix(DnsExpectation::TailscaleMagicDns, None),
            None
        );
    }

    #[tokio::test]
    async fn active_local_layer1_dns_ip_rejects_failed_watchdog_probe() {
        use sw_kernel_types::EffectFuture;

        #[derive(Debug)]
        struct FixedClock;
        impl sw_compute::Clock for FixedClock {
            fn now(&self) -> jiff::Timestamp {
                "2026-12-21T12:00:00Z".parse().expect("ts")
            }
            fn sleep(&self, _d: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async {})
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FixedClock);
        let now_ms = sw_compute::Clock::now(clock.as_ref()).as_millisecond();
        let store = HostVpnProfileStore::new_for_test(dir.path(), clock, Vec::new());

        let healthy_fetch = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            dns_ip: Some("198.19.252.2".into()),
            ..LocalGatewayStatus::default()
        });

        store.local_watchdog.store(LocalWatchdogSnapshot {
            fetch: healthy_fetch.clone(),
            dns_probe: Some(Err(LOCAL_DNS_UNRESPONSIVE_MSG.into())),
            checked_at_ms: now_ms,
        });
        assert_eq!(store.active_local_layer1_dns_ip().await, None);

        store.local_watchdog.store(LocalWatchdogSnapshot {
            fetch: healthy_fetch,
            dns_probe: Some(Ok(())),
            checked_at_ms: now_ms,
        });
        assert_eq!(
            store.active_local_layer1_dns_ip().await,
            Some(LOCAL_LAYER1_DNS_IP)
        );
    }

    #[tokio::test]
    async fn fetch_local_gateway_distinguishes_404_200_500_and_invalid_json() {
        use sw_compute::{HttpResponse, ProcessError, UnixHttp};
        use sw_kernel_types::EffectFuture;

        #[derive(Debug)]
        struct FixedClock;
        impl sw_compute::Clock for FixedClock {
            fn now(&self) -> jiff::Timestamp {
                "2026-12-21T12:00:00Z".parse().expect("ts")
            }
            fn sleep(&self, _d: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async {})
            }
        }
        #[derive(Debug)]
        struct StubHttp(u16, &'static [u8]);
        impl UnixHttp for StubHttp {
            fn request(
                &self,
                _req: HttpRequest,
            ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
                let (status, body) = (self.0, self.1.to_vec());
                Box::pin(async move {
                    Ok(HttpResponse {
                        status,
                        body,
                        headers: Vec::new(),
                    })
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let store = HostVpnProfileStore::new_for_test(dir.path(), Arc::new(FixedClock), Vec::new());
        let sock = dir.path().join("netd.sock");

        let legacy = NetdClient::new(sock.clone(), Arc::new(StubHttp(404, b"")));
        assert_eq!(
            store.fetch_local_gateway_status(&legacy).await,
            LocalGatewayFetch::UnsupportedLegacy
        );

        let err_500 = NetdClient::new(sock.clone(), Arc::new(StubHttp(500, b"boom")));
        assert!(matches!(
            store.fetch_local_gateway_status(&err_500).await,
            LocalGatewayFetch::Unavailable(msg) if msg.contains("500")
        ));

        let bad_json = NetdClient::new(sock.clone(), Arc::new(StubHttp(200, b"{not-json")));
        assert!(matches!(
            store.fetch_local_gateway_status(&bad_json).await,
            LocalGatewayFetch::Unavailable(msg) if msg.contains("invalid JSON")
        ));

        let ok = NetdClient::new(
            sock,
            Arc::new(StubHttp(
                200,
                br#"{"running":true,"mode":"tun","healthy":true}"#,
            )),
        );
        assert!(matches!(
            store.fetch_local_gateway_status(&ok).await,
            LocalGatewayFetch::Ready(st) if st.mode == "tun" && st.healthy
        ));
    }

    #[tokio::test]
    async fn udp_dns_health_probe_accepts_refused_response_and_times_out_when_silent() {
        // 1. Live responder returning REFUSED (RCODE=5, QR=1) succeeds.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind dns stub");
        let addr = server.local_addr().expect("local addr");
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = server.recv_from(&mut buf).await.expect("recv query");
            assert!(n >= 12);
            let resp = [
                buf[0], buf[1], // tx_id echo
                0x81, 0x85, // QR=1, RD=1, RA=1, RCODE=5 (REFUSED)
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            let _ = server.send_to(&resp, peer).await;
        });
        probe_local_dns_health_addr(addr, Duration::from_millis(500))
            .await
            .expect("REFUSED response must count as healthy");
        responder.await.expect("responder join");

        // 2. Silent socket times out with SW_VPN_LOCAL_DNS_UNRESPONSIVE.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind blackhole");
        let bh_addr = blackhole.local_addr().expect("bh addr");
        let err = probe_local_dns_health_addr(bh_addr, Duration::from_millis(120))
            .await
            .expect_err("silent socket must fail probe");
        assert!(err.starts_with("SW_VPN_LOCAL_DNS_UNRESPONSIVE:"), "{err}");
    }

    #[test]
    fn evaluates_captive_portal_recovering_and_missing_dns_independently_of_layer2() {
        let domains = vec!["corp.example".to_owned()];

        // Captive portal with explicit reason.
        let cp_explicit: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": true,
                "mode": "degraded",
                "healthy": false,
                "recovery_state": "captive_portal",
                "last_recovery_reason": "SW_VPN_CAPTIVE_PORTAL: Airport Wi-Fi login required"
            }"#,
        )
        .expect("decode captive_portal");
        assert!(cp_explicit.is_degraded_for("work"));
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &LocalGatewayFetch::Ready(cp_explicit),
                None,
            ),
            (
                Some("captive_portal".into()),
                Some("SW_VPN_CAPTIVE_PORTAL: Airport Wi-Fi login required".into()),
            )
        );

        // Captive portal without reason falls back to actionable default.
        let cp_default = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "inactive".into(),
            healthy: false,
            recovery_state: Some("captive_portal".into()),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &cp_default,
                None,
            ),
            (
                Some("captive_portal".into()),
                Some(CAPTIVE_PORTAL_DEFAULT_MSG.into()),
            )
        );

        // Missing corporate DNS degrades ONLY the affected profile.
        let missing_dns: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": true,
                "mode": "tun",
                "healthy": true,
                "active_profiles": ["alpha", "beta"],
                "missing_dns_profiles": ["beta"]
            }"#,
        )
        .expect("decode missing_dns_profiles");
        assert!(missing_dns.is_degraded_for("beta"));
        assert!(!missing_dns.is_degraded_for("alpha"));
        let missing_fetch = LocalGatewayFetch::Ready(missing_dns);
        assert_eq!(
            evaluate_local_routing_health(
                "beta",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &missing_fetch,
                Some(&Ok(())),
            ),
            (
                Some("degraded".into()),
                Some("SW_VPN_UPSTREAM_DNS_MISSING: profile 'beta' has no corporate DNS server configured or pushed.".into()),
            )
        );
        assert_eq!(
            evaluate_local_routing_health(
                "alpha",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &missing_fetch,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );

        // Recovering state propagates optional recovery reason.
        let recovering = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "inactive".into(),
            healthy: false,
            recovery_state: Some("recovering".into()),
            last_recovery_reason: Some("Wi-Fi interface changed; rebinding tunnel".into()),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &recovering,
                None,
            ),
            (
                Some("recovering".into()),
                Some("Wi-Fi interface changed; rebinding tunnel".into()),
            )
        );

        // Layer 1 health depends only on /v1/local-gateway + local DNS probe, never Layer 2/OAuth.
        let idle_tun = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["work".into()]),
            recovery_state: Some("idle".into()),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &[],
                "connected",
                &idle_tun,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );
    }

    #[test]
    fn decodes_routes_field_and_classifies_userspace_vs_kernel_routes_only_profiles() {
        let with_routes: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": true,
                "mode": "tun",
                "healthy": true,
                "active_profiles": ["wg-lab"],
                "routes": ["10.55.0.0/16"]
            }"#,
        )
        .expect("decode routes");
        assert_eq!(
            with_routes.routes.as_deref(),
            Some(&["10.55.0.0/16".to_owned()][..])
        );

        let null_routes: LocalGatewayStatus =
            serde_json::from_str(r#"{"routes": null}"#).expect("decode null routes");
        assert_eq!(null_routes.routes, None);

        let omitted_routes: LocalGatewayStatus =
            serde_json::from_str(r#"{}"#).expect("decode omitted routes");
        assert_eq!(omitted_routes.routes, None);

        let routes = vec!["10.55.0.0/16".to_owned()];

        // Userspace routes-only profile attached in Layer 1 evaluates normally -> ready.
        assert_eq!(
            evaluate_local_routing_health(
                "wg-lab",
                VpnDriver::WireGuard,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &LocalGatewayFetch::Ready(with_routes.clone()),
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );

        // Userspace routes-only profile with failing DNS probe degrades honestly.
        assert_eq!(
            evaluate_local_routing_health(
                "wg-lab",
                VpnDriver::WireGuard,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &LocalGatewayFetch::Ready(with_routes.clone()),
                Some(&Err(LOCAL_DNS_UNRESPONSIVE_MSG.into())),
            ),
            (
                Some("degraded".into()),
                Some(LOCAL_DNS_UNRESPONSIVE_MSG.into())
            )
        );

        // Kernel-TUN routes-only profile NOT in active_profiles stays neutral (None, None).
        assert_eq!(
            evaluate_local_routing_health(
                "ovpn-kernel",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &LocalGatewayFetch::Ready(with_routes),
                Some(&Ok(())),
            ),
            (None, None)
        );

        // Inactive Layer 1 with unattached kernel-TUN routes-only profile stays neutral (None, None).
        let inactive = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: false,
            mode: "inactive".into(),
            healthy: false,
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "ovpn-kernel",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &inactive,
                None,
            ),
            (None, None)
        );

        // Captive portal is still surfaced even for unattached routes-only profiles.
        let cp = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "inactive".into(),
            healthy: false,
            recovery_state: Some("captive_portal".into()),
            last_recovery_reason: Some("SW_VPN_CAPTIVE_PORTAL: Cafe login required".into()),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "ovpn-kernel",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &cp,
                None,
            ),
            (
                Some("captive_portal".into()),
                Some("SW_VPN_CAPTIVE_PORTAL: Cafe login required".into()),
            )
        );
    }

    #[test]
    fn verifies_userspace_cidr_routes_and_ignores_kernel_tun_routes() {
        let domains = vec!["corp.example".to_owned()];
        let routes = vec!["10.55.1.1/16".to_owned()];

        // 1. Userspace routes-only profile with route in rejected_routes -> degraded.
        let rejected_inactive: LocalGatewayStatus = serde_json::from_str(
            r#"{
                "running": false,
                "mode": "inactive",
                "healthy": false,
                "rejected_routes": ["10.55.0.0/16"]
            }"#,
        )
        .expect("decode rejected_routes");
        let (st, msg) = evaluate_local_routing_health(
            "wg-lab",
            VpnDriver::WireGuard,
            VpnRoutingMode::SplitGateway,
            &[],
            &routes,
            "connected",
            &LocalGatewayFetch::Ready(rejected_inactive),
            None,
        );
        assert_eq!(st.as_deref(), Some("degraded"));
        assert!(msg.as_deref().is_some_and(|m| m.contains("10.55.1.1/16")));

        // 2. Userspace routes-only profile lost conflict (omitted from active_profiles and routes).
        let other_only = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["other".into()]),
            routes: Some(vec!["10.99.0.0/16".into()]),
            ..LocalGatewayStatus::default()
        });
        let (st, msg) = evaluate_local_routing_health(
            "wg-lab",
            VpnDriver::WireGuard,
            VpnRoutingMode::SplitGateway,
            &[],
            &routes,
            "connected",
            &other_only,
            Some(&Ok(())),
        );
        assert_eq!(st.as_deref(), Some("degraded"));
        assert!(msg.as_deref().is_some_and(|m| m.contains("10.55.1.1/16")));

        // 2b. Same when routes is omitted via omitempty while another profile keeps TUN up.
        let other_no_routes = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["other".into()]),
            routes: None,
            ..LocalGatewayStatus::default()
        });
        let (st, msg) = evaluate_local_routing_health(
            "wg-lab",
            VpnDriver::WireGuard,
            VpnRoutingMode::SplitGateway,
            &[],
            &routes,
            "connected",
            &other_no_routes,
            Some(&Ok(())),
        );
        assert_eq!(st.as_deref(), Some("degraded"));
        assert!(msg.as_deref().is_some_and(|m| m.contains("conflict")));

        // 3. Userspace domains+routes profile whose route was rejected -> degraded.
        let rejected_tun = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["oc-work".into()]),
            rejected_routes: Some(vec!["10.55.0.0/16".into()]),
            ..LocalGatewayStatus::default()
        });
        let (st, msg) = evaluate_local_routing_health(
            "oc-work",
            VpnDriver::OpenConnect,
            VpnRoutingMode::SplitGateway,
            &domains,
            &routes,
            "connected",
            &rejected_tun,
            Some(&Ok(())),
        );
        assert_eq!(st.as_deref(), Some("degraded"));
        assert!(
            msg.as_deref().is_some_and(
                |m| m.contains("Local split-DNS is active") && m.contains("10.55.1.1/16")
            )
        );

        // 4. Userspace domains+routes with canonical CIDR present in status.routes -> ready.
        let ok_tun = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["oc-work".into()]),
            routes: Some(vec!["10.55.0.0/16".into()]),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "oc-work",
                VpnDriver::OpenConnect,
                VpnRoutingMode::SplitGateway,
                &domains,
                &routes,
                "connected",
                &ok_tun,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );

        // 5. OpenVPN domains+routes where status.routes omits OpenVPN's kernel route -> still ready.
        assert_eq!(
            evaluate_local_routing_health(
                "ovpn-work",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &domains,
                &routes,
                "connected",
                &LocalGatewayFetch::Ready(LocalGatewayStatus {
                    running: true,
                    mode: "tun".into(),
                    healthy: true,
                    active_profiles: Some(vec!["ovpn-work".into()]),
                    routes: Some(vec!["10.99.0.0/16".into()]),
                    ..LocalGatewayStatus::default()
                }),
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );

        // 6. OpenVPN routes-only profile -> (None, None).
        assert_eq!(
            evaluate_local_routing_health(
                "ovpn-routes",
                VpnDriver::OpenVpn,
                VpnRoutingMode::SplitGateway,
                &[],
                &routes,
                "connected",
                &other_only,
                Some(&Ok(())),
            ),
            (None, None)
        );

        // 7. Two domain+route profiles claiming the same /8: only the route_owners winner is ready.
        let shared_ten = vec!["10.0.0.0/8".to_owned()];
        let conflict_owners = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["wg-a".into(), "wg-b".into()]),
            routes: Some(vec!["10.0.0.0/8".into()]),
            route_owners: Some(BTreeMap::from([("10.0.0.0/8".into(), "wg-a".into())])),
            ..LocalGatewayStatus::default()
        });
        assert_eq!(
            evaluate_local_routing_health(
                "wg-a",
                VpnDriver::WireGuard,
                VpnRoutingMode::SplitGateway,
                &domains,
                &shared_ten,
                "connected",
                &conflict_owners,
                Some(&Ok(())),
            ),
            (Some("ready".into()), None)
        );
        let (st, msg) = evaluate_local_routing_health(
            "wg-b",
            VpnDriver::WireGuard,
            VpnRoutingMode::SplitGateway,
            &domains,
            &shared_ten,
            "connected",
            &conflict_owners,
            Some(&Ok(())),
        );
        assert_eq!(st.as_deref(), Some("degraded"));
        assert!(msg.as_deref().is_some_and(|m| m.contains("10.0.0.0/8")));

        // 8. Routes-only loser claiming 10.0.0.0/8 (both with and without route_owners) -> degraded, never attaching.
        let (st, msg) = evaluate_local_routing_health(
            "wg-loser",
            VpnDriver::WireGuard,
            VpnRoutingMode::SplitGateway,
            &[],
            &shared_ten,
            "connected",
            &conflict_owners,
            Some(&Ok(())),
        );
        assert_eq!(st.as_deref(), Some("degraded"));
        assert!(msg.as_deref().is_some_and(|m| m.contains("10.0.0.0/8")));

        let legacy_conflict_no_owners = LocalGatewayFetch::Ready(LocalGatewayStatus {
            running: true,
            mode: "tun".into(),
            healthy: true,
            active_profiles: Some(vec!["wg-a".into()]),
            routes: Some(vec!["10.0.0.0/8".into()]),
            ..LocalGatewayStatus::default()
        });
        let (st, _) = evaluate_local_routing_health(
            "wg-loser",
            VpnDriver::WireGuard,
            VpnRoutingMode::SplitGateway,
            &[],
            &shared_ten,
            "connected",
            &legacy_conflict_no_owners,
            Some(&Ok(())),
        );
        assert_eq!(st.as_deref(), Some("degraded"));
    }
}
