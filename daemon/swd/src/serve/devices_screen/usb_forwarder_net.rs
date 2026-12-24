//! Interface discovery, address policy, candidate selection/capping, and UDP socket buffer
//! tuning for [`super::usb_forwarder`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde_json::{Value, json};

use super::super::devices::sanitize;
pub(super) use sw_transport::is_usable_link_local_v4;

/// Authenticated control-plane peer/local IPs and optional validated client link-local IPv4
/// captured for an enrolled remote client device's `POST /v1/devices/screen/start` request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::serve) struct VerifiedClientNet {
    pub(in crate::serve) peer_ip: Option<IpAddr>,
    pub(in crate::serve) local_ip: Option<IpAddr>,
    pub(in crate::serve) viewer_link_local_ipv4: Option<Ipv4Addr>,
}

/// OS-verified link media classification for an active IPv4 interface.
///
/// Off-link USB bridge selection requires positive [`InterfaceMedia::WiredEthernet`]
/// verification so Wi-Fi (`en0` on macOS) and failed/unverified probes fail closed.
/// Upstream LAN subnet extraction remains media-agnostic so Wi-Fi LAN routes still work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InterfaceMedia {
    /// Positively verified wired or USB Ethernet (`IFM_ETHER` on macOS, `ARPHRD_ETHER` non-wireless on Linux).
    WiredEthernet,
    /// IEEE 802.11 / wireless LAN (`IFM_IEEE80211` on macOS, `/sys/class/net/<if>/wireless` on Linux).
    Wifi,
    /// Media type could not be positively verified (socket/ioctl failure or unsupported media word).
    Unknown,
}

/// Active, running, non-loopback IPv4 interface entry captured from `getifaddrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalV4Interface {
    pub(super) name: String,
    pub(super) ip: Ipv4Addr,
    pub(super) netmask: Ipv4Addr,
    pub(super) point_to_point: bool,
    pub(super) media: InterfaceMedia,
}

/// Active, running, non-loopback IPv6 interface entry captured from `getifaddrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LocalV6Interface {
    pub(super) name: String,
    pub(super) ip: Ipv6Addr,
    pub(super) netmask: Ipv6Addr,
    pub(super) point_to_point: bool,
}

/// Non-loopback, non-point-to-point IPv6 ULA subnet active on a local interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LocalV6Subnet {
    pub(super) ip: Ipv6Addr,
    pub(super) netmask: Ipv6Addr,
}

impl LocalV6Subnet {
    pub(super) fn from_ip_mask(ip: Ipv6Addr, netmask: Ipv6Addr) -> Option<Self> {
        let mask = u128::from(netmask);
        if mask == 0 || mask == u128::MAX || mask.leading_ones() + mask.trailing_zeros() != 128 {
            return None;
        }
        Some(Self { ip, netmask })
    }

    pub(super) fn contains(self, candidate: Ipv6Addr) -> bool {
        let mask = u128::from(self.netmask);
        (u128::from(candidate) & mask) == (u128::from(self.ip) & mask)
    }

    pub(super) fn is_subnet_router_anycast(self, candidate: Ipv6Addr) -> bool {
        let mask = u128::from(self.netmask);
        if mask.leading_ones() >= 127 {
            return false;
        }
        (u128::from(candidate) & !mask) == 0
    }
}

/// Snapshot of local interfaces and host addresses captured from `getifaddrs`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct DiscoveredInterfaces {
    pub(super) v4_ifaces: Vec<LocalV4Interface>,
    pub(super) v6_ifaces: Vec<LocalV6Interface>,
    pub(super) all_local_v4: Vec<Ipv4Addr>,
    pub(super) all_local_v6: Vec<Ipv6Addr>,
}

/// Upstream private LAN eligibility policy derived from locally active interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct UpstreamLanPolicy {
    pub(super) v4_subnets: Vec<Ipv4Subnet>,
    pub(super) local_v4_addrs: Vec<Ipv4Addr>,
    pub(super) v6_subnets: Vec<LocalV6Subnet>,
    pub(super) local_v6_addrs: Vec<Ipv6Addr>,
}

impl LocalV4Interface {
    pub(super) fn same_subnet(&self, peer: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        if mask == 0 {
            return false;
        }
        (u32::from(self.ip) & mask) == (u32::from(peer) & mask)
    }
}

/// An active private IPv4 subnet reachable on a local LAN interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ipv4Subnet {
    network: u32,
    mask: u32,
    prefix_len: u32,
}

impl Ipv4Subnet {
    pub(super) fn from_ip_mask(ip: Ipv4Addr, netmask: Ipv4Addr) -> Option<Self> {
        let mask = u32::from(netmask);
        if mask == 0 || mask == u32::MAX || mask.leading_ones() + mask.trailing_zeros() != 32 {
            return None;
        }
        Some(Self {
            network: u32::from(ip) & mask,
            mask,
            prefix_len: mask.leading_ones(),
        })
    }

    pub(super) fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }

    pub(super) fn is_network_or_broadcast(self, ip: Ipv4Addr) -> bool {
        if self.prefix_len >= 31 {
            return false;
        }
        let bits = u32::from(ip);
        bits == self.network || bits == (self.network | !self.mask)
    }
}

/// True for eligible upstream private LAN endpoints: RFC 1918 IPv4 (`10/8`, `172.16/12`,
/// `192.168/16`) or IPv6 ULA (`fc00::/7`). Excludes global IPv6 unicast, Tailscale, metadata,
/// loopback, link-local, unspecified, multicast, broadcast, and IPv4-mapped IPv6 addresses.
pub(super) fn is_eligible_upstream_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                && sanitize::is_allowed_direct_lan_ipv4(v4)
                && !sanitize::is_tailscale_ipv4(v4)
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
            ula && sanitize::is_allowed_direct_lan_ipv6(v6)
        }
    }
}

/// Strict name allowlist of physical USB / wired Ethernet interface names eligible for off-link
/// IPv4 link-local selection: macOS `en<digits>`, Linux `eno*`/`enp*`/`enx*`, `usb*`, `eth*`,
/// and `ncm*`. Rejects Wi-Fi (`wlan*`, `wl*`), bridges (`br-*`, `bridge*`), virtual, and
/// tunnel interfaces. Callers must also require positive [`InterfaceMedia::WiredEthernet`]
/// verification so macOS Wi-Fi (`en0`) and unverified/failed media probes fail closed.
pub(super) fn is_eligible_usb_link_local_iface(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("en") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        return ["o", "p", "x"]
            .iter()
            .any(|mid| rest.strip_prefix(mid).is_some_and(|tail| !tail.is_empty()));
    }
    ["usb", "eth", "ncm"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|tail| !tail.is_empty())
    })
}

fn is_excluded_lan_iface(name: &str) -> bool {
    [
        "utun",
        "awdl",
        "llw",
        "anpi",
        "gif",
        "stf",
        "ap",
        "p2p",
        "tun",
        "tap",
        "wg",
        "tailscale",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

/// Extracts active RFC 1918 LAN IPv4 subnets from non-point-to-point, non-tunnel interfaces.
pub(super) fn extract_lan_subnets(ifaces: &[LocalV4Interface]) -> Vec<Ipv4Subnet> {
    let mut subnets = Vec::new();
    for iface in ifaces {
        if iface.point_to_point
            || is_excluded_lan_iface(&iface.name)
            || !iface.ip.is_private()
            || sanitize::is_tailscale_ipv4(iface.ip)
        {
            continue;
        }
        if let Some(subnet) = Ipv4Subnet::from_ip_mask(iface.ip, iface.netmask)
            && !subnets.contains(&subnet)
        {
            subnets.push(subnet);
        }
    }
    subnets
}

/// Extracts active non-point-to-point IPv6 ULA subnets from non-excluded interfaces.
pub(super) fn extract_v6_ula_subnets(ifaces: &[LocalV6Interface]) -> Vec<LocalV6Subnet> {
    let mut subnets = Vec::new();
    for iface in ifaces {
        if iface.point_to_point
            || is_excluded_lan_iface(&iface.name)
            || !is_eligible_upstream_lan_ip(IpAddr::V6(iface.ip))
        {
            continue;
        }
        if let Some(subnet) = LocalV6Subnet::from_ip_mask(iface.ip, iface.netmask)
            && !subnets.contains(&subnet)
        {
            subnets.push(subnet);
        }
    }
    subnets
}

/// Builds the upstream LAN eligibility policy from discovered local interfaces.
pub(super) fn build_upstream_lan_policy(discovered: &DiscoveredInterfaces) -> UpstreamLanPolicy {
    let mut local_v4_addrs = discovered.all_local_v4.clone();
    for iface in &discovered.v4_ifaces {
        if !local_v4_addrs.contains(&iface.ip) {
            local_v4_addrs.push(iface.ip);
        }
    }
    let mut local_v6_addrs = discovered.all_local_v6.clone();
    for iface in &discovered.v6_ifaces {
        if !local_v6_addrs.contains(&iface.ip) {
            local_v6_addrs.push(iface.ip);
        }
    }
    UpstreamLanPolicy {
        v4_subnets: extract_lan_subnets(&discovered.v4_ifaces),
        local_v4_addrs,
        v6_subnets: extract_v6_ula_subnets(&discovered.v6_ifaces),
        local_v6_addrs,
    }
}

/// Resolves `(expected_client_ip, expected_local_ip, require_non_deprioritised)` from the
/// authenticated control-plane carrier evidence and optional validated `viewer_link_local_ipv4`.
///
/// - On-link IPv4 link-local signalling pins `expected_client_ip` to the peer IP, fails closed
///   if an explicit `viewer_link_local_ipv4` disagrees, and preserves `local_ip` when IPv4.
/// - Off-link signalling (Tailscale `100.x.y.z` or `iroh`) requires an explicit usable
///   `viewer_link_local_ipv4`, ignores `local_ip`, and requires an unambiguous match on the
///   strict USB/wired Ethernet interface allowlist.
pub(super) fn resolve_client_link_local(
    client_net: VerifiedClientNet,
) -> Option<(Ipv4Addr, Option<Ipv4Addr>, bool)> {
    if let Some(IpAddr::V4(peer_v4)) = client_net.peer_ip
        && is_usable_link_local_v4(peer_v4)
    {
        if client_net
            .viewer_link_local_ipv4
            .is_some_and(|claimed| claimed != peer_v4)
        {
            return None;
        }
        let expected_local_ip = match client_net.local_ip {
            None => None,
            Some(IpAddr::V4(ip)) => Some(ip),
            Some(IpAddr::V6(_)) => return None,
        };
        return Some((peer_v4, expected_local_ip, false));
    }
    let claimed_v4 = client_net.viewer_link_local_ipv4?;
    if !is_usable_link_local_v4(claimed_v4) {
        return None;
    }
    Some((claimed_v4, None, true))
}

/// Selects candidate local IPv4 link-local addresses to bind for `expected_client_ip`.
#[cfg(test)]
pub(super) fn select_link_local_candidates(
    ifaces: &[LocalV4Interface],
    expected_client_ip: Ipv4Addr,
    expected_local_ip: Option<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    select_link_local_candidates_with_policy(ifaces, expected_client_ip, expected_local_ip, false)
}

/// Selects candidate local IPv4 link-local addresses to bind for `expected_client_ip`.
///
/// When `expected_local_ip` is `Some`, exact-IP matching unambiguously verifies the local
/// socket interface even when multiple `en*` interfaces exist. When `expected_local_ip` is
/// `None` (off-link signalling), only interfaces passing [`is_eligible_usb_link_local_iface`]
/// are considered and the selector fails closed unless **exactly** one interface matches.
pub(super) fn select_link_local_candidates_with_policy(
    ifaces: &[LocalV4Interface],
    expected_client_ip: Ipv4Addr,
    expected_local_ip: Option<Ipv4Addr>,
    require_eligible_usb: bool,
) -> Vec<Ipv4Addr> {
    if let Some(local_ip) = expected_local_ip {
        if !is_usable_link_local_v4(local_ip) || local_ip == expected_client_ip {
            return Vec::new();
        }
        return if ifaces.iter().any(|iface| {
            !iface.point_to_point
                && is_usable_link_local_v4(iface.ip)
                && iface.ip != expected_client_ip
                && iface.ip == local_ip
                && (!require_eligible_usb
                    || (iface.media == InterfaceMedia::WiredEthernet
                        && is_eligible_usb_link_local_iface(&iface.name)))
        }) {
            vec![local_ip]
        } else {
            Vec::new()
        };
    }

    let mut matches: Vec<(&str, Ipv4Addr)> = Vec::new();
    for iface in ifaces {
        if iface.point_to_point
            || iface.media != InterfaceMedia::WiredEthernet
            || !is_usable_link_local_v4(iface.ip)
            || iface.ip == expected_client_ip
            || !iface.same_subnet(expected_client_ip)
            || !is_eligible_usb_link_local_iface(&iface.name)
        {
            continue;
        }
        let entry = (iface.name.as_str(), iface.ip);
        if !matches.contains(&entry) {
            matches.push(entry);
        }
    }
    match matches.as_slice() {
        [(_, ip)] => vec![*ip],
        [] => Vec::new(),
        _ => {
            matches.sort_unstable();
            let candidates: Vec<String> = matches
                .iter()
                .map(|(name, ip)| format!("{name}={ip}"))
                .collect();
            tracing::warn!(
                %expected_client_ip,
                ?candidates,
                "usb_forwarder: ambiguous link-local USB interfaces; failing closed"
            );
            Vec::new()
        }
    }
}

fn is_upstream_lan_addr_allowed(ip: IpAddr, policy: &UpstreamLanPolicy) -> bool {
    if !is_eligible_upstream_lan_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            !policy.local_v4_addrs.contains(&v4)
                && policy.v4_subnets.iter().any(|sub| sub.contains(v4))
                && !policy
                    .v4_subnets
                    .iter()
                    .any(|sub| sub.contains(v4) && sub.is_network_or_broadcast(v4))
        }
        IpAddr::V6(v6) => {
            !policy.local_v6_addrs.contains(&v6)
                && policy.v6_subnets.iter().any(|sub| sub.contains(v6))
                && !policy
                    .v6_subnets
                    .iter()
                    .any(|sub| sub.contains(v6) && sub.is_subnet_router_anycast(v6))
        }
    }
}

fn parse_eligible_lan_candidates(
    msg: &Value,
    key: &str,
    policy: &UpstreamLanPolicy,
) -> Vec<SocketAddr> {
    let Some(items) = msg.get(key).and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter(|entry| entry.get("kind").and_then(Value::as_str) == Some("direct_lan"))
        .filter_map(|entry| entry.get("addr").and_then(Value::as_str))
        .filter_map(|raw| raw.trim().parse::<SocketAddr>().ok())
        .map(sanitize::normalize_wire_socket_addr)
        .filter(|addr| addr.port() != 0 && is_upstream_lan_addr_allowed(addr.ip(), policy))
        .collect()
}

/// Selects a valid distinct `direct_lan` control/media pair from `answer` sharing the exact
/// same eligible private LAN host IP on a locally reachable IPv4 LAN or IPv6 ULA subnet.
/// Fails closed (`None`) if verification fails.
pub(super) fn select_direct_lan_pair(
    answer: &Value,
    policy: &UpstreamLanPolicy,
) -> Option<(SocketAddr, SocketAddr)> {
    let control = parse_eligible_lan_candidates(answer, "control_candidates", policy);
    let media = parse_eligible_lan_candidates(answer, "media_candidates", policy);
    for ctrl in control {
        if let Some(med) = media
            .iter()
            .copied()
            .find(|m| m.ip() == ctrl.ip() && m.port() != ctrl.port())
        {
            return Some((ctrl, med));
        }
    }
    None
}

fn entry_matches_any_addr(entry: &Value, excluded: [SocketAddr; 2]) -> bool {
    entry
        .get("addr")
        .and_then(Value::as_str)
        .and_then(|raw| raw.trim().parse::<SocketAddr>().ok())
        .map(sanitize::normalize_wire_socket_addr)
        .is_some_and(|parsed| excluded.contains(&parsed))
}

fn prepend_direct_lan(msg: &mut Value, key: &str, addr: SocketAddr, excluded: [SocketAddr; 2]) {
    let Some(obj) = msg.as_object_mut() else {
        return;
    };
    let cap = sanitize::MAX_VALIDATED_CANDIDATES;
    let addr_str = addr.to_string();
    let deduped: Vec<Value> = match obj.get_mut(key).map(Value::take) {
        Some(Value::Array(existing)) => existing
            .into_iter()
            .filter(|entry| !entry_matches_any_addr(entry, excluded))
            .collect(),
        _ => Vec::new(),
    };
    let keep_budget = cap.saturating_sub(1);
    let mut keep = vec![false; deduped.len()];
    let mut kept_count = 0usize;
    // Guarantee the best direct_lan and tailscale fallbacks survive truncation to <= 8 entries.
    for wanted_kind in ["direct_lan", "tailscale"] {
        if kept_count >= keep_budget {
            break;
        }
        if let Some(idx) = deduped
            .iter()
            .position(|entry| entry.get("kind").and_then(Value::as_str) == Some(wanted_kind))
            && !keep[idx]
        {
            keep[idx] = true;
            kept_count += 1;
        }
    }
    for (idx, flag) in keep.iter_mut().enumerate() {
        if kept_count >= keep_budget {
            break;
        }
        if !*flag && idx < deduped.len() {
            *flag = true;
            kept_count += 1;
        }
    }

    let mut updated = Vec::with_capacity(1 + kept_count);
    updated.push(json!({ "addr": addr_str, "kind": "direct_lan" }));
    for (entry, keep_it) in deduped.into_iter().zip(keep) {
        if keep_it {
            updated.push(entry);
        }
    }
    let _ = obj.insert(key.to_owned(), Value::Array(updated));
}

/// Prepends distinct `direct_lan` VO (`control_candidates`) and VI (`media_candidates`)
/// entries to both `answer` and `viewer_grant`, stripping both normalized bridge addresses
/// from both role lists first so Seat v2 cross-role disjointness always holds.
pub(super) fn inject_usb_bridge_candidates(
    answer: &mut Value,
    viewer_grant: &mut Value,
    local_ctrl: SocketAddr,
    local_media: SocketAddr,
) {
    let local_ctrl = sanitize::normalize_wire_socket_addr(local_ctrl);
    let local_media = sanitize::normalize_wire_socket_addr(local_media);
    if local_ctrl == local_media {
        return;
    }
    let excluded = [local_ctrl, local_media];
    for target in [answer, viewer_grant] {
        prepend_direct_lan(target, "control_candidates", local_ctrl, excluded);
        prepend_direct_lan(target, "media_candidates", local_media, excluded);
    }
}
