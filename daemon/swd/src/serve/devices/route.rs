//! Diagnostics Slice 1: canonical six-state route truth for each enrolled seat peer.
//!
//! The path is read from the host's own `tailscaled` status (`Active`, `CurAddr`,
//! `PeerRelay`, `Relay`) for the *selected* peer only, never a first-peer fallback. An online
//! peer that has moved no traffic recently is `idle`, even when `Relay` names its home DERP
//! region: `Relay` alone never proves a relayed session. An active local `direct_lan`
//! fast-path wins over every Tailscale state.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_federation::Peer;
use sw_federation::localapi::{BackendState, Status};

use super::sanitize::{is_allowed_direct_lan_ip, is_tailscale_ip};

/// Matches the frozen `plugged_in_protocol::seat::NetworkPath` (`W0-04`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum NetworkPath {
    /// Active local LAN fast-path (IPv4 or IPv6).
    DirectLan,
    /// Active Tailscale WireGuard direct tunnel (non-empty `CurAddr`).
    TailscaleDirect,
    /// Active Tailscale peer relay (`PeerRelay`).
    TailscalePeerRelay,
    /// Active DERP-relayed session (`Active`, empty `CurAddr`, non-empty `Relay`).
    TailscaleDerp {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        region: String,
    },
    /// Online peer with no recent traffic.
    Idle,
    /// Offline peer, or the host's Tailscale LocalAPI is unreachable or not running.
    #[default]
    Unavailable,
}

impl NetworkPath {
    pub(crate) fn slug(&self) -> &'static str {
        match self {
            Self::DirectLan => "direct_lan",
            Self::TailscaleDirect => "tailscale_direct",
            Self::TailscalePeerRelay => "tailscale_peer_relay",
            Self::TailscaleDerp { .. } => "tailscale_derp",
            Self::Idle => "idle",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Operator policy for remediation hints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RemediationPolicy {
    /// Enterprise sovereignty default: false (do not recommend router UPnP/NAT-PMP unless
    /// explicitly enabled).
    pub(crate) allow_router_portmapping_hints: bool,
}

/// Opts the daemon into router UPnP/NAT-PMP hints; anything else leaves them off.
pub(crate) const ROUTER_PORTMAPPING_ENV: &str = "SOMEWHERE_ALLOW_ROUTER_PORTMAPPING_HINTS";

impl RemediationPolicy {
    /// Reads [`ROUTER_PORTMAPPING_ENV`]: `1`, `true` or `yes` (any case) turns the router hint on.
    pub(crate) fn from_env() -> Self {
        Self::from_flag(std::env::var(ROUTER_PORTMAPPING_ENV).ok().as_deref())
    }

    fn from_flag(raw: Option<&str>) -> Self {
        let on = raw.map(str::trim).is_some_and(|v| {
            ["1", "true", "yes"]
                .iter()
                .any(|t| v.eq_ignore_ascii_case(t))
        });
        Self {
            allow_router_portmapping_hints: on,
        }
    }
}

/// One ordered, structured remediation step for a degraded route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RemediationHint {
    pub(crate) id: &'static str,
    pub(crate) priority: u8,
    pub(crate) title: &'static str,
    pub(crate) detail: &'static str,
}

const DERP_HINTS: [RemediationHint; 3] = [
    RemediationHint {
        id: "bypass_local_proxy_tun",
        priority: 1,
        title: "Bypass local proxy or VPN TUN for Tailscale",
        detail: "Exclude the Tailscale ranges 100.64.0.0/10 and fd7a:115c:a1e0::/48, and UDP port 41641, from any local proxy, VPN or TUN interface so WireGuard can reach the peer directly.",
    },
    RemediationHint {
        id: "allow_tailscale_udp",
        priority: 2,
        title: "Allow Tailscale WireGuard UDP through the host firewall",
        detail: "Permit inbound and outbound WireGuard UDP traffic for tailscaled on this host's firewall so a direct path can be negotiated.",
    },
    RemediationHint {
        id: "check_ipv6_reachability",
        priority: 3,
        title: "Check native IPv6 reachability",
        detail: "Verify native IPv6 reachability on both hosts, and avoid carrier-grade NAT or double NAT, which block direct UDP hole punching.",
    },
];

const ROUTER_PORTMAPPING_HINT: RemediationHint = RemediationHint {
    id: "enable_router_upnp_nat_pmp",
    priority: 4,
    title: "Enable router UPnP or NAT-PMP port mapping",
    detail: "Enable UPnP, NAT-PMP or PCP on the router so tailscaled can map a public UDP port for direct connections.",
};

/// Ordered hints for a relayed `tailscale_derp` path; empty for every other state.
pub(crate) fn remediation_hints(
    path: &NetworkPath,
    policy: RemediationPolicy,
) -> Vec<RemediationHint> {
    if !matches!(path, NetworkPath::TailscaleDerp { .. }) {
        return Vec::new();
    }
    let mut hints = DERP_HINTS.to_vec();
    if policy.allow_router_portmapping_hints {
        hints.push(ROUTER_PORTMAPPING_HINT);
    }
    hints
}

const CHECK_TAILSCALE_RUNNING: RemediationHint = RemediationHint {
    id: "check_tailscale_running",
    priority: 1,
    title: "Start Tailscale on this host",
    detail: "Ensure tailscaled is running and logged in on this host; without it no route to any peer exists.",
};

const PEER_SLEEPING_OR_DRAINING: RemediationHint = RemediationHint {
    id: "peer_sleeping_or_draining",
    priority: 1,
    title: "Wait for the peer to wake",
    detail: "The remote peer signalled a pre-sleep drain; wait for it to wake, or wake it, before sharing again.",
};

const CHECK_PEER_ONLINE_AND_ENROLLED: RemediationHint = RemediationHint {
    id: "check_peer_online_and_enrolled",
    priority: 1,
    title: "Check the peer is online and enrolled",
    detail: "Verify the remote peer is online in Tailscale and enrolled with this daemon via sw daemon enroll.",
};

/// Diagnostic hints: the relayed-path hints for `tailscale_derp`, one structured cause for
/// `unavailable` (never a router hint), and none for every healthy or idle state.
pub(crate) fn diagnostic_remediation_hints(
    path: &NetworkPath,
    policy: RemediationPolicy,
    tailscale_running: bool,
    peer_draining: bool,
) -> Vec<RemediationHint> {
    match path {
        NetworkPath::TailscaleDerp { .. } => remediation_hints(path, policy),
        NetworkPath::Unavailable if !tailscale_running => vec![CHECK_TAILSCALE_RUNNING],
        NetworkPath::Unavailable if peer_draining => vec![PEER_SLEEPING_OR_DRAINING],
        NetworkPath::Unavailable => vec![CHECK_PEER_ONLINE_AND_ENROLLED],
        NetworkPath::DirectLan
        | NetworkPath::TailscaleDirect
        | NetworkPath::TailscalePeerRelay
        | NetworkPath::Idle => Vec::new(),
    }
}

fn non_empty(raw: &str) -> Option<&str> {
    Some(raw.trim()).filter(|s| !s.is_empty())
}

/// Classifies the route to `peer` from the host's `tailscaled` status and the active local
/// KVM session's peer address, if any.
pub(crate) fn classify_peer_route(
    status: Option<&Status>,
    peer: &Peer,
    active_peer_addr: Option<IpAddr>,
) -> NetworkPath {
    if let Some(ip) = active_peer_addr
        && is_allowed_direct_lan_ip(ip)
        && !is_tailscale_ip(ip)
    {
        return NetworkPath::DirectLan;
    }
    let Some(status) = status.filter(|s| s.backend_state == BackendState::Running) else {
        return NetworkPath::Unavailable;
    };
    let Some(node) = status
        .find_peer(Some(&peer.node), peer.address.as_deref())
        .filter(|n| n.online)
    else {
        return NetworkPath::Unavailable;
    };
    if !node.active {
        return NetworkPath::Idle;
    }
    if non_empty(&node.cur_addr).is_some() {
        NetworkPath::TailscaleDirect
    } else if non_empty(&node.peer_relay).is_some() {
        NetworkPath::TailscalePeerRelay
    } else if let Some(region) = non_empty(&node.relay) {
        NetworkPath::TailscaleDerp {
            region: region.to_owned(),
        }
    } else {
        NetworkPath::Idle
    }
}

/// The peer IP of the local agent's active KVM session with `peer_daemon`, if it has one.
pub(crate) fn active_session_peer_ip(
    descriptor: Option<&Value>,
    peer_daemon: &str,
) -> Option<IpAddr> {
    let session = descriptor?.get("active_session")?;
    if session.get("peer_daemon_id").and_then(Value::as_str) != Some(peer_daemon) {
        return None;
    }
    let raw = session.get("peer_addr").and_then(Value::as_str)?.trim();
    raw.parse::<std::net::SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| raw.parse::<IpAddr>())
        .ok()
}

/// Adds `network_path`, `network_path_kind` and `remediation_hints` to a peer row.
pub(crate) fn attach_route_truth(row: &mut Value, path: &NetworkPath, policy: RemediationPolicy) {
    let Some(obj) = row.as_object_mut() else {
        return;
    };
    let path_json = serde_json::to_value(path).unwrap_or_else(|_| json!({ "kind": path.slug() }));
    let hints = json!(remediation_hints(path, policy));
    obj.insert("network_path".to_owned(), path_json);
    obj.insert("network_path_kind".to_owned(), json!(path.slug()));
    obj.insert("remediation_hints".to_owned(), hints);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn peer(node: &str, address: Option<&str>) -> Peer {
        serde_json::from_value(json!({
            "daemon": "dmn_remote",
            "epoch": 1,
            "node": node,
            "display_name": "Remote",
            "address": address,
            "roles": ["authority"],
            "this": false,
            "enrolled_at": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn fixture() -> Status {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../federation/testdata/localapi/linux-status-peers.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn status_with(node: Value) -> Status {
        let mut node = node;
        node["ID"] = json!("nSynthetic01CNTRL");
        node["DNSName"] = json!("synthetic.example.ts.net.");
        node["TailscaleIPs"] = json!(["100.64.0.9"]);
        serde_json::from_value(json!({
            "BackendState": "Running",
            "Peer": { "nodekey:9": node },
        }))
        .unwrap()
    }

    fn synthetic_peer() -> Peer {
        peer("tailscale:nSynthetic01CNTRL", Some("100.64.0.9"))
    }

    fn row_for(path: &NetworkPath, policy: RemediationPolicy) -> Value {
        let mut row = json!({ "daemon": "dmn_remote" });
        attach_route_truth(&mut row, path, policy);
        row
    }

    #[test]
    fn fixture_online_inactive_peer_with_relay_is_idle_never_derp() {
        let status = fixture();
        let host_mac = peer(
            "tailscale:nMacosHost02CNTRL",
            Some("host-mac.example.ts.net"),
        );
        let path = classify_peer_route(Some(&status), &host_mac, None);
        assert_eq!(path, NetworkPath::Idle);
        let row = row_for(&path, RemediationPolicy::default());
        assert_eq!(row["network_path"], json!({ "kind": "idle" }));
        assert_eq!(row["network_path_kind"], "idle");
        assert_eq!(row["remediation_hints"], json!([]));

        // Selected by MagicDNS name alone (no node ID match) it is still the same peer.
        let by_name = peer("nUnknown", Some("https://host-mac.example.ts.net:7443"));
        assert_eq!(
            classify_peer_route(Some(&status), &by_name, None),
            NetworkPath::Idle
        );
    }

    #[test]
    fn fixture_active_peer_with_cur_addr_is_tailscale_direct() {
        let status = fixture();
        let gateway = peer("nGatewayNode03CNTRL", None);
        let path = classify_peer_route(Some(&status), &gateway, None);
        assert_eq!(path, NetworkPath::TailscaleDirect);
        let row = row_for(&path, RemediationPolicy::default());
        assert_eq!(row["network_path_kind"], "tailscale_direct");
        assert_eq!(row["remediation_hints"], json!([]));
    }

    #[test]
    fn fixture_unknown_peer_is_unavailable_without_first_peer_fallback() {
        let status = fixture();
        let unknown = peer("tailscale:nNobody", Some("nobody.example.ts.net"));
        assert_eq!(
            classify_peer_route(Some(&status), &unknown, None),
            NetworkPath::Unavailable
        );
        let no_hints = peer("", None);
        assert_eq!(
            classify_peer_route(Some(&status), &no_hints, None),
            NetworkPath::Unavailable
        );
    }

    #[test]
    fn direct_lan_session_wins_and_tailscale_or_unsafe_addrs_do_not() {
        let status = fixture();
        let host_mac = peer("tailscale:nMacosHost02CNTRL", None);
        let lan: IpAddr = "192.168.1.20".parse().unwrap();
        assert_eq!(
            classify_peer_route(Some(&status), &host_mac, Some(lan)),
            NetworkPath::DirectLan
        );
        // Even with LocalAPI unreachable, a live LAN session is direct_lan.
        assert_eq!(
            classify_peer_route(None, &host_mac, Some(lan)),
            NetworkPath::DirectLan
        );
        for not_lan in ["100.64.0.4", "127.0.0.1", "169.254.169.254", "8.8.8.8"] {
            let ip: IpAddr = not_lan.parse().unwrap();
            assert_eq!(
                classify_peer_route(Some(&status), &host_mac, Some(ip)),
                NetworkPath::Idle,
                "{not_lan}"
            );
        }
    }

    #[test]
    fn active_session_peer_ip_matches_only_the_named_peer() {
        let desc = json!({ "active_session": {
            "peer_daemon_id": "dmn_remote", "peer_addr": "192.168.1.20:41000" } });
        let ip: IpAddr = "192.168.1.20".parse().unwrap();
        assert_eq!(active_session_peer_ip(Some(&desc), "dmn_remote"), Some(ip));
        assert_eq!(active_session_peer_ip(Some(&desc), "dmn_other"), None);
        assert_eq!(active_session_peer_ip(None, "dmn_remote"), None);
        let bare = json!({ "active_session": { "peer_daemon_id": "d", "peer_addr": "fd12::1" } });
        assert!(active_session_peer_ip(Some(&bare), "d").is_some());
        let none = json!({ "active_session": { "peer_daemon_id": "d" } });
        assert_eq!(active_session_peer_ip(Some(&none), "d"), None);
    }

    #[test]
    fn synthetic_peer_relay_derp_offline_and_unreachable() {
        let p = synthetic_peer();
        let relay = status_with(
            json!({ "Online": true, "Active": true, "PeerRelay": "100.64.0.50:7777", "Relay": "fra" }),
        );
        assert_eq!(
            classify_peer_route(Some(&relay), &p, None),
            NetworkPath::TailscalePeerRelay
        );
        let derp = status_with(
            json!({ "Online": true, "Active": true, "CurAddr": null, "Relay": " fra " }),
        );
        let path = classify_peer_route(Some(&derp), &p, None);
        assert_eq!(
            path,
            NetworkPath::TailscaleDerp {
                region: "fra".into()
            }
        );
        assert_eq!(
            row_for(&path, RemediationPolicy::default())["network_path"],
            json!({ "kind": "tailscale_derp", "region": "fra" })
        );
        let active_no_route = status_with(json!({ "Online": true, "Active": true }));
        assert_eq!(
            classify_peer_route(Some(&active_no_route), &p, None),
            NetworkPath::Idle
        );
        let offline =
            status_with(json!({ "Online": false, "Active": true, "CurAddr": "192.0.2.9:41641" }));
        assert_eq!(
            classify_peer_route(Some(&offline), &p, None),
            NetworkPath::Unavailable
        );
        assert_eq!(
            classify_peer_route(None, &p, None),
            NetworkPath::Unavailable
        );
        let mut stopped = derp.clone();
        stopped.backend_state = BackendState::Stopped;
        assert_eq!(
            classify_peer_route(Some(&stopped), &p, None),
            NetworkPath::Unavailable
        );
    }

    #[test]
    fn stale_probe_refresh_transitions_idle_to_live_path() {
        let p = synthetic_peer();
        let before = status_with(json!({ "Online": true, "Active": false, "Relay": "nyc" }));
        assert_eq!(
            classify_peer_route(Some(&before), &p, None),
            NetworkPath::Idle
        );
        let direct = status_with(
            json!({ "Online": true, "Active": true, "CurAddr": "192.0.2.9:41641", "Relay": "nyc" }),
        );
        assert_eq!(
            classify_peer_route(Some(&direct), &p, None),
            NetworkPath::TailscaleDirect
        );
        let derp = status_with(json!({ "Online": true, "Active": true, "Relay": "nyc" }));
        assert_eq!(
            classify_peer_route(Some(&derp), &p, None),
            NetworkPath::TailscaleDerp {
                region: "nyc".into()
            }
        );
    }

    #[test]
    fn remediation_hints_follow_policy_and_only_apply_to_derp() {
        let derp = NetworkPath::TailscaleDerp {
            region: "fra".into(),
        };
        let ids = |policy| -> Vec<(&'static str, u8)> {
            remediation_hints(&derp, policy)
                .into_iter()
                .map(|h| (h.id, h.priority))
                .collect()
        };
        let default = RemediationPolicy::default();
        assert!(!default.allow_router_portmapping_hints);
        assert_eq!(
            ids(default),
            vec![
                ("bypass_local_proxy_tun", 1),
                ("allow_tailscale_udp", 2),
                ("check_ipv6_reachability", 3),
            ]
        );
        let permissive = RemediationPolicy {
            allow_router_portmapping_hints: true,
        };
        assert_eq!(
            ids(permissive).last(),
            Some(&("enable_router_upnp_nat_pmp", 4))
        );
        assert_eq!(ids(permissive).len(), 4);
        let hint = &remediation_hints(&derp, default)[0];
        assert!(hint.detail.contains("100.64.0.0/10") && hint.detail.contains("41641"));
        for other in [
            NetworkPath::DirectLan,
            NetworkPath::TailscaleDirect,
            NetworkPath::TailscalePeerRelay,
            NetworkPath::Idle,
            NetworkPath::Unavailable,
        ] {
            assert!(
                remediation_hints(&other, permissive).is_empty(),
                "{other:?}"
            );
            assert_eq!(
                row_for(&other, permissive)["network_path_kind"],
                other.slug()
            );
        }
        let row = row_for(&derp, permissive);
        assert_eq!(
            row["remediation_hints"][3]["id"],
            "enable_router_upnp_nat_pmp"
        );
    }

    #[test]
    fn remediation_policy_from_flag_is_off_unless_explicitly_enabled() {
        for on in ["1", "true", "TRUE", " yes ", "Yes"] {
            assert!(
                RemediationPolicy::from_flag(Some(on)).allow_router_portmapping_hints,
                "{on}"
            );
        }
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("on"),
            Some("y"),
        ] {
            assert_eq!(
                RemediationPolicy::from_flag(off),
                RemediationPolicy::default(),
                "{off:?}"
            );
        }
    }

    #[test]
    fn diagnostic_hints_cover_all_six_states() {
        let default = RemediationPolicy::default();
        let permissive = RemediationPolicy {
            allow_router_portmapping_hints: true,
        };
        let ids = |path: &NetworkPath, policy, running, draining| -> Vec<&'static str> {
            diagnostic_remediation_hints(path, policy, running, draining)
                .into_iter()
                .map(|h| h.id)
                .collect()
        };
        let derp = NetworkPath::TailscaleDerp {
            region: "fra".into(),
        };
        let router = "enable_router_upnp_nat_pmp";
        assert!(!ids(&derp, default, true, false).contains(&router));
        assert_eq!(ids(&derp, default, true, false).len(), 3);
        assert_eq!(ids(&derp, permissive, true, false).last(), Some(&router));
        assert_eq!(ids(&derp, permissive, true, false).len(), 4);

        let down = NetworkPath::Unavailable;
        for policy in [default, permissive] {
            assert_eq!(
                ids(&down, policy, false, true),
                vec!["check_tailscale_running"]
            );
            assert_eq!(
                ids(&down, policy, true, true),
                vec!["peer_sleeping_or_draining"]
            );
            assert_eq!(
                ids(&down, policy, true, false),
                vec!["check_peer_online_and_enrolled"]
            );
            for running in [true, false] {
                for draining in [true, false] {
                    let hints = diagnostic_remediation_hints(&down, policy, running, draining);
                    assert!(hints.iter().all(|h| h.id != router && h.priority == 1));
                }
            }
        }
        for healthy in [
            NetworkPath::DirectLan,
            NetworkPath::TailscaleDirect,
            NetworkPath::TailscalePeerRelay,
            NetworkPath::Idle,
        ] {
            for running in [true, false] {
                assert!(
                    diagnostic_remediation_hints(&healthy, permissive, running, true).is_empty(),
                    "{healthy:?}"
                );
            }
        }
    }
}
