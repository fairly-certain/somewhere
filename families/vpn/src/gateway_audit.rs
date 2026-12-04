//! Pure parsing and drift-audit helpers for Tailscale Split DNS (`tailscale dns status`
//! and `tailscale status --json`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde_json::Value;

use crate::failure::reason;
use crate::gateway_types::{SplitDnsAudit, SplitDnsFinding};

/// Parses `tailscale dns status` text output into a map of domain -> nameserver IPs.
#[must_use]
pub fn parse_tailscale_dns_status(raw: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut in_split = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("split dns") || lower.contains("split-dns") {
            in_split = true;
            continue;
        }
        if !in_split {
            continue;
        }
        if trimmed.is_empty()
            || (!line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':'))
        {
            if !out.is_empty() {
                in_split = false;
            }
            continue;
        }
        let split_pair = trimmed.split_once("->").or_else(|| trimmed.split_once(':'));
        let Some((lhs, rhs)) = split_pair else {
            continue;
        };
        let domain = lhs
            .trim()
            .trim_matches(['.', '-', ' '])
            .to_ascii_lowercase();
        if domain.is_empty() || domain.chars().any(char::is_whitespace) {
            continue;
        }
        for tok in rhs.split([',', ' ', '\t']) {
            let clean = tok.trim();
            if clean.parse::<IpAddr>().is_ok() {
                out.entry(domain.clone())
                    .or_default()
                    .push(clean.to_owned());
            }
        }
    }
    out
}

fn is_tailscale_cgnat(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let octets = addr.octets();
    octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
}

/// Audits `tailscale status --json` and `tailscale dns status` for stale Split DNS IPs,
/// unapproved synthetic routes, and host full-tunnel conflicts.
#[must_use]
pub fn audit_split_dns(
    tailscale_status_json: &str,
    split_dns: &BTreeMap<String, Vec<String>>,
    expected_domains: &[String],
    active_gateway_ip: Option<&str>,
    advertised_prefix: Option<&str>,
    has_full_tunnel_shadow: bool,
) -> SplitDnsAudit {
    let active_ip = active_gateway_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut online_by_ip: BTreeSet<String> = BTreeSet::new();
    let mut known_by_ip: BTreeMap<String, String> = BTreeMap::new();
    let mut approved_routes: BTreeSet<String> = BTreeSet::new();

    if let Ok(doc) = serde_json::from_str::<Value>(tailscale_status_json) {
        let mut record_peer = |peer: &Value, is_self: bool| {
            let host = peer
                .get("HostName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let online = is_self || peer.get("Online").and_then(Value::as_bool).unwrap_or(false);
            if let Some(ips) = peer.get("TailscaleIPs").and_then(Value::as_array) {
                for ip in ips.iter().filter_map(Value::as_str) {
                    known_by_ip.insert(ip.to_owned(), host.clone());
                    if online {
                        online_by_ip.insert(ip.to_owned());
                    }
                }
            }
            if let Some(routes) = peer.get("PrimaryRoutes").and_then(Value::as_array) {
                for r in routes.iter().filter_map(Value::as_str) {
                    approved_routes.insert(r.trim().to_owned());
                }
            }
        };
        if let Some(self_peer) = doc.get("Self") {
            record_peer(self_peer, true);
        }
        if let Some(peers) = doc.get("Peer").and_then(Value::as_object) {
            for peer in peers.values() {
                record_peer(peer, false);
            }
        }
    }

    let active_gateway_online = active_ip
        .as_deref()
        .is_some_and(|ip| online_by_ip.contains(ip));
    let mut findings = Vec::new();
    let mut stale_set = BTreeSet::new();

    for (domain, servers) in split_dns {
        for ip in servers {
            if !is_tailscale_cgnat(ip) {
                continue;
            }
            if let Some(active) = active_ip.as_deref()
                && ip != active
            {
                stale_set.insert(domain.clone());
                findings.push(SplitDnsFinding {
                    reason: reason::SW_VPN_SPLIT_DNS_STALE.as_str().to_owned(),
                    domain: Some(domain.clone()),
                    target: Some(ip.clone()),
                    message: format!(
                        "Split DNS for {domain} points to {ip} instead of active gateway {active}"
                    ),
                });
                continue;
            }
            if !known_by_ip.is_empty() && !online_by_ip.contains(ip) {
                stale_set.insert(domain.clone());
                let detail = known_by_ip.get(ip).filter(|h| !h.is_empty()).map_or_else(
                    || "unknown tailnet node".into(),
                    |h| format!("offline tailnet node {h}"),
                );
                findings.push(SplitDnsFinding {
                    reason: reason::SW_VPN_SPLIT_DNS_STALE.as_str().to_owned(),
                    domain: Some(domain.clone()),
                    target: Some(ip.clone()),
                    message: format!("Split DNS for {domain} points to {ip} ({detail})"),
                });
            }
        }
    }

    if let Some(active) = active_ip.as_deref() {
        for raw in expected_domains {
            let domain = raw.trim().trim_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            let matched = split_dns
                .get(&domain)
                .is_some_and(|ips| ips.iter().any(|ip| ip == active));
            if !matched && !stale_set.contains(&domain) {
                stale_set.insert(domain.clone());
                findings.push(SplitDnsFinding {
                    reason: reason::SW_VPN_SPLIT_DNS_STALE.as_str().to_owned(),
                    domain: Some(domain.clone()),
                    target: Some(active.to_owned()),
                    message: format!(
                        "Expected split-DNS domain {domain} is not routed to active gateway {active}"
                    ),
                });
            }
        }
    }

    if let Some(pref) = advertised_prefix.map(str::trim).filter(|s| !s.is_empty())
        && active_ip.is_some()
        && !known_by_ip.is_empty()
        && !approved_routes.contains(pref)
    {
        findings.push(SplitDnsFinding {
            reason: reason::SW_VPN_ROUTE_UNAPPROVED.as_str().to_owned(),
            domain: None,
            target: Some(pref.to_owned()),
            message: format!("Gateway synthetic subnet {pref} is not approved in Tailscale"),
        });
    }

    if has_full_tunnel_shadow {
        findings.push(SplitDnsFinding {
            reason: reason::SW_VPN_FULL_TUNNEL_CONFLICT.as_str().to_owned(),
            domain: None,
            target: None,
            message: "A local full-tunnel VPN route (0.0.0.0/1 + 128.0.0.0/1) is shadowing Tailscale while split-tunneling is enabled".into(),
        });
    }

    SplitDnsAudit {
        healthy: findings.is_empty(),
        active_gateway_ip: active_ip,
        active_gateway_online,
        stale_domains: stale_set.into_iter().collect(),
        findings,
    }
}
