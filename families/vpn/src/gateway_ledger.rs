//! Split-DNS ownership ledger and strict domain suffix validation.
//!
//! Ensures Somewhere never clobbers unrelated tailnet Split-DNS entries (e.g. an IT team's
//! Active Directory domain) and never publishes dangerous suffixes (`ts.net`, public TLDs,
//! `.local`, `.arpa`, or the VPN server's own remote hostname).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current schema version for `gateway.json`.
pub const GATEWAY_STATE_SCHEMA_VERSION: u32 = 2;

/// Default local Split-Tunnel Gateway synthetic prefix (slot 0 of `198.18.0.0/17`).
pub const DEFAULT_LOCAL_SYNTHETIC_PREFIX: &str = "198.18.0.0/20";

/// Local host gateway pool (`8 x /20` slots inside `198.18.0.0/16`).
pub const LOCAL_GATEWAY_POOL: &str = "198.18.0.0/17";

/// Cloud gateway pool (`tag:sw-vpn-cw`, disjoint from local `/20` slots).
pub const CLOUD_GATEWAY_POOL: &str = "198.18.128.0/17";

/// Default Tailscale tag for local host Split-Tunnel Gateways.
pub const LOCAL_GATEWAY_TAG: &str = "tag:sw-vpn-gw";

/// Reserved Tailscale tag for cloud work VPN gateways.
pub const CLOUD_GATEWAY_TAG: &str = "tag:sw-vpn-cw";

/// Common multi-label public suffixes that must never be hijacked via Split DNS.
const FORBIDDEN_MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "co.in",
    "com.mx",
    "co.za",
    "co.il",
    "com.sg",
    "com.hk",
    "com.tw",
    "co.kr",
    "com.tr",
    "com.ar",
    "com.ua",
    "amazonaws.com",
    "googleapis.com",
    "azurewebsites.net",
    "cloudfront.net",
    "github.io",
    "githubusercontent.com",
    "workers.dev",
    "pages.dev",
    "vercel.app",
    "netlify.app",
];

/// Persisted ownership ledger inside `gateway.json`. Preserves unknown fields so
/// downgrades or newer daemon versions never lose state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsLedger {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub owned_domains: BTreeSet<String>,
    #[serde(default)]
    pub seeded: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn default_schema_version() -> u32 {
    GATEWAY_STATE_SCHEMA_VERSION
}

impl SplitDnsLedger {
    /// Seeds ownership once during rolling upgrade from pre-ledger installations:
    /// adopts any domain that is configured in the user's VPN profiles AND currently
    /// points exclusively to this host's local bridge IP.
    pub fn seed_if_needed(
        &mut self,
        profile_domains: &[String],
        current_split_dns: &BTreeMap<String, Vec<String>>,
        local_bridge_ip: Option<&str>,
    ) {
        if self.seeded {
            return;
        }
        let Some(bridge_ip) = local_bridge_ip.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        self.seeded = true;
        let profile_set: BTreeSet<String> = profile_domains
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect();
        for (domain, servers) in current_split_dns {
            let norm = normalize_domain(domain);
            if profile_set.contains(&norm)
                && !servers.is_empty()
                && servers.iter().all(|s| s.trim() == bridge_ip)
            {
                self.owned_domains.insert(norm);
            }
        }
    }
}

/// All 8 disjoint `/20` local-gateway slots inside `198.18.0.0/17`.
pub const LOCAL_GATEWAY_SLOTS: [&str; 8] = [
    "198.18.0.0/20",
    "198.18.16.0/20",
    "198.18.32.0/20",
    "198.18.48.0/20",
    "198.18.64.0/20",
    "198.18.80.0/20",
    "198.18.96.0/20",
    "198.18.112.0/20",
];

/// Hostname every sharing node joins the tailnet with; Tailscale appends `-1`, `-2` to repeats.
const GATEWAY_HOSTNAME: &str = "sw-vpn-gw";

/// Tailscale IPv4 addresses of the sharing nodes other computers are running now.
#[must_use]
pub fn online_remote_gateways(tailscale_status_json: &str, own_ip: Option<&str>) -> Vec<String> {
    let Ok(doc) = serde_json::from_str::<Value>(tailscale_status_json) else {
        return Vec::new();
    };
    let mut found: Vec<String> = doc
        .get("Peer")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|peers| peers.values())
        .filter(|peer| {
            peer.get("Online").and_then(Value::as_bool) == Some(true)
                && peer
                    .get("HostName")
                    .and_then(Value::as_str)
                    .is_some_and(|host| host.starts_with(GATEWAY_HOSTNAME))
        })
        .filter_map(|peer| {
            peer.get("TailscaleIPs")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        })
        .filter(|ip| own_ip != Some(*ip))
        .map(str::to_owned)
        .collect();
    found.sort();
    found
}

/// Picks a collision-free `/20` synthetic slot inside `198.18.0.0/17` by inspecting
/// `PrimaryRoutes` advertised by other online Tailscale peers in `tailscale status --json`.
/// Keeps `current_prefix` if already chosen and free (or owned by `own_ip`).
#[must_use]
pub fn allocate_local_gateway_slot(
    tailscale_status_json: &str,
    own_ip: Option<&str>,
    current_prefix: Option<&str>,
) -> String {
    let mut claimed_by_others: BTreeSet<String> = BTreeSet::new();
    if let Ok(doc) = serde_json::from_str::<Value>(tailscale_status_json)
        && let Some(peers) = doc.get("Peer").and_then(Value::as_object)
    {
        for peer in peers.values() {
            let online = peer.get("Online").and_then(Value::as_bool).unwrap_or(false);
            if !online {
                continue;
            }
            let is_own = own_ip.is_some_and(|ip| {
                peer.get("TailscaleIPs")
                    .and_then(Value::as_array)
                    .is_some_and(|ips| ips.iter().filter_map(Value::as_str).any(|a| a == ip))
            });
            if is_own {
                continue;
            }
            if let Some(routes) = peer.get("PrimaryRoutes").and_then(Value::as_array) {
                for r in routes.iter().filter_map(Value::as_str) {
                    claimed_by_others.insert(r.trim().to_owned());
                }
            }
        }
    }
    if let Some(pref) = current_prefix.map(str::trim).filter(|s| !s.is_empty())
        && !claimed_by_others.contains(pref)
    {
        return pref.to_owned();
    }
    for slot in LOCAL_GATEWAY_SLOTS {
        if !claimed_by_others.contains(slot) {
            return slot.to_owned();
        }
    }
    DEFAULT_LOCAL_SYNTHETIC_PREFIX.to_owned()
}

/// Normalizes a domain suffix to lowercase without leading/trailing dots or whitespace.
#[must_use]
pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_matches('.').to_ascii_lowercase()
}

/// Validates a domain suffix before adding it to Split DNS or VPN routing rules.
/// Rejects single labels/TLDs, `ts.net`, MagicDNS suffix, `.local`/`.arpa`/`.localhost`,
/// common public suffixes, and the VPN server's own remote hostname.
pub fn validate_split_dns_suffix(
    raw: &str,
    magic_dns_suffix: Option<&str>,
    vpn_remote_hosts: &[String],
) -> Result<String, String> {
    let domain = normalize_domain(raw);
    if domain.is_empty() {
        return Err("domain suffix must not be empty".into());
    }
    if domain.len() > 253 {
        return Err(format!("domain suffix {domain:?} exceeds 253 characters"));
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(format!(
            "domain suffix {domain:?} contains invalid DNS characters"
        ));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(format!(
            "domain suffix {domain:?} must have at least two labels (single-label TLDs are forbidden)"
        ));
    }
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(format!("domain suffix {domain:?} has an invalid DNS label"));
    }
    if domain == "ts.net" || domain.ends_with(".ts.net") {
        return Err(format!(
            "domain suffix {domain:?} is reserved for Tailscale MagicDNS"
        ));
    }
    if let Some(magic) = magic_dns_suffix
        .map(normalize_domain)
        .filter(|s| !s.is_empty())
        && (domain == magic || domain.ends_with(&format!(".{magic}")))
    {
        return Err(format!(
            "domain suffix {domain:?} overlaps your tailnet MagicDNS suffix {magic:?}"
        ));
    }
    for reserved in ["local", "localhost", "arpa", "home.arpa", "invalid"] {
        if domain == reserved || domain.ends_with(&format!(".{reserved}")) {
            return Err(format!(
                "domain suffix {domain:?} uses reserved suffix .{reserved}"
            ));
        }
    }
    if FORBIDDEN_MULTI_LABEL_PUBLIC_SUFFIXES.contains(&domain.as_str()) {
        return Err(format!(
            "domain suffix {domain:?} is a shared public suffix; specify your organisation's subdomain instead"
        ));
    }
    for remote in vpn_remote_hosts {
        let host = remote.split_once(':').map_or(remote.as_str(), |(h, _)| h);
        let norm_remote = normalize_domain(host);
        if norm_remote.is_empty() {
            continue;
        }
        // Only reject an exact match on the VPN server's own FQDN. Parent corporate
        // domains (e.g. `corp.example` when the VPN endpoint is `vpn.corp.example`)
        // are allowed because OpenVPN pre-resolves the remote via public DNS and
        // `tsgateway` automatically excludes the endpoint FQDN via `ProtectEndpoint`.
        if norm_remote == domain {
            return Err(format!(
                "domain suffix {domain:?} matches VPN server host {norm_remote:?} and would cause circular DNS resolution"
            ));
        }
    }
    Ok(domain)
}

/// Outcome of planning an ownership-checked Tailscale Split DNS patch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitDnsPatchPlan {
    /// Tailscale Split DNS PATCH payload (`domain -> servers` or empty vec to clear).
    pub patch: BTreeMap<String, Vec<String>>,
    /// Domains whose nameserver is being pointed at the gateway.
    pub updated: Vec<String>,
    /// Domains whose Split DNS entries are being removed.
    pub cleared: Vec<String>,
}

/// Plans an ownership-checked Split DNS patch for either enabling (`target_ip = Some`) or
/// clearing (`target_ip = None`). Refuses to mutate or delete any suffix currently configured
/// in `current_split_dns` that is not in `owned_domains` unless `take_over` is true.
pub fn plan_owned_split_dns_patch(
    requested_domains: &[String],
    current_split_dns: &BTreeMap<String, Vec<String>>,
    owned_domains: &BTreeSet<String>,
    target_ip: Option<&str>,
    take_over: bool,
) -> Result<SplitDnsPatchPlan, String> {
    let mut patch = BTreeMap::new();
    let mut updated = Vec::new();
    let mut cleared = Vec::new();

    for raw in requested_domains {
        let domain = normalize_domain(raw);
        if domain.is_empty() {
            continue;
        }
        let existing_servers = current_split_dns.get(&domain).filter(|v| !v.is_empty());
        let is_owned = owned_domains.contains(&domain);

        if let Some(ip) = target_ip {
            let already_ours = existing_servers.is_some_and(|sv| sv.len() == 1 && sv[0] == ip);
            if let Some(sv) = existing_servers
                && !is_owned
                && !already_ours
                && !take_over
            {
                return Err(format!(
                    "Split DNS for '{domain}' is already configured to [{}] by another owner; re-run with take_over=true to adopt it",
                    sv.join(", ")
                ));
            }
            patch.insert(domain.clone(), vec![ip.to_owned()]);
            updated.push(domain);
        } else {
            if let Some(sv) = existing_servers
                && !is_owned
                && !take_over
            {
                return Err(format!(
                    "Refusing to clear Split DNS for '{domain}' (points to [{}]) because it is not owned by Somewhere; re-run with take_over=true to override",
                    sv.join(", ")
                ));
            }
            if existing_servers.is_some() || is_owned {
                patch.insert(domain.clone(), Vec::new());
                cleared.push(domain);
            }
        }
    }

    updated.sort();
    updated.dedup();
    cleared.sort();
    cleared.dedup();
    Ok(SplitDnsPatchPlan {
        patch,
        updated,
        cleared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_validation_rejects_dangerous_and_allows_corp_domains() {
        let remotes = vec!["vpn.corp.example:1194".to_owned()];
        for bad in [
            "",
            "com",
            "ie",
            "ts.net",
            "my-tailnet.ts.net",
            "foo.tail1234.ts.net",
            "printer.local",
            "10.in-addr.arpa",
            "co.uk",
            "amazonaws.com",
            "vpn.corp.example",
            "bad domain.example",
        ] {
            assert!(
                validate_split_dns_suffix(bad, Some("tail1234.ts.net"), &remotes).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        // Parent corporate domain of VPN endpoint (`vpn.corp.example`) must be allowed;
        // `tsgateway` protects the endpoint FQDN directly via `DirectDomains`.
        assert_eq!(
            validate_split_dns_suffix("corp.example", Some("tail1234.ts.net"), &remotes).unwrap(),
            "corp.example"
        );
        assert_eq!(
            validate_split_dns_suffix("  Intranet.Example. ", Some("tail1234.ts.net"), &remotes)
                .unwrap(),
            "intranet.example"
        );
        assert_eq!(
            validate_split_dns_suffix("abc.eu-west-1.eks.amazonaws.com", None, &remotes).unwrap(),
            "abc.eu-west-1.eks.amazonaws.com"
        );
    }

    #[test]
    fn ownership_ledger_seeds_and_refuses_foreign_entries_without_take_over() {
        let mut ledger = SplitDnsLedger::default();
        let current = BTreeMap::from([
            ("corp.example".into(), vec!["100.64.0.31".into()]),
            ("ad.corp.internal".into(), vec!["10.0.0.53".into()]),
        ]);
        ledger.seed_if_needed(&["corp.example".into()], &current, Some("100.64.0.31"));
        assert!(ledger.owned_domains.contains("corp.example"));
        assert!(!ledger.owned_domains.contains("ad.corp.internal"));

        // Refuses mutating foreign AD domain without take_over.
        let err = plan_owned_split_dns_patch(
            &["ad.corp.internal".into()],
            &current,
            &ledger.owned_domains,
            Some("100.64.0.31"),
            false,
        )
        .unwrap_err();
        assert!(err.contains("ad.corp.internal"));

        // Refuses clearing foreign AD domain without take_over.
        assert!(
            plan_owned_split_dns_patch(
                &["ad.corp.internal".into()],
                &current,
                &ledger.owned_domains,
                None,
                false,
            )
            .is_err()
        );

        // Allows clearing owned domain cleanly.
        let plan = plan_owned_split_dns_patch(
            &["corp.example".into()],
            &current,
            &ledger.owned_domains,
            None,
            false,
        )
        .unwrap();
        assert!(plan.updated.is_empty());
        assert_eq!(plan.cleared, vec!["corp.example"]);
        assert_eq!(plan.patch.get("corp.example"), Some(&Vec::new()));

        // Allows taking over when explicitly requested.
        let plan = plan_owned_split_dns_patch(
            &["ad.corp.internal".into()],
            &current,
            &ledger.owned_domains,
            Some("100.64.0.31"),
            true,
        )
        .unwrap();
        assert_eq!(plan.updated, vec!["ad.corp.internal"]);
        assert_eq!(
            plan.patch.get("ad.corp.internal"),
            Some(&vec!["100.64.0.31".to_owned()])
        );
    }

    #[test]
    fn allocates_disjoint_slash20_slot_when_peer_holds_slot_0() {
        let status = r#"{
            "Peer": {
                "other": {
                    "HostName": "sw-vpn-gw-mac",
                    "Online": true,
                    "TailscaleIPs": ["100.64.0.10"],
                    "PrimaryRoutes": ["198.18.0.0/20"]
                },
                "offline": {
                    "HostName": "sw-vpn-gw-old",
                    "Online": false,
                    "TailscaleIPs": ["100.64.0.11"],
                    "PrimaryRoutes": ["198.18.16.0/20"]
                }
            }
        }"#;
        // Another online peer holds slot 0, so a new host gets slot 1 (198.18.16.0/20).
        assert_eq!(
            allocate_local_gateway_slot(status, Some("100.64.0.20"), None),
            "198.18.16.0/20"
        );
        // The peer that owns slot 0 keeps slot 0.
        assert_eq!(
            allocate_local_gateway_slot(status, Some("100.64.0.10"), Some("198.18.0.0/20")),
            "198.18.0.0/20"
        );
    }

    #[test]
    fn remote_sharing_only_ever_means_another_computers_live_node() {
        let status = serde_json::json!({"Peer": {
            "a": {"HostName": "sw-vpn-gw", "Online": true, "TailscaleIPs": ["100.69.0.1", "fd7a::1"]},
            "b": {"HostName": "sw-vpn-gw-1", "Online": true, "TailscaleIPs": ["fd7a::2", "100.69.0.2"]},
            "c": {"HostName": "sw-vpn-gw-2", "Online": false, "TailscaleIPs": ["100.69.0.3"]},
            "d": {"HostName": "laptop", "Online": true, "TailscaleIPs": ["100.69.0.4"]},
        }})
        .to_string();
        assert_eq!(
            online_remote_gateways(&status, Some("100.69.0.1")),
            ["100.69.0.2"],
            "this computer's own node is not another computer"
        );
        assert!(online_remote_gateways("{}", None).is_empty());
    }
}
