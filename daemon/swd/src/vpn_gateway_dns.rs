//! Pure OS-resolver precedence parsers (macOS `scutil --dns` and Linux `resolvectl` /
//! `/etc/resolv.conf`) and synthetic IP prefix containment checks.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sw_family_vpn::cidr::CidrPrefix;
use sw_family_vpn::gateway_ledger::normalize_domain;
use sw_family_vpn::{GatewayBridgeStatus, GatewayPlacement, parse_tailscale_dns_status};

pub(crate) const TAILSCALE_MAGIC_DNS: &str = "100.100.100.100";
pub(crate) const LOCAL_LAYER1_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 19, 252, 2);
const TAILSCALE_MAGIC_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const TAILSCALE_MAGIC_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// Trusted DNS owner expected to serve protected split-DNS domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsExpectation {
    /// Tailscale MagicDNS (`100.100.100.100` / `fd7a:115c:a1e0::53`).
    TailscaleMagicDns,
    /// Local Layer 1 split-DNS listener (for example `198.19.252.2`).
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "constructed by local Layer 1 verify probes and tests"
        )
    )]
    LocalLayer1 { dns_ip: Ipv4Addr },
}

impl DnsExpectation {
    fn matches_ip(self, raw: &str) -> bool {
        let trimmed = raw.trim();
        let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
        match self {
            Self::TailscaleMagicDns => is_tailscale_dns_ip(without_zone),
            Self::LocalLayer1 { dns_ip } => {
                matches!(without_zone.parse::<IpAddr>(), Ok(IpAddr::V4(v4)) if v4 == dns_ip)
            }
        }
    }

    fn owner_label(self) -> String {
        match self {
            Self::TailscaleMagicDns => format!("Tailscale MagicDNS ({TAILSCALE_MAGIC_DNS})"),
            Self::LocalLayer1 { dns_ip } => format!("local Layer 1 DNS ({dns_ip})"),
        }
    }
}

fn is_tailscale_dns_ip(raw: &str) -> bool {
    let trimmed = raw.trim();
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    matches!(
        without_zone.parse::<IpAddr>(),
        Ok(IpAddr::V4(v4)) if v4 == TAILSCALE_MAGIC_DNS_V4
    ) || matches!(
        without_zone.parse::<IpAddr>(),
        Ok(IpAddr::V6(v6)) if v6 == TAILSCALE_MAGIC_DNS_V6
    )
}

/// Returns whether `ip` falls inside IPv4 `cidr` (e.g. `198.18.0.0/16` or `198.18.0.0/20`).
pub(crate) fn ipv4_in_cidr(ip: Ipv4Addr, cidr: &str) -> Result<bool, String> {
    ip_in_cidr(IpAddr::V4(ip), cidr)
}

/// Returns whether `ip` (IPv4 or IPv6) falls inside `cidr`.
/// An IPv6 address never matches an IPv4 CIDR and vice versa.
pub(crate) fn ip_in_cidr(ip: IpAddr, cidr: &str) -> Result<bool, String> {
    match (ip, CidrPrefix::parse(cidr)?) {
        (IpAddr::V4(v4), CidrPrefix::V4 { network, len }) => {
            let mask = if len == 0 { 0 } else { !0u32 << (32 - len) };
            Ok((u32::from(v4) & mask) == network)
        }
        (IpAddr::V6(v6), CidrPrefix::V6 { network, len }) => {
            let mask = if len == 0 { 0 } else { !0u128 << (128 - len) };
            Ok((u128::from(v6) & mask) == network)
        }
        _ => Ok(false),
    }
}

fn is_strict_subdomain(candidate: &str, suffix: &str) -> bool {
    !suffix.is_empty()
        && candidate
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
}

fn domain_match_specificity(target: &str, suffix: &str) -> Option<usize> {
    let norm = normalize_domain(suffix);
    if norm.is_empty() {
        return None;
    }
    if target == norm || target.ends_with(&format!(".{norm}")) {
        Some(norm.split('.').count())
    } else {
        None
    }
}

#[derive(Debug, Default)]
struct ScutilResolver {
    index: u32,
    domain: Option<String>,
    nameservers: Vec<String>,
    scoped_flag: bool,
    in_scoped_section: bool,
    order: Option<u32>,
}

impl ScutilResolver {
    fn is_eligible(&self) -> bool {
        !self.in_scoped_section && !self.scoped_flag && !self.nameservers.is_empty()
    }

    fn is_trusted(&self, expectation: DnsExpectation) -> bool {
        !self.nameservers.is_empty()
            && self
                .nameservers
                .iter()
                .all(|ns| expectation.matches_ip(ns.as_str()))
    }

    fn effective_order(&self, expectation: DnsExpectation) -> u32 {
        self.order.unwrap_or_else(|| {
            if self.is_trusted(expectation) {
                u32::MAX
            } else {
                0
            }
        })
    }

    fn specificity_for(&self, target: Option<&str>) -> Option<usize> {
        match (target, self.domain.as_deref()) {
            (None, None) => Some(0),
            (None, Some(_)) => None,
            (Some(_), None) => Some(0),
            (Some(d), Some(dom)) => domain_match_specificity(d, dom),
        }
    }
}

fn parse_scutil_resolvers(scutil_output: &str) -> Vec<ScutilResolver> {
    let mut resolvers: Vec<ScutilResolver> = Vec::new();
    let mut current: Option<ScutilResolver> = None;
    let mut in_scoped_section = false;

    for raw_line in scutil_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("DNS configuration") {
            if let Some(res) = current.take() {
                resolvers.push(res);
            }
            in_scoped_section = line.to_ascii_lowercase().contains("scoped");
            continue;
        }
        if let Some(rest) = line.strip_prefix("resolver #") {
            if let Some(res) = current.take() {
                resolvers.push(res);
            }
            current = Some(ScutilResolver {
                index: rest.trim().parse::<u32>().unwrap_or(0),
                in_scoped_section,
                ..ScutilResolver::default()
            });
            continue;
        }
        let Some(res) = current.as_mut() else {
            continue;
        };
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let (key, val) = (raw_key.trim(), raw_val.trim());
        if key == "domain" && !val.is_empty() {
            let norm = normalize_domain(val);
            res.domain = (!norm.is_empty()).then_some(norm);
        } else if key.starts_with("nameserver[") && !val.is_empty() {
            res.nameservers.push(val.to_owned());
        } else if key == "flags"
            && val
                .split(|c: char| c == ',' || c.is_whitespace())
                .any(|tok| tok.eq_ignore_ascii_case("scoped"))
        {
            res.scoped_flag = true;
        } else if key == "order"
            && let Ok(ord) = val.parse::<u32>()
        {
            res.order = Some(ord);
        }
    }
    if let Some(res) = current.take() {
        resolvers.push(res);
    }
    resolvers
}

fn evaluate_macos_target(
    resolvers: &[ScutilResolver],
    target: Option<&str>,
    expectation: DnsExpectation,
) -> Result<(), String> {
    let target_label = target.unwrap_or("global DNS");
    let owner = expectation.owner_label();
    let matching: Vec<(&ScutilResolver, usize)> = resolvers
        .iter()
        .filter(|r| r.is_eligible())
        .filter_map(|r| r.specificity_for(target).map(|spec| (r, spec)))
        .collect();
    if matching.is_empty() {
        return Err(format!(
            "SW_VPN_OS_DNS_HIJACKED: {owner} has no eligible macOS resolver covering {target_label}."
        ));
    }

    let max_spec = matching.iter().map(|(_, spec)| *spec).max().unwrap_or(0);
    let top_spec: Vec<&ScutilResolver> = matching
        .iter()
        .filter(|(_, spec)| *spec == max_spec)
        .map(|(r, _)| *r)
        .collect();
    let min_order = top_spec
        .iter()
        .map(|r| r.effective_order(expectation))
        .min()
        .unwrap_or(u32::MAX);
    let winners: Vec<&ScutilResolver> = top_spec
        .iter()
        .copied()
        .filter(|r| r.effective_order(expectation) == min_order)
        .collect();

    if winners.iter().all(|r| r.is_trusted(expectation)) {
        return Ok(());
    }

    let hijacker = winners
        .iter()
        .copied()
        .find(|r| !r.is_trusted(expectation))
        .unwrap_or(winners[0]);
    let trusted_match_order = matching
        .iter()
        .filter(|(r, _)| r.is_trusted(expectation))
        .filter_map(|(r, _)| r.order)
        .min();
    let domain_desc = hijacker.domain.as_deref().unwrap_or("<global>");
    let order_desc = hijacker
        .order
        .map_or_else(|| "unspecified".to_owned(), |o| o.to_string());
    if let Some(trusted_ord) = trusted_match_order {
        Err(format!(
            "SW_VPN_OS_DNS_HIJACKED: macOS resolver #{} ({}, domain={domain_desc}, order {order_desc}) preempts or ties {owner} (order {trusted_ord}) for {target_label}.",
            hijacker.index,
            hijacker.nameservers.join(", "),
        ))
    } else {
        Err(format!(
            "SW_VPN_OS_DNS_HIJACKED: macOS resolver #{} ({}, domain={domain_desc}, order {order_desc}) handles {target_label} and {owner} does not cover it.",
            hijacker.index,
            hijacker.nameservers.join(", "),
        ))
    }
}

/// Parses `scutil --dns` output on macOS and verifies that every protected suffix in
/// `split_domains` (or global DNS if empty) resolves through `expectation` without any
/// more-specific or equal/lower-order untrusted competitor.
pub(crate) fn parse_macos_scutil_dns_precedence_with(
    scutil_output: &str,
    split_domains: &[String],
    expectation: DnsExpectation,
) -> Result<(), String> {
    let resolvers = parse_scutil_resolvers(scutil_output);
    let targets: Vec<String> = split_domains
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if targets.is_empty() {
        return evaluate_macos_target(&resolvers, None, expectation);
    }
    for domain in &targets {
        evaluate_macos_target(&resolvers, Some(domain.as_str()), expectation)?;
        let mut subdomains = BTreeSet::new();
        for r in resolvers
            .iter()
            .filter(|r| r.is_eligible() && !r.is_trusted(expectation))
        {
            if let Some(sub) = r.domain.as_deref()
                && is_strict_subdomain(sub, domain)
            {
                subdomains.insert(sub.to_owned());
            }
        }
        for sub in subdomains {
            evaluate_macos_target(&resolvers, Some(sub.as_str()), expectation)?;
        }
    }
    Ok(())
}

/// Parses `scutil --dns` output on macOS and verifies that every protected suffix in
/// `split_domains` (or global DNS if empty) resolves through Tailscale MagicDNS
/// (`100.100.100.100` / `fd7a:115c:a1e0::53`) without any more-specific or equal/lower-order
/// non-Tailscale competitor.
pub(crate) fn parse_macos_scutil_dns_precedence(
    scutil_output: &str,
    split_domains: &[String],
) -> Result<(), String> {
    parse_macos_scutil_dns_precedence_with(
        scutil_output,
        split_domains,
        DnsExpectation::TailscaleMagicDns,
    )
}

/// Routing priority tiers for `systemd-resolved` per `systemd-resolved.service(8)`:
/// specific matching domain (`~suffix` / `suffix`) > explicit catch-all (`~.`) > plain `+DefaultRoute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LinuxDnsPrecedence {
    DefaultRoute,
    CatchAll,
    Domain { labels: usize, len: usize },
}

#[derive(Debug, Default)]
struct ResolvectlSection {
    name: String,
    servers: Vec<String>,
    domains: Vec<String>,
    default_route: bool,
}

impl ResolvectlSection {
    fn is_trusted(&self, expectation: DnsExpectation) -> bool {
        !self.servers.is_empty() && self.servers.iter().all(|ip| expectation.matches_ip(ip))
    }

    fn is_tailscale_link(&self) -> bool {
        self.name.eq_ignore_ascii_case("tailscale0")
            || (!self.servers.is_empty() && self.servers.iter().all(|ip| is_tailscale_dns_ip(ip)))
    }

    fn precedence_for(&self, target: &str) -> Option<LinuxDnsPrecedence> {
        if self.servers.is_empty() {
            return None;
        }
        let mut best = self
            .domains
            .iter()
            .filter_map(|raw| {
                let clean = raw.trim().trim_start_matches('~');
                if clean == "." {
                    Some(LinuxDnsPrecedence::CatchAll)
                } else {
                    domain_match_specificity(target, clean).map(|labels| {
                        LinuxDnsPrecedence::Domain {
                            labels,
                            len: normalize_domain(clean).len(),
                        }
                    })
                }
            })
            .max();
        if self.default_route {
            best = best.max(Some(LinuxDnsPrecedence::DefaultRoute));
        }
        best
    }
}

fn parse_resolv_conf_servers(resolv_conf: &str) -> Vec<String> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                return None;
            }
            let mut parts = trimmed.split_whitespace();
            (parts.next() == Some("nameserver")).then(|| parts.next().map(str::to_owned))?
        })
        .collect()
}

fn parse_resolvectl_sections(text: &str) -> Vec<ResolvectlSection> {
    let mut sections = Vec::new();
    let mut current: Option<ResolvectlSection> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            let name = trimmed
                .find('(')
                .and_then(|s| {
                    trimmed[s + 1..]
                        .find(')')
                        .map(|e| trimmed[s + 1..s + 1 + e].trim())
                })
                .unwrap_or(trimmed)
                .to_owned();
            current = Some(ResolvectlSection {
                name,
                ..ResolvectlSection::default()
            });
            continue;
        }
        let Some(sec) = current.as_mut() else {
            continue;
        };
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        match key.trim() {
            "Current DNS Server" | "DNS Servers" => {
                for tok in val.split_whitespace() {
                    let ip = tok.split('#').next().unwrap_or(tok);
                    if !ip.is_empty() && !sec.servers.iter().any(|s| s == ip) {
                        sec.servers.push(ip.to_owned());
                    }
                }
            }
            "DNS Domain" | "DNS Domains" => sec
                .domains
                .extend(val.split_whitespace().map(str::to_owned)),
            "Protocols" if val.split_whitespace().any(|tok| tok == "+DefaultRoute") => {
                sec.default_route = true;
            }
            "Default Route" if val.trim().eq_ignore_ascii_case("yes") => {
                sec.default_route = true;
            }
            _ => {}
        }
    }
    if let Some(sec) = current.take() {
        sections.push(sec);
    }
    sections
}

/// Parses Linux `resolvectl status` (if available) and `/etc/resolv.conf` to confirm
/// `expectation` owns every protected suffix in `split_domains` without a more-specific or
/// equal-specificity competitor.
pub(crate) fn parse_linux_dns_precedence_with(
    resolvectl_output: Option<&str>,
    resolv_conf: &str,
    split_domains: &[String],
    expectation: DnsExpectation,
) -> Result<(), String> {
    let resolv_servers = parse_resolv_conf_servers(resolv_conf);
    let owner = expectation.owner_label();
    if let Some(text) = resolvectl_output.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(bad) = resolv_servers.iter().find(|s| {
            !matches!(s.as_str(), "127.0.0.53" | "127.0.0.54")
                && !(expectation == DnsExpectation::TailscaleMagicDns && is_tailscale_dns_ip(s))
        }) {
            return Err(format!(
                "SW_VPN_OS_DNS_HIJACKED: /etc/resolv.conf sends queries to {bad} instead of systemd-resolved (127.0.0.53) or {owner}."
            ));
        }
        let sections = parse_resolvectl_sections(text);
        if !sections.iter().any(|s| s.is_trusted(expectation)) {
            return Err(format!(
                "SW_VPN_OS_DNS_HIJACKED: `resolvectl status` has no link configured with {owner}."
            ));
        }
        let targets: Vec<String> = split_domains
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for domain in &targets {
            let matching: Vec<(&ResolvectlSection, LinuxDnsPrecedence)> = sections
                .iter()
                .filter_map(|s| s.precedence_for(domain).map(|prec| (s, prec)))
                .collect();
            let Some(max_prec) = matching.iter().map(|(_, prec)| *prec).max() else {
                return Err(format!(
                    "SW_VPN_OS_DNS_HIJACKED: systemd-resolved link for {owner} does not handle split-DNS domain `{domain}`."
                ));
            };
            let winners: Vec<&ResolvectlSection> = matching
                .iter()
                .filter(|(_, prec)| *prec == max_prec)
                .map(|(s, _)| *s)
                .collect();
            if let Some(competitor) = winners.iter().copied().find(|s| !s.is_trusted(expectation)) {
                let reason = if matches!(expectation, DnsExpectation::LocalLayer1 { .. })
                    && competitor.is_tailscale_link()
                {
                    "creates a parallel-query race with"
                } else {
                    "preempts or competes with"
                };
                return Err(format!(
                    "SW_VPN_OS_DNS_HIJACKED: systemd-resolved link `{}` ({}) {reason} {owner} for split-DNS domain `{domain}`.",
                    competitor.name,
                    competitor.servers.join(", "),
                ));
            }
            for s in sections
                .iter()
                .filter(|s| !s.servers.is_empty() && !s.is_trusted(expectation))
            {
                for raw_dom in &s.domains {
                    let sub = normalize_domain(raw_dom.trim().trim_start_matches('~'));
                    if is_strict_subdomain(&sub, domain) {
                        return Err(format!(
                            "SW_VPN_OS_DNS_HIJACKED: systemd-resolved link `{}` ({}) hijacks subdomain `{sub}` of protected suffix `{domain}` away from {owner}.",
                            s.name,
                            s.servers.join(", "),
                        ));
                    }
                }
            }
        }
        return Ok(());
    }
    if resolv_servers.is_empty() {
        return Err(
            "SW_VPN_OS_DNS_HIJACKED: /etc/resolv.conf contains no nameserver entries.".into(),
        );
    }
    if resolv_servers.iter().all(|s| expectation.matches_ip(s)) {
        return Ok(());
    }
    if let Some(untrusted) = resolv_servers.iter().find(|s| !expectation.matches_ip(s)) {
        if expectation.matches_ip(&resolv_servers[0]) {
            return Err(format!(
                "SW_VPN_OS_DNS_HIJACKED: /etc/resolv.conf includes untrusted nameserver {untrusted} alongside {owner}."
            ));
        }
        if resolv_servers.iter().any(|s| expectation.matches_ip(s)) {
            return Err(format!(
                "SW_VPN_OS_DNS_HIJACKED: /etc/resolv.conf puts {} ahead of {owner}.",
                resolv_servers[0],
            ));
        }
    }
    Err(format!(
        "SW_VPN_OS_DNS_HIJACKED: /etc/resolv.conf uses {} and does not route DNS through {owner}.",
        resolv_servers.join(", "),
    ))
}

/// Parses Linux `resolvectl status` (if available) and `/etc/resolv.conf` to confirm
/// Tailscale MagicDNS (`100.100.100.100` / `fd7a:115c:a1e0::53`) owns every protected
/// suffix in `split_domains` without a more-specific or equal-specificity competitor.
pub(crate) fn parse_linux_dns_precedence(
    resolvectl_output: Option<&str>,
    resolv_conf: &str,
    split_domains: &[String],
) -> Result<(), String> {
    parse_linux_dns_precedence_with(
        resolvectl_output,
        resolv_conf,
        split_domains,
        DnsExpectation::TailscaleMagicDns,
    )
}

fn non_empty_trimmed(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Selects `(gateway_ip, advertised_prefix)` atomically from the active placement so
/// IP and prefix are never mixed across bridge vs stored state, remote placement never
/// reads the local bridge, and a running local bridge missing a prefix never borrows a
/// stored prefix.
pub(crate) fn select_active_gateway_target(
    placement: GatewayPlacement,
    state_ip: Option<&str>,
    state_prefix: Option<&str>,
    bridge: &GatewayBridgeStatus,
) -> (Option<String>, Option<String>) {
    let state_pair = || match (non_empty_trimmed(state_ip), non_empty_trimmed(state_prefix)) {
        (Some(ip), pref) => (Some(ip), pref),
        (None, _) => (None, None),
    };
    match placement {
        GatewayPlacement::Off => (None, None),
        GatewayPlacement::Remote => state_pair(),
        GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos => {
            if bridge.running {
                let b_ip = non_empty_trimmed(bridge.tailnet_ip.as_deref());
                let b_prefix = non_empty_trimmed(bridge.synthetic_prefix.as_deref());
                match (b_ip, b_prefix) {
                    (Some(ip), Some(pref)) => (Some(ip), Some(pref)),
                    (Some(ip), None) => (Some(ip), None),
                    (None, _) => (None, None),
                }
            } else {
                state_pair()
            }
        }
    }
}

/// Collects only the Split-DNS suffixes owned by this gateway (`state.owned_domains`,
/// running local bridge `split_dns_domains`, and Tailscale Split-DNS entries targeting
/// `gateway_ip`), excluding unrelated tailnet Split-DNS domains.
pub(crate) fn collect_gateway_owned_domains(
    placement: GatewayPlacement,
    owned_domains: &BTreeSet<String>,
    bridge_running: bool,
    bridge_split_domains: &[String],
    gateway_ip: Option<&str>,
    dns_text: &str,
) -> Vec<String> {
    let mut domains: BTreeSet<String> = owned_domains.clone();
    let is_local = matches!(
        placement,
        GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos
    );
    if is_local && bridge_running {
        for d in bridge_split_domains {
            if !d.trim().is_empty() {
                domains.insert(d.clone());
            }
        }
    }
    if let Some(gw_ip) = gateway_ip {
        for (domain, servers) in parse_tailscale_dns_status(dns_text) {
            if servers.iter().any(|s| s == gw_ip) {
                domains.insert(domain);
            }
        }
    }
    domains.into_iter().collect()
}
