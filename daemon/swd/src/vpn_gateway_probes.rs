//! Native OS-resolver and data-plane reachability probes plus verdict aggregation
//! for `vpn.gateway.verify.v1`.
//!
//! Live OS commands run through [`ProcessRunner`], native application DNS uses
//! `tokio::net::lookup_host` (`getaddrinfo` / `mDNSResponder`), and TLS canary checks
//! disable ambient HTTP proxies and pin connections to validated synthetic addresses.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use jiff::SignedDuration;
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_family_vpn::gateway_ledger::normalize_domain;
use sw_family_vpn::{
    GatewayBridgeStatus, GatewayCapabilityCheck, GatewayPlacement, GatewayVerifyOptions,
    HelperVersion,
};

pub(crate) use crate::vpn_gateway_dns::{
    DnsExpectation, ip_in_cidr, ipv4_in_cidr, parse_linux_dns_precedence,
    parse_linux_dns_precedence_with, parse_macos_scutil_dns_precedence,
    parse_macos_scutil_dns_precedence_with,
};
use crate::vpn_profiles::local::{expected_native_dns_prefix, os_dns_precedence_messages};

const SYNTHETIC_BENCHMARK_POOL: &str = "198.18.0.0/15";
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
pub(crate) const HELPER_INSTALL_CMD: &str =
    r#"sudo "$HOME/.local/bin/sw" admin vpn multi-helper install"#;

const REACHABILITY_CAPABILITIES: &[&str] = &[
    "os_dns_precedence",
    "native_app_dns",
    "tls_canary",
    "public_control",
];

fn cap(
    capability: &str,
    state: &str,
    detail: impl Into<String>,
    fix: Option<String>,
) -> GatewayCapabilityCheck {
    GatewayCapabilityCheck {
        capability: capability.into(),
        state: state.into(),
        detail: detail.into(),
        fix,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifyVerdicts {
    pub(crate) ok: bool,
    pub(crate) setup_verdict: String,
    pub(crate) local_reachability: String,
    pub(crate) peer_reachability: String,
}

/// Computes separate control-plane (`setup_verdict`), local data-plane (`local_reachability`),
/// and remote peer (`peer_reachability`) verdicts from capability probe results.
///
/// `os_dns_precedence` alone never marks `local_reachability = "ok"`: both `native_app_dns`
/// and `tls_canary` must succeed (with no local `"warn"`/`"fail"`).
pub(crate) fn compute_verdicts(capabilities: &[GatewayCapabilityCheck]) -> VerifyVerdicts {
    let (mut setup_fail, mut setup_warn) = (false, false);
    let (mut reach_fail, mut reach_warn) = (false, false);
    let (mut native_dns_ok, mut tls_canary_ok) = (false, false);
    for c in capabilities {
        if REACHABILITY_CAPABILITIES.contains(&c.capability.as_str()) {
            if c.state == "skipped" {
                continue;
            }
            reach_fail |= c.state == "fail";
            reach_warn |= c.state == "warn";
            if c.capability == "native_app_dns" && c.state == "ok" {
                native_dns_ok = true;
            } else if c.capability == "tls_canary" && c.state == "ok" {
                tls_canary_ok = true;
            }
        } else {
            setup_fail |= c.state == "fail";
            setup_warn |= c.state == "warn";
        }
    }
    let setup_verdict = if setup_fail {
        "fail"
    } else if setup_warn {
        "warn"
    } else {
        "ok"
    };
    let local_reachability = if reach_fail {
        "fail"
    } else if reach_warn {
        "degraded"
    } else if native_dns_ok && tls_canary_ok {
        "ok"
    } else {
        "unverified"
    };
    VerifyVerdicts {
        ok: setup_verdict != "fail" && local_reachability != "fail",
        setup_verdict: setup_verdict.into(),
        local_reachability: local_reachability.into(),
        peer_reachability: "unverified".into(),
    }
}

/// Evaluates `query_bridge` result into an optional `local_bridge` check and normalized status.
pub(crate) fn evaluate_local_bridge(
    placement: GatewayPlacement,
    bridge_res: Result<GatewayBridgeStatus, String>,
) -> (GatewayBridgeStatus, Option<GatewayCapabilityCheck>) {
    let is_local = matches!(
        placement,
        GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos
    );
    match bridge_res {
        Ok(b) => {
            let check = if !is_local {
                None
            } else if b.running {
                let ip_note = b.tailnet_ip.as_deref().unwrap_or("pending Tailscale IP");
                Some(cap(
                    "local_bridge",
                    "ok",
                    format!("Local Split-Tunnel Gateway bridge is running ({ip_note})."),
                    None,
                ))
            } else {
                let err_note = b
                    .last_error
                    .as_deref()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default();
                Some(cap(
                    "local_bridge",
                    "fail",
                    format!(
                        "Local Split-Tunnel Gateway bridge is not running while placement={} is active{err_note}.",
                        placement.as_str()
                    ),
                    Some(
                        "Run `sw vpn share on` to start the local Split-Tunnel Gateway bridge."
                            .into(),
                    ),
                ))
            };
            (b, check)
        }
        Err(err) => {
            let check = if is_local {
                Some(cap(
                    "local_bridge",
                    "fail",
                    format!(
                        "Local Split-Tunnel Gateway bridge query failed while placement={} is active: {err}",
                        placement.as_str()
                    ),
                    Some(format!(
                        "Install or restart the VPN helper (`{HELPER_INSTALL_CMD}`) and run `sw vpn share on`."
                    )),
                ))
            } else if placement == GatewayPlacement::Remote {
                Some(cap(
                    "local_bridge",
                    "warn",
                    format!(
                        "Local VPN helper bridge is not running ({err}); remote placement does not require a local bridge."
                    ),
                    None,
                ))
            } else {
                None
            };
            (GatewayBridgeStatus::default(), check)
        }
    }
}

/// Evaluates `query_helper_version` into `(protocol, warning, check)`.
pub(crate) fn evaluate_helper_version(
    helper_res: Result<HelperVersion, String>,
) -> (u32, Option<String>, GatewayCapabilityCheck) {
    match helper_res {
        Ok(ver) => {
            let is_v2 = ver.protocol >= 2;
            let warn_text = ver.warning.clone();
            let state = if !is_v2 {
                "fail"
            } else if warn_text.is_some() {
                "warn"
            } else {
                "ok"
            };
            let detail = if !is_v2 {
                "Privileged VPN helper is running legacy protocol v1.".into()
            } else if let Some(ref w) = warn_text {
                format!("VPN helper v{} running with warning: {w}", ver.protocol)
            } else {
                format!(
                    "VPN helper v{} running (root_mode={}).",
                    ver.protocol, ver.root_mode
                )
            };
            let fix = (!is_v2).then(|| format!("Upgrade helper: {HELPER_INSTALL_CMD}"));
            (
                ver.protocol,
                warn_text,
                cap("helper_v2", state, detail, fix),
            )
        }
        Err(_) => (
            0,
            None,
            cap(
                "helper_v2",
                "warn",
                "Local VPN helper socket is not running yet.",
                Some(format!(
                    "Run `{HELPER_INSTALL_CMD}` (required for macOS/Linux OpenVPN tunnels)."
                )),
            ),
        ),
    }
}

async fn probe_os_dns_precedence(
    runner: &dyn ProcessRunner,
    split_domains: &[String],
    resolv_conf_override: Option<&str>,
    expectation: DnsExpectation,
) -> GatewayCapabilityCheck {
    let (ok_msg, fix_msg) = os_dns_precedence_messages(expectation, cfg!(target_os = "macos"));
    if cfg!(target_os = "macos") {
        let req = ProcessRequest {
            program: "scutil".into(),
            args: vec!["--dns".into()],
            stdin: None,
            timeout: SignedDuration::from_secs(5),
            output_cap: 256 << 10,
        };
        match runner.run(req).await {
            Ok(out) if out.status == 0 => {
                let text = String::from_utf8_lossy(&out.stdout);
                let parsed = match expectation {
                    DnsExpectation::TailscaleMagicDns => {
                        parse_macos_scutil_dns_precedence(&text, split_domains)
                    }
                    local => parse_macos_scutil_dns_precedence_with(&text, split_domains, local),
                };
                match parsed {
                    Ok(()) => cap("os_dns_precedence", "ok", ok_msg, None),
                    Err(msg) => cap("os_dns_precedence", "fail", msg, Some(fix_msg)),
                }
            }
            Ok(out) => cap(
                "os_dns_precedence",
                "warn",
                format!("`scutil --dns` exited with status {}.", out.status),
                None,
            ),
            Err(err) => cap(
                "os_dns_precedence",
                "warn",
                format!("Could not execute `scutil --dns`: {err}"),
                None,
            ),
        }
    } else {
        let req = ProcessRequest {
            program: "resolvectl".into(),
            args: vec!["status".into()],
            stdin: None,
            timeout: SignedDuration::from_secs(5),
            output_cap: 256 << 10,
        };
        let resolvectl_out = runner
            .run(req)
            .await
            .ok()
            .filter(|out| out.status == 0)
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
        let resolv_conf = match resolv_conf_override {
            Some(text) => text.to_owned(),
            None => std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default(),
        };
        let parsed = match expectation {
            DnsExpectation::TailscaleMagicDns => {
                parse_linux_dns_precedence(resolvectl_out.as_deref(), &resolv_conf, split_domains)
            }
            local => parse_linux_dns_precedence_with(
                resolvectl_out.as_deref(),
                &resolv_conf,
                split_domains,
                local,
            ),
        };
        match parsed {
            Ok(()) => cap("os_dns_precedence", "ok", ok_msg, None),
            Err(msg) => cap("os_dns_precedence", "fail", msg, Some(fix_msg)),
        }
    }
}

async fn lookup_host_addrs(host: &str) -> Result<Vec<SocketAddr>, String> {
    match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::lookup_host((host, 443))).await {
        Ok(Ok(iter)) => Ok(iter.collect()),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("timed out after 4s".into()),
    }
}

/// Validates a native OS DNS answer set against `advertised_prefix`.
/// Requires a non-empty answer set where EVERY returned IP (IPv4 and IPv6) falls inside
/// `advertised_prefix`, returning the validated socket addresses for TLS pinning.
pub(crate) fn evaluate_native_app_dns(
    host: &str,
    lookup: Result<Vec<SocketAddr>, String>,
    advertised_prefix: &str,
) -> (GatewayCapabilityCheck, Option<Vec<SocketAddr>>) {
    let addrs = match lookup {
        Ok(addrs) => addrs,
        Err(err) => {
            return (
                cap(
                    "native_app_dns",
                    "fail",
                    format!("SW_VPN_DNS_BYPASSED: native OS DNS lookup for {host} failed: {err}"),
                    Some(
                        "Verify the work VPN is connected and Tailscale Split DNS routes this domain to the active gateway."
                            .into(),
                    ),
                ),
                None,
            );
        }
    };
    if addrs.is_empty() {
        return (
            cap(
                "native_app_dns",
                "fail",
                format!(
                    "SW_VPN_DNS_BYPASSED: native OS resolver returned no addresses for {host}."
                ),
                Some(
                    "Verify the work VPN is connected and Tailscale Split DNS routes this domain to the active gateway."
                        .into(),
                ),
            ),
            None,
        );
    }
    let ips_str = addrs
        .iter()
        .map(|sa| sa.ip().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let all_synthetic = addrs
        .iter()
        .all(|sa| ip_in_cidr(sa.ip(), advertised_prefix).unwrap_or(false));
    if all_synthetic {
        (
            cap(
                "native_app_dns",
                "ok",
                format!(
                    "Native OS resolver resolved {host} -> {ips_str} (all inside synthetic prefix {advertised_prefix})."
                ),
                None,
            ),
            Some(addrs),
        )
    } else {
        (
            cap(
                "native_app_dns",
                "fail",
                format!(
                    "SW_VPN_DNS_BYPASSED: native OS resolver resolved {host} -> {ips_str} (contains address outside synthetic prefix {advertised_prefix})."
                ),
                Some(
                    "Local applications are bypassing the Split-Tunnel Gateway DNS (or receiving public AAAA/A records); verify `os_dns_precedence` and Tailscale Split DNS routes."
                        .into(),
                ),
            ),
            None,
        )
    }
}

async fn probe_native_app_dns(
    host: &str,
    advertised_prefix: &str,
) -> (GatewayCapabilityCheck, Option<Vec<SocketAddr>>) {
    let lookup = lookup_host_addrs(host).await;
    evaluate_native_app_dns(host, lookup, advertised_prefix)
}

async fn probe_tls_canary(host: &str, validated_addrs: &[SocketAddr]) -> GatewayCapabilityCheck {
    if validated_addrs.is_empty() {
        return cap(
            "tls_canary",
            "skipped",
            format!("Skipped TLS canary for {host}: no validated synthetic addresses."),
            None,
        );
    }
    let client = match reqwest::Client::builder()
        .no_proxy()
        .resolve_to_addrs(host, validated_addrs)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PROBE_TIMEOUT)
        .timeout(PROBE_TIMEOUT)
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return cap(
                "tls_canary",
                "fail",
                format!("Failed to construct proxy-disabled HTTP client: {err}"),
                None,
            );
        }
    };
    let url = format!("https://{host}/");
    match client.head(&url).send().await {
        Ok(resp) => cap(
            "tls_canary",
            "ok",
            format!(
                "Proxy-disabled HTTPS HEAD {url} succeeded over validated synthetic address (HTTP {}).",
                resp.status().as_u16()
            ),
            None,
        ),
        Err(err) => cap(
            "tls_canary",
            "fail",
            format!("SW_VPN_TUNNEL_BLACKHOLE: proxy-disabled HTTPS HEAD {url} failed: {err}"),
            Some(
                "Verify the synthetic subnet route is approved in Tailscale and the work VPN tunnel is up inside the gateway."
                    .into(),
            ),
        ),
    }
}

async fn probe_public_control(host: &str) -> GatewayCapabilityCheck {
    let addrs = match lookup_host_addrs(host).await {
        Ok(addrs) => addrs,
        Err(err) => {
            return cap(
                "public_control",
                "warn",
                format!("Public control host {host} lookup failed: {err}"),
                None,
            );
        }
    };
    let ips_str = addrs
        .iter()
        .map(|sa| sa.ip().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let hijacked = addrs.iter().any(|sa| match sa.ip() {
        IpAddr::V4(v4) => ipv4_in_cidr(v4, SYNTHETIC_BENCHMARK_POOL).unwrap_or(false),
        IpAddr::V6(_) => false,
    });
    if hijacked {
        cap(
            "public_control",
            "fail",
            format!(
                "SW_VPN_PUBLIC_DNS_HIJACKED: public control host {host} resolved to synthetic address ({ips_str}) inside {SYNTHETIC_BENCHMARK_POOL}."
            ),
            Some(
                "Remove overly broad suffixes from Tailscale Split DNS so public domains stay off the VPN gateway."
                    .into(),
            ),
        )
    } else {
        cap(
            "public_control",
            "ok",
            format!(
                "Public control host {host} resolved outside {SYNTHETIC_BENCHMARK_POOL} ({ips_str})."
            ),
            None,
        )
    }
}

/// Runs OS resolver precedence, native OS application DNS, proxy-disabled TLS canary,
/// and optional public control probes for `vpn.gateway.verify.v1`.
pub(crate) async fn run_reachability_probes(
    runner: &dyn ProcessRunner,
    placement: GatewayPlacement,
    advertised_prefix: Option<&str>,
    owned_domains: &[String],
    options: &GatewayVerifyOptions,
    expectation: DnsExpectation,
) -> Vec<GatewayCapabilityCheck> {
    run_reachability_probes_with_resolv(
        runner,
        placement,
        advertised_prefix,
        owned_domains,
        options,
        None,
        expectation,
    )
    .await
}

async fn run_reachability_probes_with_resolv(
    runner: &dyn ProcessRunner,
    placement: GatewayPlacement,
    advertised_prefix: Option<&str>,
    owned_domains: &[String],
    options: &GatewayVerifyOptions,
    resolv_conf_override: Option<&str>,
    expectation: DnsExpectation,
) -> Vec<GatewayCapabilityCheck> {
    let mut checks = Vec::new();
    let protected_domains: Vec<String> = owned_domains
        .iter()
        .chain(options.profile_domains.iter())
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if placement != GatewayPlacement::Off || !protected_domains.is_empty() {
        checks.push(
            probe_os_dns_precedence(
                runner,
                &protected_domains,
                resolv_conf_override,
                expectation,
            )
            .await,
        );
    }

    let canary_host = options
        .canary_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty());
    let effective_prefix = expected_native_dns_prefix(expectation, advertised_prefix);
    if placement != GatewayPlacement::Off
        || matches!(expectation, DnsExpectation::LocalLayer1 { .. })
    {
        if let Some(canary) = canary_host {
            if let Some(prefix) = effective_prefix {
                let (check, validated_addrs) = probe_native_app_dns(canary, prefix).await;
                checks.push(check);
                if let Some(addrs) = validated_addrs {
                    checks.push(probe_tls_canary(canary, &addrs).await);
                } else {
                    checks.push(cap(
                        "tls_canary",
                        "skipped",
                        format!(
                            "Skipped TLS canary for {canary} because native_app_dns failed first."
                        ),
                        None,
                    ));
                }
            } else {
                checks.push(cap(
                    "native_app_dns",
                    "skipped",
                    format!(
                        "Skipped native OS DNS containment probe for {canary}: active gateway synthetic prefix is unknown."
                    ),
                    Some(
                        "Restart or reconcile the active Split-Tunnel Gateway so its live synthetic prefix is reported."
                            .into(),
                    ),
                ));
                checks.push(cap(
                    "tls_canary",
                    "skipped",
                    format!(
                        "Skipped TLS canary for {canary}: active gateway synthetic prefix is unknown."
                    ),
                    None,
                ));
            }
        } else {
            checks.push(cap(
                "native_app_dns",
                "skipped",
                "Skipped native OS DNS probe: no explicit canary_host was provided; pass `--canary-host <host>` to test an internal service.",
                None,
            ));
            checks.push(cap(
                "tls_canary",
                "skipped",
                "Skipped TLS canary probe: no explicit canary_host was provided; pass `--canary-host <host>` to test an internal service.",
                None,
            ));
        }
    } else if let Some(canary) = canary_host {
        checks.push(cap(
            "native_app_dns",
            "skipped",
            format!(
                "Skipped native OS DNS probe for {canary}: Split-Tunnel Gateway placement is off."
            ),
            None,
        ));
        checks.push(cap(
            "tls_canary",
            "skipped",
            format!("Skipped TLS canary for {canary}: Split-Tunnel Gateway placement is off."),
            None,
        ));
    }

    if let Some(public_host) = options
        .public_control_host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        checks.push(probe_public_control(public_host).await);
    }

    checks
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use super::*;
    use crate::vpn_gateway_dns::{DnsExpectation, LOCAL_LAYER1_DNS_IP};

    #[test]
    fn macos_scutil_rejects_openvpn_27_order_5000_hijack() {
        let hijacked = r#"
DNS configuration

resolver #1
  nameserver[0] : 8.8.8.8
  flags    : Request A records
  reach    : 0x00000002 (Reachable)
  order    : 5000

resolver #2
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  reach    : 0x00000002 (Reachable)
  order    : 101800

resolver #3
  nameserver[0] : 192.0.2.53
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00000002 (Reachable)
  order    : 200000
"#;
        let err = parse_macos_scutil_dns_precedence(hijacked, &["corp.example".into()])
            .expect_err("order 5000 global 8.8.8.8 must be flagged as hijacked");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err.contains("8.8.8.8"));
        assert!(err.contains("5000"));
        assert!(err.contains("101800"));
    }

    #[test]
    fn macos_scutil_detects_domain_specific_competitor_and_unrelated_ts_only_resolver() {
        let with_domain_competitor = r#"
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101800

resolver #2
  nameserver[0] : 8.8.8.8
  if_index : 14 (en0)
  flags    : Request A records
  order    : 200000

resolver #3
  domain   : corp.example
  nameserver[0] : 192.0.2.10
  flags    : Request A records
  order    : 200000
"#;
        let err =
            parse_macos_scutil_dns_precedence(with_domain_competitor, &["app.corp.example".into()])
                .expect_err("domain-specific non-Tailscale resolver for corp.example must fail");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err.contains("192.0.2.10"));

        // Healthy for an unrelated suffix not shadowed by resolver #3.
        assert_eq!(
            parse_macos_scutil_dns_precedence(with_domain_competitor, &["other.example".into()]),
            Ok(())
        );

        let unrelated_ts_only = r#"
DNS configuration

resolver #1
  domain   : taile1234.ts.net.
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101800

resolver #2
  nameserver[0] : 192.0.2.53
  if_index : 14 (en0)
  flags    : Request A records
  order    : 200000
"#;
        let err_suffix =
            parse_macos_scutil_dns_precedence(unrelated_ts_only, &["corp.example".into()])
                .expect_err("Tailscale only serving ts.net must not satisfy corp.example");
        assert!(err_suffix.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        let err_global = parse_macos_scutil_dns_precedence(unrelated_ts_only, &[])
            .expect_err("Tailscale only serving ts.net must not satisfy global DNS");
        assert!(err_global.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
    }

    #[test]
    fn macos_scutil_accepts_healthy_order_and_ignores_scoped_resolvers() {
        let healthy = r#"
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  nameserver[1] : fd7a:115c:a1e0::53
  flags    : Request A records
  reach    : 0x00000002 (Reachable)
  order    : 101800

resolver #2
  nameserver[0] : 8.8.8.8
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00000002 (Reachable)
  order    : 200000

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  order    : 300000

resolver #4
  domain   : internal.example
  nameserver[0] : 192.0.2.10
  flags    : Request A records
  order    : 1000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 8.8.8.8
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)
  order    : 5000
"#;
        assert_eq!(
            parse_macos_scutil_dns_precedence(healthy, &["corp.example".into()]),
            Ok(())
        );
        assert_eq!(parse_macos_scutil_dns_precedence(healthy, &[]), Ok(()));
    }

    #[test]
    fn macos_scutil_rejects_missing_tailscale_magic_dns() {
        let no_ts =
            "DNS configuration\n\nresolver #1\n  nameserver[0] : 8.8.8.8\n  order : 200000\n";
        let err =
            parse_macos_scutil_dns_precedence(no_ts, &[]).expect_err("missing 100.100.100.100");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
    }

    #[test]
    fn linux_resolvectl_accepts_tailscale_link_handling_split_domains() {
        let resolvectl = r#"
Global
         Protocols: +LLMNR +mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 2 (eth0)
    Current Scopes: DNS
Current DNS Server: 192.0.2.1
       DNS Servers: 192.0.2.1
        DNS Domain: lan

Link 3 (tailscale0)
    Current Scopes: DNS
Current DNS Server: 100.100.100.100
       DNS Servers: 100.100.100.100
        DNS Domain: tail1234.ts.net ~corp.example ~app.internal.example
"#;
        let resolv_conf = "nameserver 127.0.0.53\noptions edns0 trust-ad\n";
        assert_eq!(
            parse_linux_dns_precedence(
                Some(resolvectl),
                resolv_conf,
                &["corp.example".into(), "sub.app.internal.example".into()],
            ),
            Ok(())
        );
    }

    #[test]
    fn linux_resolvectl_rejects_more_specific_or_competing_non_tailscale_link() {
        let eth0_override = r#"
Link 2 (eth0)
    Current Scopes: DNS
       DNS Servers: 192.0.2.1
        DNS Domain: ~corp.example

Link 3 (tailscale0)
    Current Scopes: DNS
       DNS Servers: 100.100.100.100
        DNS Domain: ~.
"#;
        let err = parse_linux_dns_precedence(
            Some(eth0_override),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
        )
        .expect_err("eth0 owning ~corp.example must beat tailscale0 ~.");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err.contains("eth0"));
        assert!(err.contains("corp.example"));

        let tied_competitor = r#"
Link 2 (eth0)
       DNS Servers: 192.0.2.1
        DNS Domain: ~corp.example

Link 3 (tailscale0)
       DNS Servers: 100.100.100.100
        DNS Domain: ~corp.example
"#;
        let err_tie = parse_linux_dns_precedence(
            Some(tied_competitor),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
        )
        .expect_err("equal-specificity non-Tailscale link must fail");
        assert!(err_tie.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
    }

    #[test]
    fn linux_resolvectl_rejects_missing_split_domain_and_resolv_conf_bypass() {
        let resolvectl =
            "Link 3 (tailscale0)\n  DNS Servers: 100.100.100.100\n  DNS Domain: tail1234.ts.net\n";
        let err = parse_linux_dns_precedence(
            Some(resolvectl),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
        )
        .expect_err("missing split domain on tailscale0 must fail");
        assert!(err.contains("corp.example"));

        let bypass_err = parse_linux_dns_precedence(
            Some(resolvectl),
            "nameserver 8.8.8.8\nnameserver 127.0.0.53\n",
            &[],
        )
        .expect_err("/etc/resolv.conf bypassing systemd-resolved must fail");
        assert!(bypass_err.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
    }

    #[test]
    fn linux_resolv_conf_only_checks_magic_dns_exclusively() {
        assert_eq!(
            parse_linux_dns_precedence(None, "nameserver 100.100.100.100\n", &[]),
            Ok(())
        );
        assert_eq!(
            parse_linux_dns_precedence(
                None,
                "nameserver 100.100.100.100\nnameserver fd7a:115c:a1e0::53\n",
                &[],
            ),
            Ok(())
        );
        let err_ahead = parse_linux_dns_precedence(
            None,
            "nameserver 8.8.8.8\nnameserver 100.100.100.100\n",
            &[],
        )
        .expect_err("8.8.8.8 ahead of 100.100.100.100 must fail");
        assert!(err_ahead.starts_with("SW_VPN_OS_DNS_HIJACKED:"));

        let err_secondary = parse_linux_dns_precedence(
            None,
            "nameserver 100.100.100.100\nnameserver 8.8.8.8\n",
            &[],
        )
        .expect_err("secondary non-Tailscale nameserver 8.8.8.8 must fail");
        assert!(err_secondary.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err_secondary.contains("8.8.8.8"));
    }

    #[test]
    fn macos_scutil_rejects_subdomain_hijack_under_protected_suffix() {
        let hijacked_sub = r#"
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101800

resolver #2
  domain   : lab.corp.example
  nameserver[0] : 192.0.2.55
  flags    : Request A records
  order    : 200000
"#;
        let err = parse_macos_scutil_dns_precedence(hijacked_sub, &["corp.example".into()])
            .expect_err(
                "non-Tailscale resolver claiming lab.corp.example must hijack corp.example",
            );
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err.contains("lab.corp.example"));
        assert!(err.contains("192.0.2.55"));

        // When Tailscale wins the same strict subdomain by lower search order, it passes.
        let tailscale_wins_sub = r#"
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101800

resolver #2
  domain   : lab.corp.example
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 100000

resolver #3
  domain   : lab.corp.example
  nameserver[0] : 192.0.2.55
  flags    : Request A records
  order    : 200000
"#;
        assert_eq!(
            parse_macos_scutil_dns_precedence(tailscale_wins_sub, &["corp.example".into()]),
            Ok(()),
            "Tailscale winning lab.corp.example by lower search order must pass"
        );
    }

    #[test]
    fn linux_resolvectl_rejects_subdomain_hijack_and_ranks_catchall_above_default_route() {
        let sub_hijack = r#"
Link 2 (eth0)
    Current Scopes: DNS
       DNS Servers: 192.0.2.1
        DNS Domain: ~lab.corp.example

Link 3 (tailscale0)
    Current Scopes: DNS
       DNS Servers: 100.100.100.100
        DNS Domain: ~corp.example
"#;
        let err_sub = parse_linux_dns_precedence(
            Some(sub_hijack),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
        )
        .expect_err("eth0 claiming ~lab.corp.example must hijack protected suffix corp.example");
        assert!(err_sub.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err_sub.contains("lab.corp.example"));
        assert!(err_sub.contains("eth0"));

        let healthy_catchall = r#"
Link 2 (eth0)
         Protocols: +DefaultRoute +LLMNR -mDNS
    Current Scopes: DNS
       DNS Servers: 192.0.2.1
        DNS Domain: lan

Link 3 (tailscale0)
         Protocols: +DefaultRoute -LLMNR -mDNS
    Current Scopes: DNS
       DNS Servers: 100.100.100.100
        DNS Domain: ~.
"#;
        assert_eq!(
            parse_linux_dns_precedence(
                Some(healthy_catchall),
                "nameserver 127.0.0.53\n",
                &["corp.example".into()],
            ),
            Ok(()),
            "tailscale0 with ~. must beat eth0 with plain +DefaultRoute"
        );

        let competing_catchall = r#"
Link 2 (eth0)
         Protocols: +DefaultRoute
       DNS Servers: 192.0.2.1
        DNS Domain: ~.

Link 3 (tailscale0)
         Protocols: +DefaultRoute
       DNS Servers: 100.100.100.100
        DNS Domain: ~.
"#;
        let err_catchall = parse_linux_dns_precedence(
            Some(competing_catchall),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
        )
        .expect_err("eth0 with ~. alongside tailscale0 with ~. must fail");
        assert!(err_catchall.starts_with("SW_VPN_OS_DNS_HIJACKED:"));
        assert!(err_catchall.contains("eth0"));
    }

    #[derive(Debug)]
    struct StaticRunner {
        stdout: String,
    }

    impl ProcessRunner for StaticRunner {
        fn run(
            &self,
            _req: ProcessRequest,
        ) -> sw_kernel::EffectFuture<'_, Result<sw_compute::ProcessOutput, sw_compute::ProcessError>>
        {
            let stdout = self.stdout.clone().into_bytes();
            Box::pin(async move {
                Ok(sw_compute::ProcessOutput {
                    status: 0,
                    stdout,
                    stderr: Vec::new(),
                    truncated: 0,
                })
            })
        }
    }

    fn healthy_os_dns_runner() -> StaticRunner {
        if cfg!(target_os = "macos") {
            StaticRunner {
                stdout: "DNS configuration\n\nresolver #1\n  nameserver[0] : 100.100.100.100\n  order : 101800\n".into(),
            }
        } else {
            StaticRunner {
                stdout: "Link 3 (tailscale0)\n  DNS Servers: 100.100.100.100\n  DNS Domain: ~corp.example\n".into(),
            }
        }
    }

    #[tokio::test]
    async fn without_canary_host_probes_skip_dns_and_tls_and_yield_unverified() {
        let runner = healthy_os_dns_runner();
        let checks = run_reachability_probes_with_resolv(
            &runner,
            GatewayPlacement::LocalLinux,
            Some("198.18.0.0/20"),
            &["corp.example".into()],
            &GatewayVerifyOptions::default(),
            Some("nameserver 127.0.0.53\n"),
            DnsExpectation::TailscaleMagicDns,
        )
        .await;
        let os_dns = checks
            .iter()
            .find(|c| c.capability == "os_dns_precedence")
            .expect("os_dns_precedence");
        assert_eq!(os_dns.state, "ok");
        let native_dns = checks
            .iter()
            .find(|c| c.capability == "native_app_dns")
            .expect("native_app_dns");
        assert_eq!(native_dns.state, "skipped");
        assert!(native_dns.detail.contains("--canary-host"));
        let tls = checks
            .iter()
            .find(|c| c.capability == "tls_canary")
            .expect("tls_canary");
        assert_eq!(tls.state, "skipped");

        let verdicts = compute_verdicts(&checks);
        assert!(verdicts.ok);
        assert_eq!(verdicts.local_reachability, "unverified");
    }

    #[tokio::test]
    async fn unknown_prefix_with_canary_host_skips_cleanly_without_guessing() {
        let runner = healthy_os_dns_runner();
        let opts = GatewayVerifyOptions {
            canary_host: Some("app.corp.example".into()),
            ..GatewayVerifyOptions::default()
        };
        let checks = run_reachability_probes_with_resolv(
            &runner,
            GatewayPlacement::LocalLinux,
            None,
            &["corp.example".into()],
            &opts,
            Some("nameserver 127.0.0.53\n"),
            DnsExpectation::TailscaleMagicDns,
        )
        .await;
        let native_dns = checks
            .iter()
            .find(|c| c.capability == "native_app_dns")
            .expect("native_app_dns");
        assert_eq!(native_dns.state, "skipped");
        assert!(!native_dns.detail.contains("198.18.0.0/20"));
        let tls = checks
            .iter()
            .find(|c| c.capability == "tls_canary")
            .expect("tls_canary");
        assert_eq!(tls.state, "skipped");
        assert_eq!(compute_verdicts(&checks).local_reachability, "unverified");
    }

    #[test]
    fn native_app_dns_requires_non_empty_and_all_addresses_inside_prefix() {
        let synthetic = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 5), 443));
        let public_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443));
        let public_v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            443,
            0,
            0,
        ));

        let (empty_chk, empty_addrs) =
            evaluate_native_app_dns("app.corp.example", Ok(vec![]), "198.18.0.0/20");
        assert_eq!(empty_chk.state, "fail");
        assert!(empty_addrs.is_none());

        let (v6_chk, v6_addrs) = evaluate_native_app_dns(
            "app.corp.example",
            Ok(vec![synthetic, public_v6]),
            "198.18.0.0/20",
        );
        assert_eq!(v6_chk.state, "fail");
        assert!(v6_chk.detail.starts_with("SW_VPN_DNS_BYPASSED:"));
        assert!(v6_addrs.is_none());

        let (mixed_chk, mixed_addrs) = evaluate_native_app_dns(
            "app.corp.example",
            Ok(vec![synthetic, public_v4]),
            "198.18.0.0/20",
        );
        assert_eq!(mixed_chk.state, "fail");
        assert!(mixed_addrs.is_none());

        let (ok_chk, ok_addrs) =
            evaluate_native_app_dns("app.corp.example", Ok(vec![synthetic]), "198.18.0.0/20");
        assert_eq!(ok_chk.state, "ok");
        assert_eq!(ok_addrs, Some(vec![synthetic]));
    }

    #[test]
    fn synthetic_prefix_containment_checks_198_18_and_rejects_public_ips() {
        assert_eq!(
            ipv4_in_cidr(Ipv4Addr::new(198, 18, 0, 1), "198.18.0.0/20"),
            Ok(true)
        );
        assert_eq!(
            ipv4_in_cidr(Ipv4Addr::new(198, 18, 15, 254), "198.18.0.0/20"),
            Ok(true)
        );
        assert_eq!(
            ipv4_in_cidr(Ipv4Addr::new(198, 18, 16, 1), "198.18.0.0/20"),
            Ok(false)
        );
        assert_eq!(
            ipv4_in_cidr(Ipv4Addr::new(198, 18, 16, 1), "198.18.0.0/16"),
            Ok(true)
        );
        assert_eq!(
            ipv4_in_cidr(Ipv4Addr::new(93, 184, 216, 34), "198.18.0.0/16"),
            Ok(false)
        );
        assert_eq!(
            ipv4_in_cidr(Ipv4Addr::new(93, 184, 216, 34), "198.18.0.0/15"),
            Ok(false)
        );
    }

    #[test]
    fn verdicts_require_dns_and_tls_canary_for_ok_local_reachability() {
        let ok_setup_fail_reach = vec![
            cap("oauth_token", "ok", "ok", None),
            cap("os_dns_precedence", "fail", "hijacked", None),
        ];
        let v = compute_verdicts(&ok_setup_fail_reach);
        assert!(!v.ok);
        assert_eq!(v.setup_verdict, "ok");
        assert_eq!(v.local_reachability, "fail");
        assert_eq!(v.peer_reachability, "unverified");

        // os_dns_precedence alone MUST NOT produce local_reachability = "ok".
        let os_dns_only = vec![
            cap("oauth_token", "ok", "ok", None),
            cap("os_dns_precedence", "ok", "ok", None),
        ];
        let v_os_only = compute_verdicts(&os_dns_only);
        assert!(v_os_only.ok);
        assert_eq!(v_os_only.setup_verdict, "ok");
        assert_eq!(v_os_only.local_reachability, "unverified");

        // native_app_dns without tls_canary is still unverified.
        let dns_without_tls = vec![
            cap("os_dns_precedence", "ok", "ok", None),
            cap("native_app_dns", "ok", "ok", None),
        ];
        assert_eq!(
            compute_verdicts(&dns_without_tls).local_reachability,
            "unverified"
        );

        // Both native_app_dns and tls_canary ok + os_dns_precedence ok => "ok".
        let full_ok = vec![
            cap("acl_tag_owner", "fail", "missing tag", None),
            cap("os_dns_precedence", "ok", "ok", None),
            cap("native_app_dns", "ok", "ok", None),
            cap("tls_canary", "ok", "ok", None),
        ];
        let v_full = compute_verdicts(&full_ok);
        assert!(!v_full.ok);
        assert_eq!(v_full.setup_verdict, "fail");
        assert_eq!(v_full.local_reachability, "ok");

        // os_dns_precedence warn degrades even if dns + tls succeeded.
        let warn_os = vec![
            cap("os_dns_precedence", "warn", "scutil exited 1", None),
            cap("native_app_dns", "ok", "ok", None),
            cap("tls_canary", "ok", "ok", None),
        ];
        assert_eq!(compute_verdicts(&warn_os).local_reachability, "degraded");
    }

    #[test]
    fn macos_local_layer1_accepts_order_103000_alongside_tailscale_global_101400() {
        let local_dns = DnsExpectation::LocalLayer1 {
            dns_ip: LOCAL_LAYER1_DNS_IP,
        };
        let scutil = r#"
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101400

resolver #2
  domain   : corp.example
  nameserver[0] : 198.19.252.2
  flags    : Request A records
  order    : 103000
"#;
        assert_eq!(
            parse_macos_scutil_dns_precedence_with(scutil, &["corp.example".into()], local_dns),
            Ok(())
        );
    }

    #[test]
    fn macos_local_layer1_rejects_more_specific_tailscale_subdomain_override() {
        let local_dns = DnsExpectation::LocalLayer1 {
            dns_ip: LOCAL_LAYER1_DNS_IP,
        };
        let scutil = r#"
DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101400

resolver #2
  domain   : corp.example
  nameserver[0] : 198.19.252.2
  flags    : Request A records
  order    : 103000

resolver #3
  domain   : tools.corp.example
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  order    : 101400
"#;
        let err =
            parse_macos_scutil_dns_precedence_with(scutil, &["corp.example".into()], local_dns)
                .expect_err("more-specific Tailscale suffix must be caught");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"), "{err}");
        assert!(err.contains("tools.corp.example"), "{err}");
        assert!(err.contains("100.100.100.100"), "{err}");
    }

    #[test]
    fn macos_local_layer1_rejects_mixed_nameservers() {
        let local_dns = DnsExpectation::LocalLayer1 {
            dns_ip: LOCAL_LAYER1_DNS_IP,
        };
        let scutil = r#"
DNS configuration

resolver #1
  domain   : corp.example
  nameserver[0] : 198.19.252.2
  nameserver[1] : 1.1.1.1
  flags    : Request A records
  order    : 103000
"#;
        let err =
            parse_macos_scutil_dns_precedence_with(scutil, &["corp.example".into()], local_dns)
                .expect_err("mixed nameservers must be rejected");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"), "{err}");
        assert!(err.contains("1.1.1.1"), "{err}");
    }

    #[test]
    fn linux_local_layer1_accepts_healthy_sw_local0_link() {
        let local_dns = DnsExpectation::LocalLayer1 {
            dns_ip: LOCAL_LAYER1_DNS_IP,
        };
        let resolvectl = r#"
Link 3 (tailscale0)
       DNS Servers: 100.100.100.100
        DNS Domain: tail1234.ts.net

Link 9 (sw-local0)
       DNS Servers: 198.19.252.2
        DNS Domain: ~corp.example
"#;
        assert_eq!(
            parse_linux_dns_precedence_with(
                Some(resolvectl),
                "nameserver 127.0.0.53\n",
                &["corp.example".into()],
                local_dns,
            ),
            Ok(())
        );
    }

    #[test]
    fn linux_local_layer1_rejects_tailscale_parallel_query_race() {
        let local_dns = DnsExpectation::LocalLayer1 {
            dns_ip: LOCAL_LAYER1_DNS_IP,
        };
        let resolvectl = r#"
Link 3 (tailscale0)
       DNS Servers: 100.100.100.100
        DNS Domain: ~corp.example

Link 9 (sw-local0)
       DNS Servers: 198.19.252.2
        DNS Domain: ~corp.example
"#;
        let err = parse_linux_dns_precedence_with(
            Some(resolvectl),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
            local_dns,
        )
        .expect_err("equal-specificity tailscale0 race must fail");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"), "{err}");
        assert!(err.contains("parallel-query race"), "{err}");
        assert!(err.contains("tailscale0"), "{err}");
    }

    #[test]
    fn linux_local_layer1_rejects_more_specific_tailscale_subdomain_override() {
        let local_dns = DnsExpectation::LocalLayer1 {
            dns_ip: LOCAL_LAYER1_DNS_IP,
        };
        let resolvectl = r#"
Link 3 (tailscale0)
       DNS Servers: 100.100.100.100
        DNS Domain: ~tools.corp.example

Link 9 (sw-local0)
       DNS Servers: 198.19.252.2
        DNS Domain: ~corp.example
"#;
        let err = parse_linux_dns_precedence_with(
            Some(resolvectl),
            "nameserver 127.0.0.53\n",
            &["corp.example".into()],
            local_dns,
        )
        .expect_err("tailscale0 owning ~tools.corp.example must fail");
        assert!(err.starts_with("SW_VPN_OS_DNS_HIJACKED:"), "{err}");
        assert!(err.contains("tools.corp.example"), "{err}");
        assert!(err.contains("tailscale0"), "{err}");
    }
}
