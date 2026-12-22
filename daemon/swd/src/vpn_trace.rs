//! Sanitised connection tracer for diagnosing host-to-VPN routing without leaking URL secrets.
//!
//! [`sanitize_trace_target`] strips schemes, userinfo (`user:pass@`), ports, paths, queries
//! (`?token=...`), and fragments before any hostname is logged, displayed, or passed to DNS.

use serde::{Deserialize, Serialize};
use sw_family_vpn::gateway_ledger::normalize_domain;
use sw_family_vpn::{GatewayCapabilityCheck, StoredProfileRow, VpnRoutingMode};

/// Single diagnostic step in a connection trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TraceStep {
    pub(crate) step: String,
    pub(crate) status: String,
    pub(crate) detail: String,
}

/// Complete sanitised connection trace result for a single hostname.
#[expect(
    dead_code,
    reason = "Phase 3 sanitised connection trace envelope shared with upcoming trace endpoint"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConnectionTrace {
    pub(crate) host: String,
    pub(crate) ok: bool,
    pub(crate) owner_profile: Option<String>,
    pub(crate) steps: Vec<TraceStep>,
    pub(crate) next_action: Option<String>,
}

/// Strips URL scheme, userinfo, path, query, fragment, and port, returning only a validated
/// lowercase bare DNS hostname with trailing dots removed.
///
/// Error messages never echo the raw input so credentials or query tokens cannot leak into
/// logs, reports, or UI views.
pub(crate) fn sanitize_trace_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("trace target must not be empty".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("trace target must not contain whitespace or control characters".into());
    }

    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        let mut chars = scheme.chars();
        let valid_scheme = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !valid_scheme {
            return Err("trace target has an invalid URL scheme".into());
        }
        &trimmed[idx + 3..]
    } else {
        trimmed
    };

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err("trace target does not contain a hostname".into());
    }

    // Strip any `user:pass@` userinfo strictly within the authority component.
    let host_port = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if host_port.is_empty() {
        return Err("trace target does not contain a hostname".into());
    }

    if host_port.starts_with('[') || host_port.contains(']') {
        return Err("trace target must be a DNS hostname, not an IPv6 address".into());
    }

    let host_raw = match host_port.split_once(':') {
        Some((host_part, port_part)) => {
            if port_part.contains(':') {
                return Err("trace target must be a DNS hostname, not an IPv6 address".into());
            }
            if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err("trace target contains an invalid port".into());
            }
            if port_part.parse::<u16>().is_err() || port_part == "0" {
                return Err("trace target contains an out-of-range port".into());
            }
            host_part
        }
        None => host_port,
    };

    if host_raw.starts_with('.') {
        return Err("trace target hostname must not start with a dot".into());
    }
    let normalized = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return Err("trace target must be a valid DNS hostname".into());
    }
    if normalized.parse::<std::net::IpAddr>().is_ok() {
        return Err("trace target must be a DNS hostname, not an IP address".into());
    }
    for label in normalized.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("trace target contains an invalid DNS label".into());
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err("trace target DNS label must not start or end with '-'".into());
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err("trace target contains invalid DNS hostname characters".into());
        }
    }
    Ok(normalized)
}

fn domain_suffix_matches(host: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn row_rank(row: &StoredProfileRow) -> u8 {
    match (row.state.as_str(), row.routing_mode) {
        ("connected", VpnRoutingMode::SplitGateway) => 4,
        ("connected", VpnRoutingMode::FullTunnel) => 3,
        ("connected", VpnRoutingMode::ProxyOnly) => 2,
        _ => 1,
    }
}

/// Finds the profile owning `host` across `rows`, aligning ownership precedence with live Layer 1
/// routing (connected `SplitGateway`, then connected `FullTunnel`, then connected `ProxyOnly`,
/// then disconnected), breaking ties by longest matching domain suffix.
pub(crate) fn trace_profile_ownership(
    host: &str,
    rows: &[StoredProfileRow],
) -> (Option<String>, TraceStep) {
    let clean_host = normalize_domain(host);
    let mut best: Option<(&StoredProfileRow, String)> = None;
    for row in rows {
        for raw_domain in &row.domains {
            let suffix = normalize_domain(raw_domain);
            if !domain_suffix_matches(&clean_host, &suffix) {
                continue;
            }
            let replace = match &best {
                None => true,
                Some((prev_row, prev_suffix)) => {
                    (
                        row_rank(row),
                        suffix.len(),
                        row.default,
                        prev_row.id.as_str(),
                    ) > (
                        row_rank(prev_row),
                        prev_suffix.len(),
                        prev_row.default,
                        row.id.as_str(),
                    )
                }
            };
            if replace {
                best = Some((row, suffix));
            }
        }
    }

    let Some((owner, suffix)) = best else {
        return (
            None,
            TraceStep {
                step: "profile_route_match".into(),
                status: "warn".into(),
                detail: format!(
                    "Host {clean_host} does not match any configured VPN profile domain suffix; it will route directly over the normal network."
                ),
            },
        );
    };

    if owner.state == "connected" {
        return match owner.routing_mode {
            VpnRoutingMode::SplitGateway => (
                Some(owner.id.clone()),
                TraceStep {
                    step: "profile_route_match".into(),
                    status: "ok".into(),
                    detail: format!(
                        "Matched connected split-gateway VPN profile '{}' (domain '{suffix}').",
                        owner.id
                    ),
                },
            ),
            VpnRoutingMode::FullTunnel => (
                Some(owner.id.clone()),
                TraceStep {
                    step: "profile_route_match".into(),
                    status: "ok".into(),
                    detail: format!(
                        "Matched connected full-tunnel VPN profile '{}' (all traffic routed through tunnel, outside Layer 1 split DNS).",
                        owner.id
                    ),
                },
            ),
            VpnRoutingMode::ProxyOnly => (
                Some(owner.id.clone()),
                TraceStep {
                    step: "profile_route_match".into(),
                    status: "warn".into(),
                    detail: format!(
                        "Matched proxy-only VPN profile '{}' (domain '{suffix}'); configure your client to use the local proxy instead of OS Split DNS.",
                        owner.id
                    ),
                },
            ),
        };
    }

    (
        Some(owner.id.clone()),
        TraceStep {
            step: "profile_route_match".into(),
            status: "fail".into(),
            detail: format!(
                "Matched disconnected VPN profile '{}' (domain '{suffix}'); connect this profile first.",
                owner.id
            ),
        },
    )
}

/// Projects [`trace_profile_ownership`] into a [`GatewayCapabilityCheck`] named
/// `"profile_route_match"`.
pub(crate) fn profile_route_match_check(
    host: &str,
    rows: &[StoredProfileRow],
) -> GatewayCapabilityCheck {
    let (owner_id, step) = trace_profile_ownership(host, rows);
    let fix = match (step.status.as_str(), owner_id.as_deref()) {
        ("fail", Some(id)) => Some(format!("Connect VPN profile '{id}' (`sw vpn up {id}`).")),
        ("warn", Some(id)) => Some(format!(
            "Switch VPN profile '{id}' to split_gateway mode or configure the app to use its proxy."
        )),
        ("warn", None) => Some(
            "Add the host's domain suffix to the matching VPN profile if it should route through a VPN."
                .into(),
        ),
        _ => None,
    };
    GatewayCapabilityCheck {
        capability: step.step,
        state: step.status,
        detail: step.detail,
        fix,
    }
}

/// Evaluates whether a `public_control_host` resolves outside the synthetic benchmark pool.
pub(crate) async fn probe_public_control(host: &str) -> GatewayCapabilityCheck {
    const SYNTHETIC_BENCHMARK_POOL: &str = "198.18.0.0/15";
    const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
    let addrs =
        match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::lookup_host((host, 443))).await {
            Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
            Ok(Err(err)) => {
                return GatewayCapabilityCheck {
                    capability: "public_control".into(),
                    state: "warn".into(),
                    detail: format!("Public control host {host} lookup failed: {err}"),
                    fix: None,
                };
            }
            Err(_) => {
                return GatewayCapabilityCheck {
                    capability: "public_control".into(),
                    state: "warn".into(),
                    detail: format!("Public control host {host} lookup failed: timed out after 4s"),
                    fix: None,
                };
            }
        };
    let ips_str = addrs
        .iter()
        .map(|sa| sa.ip().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let hijacked = addrs.iter().any(|sa| match sa.ip() {
        std::net::IpAddr::V4(v4) => {
            crate::vpn_gateway_dns::ipv4_in_cidr(v4, SYNTHETIC_BENCHMARK_POOL).unwrap_or(false)
        }
        std::net::IpAddr::V6(_) => false,
    });
    if hijacked {
        GatewayCapabilityCheck {
            capability: "public_control".into(),
            state: "fail".into(),
            detail: format!(
                "SW_VPN_PUBLIC_DNS_HIJACKED: public control host {host} resolved to synthetic address ({ips_str}) inside {SYNTHETIC_BENCHMARK_POOL}."
            ),
            fix: Some(
                "Remove overly broad suffixes from Tailscale Split DNS so public domains stay off the VPN gateway."
                    .into(),
            ),
        }
    } else {
        GatewayCapabilityCheck {
            capability: "public_control".into(),
            state: "ok".into(),
            detail: format!(
                "Public control host {host} resolved outside {SYNTHETIC_BENCHMARK_POOL} ({ips_str})."
            ),
            fix: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_family_vpn::{VpnDriver, VpnMfaMode};

    fn sample_row(
        id: &str,
        state: &str,
        routing_mode: VpnRoutingMode,
        domains: &[&str],
    ) -> StoredProfileRow {
        StoredProfileRow {
            id: id.into(),
            driver: VpnDriver::OpenVpn,
            placement: "userspace".into(),
            default: false,
            state: state.into(),
            switched_off: state != "connected",
            enabled: true,
            routing_mode,
            remote: None,
            protocol: None,
            domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            routes: Vec::new(),
            dns: Vec::new(),
            synthetic_prefix: None,
            socks_addr: None,
            http_addr: None,
            mfa_mode: VpnMfaMode::Auto,
            otp_binding: None,
            password_binding: None,
            has_config_file: true,
            has_credentials: false,
            username: None,
            attempt_id: None,
            challenge_prompt: None,
            problem: None,
            local_routing_state: None,
            local_routing_problem: None,
            phase: None,
            phase_since: None,
            problem_code: None,
            next_action: None,
        }
    }

    #[test]
    fn sanitize_trace_target_strips_url_secrets_and_normalizes_hostnames() {
        let secret_url = "https://alice:TOP_SECRET_PW@Wiki.Corp.Example.:8443/private/page?token=ULTRA_SECRET#frag";
        assert_eq!(
            sanitize_trace_target(secret_url),
            Ok("wiki.corp.example".into())
        );
        assert_eq!(
            sanitize_trace_target("http://API.Internal.Example/health?x=y"),
            Ok("api.internal.example".into())
        );
        assert_eq!(
            sanitize_trace_target("  Jira.Corp.Example.  "),
            Ok("jira.corp.example".into())
        );
        assert_eq!(
            sanitize_trace_target("db.corp.example:5432"),
            Ok("db.corp.example".into())
        );
    }

    #[test]
    fn sanitize_trace_target_rejects_ips_whitespace_and_malformed_inputs_without_leaking() {
        for bad in [
            "",
            "   ",
            "https://",
            "https://user:LEAK_SECRET@/path",
            "10.42.0.1",
            "https://192.168.1.5:8443/secret?tok=LEAK_SECRET",
            "http://[::1]:8080/a",
            "bad host.example",
            "bad host.example?tok=LEAK_SECRET",
            "host.example:notaport",
            "host.example:99999",
            "host.example:0",
            "-leading.example",
            "trailing-.example",
            "double..dot.example",
            ".leading-dot.example",
            "bad_underscore.example",
            "ftp!://host.example",
            "https://user:LEAK_SECRET@bad_host.example/?api_key=LEAK_SECRET",
        ] {
            let err = sanitize_trace_target(bad).unwrap_err();
            assert!(
                !err.contains("LEAK_SECRET"),
                "error leaked secret for input {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn trace_profile_ownership_aligns_with_live_layer1_routing_precedence() {
        let rows = vec![
            sample_row(
                "corp",
                "connected",
                VpnRoutingMode::SplitGateway,
                &["corp.example"],
            ),
            sample_row(
                "corp-full",
                "connected",
                VpnRoutingMode::FullTunnel,
                &["corp.example"],
            ),
            sample_row(
                "lab",
                "disconnected",
                VpnRoutingMode::SplitGateway,
                &["lab.corp.example"],
            ),
            sample_row(
                "legacy",
                "connected",
                VpnRoutingMode::ProxyOnly,
                &["proxy.other.example"],
            ),
            sample_row(
                "off-only",
                "disconnected",
                VpnRoutingMode::SplitGateway,
                &["down.example"],
            ),
            sample_row(
                "full-only",
                "connected",
                VpnRoutingMode::FullTunnel,
                &["full.example"],
            ),
        ];

        // Connected SplitGateway wins over connected FullTunnel on the same suffix.
        let (owner, step) = trace_profile_ownership("Wiki.Corp.Example.", &rows);
        assert_eq!(owner.as_deref(), Some("corp"));
        assert_eq!(step.status, "ok");
        assert_eq!(
            step.detail,
            "Matched connected split-gateway VPN profile 'corp' (domain 'corp.example')."
        );

        // Connected SplitGateway wins over a disconnected more-specific suffix.
        let (owner, step) = trace_profile_ownership("app.lab.corp.example", &rows);
        assert_eq!(owner.as_deref(), Some("corp"));
        assert_eq!(step.status, "ok");
        assert!(step.detail.contains("split-gateway VPN profile 'corp'"));

        // Connected FullTunnel reports honest non-Layer-1 detail.
        let (owner, step) = trace_profile_ownership("app.full.example", &rows);
        assert_eq!(owner.as_deref(), Some("full-only"));
        assert_eq!(step.status, "ok");
        assert_eq!(
            step.detail,
            "Matched connected full-tunnel VPN profile 'full-only' (all traffic routed through tunnel, outside Layer 1 split DNS)."
        );

        // Proxy-only match warns that clients must use the local proxy.
        let (owner, step) = trace_profile_ownership("tool.proxy.other.example", &rows);
        assert_eq!(owner.as_deref(), Some("legacy"));
        assert_eq!(step.status, "warn");
        assert_eq!(
            step.detail,
            "Matched proxy-only VPN profile 'legacy' (domain 'proxy.other.example'); configure your client to use the local proxy instead of OS Split DNS."
        );

        // Disconnected-only match fails with connect hint.
        let (owner, step) = trace_profile_ownership("api.down.example", &rows);
        assert_eq!(owner.as_deref(), Some("off-only"));
        assert_eq!(step.status, "fail");
        assert_eq!(
            step.detail,
            "Matched disconnected VPN profile 'off-only' (domain 'down.example'); connect this profile first."
        );

        // Unmatched host warns with direct routing detail.
        let (owner, step) = trace_profile_ownership("public.unknown.example", &rows);
        assert!(owner.is_none());
        assert_eq!(step.status, "warn");
        assert!(
            step.detail
                .contains("does not match any configured VPN profile")
        );

        // Partial suffix substring must NOT falsely match.
        let (owner, _) = trace_profile_ownership("notcorp.example", &rows);
        assert!(owner.is_none());
    }
}
