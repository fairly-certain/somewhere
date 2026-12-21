//! Pure CIDR containment, ACL tag readiness, URL encoding, and HTTP/OAuth error
//! sanitization helpers for [`crate::tailscale_client::TailscaleClient`].

use std::collections::BTreeSet;

use sw_family_vpn::cidr::CidrPrefix;
use sw_family_vpn::gateway_ledger::normalize_domain;
use sw_family_vpn::{GatewayCapabilityCheck, GatewayPlacement, parse_tailscale_dns_status};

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

/// Returns whether CIDR `supernet` completely contains CIDR `sub` (e.g. `198.18.0.0/16`
/// contains `198.18.0.0/20` and `198.18.16.0/20`, but does NOT contain `198.19.0.0/16`).
pub(crate) fn cidr_contains_prefix(supernet: &str, sub: &str) -> bool {
    let Ok(sup) = CidrPrefix::parse(supernet) else {
        return false;
    };
    let Ok(child) = CidrPrefix::parse(sub) else {
        return false;
    };
    sup.contains(child)
}

/// Returns whether two CIDR strings denote the exact same canonical prefix.
/// Tailscale per-device `enabledRoutes` requires an exact prefix match (a broader enabled
/// supernet such as `198.18.0.0/16` does NOT approve an advertised `198.18.0.0/20` route).
pub(crate) fn cidr_equals_prefix(a: &str, b: &str) -> bool {
    let Ok(pa) = CidrPrefix::parse(a) else {
        return false;
    };
    let Ok(pb) = CidrPrefix::parse(b) else {
        return false;
    };
    pa == pb
}

pub(crate) fn inspect_acl_tag_readiness(
    acl: &serde_json::Value,
    tag: &str,
    expected_prefix: Option<&str>,
) -> GatewayCapabilityCheck {
    // An empty array `tagOwners[tag]: []` still defines the tag in Tailscale ACLs
    // (only OAuth clients granted the tag can enroll it).
    let tag_defined = acl
        .get("tagOwners")
        .and_then(serde_json::Value::as_object)
        .and_then(|owners| owners.get(tag))
        .and_then(serde_json::Value::as_array)
        .is_some();
    if !tag_defined {
        return cap(
            "acl_tag_owner",
            "fail",
            format!(
                "Tailscale ACL `tagOwners` does not define `{tag}` (tagged gateway enrollment will fail)."
            ),
            Some(format!(
                "Add `\"tagOwners\": {{ \"{tag}\": [\"autogroup:admin\"] }}` and `\"autoApprovers\": {{ \"routes\": {{ \"198.18.0.0/16\": [\"{tag}\"] }} }}` in Tailscale Access Controls."
            )),
        );
    }
    let Some(target_prefix) = expected_prefix else {
        return cap(
            "acl_tag_owner",
            "warn",
            format!(
                "Tailscale ACL defines `{tag}` in `tagOwners`, but the active gateway synthetic prefix is unknown so `autoApprovers.routes` coverage could not be verified."
            ),
            None,
        );
    };
    let route_approved = acl
        .get("autoApprovers")
        .and_then(|a| a.get("routes"))
        .and_then(serde_json::Value::as_object)
        .is_some_and(|routes| {
            routes.iter().any(|(cidr, approvers)| {
                cidr_contains_prefix(cidr, target_prefix)
                    && approvers
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(tag)))
            })
        });
    if !route_approved {
        return cap(
            "acl_tag_owner",
            "warn",
            format!(
                "Tailscale ACL defines `{tag}` in `tagOwners`, but `autoApprovers.routes` does not auto-approve `{target_prefix}` for `{tag}`."
            ),
            Some(format!(
                "Add `\"autoApprovers\": {{ \"routes\": {{ \"198.18.0.0/16\": [\"{tag}\"] }} }}` in Tailscale Access Controls."
            )),
        );
    }
    cap(
        "acl_tag_owner",
        "ok",
        format!(
            "Tailscale ACL defines `{tag}` in `tagOwners` and auto-approves `{target_prefix}`."
        ),
        None,
    )
}

fn redact_token_value(input: &str, needle: &str, keep_prefix: bool) -> String {
    let lower = input.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(&needle_lower) {
        let start = cursor + rel;
        let val_start = start + needle.len();
        out.push_str(&input[cursor..if keep_prefix { val_start } else { start }]);
        out.push_str("[REDACTED]");
        let val_len = input[val_start..]
            .find(|c: char| {
                c == '&'
                    || c.is_whitespace()
                    || matches!(c, '"' | '\'' | ',' | ';' | '}' | ')' | ']')
            })
            .unwrap_or(input.len() - val_start);
        cursor = val_start + val_len;
    }
    out.push_str(&input[cursor..]);
    out
}

/// Parses safe JSON error fields (`error`, `error_description`, `message`) from a Tailscale
/// HTTP error response, redacts any client secret or `client_secret=`/`access_token=` form
/// echoes, and truncates safely. Non-JSON bodies are never copied into errors.
pub(crate) fn sanitize_oauth_error_body(status: u16, body: &str, secret: &str) -> String {
    let parsed = serde_json::from_str::<serde_json::Value>(body).ok();
    let mut parts: Vec<String> = Vec::new();
    if let Some(obj) = parsed.as_ref().and_then(serde_json::Value::as_object) {
        for key in ["error", "error_description", "message"] {
            if let Some(val) = obj.get(key).and_then(serde_json::Value::as_str) {
                let t = val.trim();
                if !t.is_empty() && !parts.iter().any(|p| p == t) {
                    parts.push(t.to_owned());
                }
            }
        }
    }
    if parts.is_empty() {
        return format!("HTTP {status}");
    }
    let mut s = parts.join(": ");
    s = redact_token_value(&s, "client_secret=", true);
    s = redact_token_value(&s, "access_token=", true);
    s = redact_token_value(&s, "tskey-client-", false);
    if !secret.is_empty() {
        s = s.replace(secret, "[REDACTED]");
        let encoded = percent_encode(secret);
        if !encoded.is_empty() {
            s = s.replace(&encoded, "[REDACTED]");
        }
    }
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let truncated: String = collapsed.chars().take(200).collect();
    if collapsed.chars().count() > 200 {
        format!("HTTP {status}: {truncated}...")
    } else {
        format!("HTTP {status}: {truncated}")
    }
}

pub(crate) fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Checks live Tailscale Split DNS coverage for enabled profile domains and live
/// `PrimaryRoutes` propagation of the gateway's synthetic subnet prefix.
pub(crate) fn evaluate_live_routing(
    placement: GatewayPlacement,
    gateway_ip: Option<&str>,
    advertised_prefix: Option<&str>,
    tailscale_status_json: &str,
    dns_text: &str,
    profile_domains: &[String],
) -> Vec<GatewayCapabilityCheck> {
    if placement == GatewayPlacement::Off {
        return Vec::new();
    }
    let mut checks = Vec::new();
    let expected: Vec<String> = profile_domains
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !expected.is_empty()
        && let Some(gw_ip) = gateway_ip.map(str::trim).filter(|s| !s.is_empty())
    {
        let parsed = parse_tailscale_dns_status(dns_text);
        let missing: Vec<String> = expected
            .iter()
            .filter(|d| {
                !parsed
                    .get(d.as_str())
                    .is_some_and(|sv| sv.iter().any(|ip| ip == gw_ip))
            })
            .cloned()
            .collect();
        if missing.is_empty() {
            checks.push(cap(
                "split_dns_routes",
                "ok",
                format!(
                    "Tailscale Split DNS routes all {} enabled profile domain(s) to {gw_ip}.",
                    expected.len()
                ),
                None,
            ));
        } else {
            checks.push(cap(
                "split_dns_routes",
                "fail",
                format!(
                    "SW_VPN_SPLIT_DNS_STALE: {} enabled profile domain(s) are not routed to {gw_ip} in Tailscale Split DNS ({}).",
                    missing.len(),
                    missing.join(", ")
                ),
                Some(
                    "Run `sw vpn gateway reconcile` (or click Reconcile Split DNS in Desktop)."
                        .into(),
                ),
            ));
        }
    }

    if let Some(pref) = advertised_prefix.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(tailscale_status_json)
        && doc
            .get("Peer")
            .and_then(serde_json::Value::as_object)
            .is_some()
    {
        let mut active_primary = false;
        let check_peer = |peer: &serde_json::Value| -> bool {
            peer.get("PrimaryRoutes")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .any(|r| cidr_equals_prefix(r, pref))
                })
        };
        if let Some(self_peer) = doc.get("Self") {
            active_primary |= check_peer(self_peer);
        }
        if let Some(peers) = doc.get("Peer").and_then(serde_json::Value::as_object) {
            for peer in peers.values() {
                if peer
                    .get("Online")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    active_primary |= check_peer(peer);
                }
            }
        }
        checks.push(cap(
            "live_subnet_route",
            if active_primary { "ok" } else { "fail" },
            if active_primary {
                format!("Live tailnet PrimaryRoutes carry {pref}.")
            } else {
                format!(
                    "SW_VPN_ROUTE_UNAPPROVED: {pref} is not active in live Tailscale PrimaryRoutes on this host."
                )
            },
            (!active_primary).then(|| {
                format!(
                    "Run `sw vpn gateway reconcile` (or approve exact route {pref} on the gateway device in Tailscale Admin)."
                )
            }),
        ));
    }
    checks
}

/// Picks the highest-priority failing capability fix so active routing and data-plane
/// blockers always surface ahead of optional tag-conversion checks (`auth_keys`).
pub(crate) fn select_next_action(capabilities: &[GatewayCapabilityCheck]) -> Option<String> {
    const PRIORITY: &[&str] = &[
        "gateway_state",
        "local_bridge",
        "helper_v2",
        "split_dns_routes",
        "live_subnet_route",
        "route_approved",
        "os_dns_precedence",
        "native_app_dns",
        "tls_canary",
        "public_control",
        "oauth_token",
        "dns_read",
        "dns_write",
    ];
    for name in PRIORITY {
        if let Some(c) = capabilities
            .iter()
            .find(|c| c.state == "fail" && c.capability == *name)
        {
            return c.fix.clone().or_else(|| Some(c.detail.clone()));
        }
    }
    capabilities
        .iter()
        .find(|c| c.state == "fail")
        .and_then(|c| c.fix.clone().or_else(|| Some(c.detail.clone())))
}
