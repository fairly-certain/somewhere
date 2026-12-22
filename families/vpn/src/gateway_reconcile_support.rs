//! Support helpers for `vpn.gateway.reconcile.v1`: row formatting, MagicDNS suffix
//! extraction, profile domain context loading, and Tailscale OAuth secret parsing.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::Family;
use crate::failure::{VpnFailure, reason};
use crate::gateway_ledger::{
    SplitDnsPatchPlan, normalize_domain, online_remote_gateways, plan_owned_split_dns_patch,
    validate_split_dns_suffix,
};
use crate::gateway_types::{
    GatewayBridgeStatus, GatewayPlacement, OAuthTestStatus, SplitDnsAudit, SplitDnsFinding,
};

/// Filters, normalizes, and deduplicates profile domains that are valid Split-DNS suffixes.
pub(crate) fn valid_profile_split_domains(
    profile_domains: &[String],
    magic_suffix: Option<&str>,
    vpn_remote_hosts: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = profile_domains
        .iter()
        .filter_map(|d| validate_split_dns_suffix(d, magic_suffix, vpn_remote_hosts).ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Computes the expected Split-DNS domain list for audit and the default patch target list.
pub(crate) fn default_expected_domains(
    validated_domains: &[String],
    valid_profile_domains: &[String],
    desired_placement: GatewayPlacement,
    clear_mode: bool,
) -> Vec<String> {
    if !validated_domains.is_empty() {
        validated_domains.to_vec()
    } else if !clear_mode && desired_placement != GatewayPlacement::Off {
        valid_profile_domains.to_vec()
    } else {
        Vec::new()
    }
}

/// Plans the initial ownership-checked Split-DNS patch and collects skipped-unowned findings
/// in `clear_mode` without aborting bridge teardown.
pub(crate) fn plan_initial_split_dns_patch(
    patch_domains: &[String],
    split_dns: &BTreeMap<String, Vec<String>>,
    owned_domains: &BTreeSet<String>,
    effective_ip: Option<&str>,
    clear_mode: bool,
    take_over: bool,
) -> Result<(SplitDnsPatchPlan, Vec<SplitDnsFinding>), VpnFailure> {
    let mut skipped = Vec::new();
    let plan = if !clear_mode && effective_ip.is_none() {
        SplitDnsPatchPlan::default()
    } else if clear_mode && !take_over {
        let mut owned_patch = Vec::new();
        for d in patch_domains {
            let norm = normalize_domain(d);
            if owned_domains.contains(&norm) {
                owned_patch.push(norm);
            } else if let Some(sv) = split_dns.get(&norm).filter(|v| !v.is_empty()) {
                skipped.push(SplitDnsFinding {
                    reason: "SW_VPN_SPLIT_DNS_UNOWNED_SKIPPED".into(),
                    domain: Some(norm.clone()),
                    target: Some(sv.join(", ")),
                    message: format!(
                        "Skipped clearing Split DNS for '{norm}' (points to [{}]) because it is not owned by Somewhere; re-run with take_over=true to remove it.",
                        sv.join(", ")
                    ),
                });
            }
        }
        plan_owned_split_dns_patch(&owned_patch, split_dns, owned_domains, None, false)
            .unwrap_or_default()
    } else {
        plan_owned_split_dns_patch(
            patch_domains,
            split_dns,
            owned_domains,
            effective_ip,
            take_over,
        )
        .map_err(|message| VpnFailure::Coded {
            reason: reason::SW_VPN_SPLIT_DNS_CONFLICT,
            message,
        })?
    };
    Ok((plan, skipped))
}

/// The other computer to share through: the one named, or the only one sharing now. Never this
/// computer's own node.
pub(crate) fn pick_remote_gateway(
    named: Option<String>,
    tailscale_status_json: &str,
    own_ip: Option<&str>,
) -> Result<String, VpnFailure> {
    if let Some(ip) = named.filter(|ip| own_ip != Some(ip.as_str())) {
        return Ok(ip);
    }
    let mut others = online_remote_gateways(tailscale_status_json, own_ip);
    if others.len() == 1 {
        return Ok(others.remove(0));
    }
    Err(VpnFailure::Coded {
        reason: reason::SW_VPN_NO_REMOTE_GATEWAY,
        message: if others.is_empty() {
            "No other computer on your tailnet is sharing a VPN right now.".into()
        } else {
            format!(
                "Several computers are sharing a VPN ({}). Name one with target_ip.",
                others.join(", ")
            )
        },
    })
}

pub(crate) fn build_gateway_row(
    placement: GatewayPlacement,
    audit: &SplitDnsAudit,
    bridge: &GatewayBridgeStatus,
    oauth_test: Option<&OAuthTestStatus>,
) -> Value {
    json!({
        "kind": "gateway_split_dns",
        "gateway_split_dns": {
            "placement": placement.as_str(),
            "healthy": audit.healthy,
            "active_gateway_ip": audit.active_gateway_ip,
            "active_gateway_online": audit.active_gateway_online,
            "stale_domains": audit.stale_domains,
            "findings": audit.findings,
            "bridge_running": bridge.running,
            "bridge_tailnet_ip": bridge.tailnet_ip,
            "bridge_hostname": bridge.hostname,
            "bridge_error": bridge.last_error,
            "oauth_test": oauth_test,
        }
    })
}

pub(crate) fn build_reconcile_summary(
    desired_placement: GatewayPlacement,
    dry_run: bool,
    audit: &SplitDnsAudit,
    bridge: &GatewayBridgeStatus,
    counts: (usize, usize),
    notes: (Option<String>, Option<String>),
) -> String {
    let (updated_count, cleared_count) = counts;
    let (skipped_cleanup_note, bridge_sync_note) = notes;
    if let Some(note) = skipped_cleanup_note {
        note
    } else if bridge.auth_url.is_some() {
        "Split-tunnel gateway started and is waiting for Tailscale sign-in; configure a Tailscale OAuth client with auth_keys scope (tag:sw-vpn-gw) or check helper logs.".into()
    } else if let Some(note) = bridge_sync_note {
        note
    } else if dry_run && audit.healthy {
        format!(
            "Split-Tunnel Gateway ({}) is healthy.",
            desired_placement.as_str()
        )
    } else if dry_run {
        format!(
            "Split-Tunnel Gateway ({}) audit found {} issue(s).",
            desired_placement.as_str(),
            audit.findings.len()
        )
    } else if desired_placement == GatewayPlacement::Off && cleared_count == 0 {
        "Split-tunnel gateway turned off.".into()
    } else {
        format!(
            "Reconciled Split-Tunnel Gateway placement={} (updated={updated_count}, cleared={cleared_count}).",
            desired_placement.as_str(),
        )
    }
}

pub(crate) fn extract_magic_dns_suffix(tailscale_status_json: &str) -> Option<String> {
    let doc: Value = serde_json::from_str(tailscale_status_json).ok()?;
    doc.get("MagicDNSSuffix")
        .and_then(Value::as_str)
        .map(normalize_domain)
        .filter(|s| !s.is_empty())
}

pub(crate) async fn load_profile_domain_context(family: &Family) -> (Vec<String>, Vec<String>) {
    let Some(store) = family.reach.profile_store.as_ref() else {
        return (Vec::new(), Vec::new());
    };
    let Ok(rows) = store.list().await else {
        return (Vec::new(), Vec::new());
    };
    let mut domains = Vec::new();
    let mut remotes = Vec::new();
    for row in rows {
        if row.enabled || row.state.eq_ignore_ascii_case("connected") {
            domains.extend(row.domains);
        }
        if let Some(r) = row.remote {
            remotes.push(r);
        }
    }
    (domains, remotes)
}

pub(crate) async fn resolve_oauth_binding(
    family: &Family,
    context: &str,
    binding: &str,
) -> Result<(String, String), VpnFailure> {
    let secrets = family.reach.secrets.as_ref().ok_or_else(|| {
        VpnFailure::Local(format!(
            "Updating Tailscale Split DNS requires secret binding '{binding}', but no secret reader is configured."
        ))
    })?;
    let resolved = secrets
        .resolve_binding(context, binding, None)
        .await
        .map_err(|err| {
            VpnFailure::Local(format!(
                "Tailscale OAuth secret binding '{binding}' could not be resolved: {err}"
            ))
        })?;
    let raw = resolved.bytes.as_str().map(str::trim).map_err(|_| {
        VpnFailure::Local(format!("Secret binding '{binding}' is not valid UTF-8."))
    })?;
    parse_oauth_credentials(resolved.username.as_deref(), raw)
        .map_err(|msg| VpnFailure::Local(format!("Secret binding '{binding}': {msg}")))
}

/// Parses Tailscale OAuth credentials from username+password, `client_id:client_secret`,
/// or a single-paste `tskey-client-<client_id>-<secret>`.
pub(crate) fn parse_oauth_credentials(
    username: Option<&str>,
    raw: &str,
) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if let Some(user) = username.map(str::trim).filter(|s| !s.is_empty())
        && !trimmed.is_empty()
    {
        return Ok((user.to_owned(), trimmed.to_owned()));
    }
    if let Some((id, secret)) = trimmed
        .split_once(':')
        .filter(|(i, s)| !i.trim().is_empty() && !s.trim().is_empty())
    {
        return Ok((id.trim().to_owned(), secret.trim().to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix("tskey-client-")
        && let Some((id_part, sec_part)) = rest.split_once('-')
        && !id_part.is_empty()
        && !sec_part.is_empty()
    {
        return Ok((id_part.to_owned(), trimmed.to_owned()));
    }
    Err("must hold a Tailscale OAuth secret (`tskey-client-<id>-<secret>`), `client_id:client_secret`, or username+password.".into())
}
