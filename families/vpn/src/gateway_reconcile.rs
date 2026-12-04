//! Anywhere-deployable Tailscale Split-Tunnel Gateway drift audit and reconciliation
//! (`vpn.gateway.reconcile.v1`).
//!
//! Works identically across Linux (`local-linux`), macOS (`local-macos`), remote gateways
//! (`remote`), or disabled (`off`). Never echoes OAuth credentials or tokens.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{EffectCall, EffectFuture, ViewUpdate};
use sw_verb::schema::{array, object, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb, complete, declare};

use crate::failure::{VpnFailure, reason};
use crate::profile_store::validate_binding_name;
use crate::{ADAPTER, Family, RegisterError, VPN_VIEW, name, workflow};

/// Canonical capability name for Split-Tunnel Gateway audit and reconciliation.
pub const GATEWAY_RECONCILE: &str = ReconcileGateway::NAME;

/// Where the optional Tailscale Split-Tunnel Gateway runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "kebab-case")]
pub enum GatewayPlacement {
    /// Disabled (default — 100% opt-in).
    #[default]
    #[serde(alias = "none")]
    Off,
    /// Local Linux host (`sw-vpn-gw` netns + host `tsnet` dial bridge).
    #[serde(alias = "local_linux")]
    LocalLinux,
    /// Local macOS host (`utun`/userspace + host `tsnet`).
    #[serde(alias = "local_macos", alias = "native")]
    LocalMacos,
    /// Remote host or cloud VM.
    Remote,
}

impl GatewayPlacement {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::LocalLinux => "local-linux",
            Self::LocalMacos => "local-macos",
            Self::Remote => "remote",
        }
    }
}

/// One typed Split-DNS or route-isolation drift finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsFinding {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub message: String,
}

/// Result of auditing local Tailscale peer status and Split DNS routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsAudit {
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_gateway_ip: Option<String>,
    pub active_gateway_online: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<SplitDnsFinding>,
}

/// Snapshot of host-level Tailscale and gateway state read by the composition root.
#[derive(Debug, Clone, Default)]
pub struct GatewayHostSnapshot {
    pub placement: GatewayPlacement,
    pub active_gateway_ip: Option<String>,
    pub advertised_prefix: Option<String>,
    pub tailscale_status_json: String,
    pub dns_status_text: String,
    pub has_full_tunnel_shadow: bool,
}

/// Composition-root adapter for reading local Tailscale state, persisting gateway
/// placement, and patching Tailscale Split DNS with secret-brokered OAuth credentials.
pub trait VpnGatewayController: Send + Sync + fmt::Debug {
    fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>>;

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>>;

    fn patch_split_dns(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>>;
}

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

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ReconcileGatewayArguments {
    /// Desired gateway placement (`off`, `local-linux`, `local-macos`, `remote`).
    #[serde(default)]
    pub(crate) placement: Option<GatewayPlacement>,
    /// Domains to point at `target_ip` (or clear when `clear=true` or `placement=off`).
    #[serde(default)]
    pub(crate) domains: Vec<String>,
    /// Active gateway Tailscale IPv4 address for Split DNS nameserver updates.
    #[serde(default)]
    pub(crate) target_ip: Option<String>,
    /// When true, clear Split DNS entries for the targeted or stale domains.
    #[serde(default)]
    pub(crate) clear: bool,
    /// Named secret binding carrying Tailscale OAuth credentials (`client_id:client_secret` or username+password).
    #[serde(default)]
    pub(crate) oauth_binding: Option<String>,
    /// Audit only without mutating placement or Tailscale Split DNS.
    #[serde(default)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ReconcileGatewayOutput {
    pub(crate) placement: GatewayPlacement,
    pub(crate) dry_run: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) updated_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cleared_domains: Vec<String>,
    #[schemars(schema_with = "object")]
    pub(crate) audit: SplitDnsAudit,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

/// `vpn.gateway.reconcile.v1`.
pub(crate) struct ReconcileGateway {
    pub(crate) family: Arc<Family>,
}

impl Verb for ReconcileGateway {
    const NAME: &'static str = "vpn.gateway.reconcile.v1";
    type Input = ReconcileGatewayArguments;
    type Output = ReconcileGatewayOutput;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Audit or reconcile optional Tailscale Split-Tunnel Gateway placement and Split DNS.",
            "Switch gateway placement (off, local-linux, local-macos, remote) or fix stale Tailscale Split DNS.",
        )
        .prerequisite("Tailscale status is readable on this host (and an OAuth binding is set for DNS writes)", None)
        .example(json!({"dry_run": true}))
        .arguments(&[
            ("placement", "Desired gateway placement: off, local-linux, local-macos, or remote."),
            ("domains", "Split-DNS domains to point at target_ip or clear."),
            ("target_ip", "Active gateway Tailscale IPv4 address for Split DNS updates."),
            ("clear", "When true, clear Split DNS entries for the targeted or stale domains."),
            ("oauth_binding", "Named secret binding with Tailscale OAuth client credentials."),
            ("dry_run", "When true, audit Split DNS drift without making changes."),
        ])
    }

    async fn run(
        &self,
        args: ReconcileGatewayArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ReconcileGatewayOutput>, VpnFailure> {
        let controller = self
            .family
            .reach
            .gateway_controller
            .as_ref()
            .ok_or_else(|| {
                VpnFailure::Control(
                    "gateway reconciliation controller is not enabled on this daemon".into(),
                )
            })?;
        let oauth_binding = args
            .oauth_binding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(validate_binding_name)
            .transpose()
            .map_err(VpnFailure::RuleArguments)?;
        let target_ip = args
            .target_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ip) = target_ip.as_deref()
            && ip.parse::<IpAddr>().is_err()
        {
            return Err(VpnFailure::RuleArguments(format!(
                "invalid target_ip {ip:?}: expected an IP address"
            )));
        }

        let snap = controller
            .read_snapshot()
            .await
            .map_err(VpnFailure::Control)?;
        let split_dns = parse_tailscale_dns_status(&snap.dns_status_text);
        let desired_placement = args.placement.unwrap_or(snap.placement);
        let effective_ip = if desired_placement == GatewayPlacement::Off || args.clear {
            None
        } else {
            target_ip.clone().or_else(|| snap.active_gateway_ip.clone())
        };

        let mut audit = audit_split_dns(
            &snap.tailscale_status_json,
            &split_dns,
            &args.domains,
            effective_ip.as_deref(),
            snap.advertised_prefix.as_deref(),
            snap.has_full_tunnel_shadow,
        );

        let mut updated_domains = Vec::new();
        let mut cleared_domains = Vec::new();
        let mut patch: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let clear_mode = args.clear || desired_placement == GatewayPlacement::Off;
        let patch_domains: Vec<String> = if !args.domains.is_empty() {
            args.domains.clone()
        } else if clear_mode {
            audit.stale_domains.clone()
        } else {
            Vec::new()
        };

        for raw in patch_domains {
            let domain = raw.trim().trim_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            if clear_mode {
                patch.insert(domain.clone(), Vec::new());
                cleared_domains.push(domain);
            } else if let Some(ip) = effective_ip.as_deref() {
                patch.insert(domain.clone(), vec![ip.to_owned()]);
                updated_domains.push(domain);
            }
        }
        updated_domains.sort();
        updated_domains.dedup();
        cleared_domains.sort();
        cleared_domains.dedup();

        let mut skipped_cleanup_note: Option<String> = None;

        if !args.dry_run {
            let binding_name = oauth_binding.as_deref().unwrap_or("tailscale-dns-oauth");
            let persist = args.placement.is_some() || target_ip.is_some() || args.clear;
            let creds = if patch.is_empty() {
                None
            } else {
                match self
                    .resolve_oauth_binding(call.context.as_str(), binding_name)
                    .await
                {
                    Ok(c) => Some(c),
                    Err(_) if desired_placement == GatewayPlacement::Off && !args.clear => {
                        let remaining = cleared_domains.len();
                        cleared_domains.clear();
                        skipped_cleanup_note = Some(format!(
                            "Split-tunnel gateway turned off. {remaining} stale Tailscale Split DNS entry(s) still exist; bind '{binding_name}' in Secrets to clear them automatically."
                        ));
                        None
                    }
                    Err(err) => return Err(err),
                }
            };
            if persist {
                controller
                    .persist_placement(desired_placement, effective_ip.clone())
                    .await
                    .map_err(VpnFailure::Local)?;
            }
            if let Some((client_id, client_secret)) = creds {
                controller
                    .patch_split_dns(client_id, client_secret, patch)
                    .await
                    .map_err(VpnFailure::Local)?;
                let after = controller
                    .read_snapshot()
                    .await
                    .map_err(VpnFailure::Local)?;
                let after_dns = parse_tailscale_dns_status(&after.dns_status_text);
                audit = audit_split_dns(
                    &after.tailscale_status_json,
                    &after_dns,
                    &args.domains,
                    effective_ip.as_deref(),
                    after.advertised_prefix.as_deref(),
                    after.has_full_tunnel_shadow,
                );
            }
        }

        let row = json!({
            "kind": "gateway_split_dns",
            "gateway_split_dns": {
                "placement": desired_placement.as_str(),
                "healthy": audit.healthy,
                "active_gateway_ip": audit.active_gateway_ip,
                "active_gateway_online": audit.active_gateway_online,
                "stale_domains": audit.stale_domains,
                "findings": audit.findings,
            }
        });
        let summary = if let Some(note) = skipped_cleanup_note {
            note
        } else if args.dry_run && audit.healthy {
            format!(
                "Split-Tunnel Gateway ({}) is healthy.",
                desired_placement.as_str()
            )
        } else if args.dry_run {
            format!(
                "Split-Tunnel Gateway ({}) audit found {} issue(s).",
                desired_placement.as_str(),
                audit.findings.len()
            )
        } else if desired_placement == GatewayPlacement::Off && cleared_domains.is_empty() {
            "Split-tunnel gateway turned off.".into()
        } else {
            format!(
                "Reconciled Split-Tunnel Gateway placement={} (updated={}, cleared={}).",
                desired_placement.as_str(),
                updated_domains.len(),
                cleared_domains.len()
            )
        };
        let native = json!({
            "placement": desired_placement.as_str(),
            "dry_run": args.dry_run,
            "healthy": audit.healthy,
            "findings": audit.findings.len(),
            "updated_domains": updated_domains.len(),
            "cleared_domains": cleared_domains.len(),
        });
        Ok(Ran::new(
            ReconcileGatewayOutput {
                placement: desired_placement,
                dry_run: args.dry_run,
                updated_domains,
                cleared_domains,
                audit,
                rows: vec![row],
            },
            native,
            summary,
        ))
    }
}

impl ReconcileGateway {
    async fn resolve_oauth_binding(
        &self,
        context: &str,
        binding: &str,
    ) -> Result<(String, String), VpnFailure> {
        let secrets = self.family.reach.secrets.as_ref().ok_or_else(|| {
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
        if let Some(user) = resolved
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok((user.to_owned(), raw.to_owned()));
        }
        if let Some((id, secret)) = raw
            .split_once(':')
            .filter(|(i, s)| !i.trim().is_empty() && !s.trim().is_empty())
        {
            return Ok((id.trim().to_owned(), secret.trim().to_owned()));
        }
        Err(VpnFailure::Local(format!(
            "Secret binding '{binding}' must hold username+password or 'client_id:client_secret'."
        )))
    }
}

/// Registers `vpn.gateway.reconcile.v1` and connects its row output into `sw://views/vpn`.
pub(crate) fn register_reconcile(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            ReconcileGateway {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(45);
            o.leases = workflow("vpn-gateway-reconcile", SignedDuration::from_mins(2));
            o.publishes = vec![VPN_VIEW.into(), "operation".into()];
        }),
    )?);
    if composer.folds(VPN_VIEW) {
        composer.update(
            VPN_VIEW,
            ViewUpdate {
                capability: name(ReconcileGateway::NAME)?,
                rows: "/rows".into(),
                whole: false,
            },
        );
    }
    Ok(())
}
