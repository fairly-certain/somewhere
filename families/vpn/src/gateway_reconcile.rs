//! Anywhere-deployable Tailscale Split-Tunnel Gateway drift audit and reconciliation
//! (`vpn.gateway.reconcile.v1`).
//!
//! Works identically across Linux (`local-linux`), macOS (`local-macos`), remote gateways
//! (`remote`), or disabled (`off`). Never echoes OAuth credentials or tokens.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{EffectCall, ViewUpdate};
use sw_verb::schema::{array, object, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb, complete, declare};

use crate::failure::VpnFailure;
pub use crate::gateway_audit::{audit_split_dns, parse_tailscale_dns_status};
pub use crate::gateway_types::{
    GatewayBridgeStatus, GatewayHostSnapshot, GatewayPlacement, OAuthTestStatus, SplitDnsAudit,
    SplitDnsFinding, VpnGatewayController,
};
use crate::profile_store::validate_binding_name;
use crate::{ADAPTER, Family, RegisterError, VPN_VIEW, name, workflow};

/// Canonical capability name for Split-Tunnel Gateway audit and reconciliation.
pub const GATEWAY_RECONCILE: &str = ReconcileGateway::NAME;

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
    /// Verify the Tailscale OAuth secret binding and read Split DNS without mutating anything.
    #[serde(default)]
    pub(crate) test_oauth: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "object")]
    pub(crate) bridge: Option<GatewayBridgeStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "object")]
    pub(crate) oauth_test: Option<OAuthTestStatus>,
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
            "Switch gateway placement (off, local-linux, local-macos, remote), test Tailscale OAuth, or fix stale Tailscale Split DNS.",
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
            ("test_oauth", "When true, verify the OAuth binding against Tailscale Split DNS (read-only)."),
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
        let mut bridge = snap.bridge.clone();
        let binding_name = oauth_binding.as_deref().unwrap_or("tailscale-dns-oauth");

        if args.test_oauth {
            let effective_ip = target_ip
                .clone()
                .or_else(|| snap.active_gateway_ip.clone())
                .or_else(|| bridge.tailnet_ip.clone());
            let audit = audit_split_dns(
                &snap.tailscale_status_json,
                &split_dns,
                &args.domains,
                effective_ip.as_deref(),
                snap.advertised_prefix.as_deref(),
                snap.has_full_tunnel_shadow,
            );
            let oauth_test = match self
                .resolve_oauth_binding(call.context.as_str(), binding_name)
                .await
            {
                Ok((cid, csec)) => match controller.test_oauth(cid, csec).await {
                    Ok(count) => OAuthTestStatus {
                        ok: true,
                        binding: binding_name.to_owned(),
                        message: format!(
                            "Tailscale OAuth verified via '{binding_name}' ({count} Split DNS domain(s) on tailnet)."
                        ),
                        split_dns_domains: Some(count),
                    },
                    Err(err) => OAuthTestStatus {
                        ok: false,
                        binding: binding_name.to_owned(),
                        message: err,
                        split_dns_domains: None,
                    },
                },
                Err(err) => OAuthTestStatus {
                    ok: false,
                    binding: binding_name.to_owned(),
                    message: err.to_string(),
                    split_dns_domains: None,
                },
            };
            let summary = oauth_test.message.clone();
            let row = build_gateway_row(desired_placement, &audit, &bridge, Some(&oauth_test));
            let native = json!({
                "placement": desired_placement.as_str(),
                "dry_run": true,
                "healthy": audit.healthy,
                "oauth_ok": oauth_test.ok,
            });
            return Ok(Ran::new(
                ReconcileGatewayOutput {
                    placement: desired_placement,
                    dry_run: true,
                    updated_domains: Vec::new(),
                    cleared_domains: Vec::new(),
                    audit,
                    bridge: Some(bridge),
                    oauth_test: Some(oauth_test),
                    rows: vec![row],
                },
                native,
                summary,
            ));
        }

        let mut bridge_sync_note: Option<String> = None;
        if !args.dry_run && (args.placement.is_some() || args.clear) {
            let bridge_domains: Vec<String> = if !args.domains.is_empty() {
                args.domains.clone()
            } else {
                split_dns
                    .keys()
                    .filter(|d| *d != "ts.net" && !d.ends_with(".ts.net"))
                    .cloned()
                    .collect()
            };
            match controller
                .sync_bridge(desired_placement, bridge_domains)
                .await
            {
                Ok(st) => bridge = st,
                Err(err) => {
                    if desired_placement != GatewayPlacement::Off {
                        bridge_sync_note = Some(format!("Local gateway bridge note: {err}"));
                    }
                }
            }
        }

        let effective_ip = if desired_placement == GatewayPlacement::Off || args.clear {
            None
        } else {
            target_ip
                .clone()
                .or_else(|| bridge.tailnet_ip.clone())
                .or_else(|| snap.active_gateway_ip.clone())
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
                bridge = after.bridge.clone();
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

        let row = build_gateway_row(desired_placement, &audit, &bridge, None);
        let summary = if let Some(note) = skipped_cleanup_note {
            note
        } else if let Some(auth_url) = bridge.auth_url.as_deref() {
            format!(
                "Split-tunnel gateway started — sign in to Tailscale ({auth_url}) to finish joining your tailnet, then click Reconcile."
            )
        } else if let Some(note) = bridge_sync_note {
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
            "bridge_running": bridge.running,
        });
        Ok(Ran::new(
            ReconcileGatewayOutput {
                placement: desired_placement,
                dry_run: args.dry_run,
                updated_domains,
                cleared_domains,
                audit,
                bridge: Some(bridge),
                oauth_test: None,
                rows: vec![row],
            },
            native,
            summary,
        ))
    }
}

fn build_gateway_row(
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
            "bridge_auth_url": bridge.auth_url,
            "bridge_hostname": bridge.hostname,
            "bridge_error": bridge.last_error,
            "oauth_test": oauth_test,
        }
    })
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
