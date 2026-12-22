//! Anywhere-deployable Tailscale Split-Tunnel Gateway drift audit and reconciliation
//! (`vpn.gateway.reconcile.v1`).
//!
//! Works identically across Linux (`local-linux`), macOS (`local-macos`), remote gateways
//! (`remote`), or disabled (`off`). Never echoes OAuth credentials or tokens.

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

use crate::failure::{VpnFailure, reason};
pub use crate::gateway_audit::{audit_split_dns, parse_tailscale_dns_status};
use crate::gateway_ledger::{
    LOCAL_GATEWAY_TAG, SplitDnsLedger, normalize_domain, online_remote_gateways,
    plan_owned_split_dns_patch, validate_split_dns_suffix,
};
use crate::gateway_reconcile_support::{
    build_gateway_row, build_reconcile_summary, default_expected_domains, extract_magic_dns_suffix,
    load_profile_domain_context, plan_initial_split_dns_patch, resolve_oauth_binding,
    valid_profile_split_domains,
};
pub use crate::gateway_types::{
    BridgeSyncOptions, GatewayBridgeStatus, GatewayHostSnapshot, GatewayPlacement, OAuthTestStatus,
    SplitDnsAudit, SplitDnsFinding, VpnGatewayController,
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
    /// Explicitly adopt a Split DNS domain currently pointing at another nameserver.
    #[serde(default)]
    pub(crate) take_over: bool,
    /// Re-authenticate the local gateway node using a fresh `tag:sw-vpn-gw` auth key
    /// (useful for converting an older user-owned gateway node to a tagged non-expiring node).
    #[serde(default)]
    pub(crate) reauthenticate_tagged: bool,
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
            ("take_over", "When true, explicitly adopt a Split DNS domain currently pointing at another nameserver."),
            ("reauthenticate_tagged", "When true, re-authenticate the local gateway node with a fresh tag:sw-vpn-gw auth key."),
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
        let magic_suffix = extract_magic_dns_suffix(&snap.tailscale_status_json);

        let (profile_domains, vpn_remote_hosts) = load_profile_domain_context(&self.family).await;
        let mut validated_domains = Vec::with_capacity(args.domains.len());
        for raw in &args.domains {
            let clean = validate_split_dns_suffix(raw, magic_suffix.as_deref(), &vpn_remote_hosts)
                .map_err(|message| VpnFailure::Coded {
                    reason: reason::SW_VPN_INVALID_DOMAIN,
                    message,
                })?;
            validated_domains.push(clean);
        }
        validated_domains.sort();
        validated_domains.dedup();

        let valid_profile_domains = valid_profile_split_domains(
            &profile_domains,
            magic_suffix.as_deref(),
            &vpn_remote_hosts,
        );
        let clear_mode = args.clear || desired_placement == GatewayPlacement::Off;
        let expected_domains = default_expected_domains(
            &validated_domains,
            &valid_profile_domains,
            desired_placement,
            clear_mode,
        );

        let mut ledger = SplitDnsLedger {
            owned_domains: snap.owned_domains.clone(),
            seeded: snap.ledger_seeded,
            ..SplitDnsLedger::default()
        };
        let was_seeded = ledger.seeded;
        ledger.seed_if_needed(
            &profile_domains,
            &split_dns,
            bridge
                .tailnet_ip
                .as_deref()
                .or(snap.active_gateway_ip.as_deref()),
        );
        if !was_seeded && ledger.seeded && !args.dry_run {
            let _ = controller
                .persist_owned_domains(ledger.owned_domains.clone(), true)
                .await;
        }

        if args.test_oauth {
            let effective_ip = target_ip
                .clone()
                .or_else(|| bridge.tailnet_ip.clone())
                .or_else(|| snap.active_gateway_ip.clone());
            let audit = audit_split_dns(
                &snap.tailscale_status_json,
                &split_dns,
                &expected_domains,
                effective_ip.as_deref(),
                snap.advertised_prefix.as_deref(),
                snap.has_full_tunnel_shadow,
            );
            let oauth_test = match resolve_oauth_binding(
                &self.family,
                call.context.as_str(),
                binding_name,
            )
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

        let is_local_placement = matches!(
            desired_placement,
            GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos
        );
        // Choosing another computer stops this one's node. Name the other node first: pointing the
        // tailnet's DNS at the node about to stop would take work sites away from every device.
        let own_ip = bridge.tailnet_ip.clone();
        let target_ip = if desired_placement == GatewayPlacement::Remote
            && args.placement.is_some()
            && !clear_mode
            && !args.dry_run
        {
            let named = target_ip.filter(|ip| own_ip.as_ref() != Some(ip));
            let mut others = online_remote_gateways(&snap.tailscale_status_json, own_ip.as_deref());
            let chosen = named.or_else(|| (others.len() == 1).then(|| others.remove(0)));
            Some(chosen.ok_or_else(|| VpnFailure::Coded {
                reason: reason::SW_VPN_NO_REMOTE_GATEWAY,
                message: if others.is_empty() {
                    "No other computer on your tailnet is sharing a VPN right now.".into()
                } else {
                    format!(
                        "Several computers are sharing a VPN ({}). Name one with target_ip.",
                        others.join(", ")
                    )
                },
            })?)
        } else {
            target_ip
        };

        let mut bridge_sync_note: Option<String> = None;
        let mut bridge_sync_ok = true;
        let cached_oauth = if !args.dry_run && !clear_mode {
            resolve_oauth_binding(&self.family, call.context.as_str(), binding_name)
                .await
                .ok()
        } else {
            None
        };
        // When turning ON, start/sync the local bridge BEFORE patching Split DNS so we
        // have a live tailnet_ip. Mint a single-use pre-authorized `tag:sw-vpn-gw` auth
        // key when joining fresh or converting a legacy user-owned node.
        if !args.dry_run && !clear_mode && (args.placement.is_some() || args.reauthenticate_tagged)
        {
            let bridge_domains: Vec<String> = if !validated_domains.is_empty() {
                validated_domains.clone()
            } else {
                valid_profile_domains.clone()
            };
            let minted_key = if is_local_placement
                && (bridge.tailnet_ip.is_none() || args.reauthenticate_tagged)
            {
                if let Some((ref cid, ref csec)) = cached_oauth {
                    match controller
                        .mint_tagged_auth_key(
                            cid.clone(),
                            csec.clone(),
                            LOCAL_GATEWAY_TAG.to_owned(),
                        )
                        .await
                    {
                        Ok(key) => Some(key),
                        Err(err) if args.reauthenticate_tagged => {
                            return Err(VpnFailure::Local(format!(
                                "Refusing to re-authenticate local gateway node because minting a {LOCAL_GATEWAY_TAG} auth key failed: {err}"
                            )));
                        }
                        Err(_) => None,
                    }
                } else if args.reauthenticate_tagged {
                    return Err(VpnFailure::Local(format!(
                        "Re-authenticating as {LOCAL_GATEWAY_TAG} requires Tailscale OAuth secret binding '{binding_name}' with `auth_keys` scope."
                    )));
                } else {
                    None
                }
            } else {
                None
            };
            let sync_opts = BridgeSyncOptions {
                domains: bridge_domains,
                reauth: args.reauthenticate_tagged && minted_key.is_some(),
                auth_key: minted_key,
                synthetic_prefix: snap.advertised_prefix.clone(),
                hostname: None,
            };
            match controller
                .sync_bridge_with_options(desired_placement, sync_opts)
                .await
            {
                Ok(st) => bridge = st,
                Err(err) => {
                    bridge_sync_ok = false;
                    bridge_sync_note = Some(format!("Local gateway bridge note: {err}"));
                }
            }
        }
        // Best-effort automatic subnet route approval when OAuth client has `devices:routes` write
        // and the running bridge reports a live synthetic prefix after a successful sync.
        if !args.dry_run
            && !clear_mode
            && is_local_placement
            && bridge_sync_ok
            && bridge.running
            && let Some(ref ip) = bridge.tailnet_ip
            && let Some(ref pref) = bridge.synthetic_prefix
            && let Some((ref cid, ref csec)) = cached_oauth
        {
            let _ = controller
                .try_approve_device_route(cid.clone(), csec.clone(), ip.clone(), pref.clone())
                .await;
        }

        // Never fall back to a stale `snap.active_gateway_ip` for local placements when the
        // bridge does not have a live Tailscale IP (prevents pointing the tailnet at a dead IP).
        let effective_ip = if clear_mode {
            None
        } else if is_local_placement {
            target_ip.clone().or_else(|| bridge.tailnet_ip.clone())
        } else {
            target_ip.clone().or_else(|| {
                snap.active_gateway_ip
                    .clone()
                    .filter(|ip| own_ip.as_ref() != Some(ip))
            })
        };

        if !args.dry_run
            && !clear_mode
            && is_local_placement
            && effective_ip.is_none()
            && bridge.auth_url.is_none()
            && (!validated_domains.is_empty() || args.placement.is_some())
        {
            let detail = bridge_sync_note
                .or_else(|| bridge.last_error.clone())
                .unwrap_or_else(|| {
                    "Local Split-Tunnel Gateway bridge has no Tailscale IP yet".into()
                });
            return Err(VpnFailure::Coded {
                reason: reason::SW_VPN_BRIDGE_NOT_READY,
                message: detail,
            });
        }

        let mut audit = audit_split_dns(
            &snap.tailscale_status_json,
            &split_dns,
            &expected_domains,
            effective_ip.as_deref(),
            snap.advertised_prefix.as_deref(),
            snap.has_full_tunnel_shadow,
        );

        // Only clear domains we own (or stale domains that match our profiles).
        let patch_domains: Vec<String> = if !validated_domains.is_empty() {
            validated_domains.clone()
        } else if clear_mode {
            if !ledger.owned_domains.is_empty() {
                ledger.owned_domains.iter().cloned().collect()
            } else {
                audit
                    .stale_domains
                    .iter()
                    .filter(|d| {
                        let norm = normalize_domain(d);
                        profile_domains.iter().any(|p| normalize_domain(p) == norm)
                    })
                    .cloned()
                    .collect()
            }
        } else {
            expected_domains.clone()
        };

        let (initial_plan, skipped_unowned_findings) = plan_initial_split_dns_patch(
            &patch_domains,
            &split_dns,
            &ledger.owned_domains,
            effective_ip.as_deref(),
            clear_mode,
            args.take_over,
        )?;
        audit.findings.extend(skipped_unowned_findings);
        let patch = initial_plan.patch;
        let mut updated_domains = initial_plan.updated;
        let mut cleared_domains = initial_plan.cleared;

        let mut skipped_cleanup_note: Option<String> = None;

        if !args.dry_run {
            let persist = args.placement.is_some() || target_ip.is_some() || args.clear;
            let creds = if patch.is_empty() {
                None
            } else {
                match resolve_oauth_binding(&self.family, call.context.as_str(), binding_name).await
                {
                    Ok(c) => Some(c),
                    Err(_) if desired_placement == GatewayPlacement::Off && !args.clear => {
                        let remaining = cleared_domains.len();
                        cleared_domains.clear();
                        skipped_cleanup_note = Some(format!(
                            "Split-tunnel gateway turned off. {remaining} owned Tailscale Split DNS entry(s) still exist; bind '{binding_name}' in Secrets to clear them automatically."
                        ));
                        None
                    }
                    Err(_)
                        if validated_domains.is_empty()
                            && args.placement.is_some()
                            && !clear_mode =>
                    {
                        let pending = updated_domains.len();
                        updated_domains.clear();
                        skipped_cleanup_note = Some(format!(
                            "Split-tunnel gateway enabled, but {pending} profile domain(s) were not published to Tailscale Split DNS because '{binding_name}' is not bound yet."
                        ));
                        None
                    }
                    Err(err) => return Err(err),
                }
            };

            if let Some((client_id, client_secret)) = creds {
                // Re-check ownership against authoritative Tailscale API Split DNS when available.
                let api_dns = controller
                    .read_split_dns_api(client_id.clone(), client_secret.clone())
                    .await
                    .ok()
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| split_dns.clone());
                let verified_domains: Vec<String> = if clear_mode && !args.take_over {
                    patch_domains
                        .iter()
                        .map(|d| normalize_domain(d))
                        .filter(|d| ledger.owned_domains.contains(d))
                        .collect()
                } else {
                    patch_domains.clone()
                };
                let verified = plan_owned_split_dns_patch(
                    &verified_domains,
                    &api_dns,
                    &ledger.owned_domains,
                    effective_ip.as_deref(),
                    args.take_over,
                )
                .map_err(|message| VpnFailure::Coded {
                    reason: reason::SW_VPN_SPLIT_DNS_CONFLICT,
                    message,
                })?;
                updated_domains = verified.updated;
                cleared_domains = verified.cleared;
                if !verified.patch.is_empty() {
                    controller
                        .patch_split_dns(client_id, client_secret, verified.patch)
                        .await
                        .map_err(VpnFailure::Local)?;
                    if clear_mode && !cleared_domains.is_empty() {
                        controller
                            .wait_split_dns_withdrawn(cleared_domains.clone())
                            .await;
                    }
                    for d in &updated_domains {
                        ledger.owned_domains.insert(d.clone());
                    }
                    for d in &cleared_domains {
                        ledger.owned_domains.remove(d);
                    }
                    controller
                        .persist_owned_domains(ledger.owned_domains.clone(), true)
                        .await
                        .map_err(VpnFailure::Local)?;
                }
            }

            // P0b: stop local bridge AFTER Split DNS withdrawal completes.
            if clear_mode
                && (args.placement.is_some() || args.clear)
                && let Ok(st) = controller
                    .sync_bridge(GatewayPlacement::Off, Vec::new())
                    .await
            {
                bridge = st;
            }

            if persist {
                controller
                    .persist_placement(desired_placement, effective_ip.clone())
                    .await
                    .map_err(VpnFailure::Local)?;
            }

            if !updated_domains.is_empty() || !cleared_domains.is_empty() {
                let after = controller
                    .read_snapshot()
                    .await
                    .map_err(VpnFailure::Local)?;
                bridge = after.bridge.clone();
                let after_dns = parse_tailscale_dns_status(&after.dns_status_text);
                audit = audit_split_dns(
                    &after.tailscale_status_json,
                    &after_dns,
                    &expected_domains,
                    effective_ip.as_deref(),
                    after.advertised_prefix.as_deref(),
                    after.has_full_tunnel_shadow,
                );
            }
        }

        let row = build_gateway_row(desired_placement, &audit, &bridge, None);
        let summary = build_reconcile_summary(
            desired_placement,
            args.dry_run,
            &audit,
            &bridge,
            (updated_domains.len(), cleared_domains.len()),
            (skipped_cleanup_note, bridge_sync_note),
        );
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
