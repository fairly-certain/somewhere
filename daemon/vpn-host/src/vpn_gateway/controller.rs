//! [`VpnGatewayController`] trait implementation for [`super::HostVpnGatewayController`].

use std::collections::{BTreeMap, BTreeSet};

use jiff::SignedDuration;
use serde_json::json;
use sw_kernel_types::EffectFuture;
use sw_vpn_types::gateway_ledger::{GATEWAY_STATE_SCHEMA_VERSION, allocate_local_gateway_slot};
use sw_vpn_types::{
    BridgeSyncOptions, GatewayBridgeStatus, GatewayCapabilityCheck, GatewayHostSnapshot,
    GatewayPlacement, GatewayVerifyOptions, GatewayVerifyReport, VpnGatewayController,
    VpnProfileStore, parse_tailscale_dns_status,
};

use super::HostVpnGatewayController;
use crate::tailscale_helpers::{evaluate_live_routing, select_next_action};
use crate::vpn_gateway_dns::{
    DnsExpectation, collect_gateway_owned_domains, select_active_gateway_target,
};
use crate::vpn_gateway_netd::{
    HelperGatewayResponse, StoredGatewayState, apply_placement_update, query_bridge_raw,
};
use crate::vpn_gateway_probes::{compute_verdicts, evaluate_local_bridge, run_reachability_probes};
use crate::vpn_profiles_helper::evaluate_helper_version_response;

impl VpnGatewayController for HostVpnGatewayController {
    fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>> {
        Box::pin(async move {
            let state = self.load_state_strict()?;
            let (status_json, dns_text, shadow, bridge_res) = tokio::join!(
                self.run_tailscale(&["status", "--json"]),
                self.run_tailscale(&["dns", "status"]),
                self.detect_full_tunnel_shadow(),
                self.query_bridge("GET", "/v1/gateway", None, 2),
            );
            let bridge = bridge_res.unwrap_or_default();
            let (active_ip, advertised_prefix) = select_active_gateway_target(
                state.placement,
                state.active_gateway_ip.as_deref(),
                state.advertised_prefix.as_deref(),
                &bridge,
            );
            Ok(GatewayHostSnapshot {
                placement: state.placement,
                active_gateway_ip: active_ip,
                advertised_prefix,
                tailscale_status_json: status_json,
                dns_status_text: dns_text,
                has_full_tunnel_shadow: shadow,
                bridge,
                owned_domains: state.owned_domains,
                ledger_seeded: state.ledger_seeded,
            })
        })
    }

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.load_state_strict()?;
            let live_prefix = match placement {
                GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos => self
                    .query_bridge("GET", "/v1/gateway", None, 2)
                    .await
                    .ok()
                    .filter(|b| {
                        b.running
                            && match (&target_ip, &b.tailnet_ip) {
                                (Some(want), Some(got)) => want.trim() == got.trim(),
                                (None, Some(_)) => true,
                                _ => false,
                            }
                    })
                    .and_then(|b| b.synthetic_prefix),
                GatewayPlacement::Remote | GatewayPlacement::Off => None,
            };
            apply_placement_update(&mut state, placement, target_ip, live_prefix);
            self.save_state(&state)
        })
    }

    fn persist_owned_domains(
        &self,
        owned: BTreeSet<String>,
        seeded: bool,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut state = self.load_state_strict()?;
            state.schema_version = GATEWAY_STATE_SCHEMA_VERSION;
            state.owned_domains = owned;
            state.ledger_seeded = seeded;
            self.save_state(&state)
        })
    }

    fn read_split_dns_api(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
    ) -> EffectFuture<'_, Result<BTreeMap<String, Vec<String>>, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts.get_split_dns(&token).await.map_err(|(code, msg)| {
                format!("Tailscale Split DNS read returned HTTP {code}: {msg}")
            })
        })
    }

    fn wait_split_dns_withdrawn(&self, domains: Vec<String>) -> EffectFuture<'_, ()> {
        Box::pin(async move {
            if domains.is_empty() {
                return;
            }
            for _ in 0..8 {
                let text = self.run_tailscale(&["dns", "status"]).await;
                let parsed = parse_tailscale_dns_status(&text);
                if domains
                    .iter()
                    .all(|d| parsed.get(d).is_none_or(Vec::is_empty))
                {
                    return;
                }
                self.clock.sleep(SignedDuration::from_millis(250)).await;
            }
        })
    }

    fn sync_bridge(
        &self,
        placement: GatewayPlacement,
        domains: Vec<String>,
    ) -> EffectFuture<'_, Result<GatewayBridgeStatus, String>> {
        self.sync_bridge_with_options(
            placement,
            BridgeSyncOptions {
                domains,
                ..BridgeSyncOptions::default()
            },
        )
    }

    fn sync_bridge_with_options(
        &self,
        placement: GatewayPlacement,
        opts: BridgeSyncOptions,
    ) -> EffectFuture<'_, Result<GatewayBridgeStatus, String>> {
        Box::pin(async move {
            let is_local_for_this_host = (cfg!(target_os = "macos")
                && placement == GatewayPlacement::LocalMacos)
                || (cfg!(target_os = "linux") && placement == GatewayPlacement::LocalLinux);
            if !is_local_for_this_host {
                return match self.query_bridge("POST", "/v1/gateway/stop", None, 4).await {
                    Ok(st) => Ok(st),
                    Err(_) => Ok(GatewayBridgeStatus::default()),
                };
            }
            let live_socket = match self.find_live_socket().await {
                Some(sock) => sock,
                None => {
                    let _ = self.profile_store.ensure_backend_running().await?;
                    self.resolve_live_socket().await
                }
            };
            let mut body = json!({ "domains": opts.domains });
            if let Some(key) = opts.auth_key.filter(|s| !s.trim().is_empty()) {
                body["auth_key"] = json!(key);
            }
            if opts.reauth {
                body["reauth"] = json!(true);
            }
            let startup_prefix = match opts.synthetic_prefix.filter(|s| !s.trim().is_empty()) {
                Some(pref) => Some(pref),
                None => {
                    let status_json = self.run_tailscale(&["status", "--json"]).await;
                    Some(allocate_local_gateway_slot(&status_json, None, None))
                }
            };
            if let Some(pref) = startup_prefix {
                body["synthetic_prefix"] = json!(pref);
            }
            if let Some(host) = opts.hostname.filter(|s| !s.trim().is_empty()) {
                body["hostname"] = json!(host);
            }
            let payload = serde_json::to_vec(&body)
                .map_err(|e| format!("encode gateway start request: {e}"))?;
            let timeout_secs = if opts.reauth { 60 } else { 15 };
            query_bridge_raw(
                self.profile_store.http.as_ref(),
                live_socket,
                "POST",
                "/v1/gateway/start",
                Some(payload),
                timeout_secs,
            )
            .await
            .map(HelperGatewayResponse::into_status)
        })
    }

    fn mint_tagged_auth_key(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        tag: String,
    ) -> EffectFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts
                .mint_tagged_auth_key(&token, &tag, 300)
                .await
                .map_err(|(code, msg)| {
                    format!("Tailscale auth key mint returned HTTP {code}: {msg}")
                })
        })
    }

    fn try_approve_device_route(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        gateway_ip: String,
        prefix: String,
    ) -> EffectFuture<'_, Result<bool, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts
                .try_approve_device_route(&token, &gateway_ip, &prefix)
                .await
        })
    }

    fn patch_split_dns(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            self.ts
                .patch_split_dns(&token, &patch)
                .await
                .map_err(|(code, msg)| {
                    format!("tailscale Split DNS PATCH returned HTTP {code}: {msg}")
                })
        })
    }

    fn test_oauth(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
    ) -> EffectFuture<'_, Result<usize, String>> {
        Box::pin(async move {
            let token = self
                .ts
                .exchange_oauth_token(&oauth_client_id, &oauth_client_secret)
                .await?;
            match self.ts.get_split_dns(&token).await {
                Ok(domains) => Ok(domains.len()),
                Err((code, msg)) => {
                    let scope_hint = if code == 401 || code == 403 {
                        " — ensure the Tailscale OAuth client has 'DNS: Write' scope"
                    } else {
                        ""
                    };
                    Err(format!(
                        "Tailscale Split DNS read returned HTTP {code}: {msg}{scope_hint}"
                    ))
                }
            }
        })
    }

    fn verify_gateway(
        &self,
        oauth: Option<(String, String)>,
        tag: String,
    ) -> EffectFuture<'_, Result<GatewayVerifyReport, String>> {
        self.verify_gateway_with_options(oauth, tag, GatewayVerifyOptions::default())
    }

    fn verify_gateway_with_options(
        &self,
        oauth: Option<(String, String)>,
        tag: String,
        options: GatewayVerifyOptions,
    ) -> EffectFuture<'_, Result<GatewayVerifyReport, String>> {
        Box::pin(async move {
            let mut capabilities = Vec::new();
            let state = match self.load_state_strict() {
                Ok(st) => st,
                Err(err) => {
                    capabilities.push(GatewayCapabilityCheck {
                        capability: "gateway_state".into(),
                        state: "fail".into(),
                        detail: format!("Failed to read gateway state: {err}"),
                        fix: Some(
                            "Inspect or repair ~/.local/state/somewhere/vpns/gateway.json before continuing."
                                .into(),
                        ),
                    });
                    StoredGatewayState::default()
                }
            };

            let mut sanitized_options = options.clone();
            let invalid_canary = match options
                .canary_host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
            {
                Some(raw) => match crate::vpn_trace::sanitize_trace_target(raw) {
                    Ok(host) => {
                        sanitized_options.canary_host = Some(host);
                        None
                    }
                    Err(err) => {
                        sanitized_options.canary_host = None;
                        Some(err)
                    }
                },
                None => None,
            };

            let (bridge_raw_res, status_json, dns_text, helper_res) = tokio::join!(
                self.query_bridge_raw("GET", "/v1/gateway", None, 2),
                self.run_tailscale(&["status", "--json"]),
                self.run_tailscale(&["dns", "status"]),
                self.query_helper_version(),
            );
            let bridge_split_domains = bridge_raw_res
                .as_ref()
                .map(|raw| raw.split_dns_domains.clone())
                .unwrap_or_default();
            let bridge_res = bridge_raw_res.map(HelperGatewayResponse::into_status);
            let (bridge, bridge_check) = evaluate_local_bridge(state.placement, bridge_res);
            if let Some(check) = bridge_check {
                capabilities.push(check);
            }
            let (helper_protocol, helper_warning, mut helper_checks) =
                evaluate_helper_version_response(helper_res);
            if helper_protocol == 0
                && self.profile_store.allow_host_root_socket
                && crate::paths::is_root_multi_helper_installed()
                && !crate::paths::is_root_netd_helper_installed()
                && let Some(check) = helper_checks
                    .iter_mut()
                    .find(|c| c.capability == "helper_v2")
            {
                check.state = "fail".into();
                check.detail = crate::vpn_profiles_netd::LEGACY_MULTI_UPGRADE_MSG.into();
                check.fix = Some("sw admin vpn multi-helper install".into());
            }
            capabilities.extend(helper_checks);

            let (gateway_ip, advertised_prefix) = select_active_gateway_target(
                state.placement,
                state.active_gateway_ip.as_deref(),
                state.advertised_prefix.as_deref(),
                &bridge,
            );
            let ts_checks = self
                .ts
                .probe_capabilities(
                    oauth.as_ref(),
                    &tag,
                    gateway_ip.as_deref(),
                    advertised_prefix.as_deref(),
                )
                .await;
            capabilities.extend(ts_checks);
            capabilities.extend(evaluate_live_routing(
                state.placement,
                gateway_ip.as_deref(),
                advertised_prefix.as_deref(),
                &status_json,
                &dns_text,
                &sanitized_options.profile_domains,
            ));

            let owned_domains_vec = collect_gateway_owned_domains(
                state.placement,
                &state.owned_domains,
                bridge.running,
                &bridge_split_domains,
                gateway_ip.as_deref(),
                &dns_text,
            );
            let dns_expectation = match self.profile_store.active_local_layer1_dns_ip().await {
                Some(dns_ip) => DnsExpectation::LocalLayer1 { dns_ip },
                None => DnsExpectation::TailscaleMagicDns,
            };
            let profile_rows = if sanitized_options.canary_host.is_some() {
                self.profile_store.list().await.unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut reach_checks = run_reachability_probes(
                self.runner.as_ref(),
                state.placement,
                advertised_prefix.as_deref(),
                &owned_domains_vec,
                &sanitized_options,
                dns_expectation,
                &profile_rows,
            )
            .await;
            if let Some(err) = invalid_canary {
                let fail_check = GatewayCapabilityCheck {
                    capability: "native_app_dns".into(),
                    state: "fail".into(),
                    detail: format!("SW_VPN_TRACE_TARGET_INVALID: {err}"),
                    fix: Some(
                        "Enter a bare DNS hostname or URL with a valid hostname (for example `intranet.corp.example`)."
                            .into(),
                    ),
                };
                if let Some(check) = reach_checks
                    .iter_mut()
                    .find(|c| c.capability == "native_app_dns")
                {
                    *check = fail_check;
                } else {
                    reach_checks.push(fail_check);
                }
            }
            capabilities.extend(reach_checks);

            let verdicts = compute_verdicts(&capabilities);
            let next_action = select_next_action(&capabilities);
            let vantage_point = if self.host_name.is_empty() {
                "local-host".into()
            } else {
                self.host_name.clone()
            };
            let checked_at = self.clock.now().to_string();

            Ok(GatewayVerifyReport {
                ok: verdicts.ok,
                vantage_point,
                checked_at,
                setup_verdict: verdicts.setup_verdict,
                local_reachability: verdicts.local_reachability,
                peer_reachability: verdicts.peer_reachability,
                helper_protocol,
                helper_warning,
                gateway_ip,
                advertised_prefix,
                capabilities,
                next_action,
            })
        })
    }
}
