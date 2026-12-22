//! In-memory [`VpnProfileStore`] backed by [`super::World`] for family class-law and golden tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use sw_family_vpn::{
    GatewayHostSnapshot, GatewayPlacement, GatewayVerifyOptions, GatewayVerifyReport,
    ProfileConnectRequest, ProfileUpsertRequest, StoredProfileRow, VpnDriver, VpnGatewayController,
    VpnMfaMode, VpnProfileStore, VpnRoutingMode,
};
use sw_kernel::EffectFuture;

use super::{World, locked};

#[derive(Debug)]
pub(crate) struct FakeProfileStore(pub(crate) Arc<World>);

fn list_sorted(map: &BTreeMap<String, StoredProfileRow>, default: &str) -> Vec<StoredProfileRow> {
    let mut out: Vec<StoredProfileRow> = map
        .values()
        .cloned()
        .map(|mut r| {
            r.default = r.id == default;
            r
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

impl VpnProfileStore for FakeProfileStore {
    fn list(&self) -> EffectFuture<'_, Result<Vec<StoredProfileRow>, String>> {
        Box::pin(async move {
            let map = locked(&self.0.profiles);
            let def = locked(&self.0.default_profile);
            Ok(list_sorted(&map, &def))
        })
    }

    fn upsert(
        &self,
        req: ProfileUpsertRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            let mut map = locked(&self.0.profiles);
            let mut def = locked(&self.0.default_profile);
            if req.make_default || def.is_empty() {
                *def = req.id.clone();
            }
            let password_binding = if req.clear_password_binding {
                None
            } else {
                req.password_binding
            };
            let has_credentials =
                req.username.is_some() || req.password.is_some() || password_binding.is_some();
            let prev = map.get(&req.id).cloned();
            let row = StoredProfileRow {
                id: req.id.clone(),
                driver: req
                    .driver
                    .or_else(|| prev.as_ref().map(|p| p.driver))
                    .unwrap_or(VpnDriver::OpenVpn),
                placement: "userspace".into(),
                default: *def == req.id,
                state: "disconnected".into(),
                switched_off: false,
                enabled: req
                    .enabled
                    .unwrap_or_else(|| prev.as_ref().is_none_or(|p| p.enabled)),
                routing_mode: req.routing_mode.unwrap_or(VpnRoutingMode::SplitGateway),
                remote: req.target.clone(),
                protocol: req.protocol.clone(),
                domains: req
                    .domains
                    .unwrap_or_else(|| prev.as_ref().map_or_else(Vec::new, |p| p.domains.clone())),
                routes: req
                    .routes
                    .unwrap_or_else(|| prev.as_ref().map_or_else(Vec::new, |p| p.routes.clone())),
                dns: req
                    .dns
                    .unwrap_or_else(|| prev.as_ref().map_or_else(Vec::new, |p| p.dns.clone())),
                synthetic_prefix: req.synthetic_prefix,
                socks_addr: req.socks_listen,
                http_addr: req.http_listen,
                mfa_mode: req.mfa_mode.unwrap_or(VpnMfaMode::Auto),
                otp_binding: if req.clear_otp_binding {
                    None
                } else {
                    req.otp_binding
                },
                password_binding,
                has_config_file: req.config_content.is_some() || req.config_file.is_some(),
                has_credentials,
                username: req.username,
                attempt_id: None,
                challenge_prompt: None,
                problem: None,
                local_routing_state: None,
                local_routing_problem: None,
                phase: None,
                phase_since: None,
                problem_code: None,
                next_action: None,
            };
            map.insert(req.id.clone(), row.clone());
            let all = list_sorted(&map, &def);
            Ok((row, all))
        })
    }

    fn delete(&self, id: &str) -> EffectFuture<'_, Result<(bool, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let mut map = locked(&self.0.profiles);
            let mut def = locked(&self.0.default_profile);
            let existed = map.remove(&id).is_some();
            if *def == id {
                *def = map.keys().next().cloned().unwrap_or_default();
            }
            let all = list_sorted(&map, &def);
            Ok((existed, all))
        })
    }

    fn connect(
        &self,
        req: ProfileConnectRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move {
            let mut map = locked(&self.0.profiles);
            let def = locked(&self.0.default_profile);
            let entry = map
                .get_mut(&req.id)
                .ok_or_else(|| format!("unknown VPN profile {:?}", req.id))?;
            if entry.state == "connected" {
                let row = entry.clone();
                let all = list_sorted(&map, &def);
                return Ok((row, all));
            }
            if req.code.is_some() {
                entry.state = "connected".into();
                entry.attempt_id = None;
                entry.challenge_prompt = None;
            } else {
                entry.state = "needs_code".into();
                entry.attempt_id = Some("req-1".into());
                entry.challenge_prompt = Some("Enter 2FA code".into());
            }
            let row = entry.clone();
            let all = list_sorted(&map, &def);
            Ok((row, all))
        })
    }

    fn poll_profile(&self, id: &str) -> EffectFuture<'_, Result<StoredProfileRow, String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let map = locked(&self.0.profiles);
            map.get(&id)
                .cloned()
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))
        })
    }

    fn disconnect(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let mut map = locked(&self.0.profiles);
            let def = locked(&self.0.default_profile);
            let entry = map
                .get_mut(&id)
                .ok_or_else(|| format!("unknown VPN profile {id:?}"))?;
            entry.state = "off".into();
            entry.switched_off = true;
            entry.attempt_id = None;
            let row = entry.clone();
            let all = list_sorted(&map, &def);
            Ok((row, all))
        })
    }

    fn switch_default(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(String, Vec<StoredProfileRow>), String>> {
        let id = id.to_owned();
        Box::pin(async move {
            let map = locked(&self.0.profiles);
            if !map.contains_key(&id) {
                return Err(format!("unknown VPN profile {id:?}"));
            }
            let mut def = locked(&self.0.default_profile);
            *def = id.clone();
            let all = list_sorted(&map, &def);
            Ok((id, all))
        })
    }
}

#[derive(Debug)]
pub(crate) struct FakeGatewayController(pub(crate) Arc<World>);

impl VpnGatewayController for FakeGatewayController {
    fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>> {
        Box::pin(async move {
            let placement = *locked(&self.0.gateway_placement);
            Ok(GatewayHostSnapshot {
                placement,
                active_gateway_ip: None,
                advertised_prefix: Some("198.19.0.0/16".into()),
                tailscale_status_json: r#"{"Self":{"HostName":"dev","TailscaleIPs":["100.64.0.1"],"Online":true},"Peer":{}}"#.into(),
                dns_status_text: String::new(),
                has_full_tunnel_shadow: false,
                bridge: Default::default(),
                owned_domains: Default::default(),
                ledger_seeded: false,
            })
        })
    }

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        _target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async move {
            *locked(&self.0.gateway_placement) = placement;
            Ok(())
        })
    }

    fn patch_split_dns(
        &self,
        _oauth_client_id: String,
        _oauth_client_secret: String,
        _patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn sync_bridge(
        &self,
        placement: GatewayPlacement,
        _domains: Vec<String>,
    ) -> EffectFuture<'_, Result<sw_family_vpn::GatewayBridgeStatus, String>> {
        Box::pin(async move {
            if placement == GatewayPlacement::Off {
                Ok(sw_family_vpn::GatewayBridgeStatus::default())
            } else {
                Ok(sw_family_vpn::GatewayBridgeStatus {
                    running: true,
                    tailnet_ip: Some("100.64.0.99".into()),
                    auth_url: None,
                    hostname: Some("sw-vpn-gw".into()),
                    synthetic_prefix: Some("198.18.0.0/20".into()),
                    last_error: None,
                })
            }
        })
    }

    fn verify_gateway_with_options(
        &self,
        _oauth: Option<(String, String)>,
        _tag: String,
        _options: GatewayVerifyOptions,
    ) -> EffectFuture<'_, Result<GatewayVerifyReport, String>> {
        Box::pin(async {
            Ok(GatewayVerifyReport {
                ok: true,
                vantage_point: "test-host".into(),
                checked_at: "2026-01-01T00:00:00Z".into(),
                setup_verdict: "ok".into(),
                local_reachability: "unverified".into(),
                peer_reachability: "unverified".into(),
                helper_protocol: 2,
                helper_warning: None,
                gateway_ip: None,
                advertised_prefix: None,
                capabilities: Vec::new(),
                next_action: None,
            })
        })
    }
}
