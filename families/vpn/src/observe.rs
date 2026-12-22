//! Recurring VPN observation (`vpn.observe.v1`): reads all managed Multi-VPN profiles,
//! the Split-Tunnel Gateway status snapshot, enrolled BP2 VPN packs, and host reachability
//! conditions into `sw://views/vpn` (keyed by `/kind`) and `sw://views/conditions`.

use std::sync::Arc;

use serde::Serialize;
use serde_json::{Value, json};
use sw_kernel_types::EffectCall;
use sw_verb::schema::{array, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::conditions;
use crate::failure::VpnFailure;
use crate::gateway_audit::{audit_split_dns, parse_tailscale_dns_status};
use crate::gateway_reconcile_support::build_gateway_row;
use crate::gateway_types::GatewayPlacement;
use crate::mode::{ProbeOutcome, VpnMode};
use crate::profile_store::StoredProfileRow;

/// `vpn.observe.v1`'s output: the source, the `vpn` View rows keyed by `/kind`, and
/// optional checked reachability conditions for the `conditions` View.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct VpnRead {
    pub(crate) source: String,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "array")]
    pub(crate) conditions: Vec<Value>,
}

async fn load_store_profiles(family: &Family) -> Vec<StoredProfileRow> {
    let Some(store) = &family.reach.profile_store else {
        return Vec::new();
    };
    store.list().await.unwrap_or_default()
}

fn push_unique_row(rows: &mut Vec<Value>, row: Value) {
    if let Some(kind) = row.get("kind").and_then(Value::as_str) {
        rows.retain(|existing| existing.get("kind").and_then(Value::as_str) != Some(kind));
    }
    rows.push(row);
}

async fn append_gateway_row(
    family: &Family,
    profiles: &[StoredProfileRow],
    rows: &mut Vec<Value>,
) -> (GatewayPlacement, bool) {
    let Some(controller) = &family.reach.gateway_controller else {
        return (GatewayPlacement::Off, true);
    };
    let Ok(snap) = controller.read_snapshot().await else {
        return (GatewayPlacement::Off, false);
    };
    let mut expected_domains = Vec::new();
    for prof in profiles {
        if prof.enabled || prof.state.eq_ignore_ascii_case("connected") {
            expected_domains.extend(prof.domains.iter().cloned());
        }
    }
    let effective_ip = match snap.placement {
        GatewayPlacement::Off => None,
        GatewayPlacement::Remote => snap.active_gateway_ip.as_deref(),
        GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos => {
            snap.active_gateway_ip.as_deref().or_else(|| {
                snap.bridge
                    .running
                    .then_some(snap.bridge.tailnet_ip.as_deref())
                    .flatten()
            })
        }
    };
    let split_dns = parse_tailscale_dns_status(&snap.dns_status_text);
    let mut audit = audit_split_dns(
        &snap.tailscale_status_json,
        &split_dns,
        &expected_domains,
        effective_ip,
        snap.advertised_prefix.as_deref(),
        snap.has_full_tunnel_shadow,
    );
    let placement = snap.placement;
    let target_online = match placement {
        GatewayPlacement::Off => true,
        GatewayPlacement::Remote | GatewayPlacement::LocalLinux | GatewayPlacement::LocalMacos => {
            effective_ip.is_some() && audit.active_gateway_online
        }
    };
    if !target_online {
        audit.healthy = false;
    }
    let healthy = audit.healthy;
    push_unique_row(
        rows,
        build_gateway_row(placement, &audit, &snap.bridge, None),
    );
    (placement, healthy)
}

fn append_packs_rows(family: &Family, context: &str, rows: &mut Vec<Value>) {
    let Some(pack_source) = &family.reach.pack_source else {
        return;
    };
    for pack in pack_source.packs_for_context(context) {
        push_unique_row(rows, pack.to_view_row());
    }
}

/// `vpn.observe.v1`.
pub(crate) struct ObserveVpn {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObserveVpn {
    const NAME: &'static str = "vpn.observe.v1";
    type Input = NoArguments;
    type Output = VpnRead;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read managed VPN profiles, Split-Tunnel Gateway status, and enrolled VPN packs into the vpn View.",
            "Never directly: the daemon reads it on its schedule; read sw://views/vpn.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<VpnRead>, VpnFailure> {
        let family = &self.family;
        let version = family.reach.contract_version;
        let context = call.context.as_str();
        let profiles = load_store_profiles(family).await;

        if family.options.mode == VpnMode::None {
            let placement = json!({
                "contract_version": version,
                "mode": "none",
                "detail": "VPN not configured — using direct networking",
            });
            let mut rows = vec![json!({"kind": "placement", "placement": placement})];
            for prof in &profiles {
                push_unique_row(&mut rows, prof.to_view_row());
            }
            let _ = append_gateway_row(family, &profiles, &mut rows).await;
            append_packs_rows(family, context, &mut rows);
            let conds = match &family.condition_emitter {
                Some(emitter) => {
                    conditions::host_reach_rows(family, emitter.as_ref(), VpnMode::None, &[])
                }
                None => Vec::new(),
            };
            return Ok(Ran::new(
                VpnRead {
                    source: "vpn/none".into(),
                    rows,
                    conditions: conds,
                },
                json!({"mode": "none", "answered": true, "profiles": profiles.len()}),
                "VPN mode is none; using direct networking.",
            ));
        }

        if family.options.mode == VpnMode::External {
            let probes = family.options.probe_all();
            let state = if probes.is_empty() {
                "unconfigured"
            } else if probes.iter().all(|p| p.reachable) {
                "reachable"
            } else {
                "unreachable"
            };
            let targets: Vec<Value> = probes.iter().map(ProbeOutcome::to_json).collect();
            let placement = json!({
                "contract_version": version,
                "mode": "external",
                "external": {
                    "state": state,
                    "targets": targets,
                },
            });
            let mut rows = vec![json!({"kind": "placement", "placement": placement})];
            for prof in &profiles {
                push_unique_row(&mut rows, prof.to_view_row());
            }
            let _ = append_gateway_row(family, &profiles, &mut rows).await;
            append_packs_rows(family, context, &mut rows);
            let reachable = probes.iter().filter(|p| p.reachable).count();
            let summary = if probes.is_empty() {
                "External VPN mode with no probe targets configured.".into()
            } else {
                format!(
                    "External VPN mode: {reachable} of {} probe targets reachable.",
                    probes.len()
                )
            };
            let conds = match &family.condition_emitter {
                Some(emitter) => conditions::host_reach_rows(
                    family,
                    emitter.as_ref(),
                    VpnMode::External,
                    &probes,
                ),
                None => Vec::new(),
            };
            return Ok(Ran::new(
                VpnRead {
                    source: "vpn/external".into(),
                    rows,
                    conditions: conds,
                },
                json!({"mode": "external", "state": state, "targets": probes.len()}),
                summary,
            ));
        }

        let connected_count = profiles
            .iter()
            .filter(|p| p.state.eq_ignore_ascii_case("connected"))
            .count();
        let mut rows = Vec::new();
        let (gw_placement, gw_healthy) = append_gateway_row(family, &profiles, &mut rows).await;
        let placement_row = json!({
            "kind": "placement",
            "placement": {
                "contract_version": version,
                "mode": "managed",
                "gateway_placement": gw_placement.as_str(),
                "profiles_count": profiles.len(),
                "connected_profiles": connected_count,
            }
        });
        rows.insert(0, placement_row);
        for prof in &profiles {
            push_unique_row(&mut rows, prof.to_view_row());
        }
        append_packs_rows(family, context, &mut rows);

        let summary = format!(
            "Managed multi-VPN: {connected_count} of {} profile(s) connected; Split-Tunnel Gateway is {}.",
            profiles.len(),
            gw_placement.as_str()
        );
        let conds = match &family.condition_emitter {
            Some(emitter) => conditions::gateway_reach_rows(
                family,
                emitter.as_ref(),
                &profiles,
                gw_placement.as_str(),
                gw_healthy,
                &summary,
            ),
            None => Vec::new(),
        };
        Ok(Ran::new(
            VpnRead {
                source: "vpn/managed".into(),
                rows,
                conditions: conds,
            },
            json!({
                "mode": "managed",
                "gateway_placement": gw_placement.as_str(),
                "profiles": profiles.len(),
                "connected": connected_count,
                "gateway_healthy": gw_healthy,
            }),
            summary,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use jiff::{SignedDuration, Timestamp};
    use sw_compute::{Clock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
    use sw_kernel_types::EffectFuture;

    use super::*;
    use crate::Reach;
    use crate::gateway_reconcile::{
        GatewayBridgeStatus, GatewayHostSnapshot, VpnGatewayController,
    };
    use crate::mode::ModeOptions;
    use crate::profile_store::{VpnMfaMode, VpnRoutingMode};
    use crate::profiles::VpnDriver;

    #[derive(Debug)]
    struct FixedClock;
    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            "2026-12-06T20:00:00Z".parse().expect("valid ts")
        }
        fn sleep(&self, _span: SignedDuration) -> EffectFuture<'_, ()> {
            Box::pin(async {})
        }
        fn manual(&self) -> bool {
            true
        }
        fn awake(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
    }

    #[derive(Debug)]
    struct NoopRunner;
    impl ProcessRunner for NoopRunner {
        fn run(
            &self,
            _req: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            Box::pin(async {
                Ok(ProcessOutput {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    truncated: 0,
                })
            })
        }
    }

    #[derive(Debug)]
    struct StubGateway {
        snapshot: Result<GatewayHostSnapshot, String>,
    }
    impl VpnGatewayController for StubGateway {
        fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>> {
            let res = self.snapshot.clone();
            Box::pin(async move { res })
        }
        fn persist_placement(
            &self,
            _placement: GatewayPlacement,
            _target_ip: Option<String>,
        ) -> EffectFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn patch_split_dns(
            &self,
            _oauth_client_id: String,
            _oauth_client_secret: String,
            _patch: BTreeMap<String, Vec<String>>,
        ) -> EffectFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn test_family(controller: StubGateway) -> Family {
        Family {
            reach: Reach {
                runner: Arc::new(NoopRunner),
                clock: Arc::new(FixedClock),
                contract_version: 9,
                multi_gateway: None,
                profile_store: None,
                secrets: None,
                gateway_controller: Some(Arc::new(controller)),
                pack_source: None,
            },
            options: ModeOptions::default(),
            condition_emitter: None,
        }
    }

    fn sample_profile() -> StoredProfileRow {
        StoredProfileRow {
            id: "work".into(),
            driver: VpnDriver::OpenVpn,
            placement: "userspace".into(),
            default: true,
            state: "connected".into(),
            switched_off: false,
            enabled: true,
            routing_mode: VpnRoutingMode::SplitGateway,
            remote: None,
            protocol: None,
            domains: vec!["corp.example".into()],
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

    #[tokio::test]
    async fn snapshot_error_reports_unhealthy_gateway() {
        let family = test_family(StubGateway {
            snapshot: Err("state unreadable".into()),
        });
        let mut rows = Vec::new();
        let (placement, healthy) =
            append_gateway_row(&family, &[sample_profile()], &mut rows).await;
        assert_eq!(placement, GatewayPlacement::Off);
        assert!(!healthy, "snapshot failure must never report healthy=true");
        assert!(rows.is_empty());
    }

    #[tokio::test]
    async fn remote_placement_ignores_lingering_local_bridge_ip() {
        let family = test_family(StubGateway {
            snapshot: Ok(GatewayHostSnapshot {
                placement: GatewayPlacement::Remote,
                active_gateway_ip: Some("100.64.0.20".into()),
                advertised_prefix: Some("198.18.128.0/17".into()),
                tailscale_status_json: r#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]},"Peer":{"p1":{"TailscaleIPs":["100.64.0.20"],"PrimaryRoutes":["198.18.128.0/17"],"Online":true}}}"#.into(),
                dns_status_text: "Split DNS:\n  - corp.example: 100.64.0.20\n".into(),
                has_full_tunnel_shadow: false,
                bridge: GatewayBridgeStatus {
                    running: true,
                    tailnet_ip: Some("100.64.0.99".into()),
                    synthetic_prefix: Some("198.18.0.0/20".into()),
                    ..GatewayBridgeStatus::default()
                },
                owned_domains: BTreeSet::from(["corp.example".into()]),
                ledger_seeded: true,
            }),
        });
        let mut rows = Vec::new();
        let (placement, healthy) =
            append_gateway_row(&family, &[sample_profile()], &mut rows).await;
        assert_eq!(placement, GatewayPlacement::Remote);
        assert!(
            healthy,
            "remote placement must audit against active_gateway_ip, not lingering bridge IP: {rows:?}"
        );
    }

    #[tokio::test]
    async fn remote_placement_without_active_gateway_ip_is_never_healthy() {
        let family = test_family(StubGateway {
            snapshot: Ok(GatewayHostSnapshot {
                placement: GatewayPlacement::Remote,
                active_gateway_ip: None,
                advertised_prefix: None,
                tailscale_status_json:
                    r#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]},"Peer":{}}"#
                        .into(),
                dns_status_text: String::new(),
                has_full_tunnel_shadow: false,
                bridge: GatewayBridgeStatus::default(),
                owned_domains: BTreeSet::new(),
                ledger_seeded: false,
            }),
        });
        let mut rows = Vec::new();
        let (placement, healthy) =
            append_gateway_row(&family, &[sample_profile()], &mut rows).await;
        assert_eq!(placement, GatewayPlacement::Remote);
        assert!(
            !healthy,
            "remote placement without an online active_gateway_ip must never report healthy=true"
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["gateway_split_dns"]["healthy"],
            json!(false),
            "emitted gateway_split_dns row must also report healthy=false: {rows:?}"
        );
    }
}
