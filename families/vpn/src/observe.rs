//! The two recurring reads. `vpn.observe.v1` reads the gateway the placement names into the
//! `vpn` View: a `placement` row with its VPN state and health, a `gateway` row with a cloud
//! gateway's machine, and a `switch` row with this computer's switch. `vpn.rules.observe.v1`
//! reads its hostname rules into the `rules` View. A gateway that does not answer is still a
//! read: the rows say so, and the summary names the state.

use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb};

use crate::conditions;
use crate::failure::VpnFailure;
use crate::gateway::{Gateway, GatewayError};
use crate::mode::{ProbeOutcome, VpnMode};
use crate::output::{RulesRead, VpnRead};
use crate::placement::Placement;
use crate::protocol::{Action, Health, Request, Status};
use crate::state::Reading;
use crate::{Family, switch};

/// Appends managed profile rows from `reach.profile_store` to `rows`, deduplicating by `kind`.
async fn append_store_profiles(family: &Family, rows: &mut Vec<Value>) {
    let Some(store) = &family.reach.profile_store else {
        return;
    };
    let Ok(profiles) = store.list().await else {
        return;
    };
    for prof in profiles {
        let row = prof.to_view_row();
        let kind = row.get("kind").and_then(Value::as_str);
        if let Some(k) = kind {
            rows.retain(|existing| existing.get("kind").and_then(Value::as_str) != Some(k));
        }
        rows.push(row);
    }
}

/// Reads the gateway's status and records what the read found.
pub(crate) async fn status(family: &Family, gateway: &Gateway) -> Result<Status, GatewayError> {
    let result = gateway
        .control(&Request::new(Action::Status))
        .await
        .map(|r| r.status);
    let checked = match result {
        Ok(status) => match status.vpn_state() {
            Ok(_) => Ok(status),
            Err(unknown) => Err(GatewayError::Incompatible(unknown.to_string())),
        },
        Err(error) => Err(error),
    };
    family.known.read(Reading::of(&checked));
    checked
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
            "Read where the work VPN gateway runs, its state and health into the vpn View.",
            "Never directly: the daemon reads it on its schedule; read sw://views/vpn.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<VpnRead>, VpnFailure> {
        let family = &self.family;
        let reach = &family.reach;
        let version = reach.contract_version;
        if family.options.mode == VpnMode::None {
            let placement = json!({
                "contract_version": version,
                "mode": "none",
                "detail": "VPN not configured — using direct networking",
            });
            let conds = match &family.condition_emitter {
                Some(emitter) => {
                    conditions::host_reach_rows(family, emitter.as_ref(), VpnMode::None, &[])
                }
                None => Vec::new(),
            };
            let mut rows = vec![json!({"kind": "placement", "placement": placement})];
            append_store_profiles(family, &mut rows).await;
            return Ok(Ran::new(
                VpnRead {
                    source: "vpn/none".into(),
                    rows,
                    conditions: conds,
                },
                json!({"mode": "none", "answered": true}),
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
            let mut rows = vec![json!({"kind": "placement", "placement": placement})];
            append_store_profiles(family, &mut rows).await;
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
        let Some(gateway) = &reach.gateway else {
            return Err(VpnFailure::NoGateway(format!(
                "the {} placement has no gateway Forge can read",
                reach.placement
            )));
        };
        let read = status(family, gateway).await;
        let health = match &read {
            Ok(_) => Some(gateway.health().await),
            Err(_) => None,
        };
        family.known.observed_health(health.clone());
        let vpn = match &read {
            Ok(status) => status.contract(version).ok(),
            Err(_) => None,
        };
        let mut placement = json!({
            "contract_version": version,
            "placement": reach.placement.as_str(),
        });
        if reach.placement == Placement::Native {
            placement["gateway_running"] = json!(read.is_ok());
        }
        if let Some(vpn) = &vpn {
            placement["vpn"] = vpn.clone();
        }
        if let Some(health) = &health {
            placement["health"] = health.contract();
        }
        let mut rows = vec![json!({"kind": "placement", "placement": placement})];
        if reach.placement == Placement::Remote {
            rows.extend(machine_row(family, &read, vpn, health.as_ref()).await);
        }
        let switched = switch::reading(family).await;
        rows.push(json!({"kind": "switch", "switch": switched.row()}));
        let live_profiles = match &reach.multi_gateway {
            Some(mg) => mg.list().await.unwrap_or_default(),
            None => std::collections::BTreeMap::new(),
        };
        for (id, spec) in &reach.profiles {
            let live = live_profiles.get(id);
            let profile_off = reach.host.profile_switched_off(id);
            let live_state = live.map(|l| l.state.as_str()).unwrap_or(if profile_off {
                "off"
            } else {
                "configured"
            });
            rows.push(json!({
                "kind": format!("profile:{id}"),
                "profile": {
                    "id": id,
                    "driver": spec.driver.as_str(),
                    "placement": spec.placement.as_str(),
                    "default": id == &reach.default_vpn,
                    "state": live_state,
                    "switched_off": profile_off,
                    "enabled": spec.enabled,
                    "domains": spec.domains,
                    "routes": spec.routes,
                    "synthetic_prefix": spec.synthetic_prefix,
                    "socks_addr": live.map(|l| l.socks_addr.as_str()).filter(|s| !s.is_empty()).or(spec.socks_listen.as_deref()),
                    "http_addr": live.map(|l| l.http_addr.as_str()).filter(|s| !s.is_empty()).or(spec.http_listen.as_deref()),
                    "problem": live.map(|l| l.problem.as_str()).filter(|s| !s.is_empty()),
                }
            }));
        }
        append_store_profiles(family, &mut rows).await;
        let state = family.known.state();
        let source = format!("vpn/{}", reach.placement);
        let summary = format!(
            "The {} gateway on {source}: the work VPN is {}.",
            reach.placement,
            state.phrase()
        );
        let conds = match &family.condition_emitter {
            Some(emitter) => {
                let connected = read.as_ref().is_ok_and(|s| s.state == "connected");
                let health_ok = health
                    .as_ref()
                    .is_some_and(|h| h.runtime_problems().is_empty());
                conditions::gateway_reach_rows(
                    family,
                    emitter.as_ref(),
                    connected,
                    health_ok,
                    &summary,
                )
            }
            None => Vec::new(),
        };
        Ok(Ran::new(
            VpnRead {
                source,
                rows,
                conditions: conds,
            },
            json!({
                "placement": reach.placement.as_str(),
                "answered": read.is_ok(),
                "switch": switched.state.wire(),
            }),
            summary,
        ))
    }
}

/// A cloud gateway's machine as the contract's `GatewayStatus`, read through the CLI's
/// Google Cloud record; none when the CLI is absent or cannot read it, which the log names.
async fn machine_row(
    family: &Family,
    read: &Result<Status, GatewayError>,
    vpn: Option<Value>,
    health: Option<&Health>,
) -> Option<Value> {
    let reach = &family.reach;
    let steps = reach.steps.as_ref()?;
    let infrastructure = match steps.machine().await {
        Ok(infrastructure) => infrastructure,
        Err(error) => {
            tracing::warn!(error = %error, "vpn.machine_unread: the cloud gateway's machine could not be read");
            return None;
        }
    };
    let mut gateway = json!({
        "contract_version": reach.contract_version,
        "infrastructure": infrastructure,
        "vpn_reachable": read.is_ok(),
    });
    if let Some(vpn) = vpn {
        gateway["vpn"] = vpn;
    }
    if let Some(health) = health {
        gateway["health"] = health.contract();
    }
    Some(json!({"kind": "gateway", "gateway": gateway}))
}

/// `vpn.rules.observe.v1`.
pub(crate) struct ObserveRules {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObserveRules {
    const NAME: &'static str = "vpn.rules.observe.v1";
    type Input = NoArguments;
    type Output = RulesRead;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read the gateway's hostname rules into the rules View.",
            "Never directly: the daemon reads it on its schedule; read sw://views/rules.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<RulesRead>, VpnFailure> {
        let reach = &self.family.reach;
        let Some(gateway) = &reach.gateway else {
            return Err(VpnFailure::NoGateway(format!(
                "the {} placement has no gateway Forge can read",
                reach.placement
            )));
        };
        // A gateway that does not answer leaves the View its last rows, never an empty
        // rule set.
        let rules = gateway.rules(None).await.map_err(VpnFailure::Gateway)?;
        let rows = rules.rows(reach.placement.as_str());
        let source = format!("gateway/{}", reach.placement);
        let summary = format!(
            "{source} sends {} names through the work VPN, keeps {} direct and advertises {} routes.",
            rules.proxy_domains.len(),
            rules.direct_domains.len(),
            rules.routes.len()
        );
        Ok(Ran::new(
            RulesRead {
                source,
                rules: rows,
            },
            json!({
                "rules": rules.proxy_domains.len(),
                "exceptions": rules.direct_domains.len(),
                "routes": rules.routes.len(),
            }),
            summary,
        ))
    }
}
