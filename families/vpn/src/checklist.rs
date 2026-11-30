//! The readiness checklist of the work VPN, `readiness.check.vpn.v1`: every setup step of the
//! configured placement and then the switch, read into the `readiness` View ([`crate::setup`]
//! has the steps).

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::failure::VpnFailure;
use crate::input::CheckArguments;
use crate::mode::VpnMode;
use crate::output;
use crate::placement::Placement;
use crate::setup::{Fix, Step, StepReading, check};
use crate::state::{Gap, SwitchState};
use crate::{CONNECT, Family, ON, SETUP, SUBJECT, switch};

fn setup_fix() -> Value {
    json!({"kind": "operation", "title": "Set up the work VPN", "capability": SETUP, "arguments": {}})
}

fn health_row_fix(health: &crate::protocol::Health, problems: &[String]) -> Option<Value> {
    if problems
        .iter()
        .any(|p| p.contains("address pool") || p.contains("DNS assignment"))
    {
        return Some(json!({
            "kind": "copy",
            "title": "Copy sw vpn addresses prune",
            "args": ["sw vpn addresses prune"]
        }));
    }
    if !health.unapproved_routes.is_empty() || problems.iter().any(|p| p.contains("await approval"))
    {
        return Some(json!({
            "kind": "copy",
            "title": "Copy Tailscale ACL console URL",
            "args": ["https://login.tailscale.com/admin/acls/file"]
        }));
    }
    None
}

/// The fix a checklist row shows for a step that does not hold: the reading's own, or the
/// step's.
fn row_fix(step: Step, placement: Placement, reading: &StepReading) -> Option<Value> {
    if reading.holds {
        return None;
    }
    if let Some(fix) = &reading.fix {
        return Some(fix.clone());
    }
    Some(match (step, step.fix(placement)) {
        (Step::Placement, _) => {
            json!({"kind": "settings", "title": "Choose where the gateway runs", "account": "vpn"})
        }
        (_, Fix::Host | Fix::Root) => setup_fix(),
        (_, Fix::Person { command, .. }) => {
            json!({"kind": "copy", "title": format!("Copy {command}"), "args": [command]})
        }
    })
}

/// Whether every step a checklist's read returned holds.
pub fn every_step_holds(output: &Map<String, Value>) -> bool {
    output
        .get("steps")
        .and_then(Value::as_array)
        .is_some_and(|steps| {
            steps
                .iter()
                .all(|s| s.get("holds") == Some(&Value::Bool(true)))
        })
}

/// `readiness.check.vpn.v1`.
pub(crate) struct Checklist {
    pub(crate) family: Arc<Family>,
}

impl Verb for Checklist {
    const NAME: &'static str = "readiness.check.vpn.v1";
    type Input = CheckArguments;
    type Output = output::Checklist;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Check every work VPN setup step and the switch, changing nothing.",
            "Never directly: the daemon checks it on its schedule; read sw://views/readiness?subject=vpn.",
        )
        .example(json!({"subject": "vpn"}))
        .arguments(&[("subject", "The readiness subject to check; always vpn.")])
    }

    async fn run(
        &self,
        input: CheckArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<output::Checklist>, VpnFailure> {
        if input.subject != SUBJECT {
            return Err(VpnFailure::WrongSubject);
        }
        let family = &self.family;
        let reach = &family.reach;
        if family.options.mode == VpnMode::None {
            let steps = vec![json!({
                "key": format!("{SUBJECT}#vpn"),
                "subject": SUBJECT,
                "step": "vpn",
                "order": 0,
                "holds": true,
                "detail": "not configured — using direct networking",
                "fix": null,
            })];
            return Ok(Ran::new(
                output::Checklist {
                    subject: SUBJECT,
                    steps,
                },
                json!({"holding": 1, "steps": 1, "mode": "none"}),
                "VPN mode is none; using direct networking.",
            ));
        }
        if family.options.mode == VpnMode::External {
            let probes = family.options.probe_all();
            let readings: Vec<(String, StepReading)> = if probes.is_empty() {
                vec![(
                    "external vpn".into(),
                    StepReading::holds("external VPN mode — no probe targets configured"),
                )]
            } else {
                probes
                    .into_iter()
                    .map(|p| {
                        let step = format!("probe {}", p.target);
                        let reading = if p.reachable {
                            StepReading::holds(format!("{} reachable", p.target))
                        } else {
                            StepReading::lacks(format!(
                                "Connect your corporate VPN — {} unreachable ({})",
                                p.target,
                                p.error.as_deref().unwrap_or("connection failed")
                            ))
                        };
                        (step, reading)
                    })
                    .collect()
            };
            let holding = readings.iter().filter(|(_, r)| r.holds).count();
            let total = readings.len();
            let steps: Vec<Value> = readings
                .into_iter()
                .enumerate()
                .map(|(order, (step, reading))| {
                    json!({
                        "key": format!("{SUBJECT}#{step}"),
                        "subject": SUBJECT,
                        "step": step,
                        "order": order,
                        "holds": reading.holds,
                        "detail": reading.detail,
                        "fix": null,
                    })
                })
                .collect();
            return Ok(Ran::new(
                output::Checklist {
                    subject: SUBJECT,
                    steps,
                },
                json!({"holding": holding, "steps": total, "mode": "external"}),
                format!("{holding} of {total} external VPN probe targets reachable."),
            ));
        }
        let mut readings: Vec<(String, StepReading, Option<Value>)> = Vec::new();
        let plan = Step::plan(reach.placement, reach.guards);
        if plan.is_empty() {
            let reading = StepReading::lacks(format!(
                "the {} VPN placement is not available yet; set vpn.placement to remote or native",
                reach.placement
            ));
            let fix = row_fix(Step::Placement, reach.placement, &reading);
            readings.push((Step::Placement.name().into(), reading, fix));
        }
        let mut gap = None;
        for step in plan {
            let reading = check(family, step).await;
            if !reading.holds && gap.is_none() {
                gap = Some(Gap {
                    step: step.name().into(),
                    detail: reading.detail.clone(),
                });
            }
            let fix = row_fix(step, reach.placement, &reading);
            readings.push((step.name().into(), reading, fix));
        }
        family.known.checked(gap);
        let switched = switch::reading(family).await;
        let fix = match switched.state {
            SwitchState::Off => Some(
                json!({"kind": "operation", "title": "Turn the work VPN on", "capability": ON, "arguments": {}}),
            ),
            SwitchState::NeedsCode if reach.gateway.is_some() => Some(
                json!({"kind": "operation", "title": "Connect with a fresh code", "capability": CONNECT, "arguments": {}}),
            ),
            SwitchState::NeedsCode | SwitchState::On | SwitchState::Down => None,
        };
        readings.push((
            "switch".into(),
            StepReading {
                holds: switched.state == SwitchState::On,
                detail: switched.detail,
                fix: None,
            },
            fix,
        ));
        if let Some(health) = family.known.health() {
            let degraded = health.runtime_problems();
            if !degraded.is_empty() {
                let health_fix = health_row_fix(&health, &degraded);
                readings.push((
                    "gateway health".into(),
                    StepReading {
                        holds: false,
                        detail: degraded.join("; "),
                        fix: None,
                    },
                    health_fix,
                ));
            }
        }
        let holding = readings.iter().filter(|(_, r, _)| r.holds).count();
        let total = readings.len();
        let steps: Vec<Value> = readings
            .into_iter()
            .enumerate()
            .map(|(order, (step, reading, fix))| {
                json!({
                    "key": format!("{SUBJECT}#{step}"),
                    "subject": SUBJECT,
                    "step": step,
                    "order": order,
                    "holds": reading.holds,
                    "detail": reading.detail,
                    "fix": fix,
                })
            })
            .collect();
        Ok(Ran::new(
            output::Checklist {
                subject: SUBJECT,
                steps,
            },
            json!({"holding": holding, "steps": total, "placement": reach.placement.as_str()}),
            format!(
                "{holding} of {total} readiness steps of the work VPN hold; the gateway is {}.",
                family.known.state().phrase()
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Health;

    #[test]
    fn health_row_fix_matches_pool_exhaustion_and_unapproved_routes() {
        let pool_health = Health {
            problems: vec!["synthetic address pool exhausted (254/254)".into()],
            ..Health::default()
        };
        let pool_problems = pool_health.runtime_problems();
        let pool_fix = health_row_fix(&pool_health, &pool_problems).expect("pool fix");
        assert_eq!(pool_fix["args"], json!(["sw vpn addresses prune"]));

        let route_health = Health {
            unapproved_routes: vec!["198.19.0.0/16".into()],
            ..Health::default()
        };
        let route_problems = route_health.runtime_problems();
        let route_fix = health_row_fix(&route_health, &route_problems).expect("route fix");
        assert_eq!(
            route_fix["args"],
            json!(["https://login.tailscale.com/admin/acls/file"])
        );

        let down_only = Health {
            problems: vec!["work VPN tunnel is down".into()],
            ..Health::default()
        };
        assert!(down_only.runtime_problems().is_empty());
    }
}
