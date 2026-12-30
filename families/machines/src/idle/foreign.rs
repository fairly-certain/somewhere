//! Layer-3 cross-daemon sweep evaluation and follow-up child construction for `machine.idle-sweep.v1`.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sw_compute::InstanceId;
use sw_kernel_types::{ChildSpec, ClockGap, IntentKey, Receipt, RecordedClockGap};

use super::{Considered, INTERVAL, Measure, Sweep, Verdict, lease};
use crate::clock_guard::{effective_idle_since, evaluate_verdict, row_read_at};
use crate::reap::{
    DEFAULT_LEASE_EXPIRY_GRACE, META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_OWNER_DAEMON,
    ReapCandidate, ReapDecision, ReapPolicyContext, evaluate_reap_candidate, parse_lease_until,
};

/// Metadata carried on a [`Considered`] row eligible for cross-daemon `machine.reap.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CrossDaemonReapMeta {
    pub owner_daemon: String,
    pub lease_until: String,
    pub account_scope: String,
    pub reap_action: String,
}

impl Sweep {
    #[allow(
        clippy::too_many_arguments,
        reason = "internal sweep entry point mirrors consider_with_daemon parameters"
    )]
    pub(super) fn consider_with_gaps(
        &self,
        rows: &[Value],
        current: Option<&str>,
        instance: &str,
        context: &sw_kernel_types::ContextId,
        now: Timestamp,
        timeout: Option<SignedDuration>,
        daemon_gaps: &[RecordedClockGap],
        last_gap: Option<ClockGap>,
    ) -> Vec<Considered> {
        let self_id = self.daemon.get().map(|d| d.info().id.to_string());
        self.consider_with_daemon(
            rows,
            current,
            instance,
            context,
            now,
            timeout,
            daemon_gaps,
            last_gap,
            self_id.as_deref(),
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "foreign row evaluation threads live sweep context without extra allocation"
    )]
    fn consider_foreign_row(
        &self,
        machine: &Value,
        machine_name: &str,
        observed: &str,
        owner: &str,
        self_id: &str,
        read_at: Option<Timestamp>,
        current: Option<&str>,
        instance: &str,
        now: Timestamp,
        daemon_gaps: &[RecordedClockGap],
        last_gap: Option<ClockGap>,
    ) -> Considered {
        let generation = machine
            .pointer("/resource/generation")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        let skip = |reason: String, stale_since: Option<Timestamp>| Considered {
            machine: machine_name.to_owned(),
            generation,
            state: observed.to_owned(),
            idle_since: None,
            action: Verdict::Skip,
            reason,
            stale_since,
            lease_expired: false,
            effective_expiry: None,
            cross_daemon_reap: None,
        };
        if !self.designated_reaper {
            return skip(
                "cross-daemon reap skipped: daemon is not a designated Layer-3 reaper host".into(),
                None,
            );
        }
        let qual = InstanceId::new(instance)
            .ok()
            .and_then(|id| self.reap_qualifications.get(&id).copied())
            .unwrap_or_default();
        if !qual.is_qualified() {
            return skip(
                format!(
                    "cross-daemon reap skipped: provider instance {instance} is not Layer-3 qualified"
                ),
                None,
            );
        }
        let Some(liveness_fn) = self.owner_liveness.as_ref() else {
            return skip(
                "cross-daemon reap skipped: owner liveness oracle is not configured".into(),
                None,
            );
        };
        if let Some(why) = current {
            return skip(why.to_owned(), None);
        }
        if let Measure::Stale(at) =
            self.clock_guard
                .classify_row(read_at, now, INTERVAL, daemon_gaps, last_gap)
        {
            return skip(
                format!(
                    "lease measure is from {at}, older than the sweep's {} s or invalidated by a clock jump; an inventory read measures it again",
                    INTERVAL.as_secs()
                ),
                Some(at),
            );
        }
        let metadata: BTreeMap<String, String> = machine
            .get("metadata")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let candidate = ReapCandidate {
            machine: machine_name.to_owned(),
            provider_instance: instance.to_owned(),
            account_scope: metadata.get(META_ACCOUNT_SCOPE).cloned(),
            metadata: metadata.clone(),
            verified_live_at: read_at,
        };
        let policy_ctx = ReapPolicyContext {
            self_daemon_id: self_id.to_owned(),
            now,
            designated_reaper: self.designated_reaper,
            designated_reaper_scopes: self.designated_reaper_scopes.clone(),
            provider_qualification: qual,
            owner_liveness: liveness_fn(owner, now),
            clock_gaps_since_verify: daemon_gaps.to_vec(),
            lease_expiry_grace: DEFAULT_LEASE_EXPIRY_GRACE,
        };
        match evaluate_reap_candidate(&candidate, &policy_ctx) {
            ReapDecision::Reap(reap_action) => {
                let lease_until = metadata.get(META_LEASE_UNTIL).cloned().unwrap_or_default();
                let effective_expiry = parse_lease_until(&lease_until);
                let account_scope = candidate
                    .resolved_account_scope()
                    .unwrap_or_default()
                    .to_owned();
                let verdict = match reap_action {
                    sw_compute::ReapAction::Delete => Verdict::Delete,
                    sw_compute::ReapAction::Stop if observed == "running" => Verdict::Stop,
                    sw_compute::ReapAction::Stop => {
                        return skip(
                            format!("cross-daemon reap skipped: {machine_name} already stopped"),
                            None,
                        );
                    }
                };
                Considered {
                    machine: machine_name.to_owned(),
                    generation,
                    state: observed.to_owned(),
                    idle_since: None,
                    action: verdict,
                    reason: format!(
                        "foreign lease expired past grace for dead owner {owner}; dispatching fenced {reap_action} reap"
                    ),
                    stale_since: None,
                    lease_expired: true,
                    effective_expiry,
                    cross_daemon_reap: Some(CrossDaemonReapMeta {
                        owner_daemon: owner.to_owned(),
                        lease_until,
                        account_scope,
                        reap_action: reap_action.as_str().to_owned(),
                    }),
                }
            }
            ReapDecision::Skip(reason) => {
                skip(format!("cross-daemon reap skipped: {reason:?}"), None)
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal sweep evaluation accepts optional daemon identity for unit tests"
    )]
    pub(super) fn consider_with_daemon(
        &self,
        rows: &[Value],
        current: Option<&str>,
        instance: &str,
        context: &sw_kernel_types::ContextId,
        now: Timestamp,
        timeout: Option<SignedDuration>,
        daemon_gaps: &[RecordedClockGap],
        last_gap: Option<ClockGap>,
        self_daemon_id: Option<&str>,
    ) -> Vec<Considered> {
        let idle_action = InstanceId::new(instance)
            .ok()
            .and_then(|id| self.idle_actions.get(&id).copied())
            .unwrap_or_default();
        let lease_activity = self.lease_activity.as_deref().or(self.activity.as_deref());
        let mut out = Vec::new();
        for row in rows {
            let Some(machine) = row.get("current") else {
                continue;
            };
            let text = |pointer: &str| machine.pointer(pointer).and_then(Value::as_str);
            if text("/provider_instance") != Some(instance) {
                continue;
            }
            let row_ctx = text("/context")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            if row_ctx != context.as_str() {
                continue;
            }
            let observed = text("/observed").unwrap_or_default();
            if matches!(observed, "destroyed" | "deleted") {
                continue;
            }
            let machine_name = text("/machine").unwrap_or_default().to_owned();
            let read_at = row_read_at(row);
            if let (Some(owner), Some(self_id)) = (
                machine
                    .get("metadata")
                    .and_then(|m| m.get(META_OWNER_DAEMON))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                self_daemon_id,
            ) && owner != self_id
            {
                out.push(self.consider_foreign_row(
                    machine,
                    &machine_name,
                    observed,
                    owner,
                    self_id,
                    read_at,
                    current,
                    instance,
                    now,
                    daemon_gaps,
                    last_gap,
                ));
                continue;
            }
            let lease_verdict = lease::evaluate_lease_expiry_with_deadline(
                machine,
                read_at,
                current,
                instance,
                now,
                INTERVAL,
                lease_activity,
                &self.clock_guard,
                daemon_gaps,
                last_gap,
            );
            let is_running = observed == "running";
            let (idle_since, lease_expired, effective_expiry, verdict) = if is_running
                && let Some(timeout) = timeout
            {
                let reported = text("/fleet/idle_since").and_then(|t| t.parse::<Timestamp>().ok());
                let idle_since =
                    effective_idle_since(reported, lease_activity, instance, &machine_name);
                let (from_lease, expiry, chosen) = match lease_verdict {
                    // Explicit lease verdict (including active-lease Skip!) always takes precedence
                    // over ordinary idle_timeout so an active TTL protects scratch VMs from early deletion.
                    Some((v, r, s, exp)) => {
                        (matches!(v, Verdict::Stop | Verdict::Delete), exp, (v, r, s))
                    }
                    None => {
                        let measure = self.clock_guard.classify_row(
                            read_at,
                            now,
                            INTERVAL,
                            daemon_gaps,
                            last_gap,
                        );
                        (
                            false,
                            None,
                            evaluate_verdict(
                                idle_since,
                                current,
                                measure,
                                now,
                                timeout,
                                INTERVAL,
                                idle_action,
                            ),
                        )
                    }
                };
                (idle_since, from_lease, expiry, chosen)
            } else if let Some((v, r, s, exp)) = lease_verdict {
                (
                    None,
                    matches!(v, Verdict::Stop | Verdict::Delete),
                    exp,
                    (v, r, s),
                )
            } else {
                continue;
            };
            let (action, reason, stale_since) = verdict;
            out.push(Considered {
                machine: machine_name,
                generation: machine
                    .pointer("/resource/generation")
                    .and_then(Value::as_u64)
                    .unwrap_or_default(),
                state: observed.to_owned(),
                idle_since,
                action,
                reason,
                stale_since,
                lease_expired,
                effective_expiry,
                cross_daemon_reap: None,
            });
        }
        out.sort_by(|a, b| a.machine.cmp(&b.machine));
        out
    }
}

pub(super) fn receipt(instance: &str, output: Map<String, Value>, summary: String) -> Receipt {
    let stopped = output.get("stopped").cloned().unwrap_or(json!(0));
    Receipt {
        provider: instance.to_owned(),
        native: json!({"stopped": stopped}),
        output,
        summary,
        resource_generation: None,
    }
}

/// The key of the stop the sweep dispatches for a machine at a Generation: the same
/// machine idle at the same Generation is the same stop, however often the sweep runs.
pub fn stop_key(machine: &str, generation: u64) -> String {
    format!("idle-sweep:{machine}:{generation}")
}

/// The key of the delete the sweep dispatches for a machine at a Generation on an instance
/// configured with `idle_action: delete`.
pub fn delete_key(machine: &str, generation: u64) -> String {
    format!("idle-sweep-delete:{machine}:{generation}")
}

/// The key of the local-TTL reap the sweep dispatches for a machine whose explicit lease expired.
pub fn reap_key(machine: &str, generation: u64, effective_expiry_secs: i64) -> String {
    format!("idle-sweep-reap:{machine}:{generation}:{effective_expiry_secs}")
}

fn bg_child(key: String, cap: &str, arguments: Value) -> Option<ChildSpec> {
    Some(ChildSpec {
        key: IntentKey::new(key).ok(),
        capability: sw_kernel_types::CapabilityName::new(cap).ok()?,
        arguments,
        background: true,
        after: Vec::new(),
        authority: None,
    })
}

/// The children a run's result asks for: each stop or delete, and one fresh inventory read of the
/// instance when a measure was stale, keyed by the oldest read found, so a sweep that runs
/// again before that read settles asks for the same read.
pub(super) fn stops(output: &Map<String, Value>) -> Vec<ChildSpec> {
    let instance = output.get("instance").cloned().unwrap_or(Value::Null);
    let rows = output.get("considered").and_then(Value::as_array);
    let oldest = rows
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("stale_since")?.as_str()?.parse::<Timestamp>().ok())
        .min();
    let measure = oldest.and_then(|at| {
        let key = format!(
            "idle-sweep-measure:{}:{}",
            instance.as_str()?,
            at.as_millisecond()
        );
        bg_child(key, crate::INVENTORY, json!({"instance": instance}))
    });
    rows.into_iter()
        .flatten()
        .filter_map(|c| {
            let machine = c.get("machine")?.as_str()?;
            let generation = c.get("generation")?.as_u64()?;
            let lease_expired = c
                .get("lease_expired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match c.get("action").and_then(Value::as_str)? {
                "stop" | "delete" if lease_expired => {
                    let expiry_secs = c
                        .get("effective_expiry")
                        .and_then(|v| {
                            v.as_i64().or_else(|| {
                                v.as_str()?.parse::<Timestamp>().ok().map(|t| t.as_second())
                            })
                        })
                        .unwrap_or(0);
                    if let Some(cross) = c.get("cross_daemon_reap").and_then(Value::as_object) {
                        let owner_daemon = cross.get("owner_daemon")?.as_str()?;
                        let lease_until = cross.get("lease_until")?.as_str()?;
                        let account_scope = cross.get("account_scope")?.as_str()?;
                        let reap_action = cross.get("reap_action")?.as_str()?;
                        bg_child(
                            reap_key(machine, generation, expiry_secs),
                            crate::REAP,
                            json!({
                                "machine": machine,
                                "instance": instance,
                                "owner_daemon": owner_daemon,
                                "lease_until": lease_until,
                                "account_scope": account_scope,
                                "reap_action": reap_action,
                                "local_ttl": false,
                                "resource_generation": generation,
                            }),
                        )
                    } else {
                        bg_child(
                            reap_key(machine, generation, expiry_secs),
                            crate::REAP,
                            json!({
                                "machine": machine,
                                "instance": instance,
                                "local_ttl": true,
                                "resource_generation": generation,
                            }),
                        )
                    }
                }
                "stop" => bg_child(
                    stop_key(machine, generation),
                    crate::STOP,
                    json!({"machine": machine, "instance": instance, "resource_generation": generation}),
                ),
                "delete" => bg_child(
                    delete_key(machine, generation),
                    crate::lifecycle::DELETE,
                    json!({"machine": machine, "instance": instance, "force": true, "resource_generation": generation}),
                ),
                _ => None,
            }
        })
        .chain(measure)
        .collect()
}
