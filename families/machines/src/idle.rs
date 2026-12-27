//! The idle sweep, `machine.idle-sweep.v1` (rust-r2.md, commit 11; the Go daemon's
//! `core/idle.go`; fixtures decision 45): the daemon's own recurring read that puts the
//! host's idle machines to sleep, each through an ordinary `machine.stop.v1`.
//!
//! - Idleness is `idle_since` in each machine's fleet row. The family measures it ([`Probe`])
//!   on the instances the composition root names in [`Settings::idle_probe`]: at every read
//!   of such an instance's inventory it runs the busy probe in each running machine through
//!   the instance's executor, and remembers when it last saw each one in use. An instance's
//!   inventory may report it too, as the fake's does. The sweep measures nothing itself: a
//!   machine nothing measures is never stopped.
//!
//!   [`Settings::idle_probe`]: crate::Settings::idle_probe
//! - The kernel lets only a repeatable read recur, so the sweep is one: each run reads the
//!   `machines` View and changes nothing itself. Every machine it finds idle past
//!   `machines.idle_timeout` is named in its result, and the kernel dispatches that
//!   machine's stop as the sweep's background child under the daemon's principal, with
//!   the row's resource Generation as its precondition and the key
//!   `idle-sweep:<machine>:<generation>`. The stop is the Operation a person's `sw fleet
//!   sleep` would be: its own Decision, Lease, receipt and journal. A stop the kernel
//!   refuses, for a Lease another Operation holds or a Generation that moved since the
//!   read, is recorded on the sweep as a child with no Operation.
//! - The shipped statement `daemon-sleeps-idle-machines` allows the daemon's own stop.
//!   `machines.idle_timeout` 0, or absent, turns the sweep off: each run says so and
//!   stops nothing.
//! - A run records every running machine of its instance it considered and why it
//!   skipped one: idleness not measured, not idle long enough, the View's read of the
//!   instance not current, or a measure older than one sweep interval (commit 16).
//! - **A measure is acted on only while it is fresh.** The probe measures a guest's
//!   activity at each inventory read, and a machine idle an hour ago may be in use now, so
//!   a row whose read is older than the sweep's interval is skipped, and the run asks
//!   for a fresh inventory read of the instance as its background child, keyed by the oldest
//!   read it found. That read's settlement triggers the sweep again at once, which then
//!   acts on the measure it just took. The measure's age is [`Measure`].

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};
use sw_compose::{FamilyDaemonSlot as DaemonSlot, FamilyRegistrar as Composer, StartRead};
use sw_compute::{IdleAction, InstanceId};
use sw_kernel_types::{
    Budget, ChildSpec, ClockGap, Code, EffectCall, EffectError, FollowUpDecl, IntentKey, Rate,
    Receipt, RecordedClockGap, Recurrence, SourceBudget, ViewRequest,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::clock_guard::{ClockJumpGuard, effective_idle_since, evaluate_verdict, row_read_at};
use crate::handlers::Instances;
use crate::options::DurabilityOptions;
use crate::verb::{Failure, Out, described, of_receipt_as_written};
use crate::{RegisterError, name};

pub mod lease;
mod probe;

pub use lease::{META_TTL_MODE, META_TTL_SECONDS, evaluate_lease_expiry};

pub use probe::{Activity, BUSY_PROBE, LastBusy, PROBE_TIMEOUT, busy_probe, busy_probe_with_ports};
pub(crate) use probe::{MAX_CONCURRENT_PROBES, join_bounded};
pub(crate) use probe::{Now, Probe};

/// Read-only source of recent machine/workspace operation activity, consulted by the idle
/// sweep whenever a provider inventory row reports `idle_since: None` (or to reset the idle
/// timer when newer activity happened since the last inventory read).
pub trait ActivitySource: Send + Sync + std::fmt::Debug {
    /// Returns the newest observed operation activity instant for `machine` on `instance`.
    fn last_activity_at(&self, instance: &str, machine: &str) -> Option<Timestamp>;

    /// Returns the daemon start instant when known, used to defer sliding-TTL expiry if
    /// pre-restart activity history is unavailable.
    fn started_at(&self) -> Option<Timestamp> {
        None
    }

    /// Returns whether persisted activity history was missing, corrupt, or unclean at startup,
    /// requiring pre-restart sliding-TTL timestamps (`last_activity < started_at`) to defer.
    fn requires_restart_deferral(&self) -> bool {
        false
    }

    /// Returns the persisted deferral floor from the most recent unclean restart, if any.
    fn deferral_floor(&self) -> Option<Timestamp> {
        None
    }
}

/// The capability.
pub const SWEEP: &str = <Sweep as sw_verb::Verb>::NAME;

/// The sweep's input: the instance it sweeps, when the arguments name one as a string. Its
/// decoder reads any arguments, as the handler did before it was a verb: one that names no
/// instance, or names it as something other than a string, is refused in the run with the
/// handler's own message, and an empty one is swept and named as it is.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
struct SweepArguments(#[schemars(with = "SweepShape")] Option<String>);

impl<'de> Deserialize<'de> for SweepArguments {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = Value::deserialize(deserializer)?;
        Ok(Self(
            arguments
                .get("instance")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ))
    }
}

/// The members the sweep's schema names, which admission holds a call to.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct SweepShape {
    instance: String,
}

/// The sweep's output: its instance, its timeout, how many machines it stops and each it
/// considered.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Swept {
    #[schemars(schema_with = "sw_verb::schema::string")]
    instance: Value,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    idle_timeout_seconds: Value,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    stopped: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    considered: Value,
}

/// The sweep's interval, which is also how old a measure it acts on may be.
const INTERVAL: SignedDuration = SignedDuration::from_secs(300);

/// How fresh a row's idleness measure is when a run considers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    /// Read within one interval: the sweep may act on it.
    Fresh,
    /// Read longer ago, at this instant: measured again before anything is stopped.
    Stale(Timestamp),
}

impl Measure {
    /// The measure of a row read at `read`, considered at `now`.
    pub fn of(read: Option<Timestamp>, now: Timestamp) -> Self {
        match read {
            Some(at) if now.duration_since(at) <= INTERVAL => Measure::Fresh,
            Some(at) => Measure::Stale(at),
            None => Measure::Stale(Timestamp::UNIX_EPOCH),
        }
    }
}

/// What a run did with one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Idle past the timeout: its stop is dispatched.
    Stop,
    /// Idle past the timeout on an `idle_action: delete` instance: its delete is dispatched.
    Delete,
    /// Left running, with the reason.
    Skip,
}

/// One machine as one run considered it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Considered {
    pub machine: String,
    pub generation: u64,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_since: Option<Timestamp>,
    pub action: Verdict,
    pub reason: String,
    /// When the row's measure was read, if longer ago than one interval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_since: Option<Timestamp>,
    /// True when this verdict came from an expired explicit TTL lease (dispatched via `machine.reap.v1`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lease_expired: bool,
    /// Effective lease expiry timestamp when `lease_expired` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_expiry: Option<Timestamp>,
}

/// The sweep's handler.
struct Sweep {
    daemon: DaemonSlot,
    timeout: Option<SignedDuration>,
    idle_actions: BTreeMap<InstanceId, IdleAction>,
    activity: Option<Arc<dyn ActivitySource>>,
    lease_activity: Option<Arc<dyn ActivitySource>>,
    freshness_activity: Option<Arc<crate::freshness::MachineActivityStore>>,
    clock_guard: Arc<ClockJumpGuard>,
}

fn failed(message: impl Into<String>) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: sw_kernel_types::reason::SW_EFFECT_FAILED,
        message: message.into(),
        chain: Vec::new(),
        retryable: true,
    }
}

impl Sweep {
    /// The verdicts of one run over the machines View's rows of `instance` at `now`.
    #[cfg(test)]
    fn consider(
        &self,
        rows: &[Value],
        current: Option<&str>,
        instance: &str,
        now: Timestamp,
        timeout: SignedDuration,
    ) -> Vec<Considered> {
        self.consider_with_gaps(
            rows,
            current,
            instance,
            &sw_kernel_types::ContextId::default(),
            now,
            Some(timeout),
            &[],
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn consider_with_gaps(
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
            });
        }
        out.sort_by(|a, b| a.machine.cmp(&b.machine));
        out
    }
}

impl Verb for Sweep {
    const NAME: &'static str = "machine.idle-sweep.v1";
    type Input = SweepArguments;
    type Output = Out<Swept>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    /// One run. Its receipt names the instance the arguments name, as written: the
    /// handler's receipt named it so before it was a verb, empty or not.
    async fn run(
        &self,
        args: SweepArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Swept>>, Failure> {
        Ok(of_receipt_as_written(
            self.sweep(args.0, call.context).await?,
            Out::new,
        ))
    }
}

impl Sweep {
    /// The run's receipt, as the handler built it before it was a verb.
    async fn sweep(
        &self,
        instance: Option<String>,
        context: &sw_kernel_types::ContextId,
    ) -> Result<Receipt, EffectError> {
        let instance = instance.ok_or_else(|| failed("the sweep names its instance"))?;
        let timeout = self.timeout.filter(|t| t.is_positive());
        let mut output = Map::new();
        output.insert("instance".into(), json!(instance));
        output.insert(
            "idle_timeout_seconds".into(),
            json!(timeout.map_or(0, |t| t.as_secs())),
        );
        let daemon = self
            .daemon
            .get()
            .ok_or_else(|| failed("the daemon is not open yet"))?;
        if let Some(store) = &self.freshness_activity {
            store.record_daemon_started(daemon.info().started);
        }
        let page = daemon
            .view(ViewRequest {
                view: crate::VIEW.into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: context.clone(),
            })
            .await
            .map_err(|e| failed(format!("the machines View: {e}")))?;
        let current = match page.coverage.iter().find(|c| c.source == instance) {
            None => Some(format!("the machines View has not read {instance} yet")),
            Some(c)
                if c.status != sw_kernel_types::CoverageStatus::Checked
                    || c.freshness != sw_kernel_types::Freshness::Current =>
            {
                Some(format!(
                    "the machines View's read of {instance} is {:?} and {:?}",
                    c.status, c.freshness
                ))
            }
            Some(_) => None,
        };
        self.clock_guard.tick();
        let oldest = lease::oldest_considered_read(&page.rows, &instance);
        let (daemon_gaps, last_gap) = self.clock_guard.query_daemon_gaps(daemon, oldest).await;
        let considered = self.consider_with_gaps(
            &page.rows,
            current.as_deref(),
            &instance,
            context,
            daemon.now(),
            timeout,
            &daemon_gaps,
            last_gap,
        );
        if timeout.is_none() && considered.is_empty() {
            output.insert("stopped".into(), json!(0));
            output.insert("considered".into(), json!([]));
            return Ok(receipt(
                &instance,
                output,
                "The idle policy is off: machines.idle_timeout is 0.".into(),
            ));
        }
        let stopped = considered
            .iter()
            .filter(|c| c.action == Verdict::Stop)
            .count();
        let deleted = considered
            .iter()
            .filter(|c| c.action == Verdict::Delete)
            .count();
        let summary = match (timeout, deleted) {
            (Some(timeout), 0) => format!(
                "Considered {} running machines on {instance}; requesting stop for {stopped} idle past {} s.",
                considered.len(),
                timeout.as_secs()
            ),
            (Some(timeout), _) => format!(
                "Considered {} running machines on {instance}; requesting stop for {stopped} and delete for {deleted} idle past {} s.",
                considered.len(),
                timeout.as_secs()
            ),
            (None, 0) => format!(
                "Considered {} lease-managed machines on {instance}; requesting stop for {stopped} (idle timeout is off).",
                considered.len()
            ),
            (None, _) => format!(
                "Considered {} lease-managed machines on {instance}; requesting stop for {stopped} and delete for {deleted} (idle timeout is off).",
                considered.len()
            ),
        };
        output.insert("stopped".into(), json!(stopped));
        output.insert("stop_requested".into(), json!(stopped));
        if deleted > 0 {
            output.insert("deleted".into(), json!(deleted));
            output.insert("delete_requested".into(), json!(deleted));
        }
        output.insert(
            "considered".into(),
            serde_json::to_value(&considered).map_err(|e| failed(e.to_string()))?,
        );
        Ok(receipt(&instance, output, summary))
    }
}

fn receipt(instance: &str, output: Map<String, Value>, summary: String) -> Receipt {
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
fn stops(output: &Map<String, Value>) -> Vec<ChildSpec> {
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

/// Registers the sweep over every configured instance that has inventory and lifecycle or
/// provisioning, which the daemon follows from each start.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    timeout: Option<SignedDuration>,
    idle_actions: BTreeMap<InstanceId, IdleAction>,
    durability: &DurabilityOptions,
    lease_activity: Arc<dyn ActivitySource>,
) -> Result<(), RegisterError> {
    let host = &instances.host;
    let fallback = host.to_string();
    // A fresh inventory read, which may measure a machine idle, sweeps again at once.
    let triggered_by = vec![name(crate::INVENTORY)?];
    let sweep = Sweep {
        daemon: composer.daemon(),
        timeout,
        idle_actions,
        activity: durability.activity.clone(),
        lease_activity: Some(lease_activity),
        freshness_activity: Some(instances.freshness.activity.clone()),
        clock_guard: durability
            .clock_guard
            .clone()
            .unwrap_or_else(|| Arc::new(ClockJumpGuard::new())),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(sweep, host.as_str()).options(|o| {
            o.recurring(Recurrence {
                // The old timers' five minutes, with up to 30 s of jitter, on the sweep's own
                // budget so it never delays the inventory read it depends on.
                interval: INTERVAL,
                jitter: SignedDuration::from_secs(30),
                while_failing: None,
                source: Arc::new(move |args| {
                    let id = args
                        .get("instance")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&fallback);
                    Ok(format!("{id}/idle-sweep"))
                }),
                budget: SourceBudget {
                    capacity: 2,
                    refill: Rate {
                        tokens_per_hour: 24.0,
                    },
                },
            });
            o.follow_up = Some(FollowUpDecl(Arc::new(stops)));
            o.triggered_by = triggered_by;
        }),
    )?);
    for (id, served) in &instances.by_id {
        if served.inventory.is_some()
            && (served.lifecycle.is_some() || served.provisioning.creates())
        {
            match durability.sweep_contexts.get(id) {
                Some(ctxs) if !ctxs.is_empty() => {
                    let multi = ctxs.len() > 1;
                    for ctx in ctxs {
                        let sched_name = if !multi || ctx.is_default() {
                            format!("idle-sweep-{id}")
                        } else {
                            format!("idle-sweep-{id}-{ctx}")
                        };
                        composer.follow_in(
                            ctx.clone(),
                            StartRead {
                                name: sched_name,
                                capability: name(SWEEP)?,
                                arguments: json!({"instance": id}),
                            },
                        );
                    }
                }
                _ => {
                    composer.follow(StartRead {
                        name: format!("idle-sweep-{id}"),
                        capability: name(SWEEP)?,
                        arguments: json!({"instance": id}),
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest::Reply;
    use sw_compute::{
        Executor, InventoryPage, MachineState, OperationContext, Resource, RunRequest,
    };

    #[test]
    fn the_sweeps_decoder_reads_the_member_its_schema_names() {
        let shape = SweepShape {
            instance: "apple".into(),
        };
        let read: SweepArguments =
            serde_json::from_value(serde_json::to_value(&shape).unwrap()).unwrap();
        assert_eq!(read.0.as_deref(), Some("apple"));
        // Anything else reads too, as the handler read it: the run refuses what names none.
        for (arguments, instance) in [
            (json!({}), None),
            (json!({"instance": 7}), None),
            (json!(["apple"]), None),
            (json!({"instance": ""}), Some("")),
            (json!({"instance": "apple", "extra": 1}), Some("apple")),
        ] {
            let read: SweepArguments = serde_json::from_value(arguments.clone()).unwrap();
            assert_eq!(read.0.as_deref(), instance, "{arguments}");
        }
    }

    fn test_sweep(timeout: Option<SignedDuration>) -> Sweep {
        Sweep {
            daemon: DaemonSlot::default(),
            timeout,
            idle_actions: BTreeMap::new(),
            activity: None,
            lease_activity: None,
            freshness_activity: None,
            clock_guard: Arc::new(ClockJumpGuard::new()),
        }
    }

    #[test]
    fn active_lease_protects_machine_from_premature_idle_delete() {
        let mut sweep = test_sweep(Some(SignedDuration::from_mins(30)));
        sweep
            .idle_actions
            .insert(InstanceId::new("boat").unwrap(), IdleAction::Delete);
        let now: Timestamp = "2026-12-27T12:45:00Z".parse().unwrap();
        let row = json!({
            "current": {
                "machine": "boat/scratch-1",
                "provider_instance": "boat",
                "observed": "running",
                "resource": {"generation": 2},
                "fleet": {"idle_since": "2026-12-27T12:00:00Z"},
                "metadata": {
                    "sw.managed": "true",
                    "sw.lease_until": "2026-12-27T14:00:00Z",
                    "sw.ttl_seconds": "7200",
                    "sw.ttl_mode": "sliding",
                    "sw.reap_action": "delete"
                }
            },
            "received_at": "2026-12-27T12:44:00Z"
        });
        let considered = sweep.consider(&[row], None, "boat", now, SignedDuration::from_mins(30));
        assert_eq!(considered.len(), 1);
        assert_eq!(considered[0].action, Verdict::Skip, "{considered:?}");
        assert!(
            considered[0].reason.contains("lease active until"),
            "{considered:?}"
        );
        assert!(!considered[0].lease_expired);
    }

    #[test]
    fn a_running_machine_idle_past_the_timeout_is_stopped_and_every_other_skipped() {
        let sweep = test_sweep(Some(SignedDuration::from_mins(30)));
        let now: Timestamp = "2026-11-03T16:00:00Z".parse().unwrap();
        let row = |machine: &str, observed: &str, idle: Option<&str>| {
            json!({"current": {"machine": machine, "provider_instance": "apple", "observed": observed,
                "resource": {"generation": 4}, "fleet": {"idle_since": idle}}, "received_at": "2026-11-03T15:58:00Z"})
        };
        let rows = [
            row("fake/a", "running", Some("2026-11-03T15:00:00Z")),
            row("fake/b", "running", Some("2026-11-03T15:50:00Z")),
            row("fake/c", "running", None),
            row("fake/d", "stopped", Some("2026-11-03T15:00:00Z")),
        ];
        let considered = sweep.consider(&rows, None, "apple", now, SignedDuration::from_mins(30));
        let actions: Vec<(&str, Verdict)> = considered
            .iter()
            .map(|c| (c.machine.as_str(), c.action))
            .collect();
        assert_eq!(
            actions,
            [
                ("fake/a", Verdict::Stop),
                ("fake/b", Verdict::Skip),
                ("fake/c", Verdict::Skip)
            ]
        );
        let mut output = Map::new();
        output.insert("instance".into(), json!("apple"));
        output.insert(
            "considered".into(),
            serde_json::to_value(&considered).unwrap(),
        );
        let children = stops(&output);
        assert_eq!(children.len(), 1);
        assert_eq!(
            children[0].key.as_ref().unwrap().as_str(),
            "idle-sweep:fake/a:4"
        );
        assert!(children[0].background);
        let stale = sweep.consider(
            &rows,
            Some("stale"),
            "apple",
            now,
            SignedDuration::from_mins(30),
        );
        assert!(stale.iter().all(|c| c.action == Verdict::Skip));
    }

    #[test]
    fn a_stale_measure_is_measured_again_before_anything_is_stopped() {
        let sweep = test_sweep(Some(SignedDuration::from_mins(30)));
        let now: Timestamp = "2026-11-03T16:00:00Z".parse().unwrap();
        let rows = [
            json!({"current": {"machine": "firecracker/int-7961", "provider_instance": "local",
            "observed": "running", "resource": {"generation": 9}, "fleet": {"idle_since": "2026-11-03T14:00:00Z"}},
            "received_at": "2026-11-03T15:00:00Z"}),
        ];
        let considered = sweep.consider(&rows, None, "local", now, SignedDuration::from_mins(30));
        assert_eq!(considered[0].action, Verdict::Skip, "{considered:?}");
        assert!(
            considered[0].reason.contains("measures it again"),
            "{considered:?}"
        );
        let mut output = Map::new();
        output.insert("instance".into(), json!("local"));
        output.insert(
            "considered".into(),
            serde_json::to_value(&considered).unwrap(),
        );
        let children = stops(&output);
        assert_eq!(
            children.len(),
            1,
            "one inventory read and no stop: {children:?}"
        );
        assert_eq!(children[0].capability.as_str(), crate::INVENTORY);
        let at: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        assert_eq!(
            children[0].key.as_ref().unwrap().as_str(),
            format!("idle-sweep-measure:local:{}", at.as_millisecond())
        );
        assert!(children[0].background);
    }

    /// The idle measure before K1's phase 4, as `main` at `6ba11435` had it: the Firecracker
    /// kind's `Firecracker::idle_since` with its `busy` map by runtime machine ID, and
    /// forge-compute's `Activity::idle_since`, copied here unchanged but for their inputs.
    struct Before {
        busy: BTreeMap<String, Timestamp>,
    }

    impl Before {
        fn idle_since(
            &mut self,
            id: &str,
            activity: &Activity,
            now: Timestamp,
        ) -> Option<Timestamp> {
            let last_busy = {
                if let Activity::Busy(_) = activity {
                    self.busy.insert(id.to_owned(), now);
                }
                self.busy.get(id).copied()
            };
            let Activity::Idle { uptime } = activity else {
                return None;
            };
            let booted = now.checked_sub(*uptime).unwrap_or(now);
            Some(last_busy.map_or(booted, |busy| busy.max(booted)).min(now))
        }
    }

    /// The same sequence of observations through the measure before the move and the family's
    /// after it: three machines over 2,000 readings, each busy, idle with an uptime, unknown or
    /// not running, the clock moving by up to 20 minutes, and the daemon restarting now and
    /// then, which empties both memories. Every `idle_since` agrees, and so does every verdict
    /// the sweep gives from them, so the sweep stops the same machines at the same instants.
    #[test]
    fn the_family_measure_answers_as_the_kind_did_before_k1_phase_4() {
        let sweep = test_sweep(Some(SignedDuration::from_mins(30)));
        let mut seed: u64 = 0x5eed_1d1e;
        let mut next = move |n: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        let mut now: Timestamp = "2026-11-13T09:00:00Z".parse().unwrap();
        let mut before = Before {
            busy: BTreeMap::new(),
        };
        let mut after = LastBusy::default();
        let machines = ["ext-a", "ext-b", "ext-c"];
        let (mut idle, mut stops) = (0, 0);
        for step in 0..2_000 {
            if next(97) == 0 {
                before = Before {
                    busy: BTreeMap::new(),
                };
                after = LastBusy::default();
            }
            now = now
                .checked_add(SignedDuration::from_secs(
                    i64::try_from(next(1_200)).unwrap(),
                ))
                .unwrap();
            let mut rows = Vec::new();
            let mut from_before = Vec::new();
            for machine in machines {
                let reply = match next(5) {
                    0 => Reply::NotRunning(MachineState::Stopped),
                    1 => Reply::Ran(output(0, "busy tmux-client")),
                    2 => Reply::Ran(output(0, &format!("idle {}", next(7_200)))),
                    3 => Reply::Ran(output(1, "")),
                    _ => Reply::Ran(output(0, &format!("idle {}", next(600)))),
                };
                let activity = Activity::read(&reply);
                let was = before.idle_since(machine, &activity, now);
                let is = after.observe(machine, &activity, now);
                assert_eq!(was, is, "step {step}, {machine}: {activity:?} at {now}");
                idle += usize::from(is.is_some());
                from_before.push(row(machine, was, now));
                rows.push(row(machine, is, now));
            }
            let timeout = SignedDuration::from_mins(30);
            let verdicts = sweep.consider(&rows, None, "local", now, timeout);
            assert_eq!(
                verdicts,
                sweep.consider(&from_before, None, "local", now, timeout),
                "step {step}"
            );
            stops += verdicts
                .iter()
                .filter(|v| v.action == Verdict::Stop)
                .count();
        }
        assert!(
            idle > 1_000 && stops > 100,
            "the sequence reaches every case: {idle} idle, {stops} stops"
        );
    }

    fn output(status: i32, stdout: &str) -> sw_compute::RunOutput {
        sw_compute::RunOutput {
            status,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            truncated: false,
        }
    }

    fn row(machine: &str, idle_since: Option<Timestamp>, now: Timestamp) -> Value {
        json!({"current": {"machine": format!("firecracker/{machine}"), "provider_instance": "local",
            "observed": "running", "resource": {"generation": 1},
            "fleet": {"idle_since": idle_since.map(|t| t.to_string())}},
            "received_at": now.to_string()})
    }

    #[test]
    fn a_probe_answer_is_busy_idle_or_unknown_and_never_idle_by_default() {
        let ran = |stdout: &str, status: i32| Reply::Ran(output(status, stdout));
        assert_eq!(
            Activity::read(&ran("busy tmux-client\n", 0)),
            Activity::Busy("tmux-client".into())
        );
        assert_eq!(
            Activity::read(&ran("idle 3600\n", 0)),
            Activity::Idle {
                uptime: SignedDuration::from_hours(1)
            }
        );
        for unknown in [
            ran("", 0),
            ran("confused 5", 0),
            ran("idle", 0),
            ran("idle -30", 0),
            ran("idle soon", 0),
            ran("idle 30", 1),
            Reply::NotRunning(MachineState::Stopped),
        ] {
            assert!(
                matches!(Activity::read(&unknown), Activity::Unknown(_)),
                "{unknown:?}"
            );
        }
    }

    #[test]
    fn idleness_runs_from_the_later_of_the_boot_and_the_last_use() {
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let idle = Activity::Idle {
            uptime: SignedDuration::from_hours(2),
        };
        let booted: Timestamp = "2026-11-08T10:00:00Z".parse().unwrap();
        assert_eq!(idle.idle_since(now, None), Some(booted));
        let used: Timestamp = "2026-11-08T11:30:00Z".parse().unwrap();
        assert_eq!(idle.idle_since(now, Some(used)), Some(used));
        let before_boot: Timestamp = "2026-11-08T09:00:00Z".parse().unwrap();
        assert_eq!(idle.idle_since(now, Some(before_boot)), Some(booted));
        assert_eq!(Activity::Busy("tmux".into()).idle_since(now, None), None);
    }

    #[test]
    fn busy_probe_uses_generic_non_ssh_listener_probe() {
        let default_req = busy_probe("int-7961", PROBE_TIMEOUT);
        assert_eq!(default_req.argv[3..], ["sw-idle-probe", "2.0"]);
        assert!(default_req.argv[2].contains("sport != :22"));
        assert!(
            default_req
                .argv
                .iter()
                .all(|arg| !arg.contains("8080") && !arg.contains("30000")),
            "default busy probe must not hardcode org ports: {:?}",
            default_req.argv
        );
    }

    #[test]
    fn busy_probe_with_empty_ports_runs_load_only_probe_without_app_ports() {
        let default_req = busy_probe_with_ports("m1", PROBE_TIMEOUT, None);
        assert_eq!(default_req.argv[3..], ["sw-idle-probe", "2.0"]);

        let load_only = busy_probe_with_ports("m1", PROBE_TIMEOUT, Some(&[]));
        assert_eq!(load_only.argv[3..], ["sw-idle-probe", "2.0"]);
        assert!(
            load_only
                .argv
                .iter()
                .all(|arg| !arg.contains("8080") && !arg.contains("30000") && !arg.contains("ss ")),
            "load-only probe must not reference ports or ss: {:?}",
            load_only.argv
        );

        let custom = busy_probe_with_ports("m1", PROBE_TIMEOUT, Some(&[4000, 5000]));
        assert_eq!(custom.argv[3..], ["sw-idle-probe", "4000", "5000", "2.0"]);
        assert!(custom.argv[2].contains("sport = :$1 or sport = :$2"));
    }

    #[tokio::test]
    async fn probe_measure_fans_out_with_bounded_concurrency_and_preserves_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use sw_compute::{
            ExecSession, LookupContext, Platform, ProviderError, ResourceGeneration, ResourceId,
            RunReply,
        };
        use sw_kernel_types::{Disposition, EffectFuture, Observation};

        struct BarrierExecutor {
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
            barrier: Arc<tokio::sync::Barrier>,
            barrier_count: AtomicUsize,
            uptimes: BTreeMap<String, i64>,
        }

        impl Executor for BarrierExecutor {
            fn run<'a>(
                &'a self,
                _: &'a OperationContext,
                request: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                Box::pin(async move {
                    let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                    // First MAX_CONCURRENT_PROBES calls synchronize on the barrier, proving
                    // all 8 probes run concurrently and never block sequentially.
                    if self.barrier_count.fetch_add(1, Ordering::SeqCst) < MAX_CONCURRENT_PROBES {
                        self.barrier.wait().await;
                    }
                    let uptime = self.uptimes.get(&request.machine).copied().unwrap_or(0);
                    let reply = if uptime < 0 {
                        RunReply::Ran(ExecSession::from(output(0, "busy tmux-client\n")))
                    } else {
                        RunReply::Ran(ExecSession::from(output(0, &format!("idle {uptime}\n"))))
                    };
                    self.in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok(reply)
                })
            }

            fn reconcile<'a>(
                &'a self,
                _: &'a LookupContext,
                _: &'a RunRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                Box::pin(async {
                    Ok(Disposition::Unknown {
                        observation: Observation {
                            provider: "test".into(),
                            native: json!({}),
                        },
                    })
                })
            }
        }

        let mut uptimes = BTreeMap::new();
        let mut resources = Vec::new();
        for i in 0..12 {
            let name = format!("vm-{i:02}");
            let uptime = if i == 5 { -1 } else { (i as i64 + 1) * 100 };
            uptimes.insert(name.clone(), uptime);
            resources.push(Resource {
                id: ResourceId(format!("res-{i:02}")),
                name,
                external_id: Some(format!("ext-{i:02}")),
                generation: ResourceGeneration(1),
                state: MachineState::Running,
                platform: Platform {
                    os: "linux".into(),
                    arch: "amd64".into(),
                },
                memory_mib: Some(1024),
                actions: sw_compute::LifecycleAction::both(),
                idle_since: None,
                provenance: None,
                channel: None,
                address: None,
                metadata: BTreeMap::new(),
            });
            if i == 3 {
                resources.push(Resource {
                    id: ResourceId("res-stopped".into()),
                    name: "vm-stopped".into(),
                    external_id: Some("ext-stopped".into()),
                    generation: ResourceGeneration(1),
                    state: MachineState::Stopped,
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(1024),
                    actions: sw_compute::LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: BTreeMap::new(),
                });
            }
        }
        let exec = Arc::new(BarrierExecutor {
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            barrier: Arc::new(tokio::sync::Barrier::new(MAX_CONCURRENT_PROBES)),
            barrier_count: AtomicUsize::new(0),
            uptimes,
        });
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let probe = Probe::new(exec.clone(), Arc::new(move || Some(now)), None);
        let op = OperationContext::unleased(
            sw_kernel_types::OperationId::from_parts(now, 1),
            sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1)),
            sw_kernel_types::CapabilityName::new(crate::INVENTORY).unwrap(),
            None,
        );
        let mut page = InventoryPage {
            resources,
            coverage: Vec::new(),
            etag: None,
            not_modified: false,
        };
        probe.measure(&op, &mut page).await;

        assert_eq!(
            exec.max_in_flight.load(Ordering::SeqCst),
            MAX_CONCURRENT_PROBES,
            "probes must fan out concurrently up to MAX_CONCURRENT_PROBES and never exceed it"
        );
        let names: Vec<&str> = page.resources.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names[4], "vm-stopped");
        assert_eq!(page.resources[4].idle_since, None);
        for res in &page.resources {
            if res.name == "vm-stopped" || res.name == "vm-05" {
                assert_eq!(res.idle_since, None, "{}", res.name);
            } else {
                let idx: i64 = res.name.strip_prefix("vm-").unwrap().parse().unwrap();
                let want = now
                    .checked_sub(SignedDuration::from_secs((idx + 1) * 100))
                    .unwrap();
                assert_eq!(res.idle_since, Some(want), "{}", res.name);
            }
        }
    }
}
