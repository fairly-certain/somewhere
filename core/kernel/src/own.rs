//! The kernel's own recurring Operations (kernel.md, Operation: "Recurring Operations exist
//! for observations and heartbeats"; "Compaction is itself an Operation"): the heartbeat,
//! `kernel.daemon.heartbeat.v1`, and the log's compaction, `kernel.log.compact.v1`. Each is
//! a root recurring Operation of the daemon's principal, keeping `latest_only`, that the
//! kernel submits to itself at the start of an epoch when it does not hold one live, and
//! runs itself rather than through a handler. Each is charged to its own source budget,
//! `source:<daemon>/heartbeat` and `source:<daemon>/log`, so neither delays the other or an
//! observation. A daemon whose composition root turns them off, such as a scenario world or
//! `forged --no-schedules`, runs neither.
//!
//! - A heartbeat run reads the daemon itself: its ID, epoch and build, the same for the
//!   whole epoch, so its runs count and nothing changes until the next epoch.
//! - A compaction run deletes every `latest_only` Operation's older reads (crate::compact),
//!   snapshots the Views when it deleted anything (crate::snapshot), and records how much it
//!   deleted. It runs in a transaction of its own after the step that found it due, so the
//!   Views it snapshots hold every entry the log does.

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_digest::Payload;
use sw_store::{Full, Txn};

use crate::bucket::{BucketKey, Rate};
use crate::entry::{Accepted, Body, EffectBegun, Entry, IntentRecorded, NewEntry};
use crate::id::{DecisionId, OperationId};
use crate::kernel::{Abort, Core, kernel_key};
use crate::operation::Operation;
use crate::pipeline::{self, Conclusion};
use crate::policy::{self, Question};
use crate::principal::{CapabilityName, Principal};
use crate::schedule::{self, Charged, ReadAt, Schedule, SourceBudget};
use crate::state::{EffectClass, Retention};

/// The heartbeat capability.
pub const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives

/// The heartbeat's input schema, frozen like the lifetime's.
pub const HEARTBEAT_INPUT: &str = r#"{"type":"object","required":["daemon"],"additionalProperties":false,"properties":{"daemon":{"type":"string"}}}"#;

/// A daemon's health as its newest heartbeat says it (core-and-federation.md, "Replication":
/// stale after 45 s, unavailable after 120 s, hypotheses P7 validates). It is a function of
/// the heartbeat's age alone, so it moves on as time passes and back when a heartbeat
/// arrives: `Unknown` until the first, then `Current` while the age is under 45 s, `Stale`
/// from 45 s and `Unavailable` from 120 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Health {
    Current,
    Stale,
    Unavailable,
    Unknown,
}

impl Health {
    /// Stale from this age.
    pub const STALE: jiff::SignedDuration = jiff::SignedDuration::from_secs(45);
    /// Unavailable from this age.
    pub const UNAVAILABLE: jiff::SignedDuration = jiff::SignedDuration::from_secs(120);

    /// The health of a daemon whose newest heartbeat ran at `last`, read at `now`. A
    /// heartbeat from a clock ahead of this one counts as current.
    pub fn of(last: Option<Timestamp>, now: Timestamp) -> Health {
        let Some(last) = last else {
            return Health::Unknown;
        };
        let age = now.duration_since(last);
        if age >= Self::UNAVAILABLE {
            Health::Unavailable
        } else if age >= Self::STALE {
            Health::Stale
        } else {
            Health::Current
        }
    }

    /// The contract's `owner_freshness`.
    pub fn freshness(self) -> &'static str {
        match self {
            Health::Current => "current",
            Health::Stale => "stale",
            Health::Unavailable => "unavailable",
            Health::Unknown => "unknown",
        }
    }

    /// The contract's `daemon_health`.
    pub fn daemon_health(self) -> &'static str {
        match self {
            Health::Current => "ok",
            other @ (Health::Stale | Health::Unavailable | Health::Unknown) => other.freshness(),
        }
    }
}

/// Which of the kernel's own recurring Operations a daemon runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnSchedules {
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a configuration switch, independent of compaction
    pub heartbeat: bool,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a configuration switch, independent of heartbeat
    pub compaction: bool,
}

impl OwnSchedules {
    /// Both: what `forged` runs unless it is started with `--no-schedules`.
    pub const ALL: OwnSchedules = OwnSchedules {
        heartbeat: true,
        compaction: true,
    };
}

/// One of the kernel's own recurring Operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Own {
    Heartbeat,
    Compaction,
}

impl Own {
    const ALL: [Own; 2] = [Own::Heartbeat, Own::Compaction];

    fn capability(self) -> &'static str {
        match self {
            Own::Heartbeat => HEARTBEAT,
            Own::Compaction => crate::compact::CAPABILITY,
        }
    }

    fn of(name: &CapabilityName) -> Option<Own> {
        Own::ALL
            .into_iter()
            .find(|o| o.capability() == name.as_str())
    }

    /// The key it is submitted under among the daemon's own root Intents.
    fn key(self) -> &'static str {
        match self {
            Own::Heartbeat => "heartbeat",
            Own::Compaction => "compaction",
        }
    }

    fn class(self) -> EffectClass {
        match self {
            // Compaction changes the log, and recovery may run it again: compacting a
            // compacted log deletes nothing more.
            Own::Heartbeat => EffectClass::RepeatableRead,
            Own::Compaction => EffectClass::IdempotentWrite,
        }
    }

    fn enabled(self, schedules: OwnSchedules) -> bool {
        match self {
            Own::Heartbeat => schedules.heartbeat,
            Own::Compaction => schedules.compaction,
        }
    }

    /// The interval and jitter, hypotheses P7 validates: a heartbeat every 15 s with up to
    /// 5 s of jitter, which the daemon View's owner freshness reads, current under 45 s; a
    /// compaction every 10 minutes with up to a minute of jitter.
    fn every(self) -> (u32, u32) {
        match self {
            Own::Heartbeat => (15, 5),
            Own::Compaction => (600, 60),
        }
    }

    /// The source budget: a few runs, refilled at twice the schedule's rate.
    fn budget(self) -> SourceBudget {
        let (interval, _) = self.every();
        let per_hour = 2.0 * 3600.0 / f64::from(interval);
        SourceBudget {
            capacity: match self {
                Own::Heartbeat => 4,
                Own::Compaction => 2,
            },
            refill: Rate {
                tokens_per_hour: per_hour,
            },
        }
    }

    fn source(self, core: &Core) -> String {
        match self {
            Own::Heartbeat => format!("source:{}/heartbeat", core.daemon),
            Own::Compaction => format!("source:{}/log", core.daemon),
        }
    }
}

/// The source budget of a kernel-owned recurring capability.
pub(crate) fn budget(name: &CapabilityName) -> Option<SourceBudget> {
    Own::of(name).map(Own::budget)
}

/// Submits each enabled own Operation the log does not hold live, as a root recurring
/// Operation of the daemon's principal. A daemon's kernel Operations that are live are
/// re-pinned by the epoch instead (crate::lifetime). It answers the Operations submitted.
pub(crate) fn submit(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    schedules: OwnSchedules,
    now: Timestamp,
) -> Result<Vec<OperationId>, Abort> {
    let daemon = Principal::Daemon(core.daemon);
    let mut submitted = Vec::new();
    for own in Own::ALL.into_iter().filter(|o| o.enabled(schedules)) {
        let live = core.records.values().any(|r| {
            r.principal == daemon && r.capability.as_str() == own.capability() && !r.settled()
        });
        if live {
            continue;
        }
        let scope = crate::intent::Scope::root(daemon.clone());
        let base = kernel_key(own.key())?;
        let key = if core.has_key_in_tx(tx, &scope, &base)? {
            kernel_key(&format!("{}-{}", own.key(), core.epoch))?
        } else {
            base
        };
        let question = Question {
            principal: daemon.clone(),
            delegation: None,
            action: own.capability().into(),
            effect_class: Some(own.class()),
            resources: Vec::new(),
            destination: None,
            facts: Default::default(),
            intent: None,
            context: Default::default(),
        };
        let decision_id: DecisionId = core.new_id(now);
        let decision = policy::evaluate(&question, &[], &core.policy, decision_id, now);
        if decision.outcome != policy::Effect::Allow {
            // The owner's policy turned it off.
            continue;
        }
        let operation: OperationId = core.new_id(now);
        let arguments = json!({"daemon": core.daemon.to_string()});
        let payload = json!({"capability": own.capability(), "arguments": arguments});
        let payload_digest = sw_digest::digest::<Payload>(&payload.to_string())
            .map_err(|e| crate::kernel::malformed(e.to_string()))?;
        let pinned = crate::lifetime::kernel_generations(core, Some(decision.generation));
        let (interval, jitter) = own.every();
        core.record_decision(tx, &decision, operation)?;
        let entries = vec![
            NewEntry::new(
                operation,
                now,
                Body::Accepted(Box::new(Accepted {
                    decision: decision.id,
                    pinned,
                    principal: daemon.clone(),
                    delegation: None,
                    key,
                    capability: CapabilityName::new(own.capability())
                        .map_err(|e| crate::kernel::malformed(e.to_string()))?,
                    payload_digest,
                    context: Default::default(),
                    cause_cursor: None,
                    hops: None,
                    borrowed_leases: Vec::new(),
                })),
            )?,
            NewEntry::new(
                operation,
                now,
                Body::Intent(IntentRecorded {
                    effect: own.class(),
                    arguments,
                    parent: None,
                    expires: None,
                    leases: Vec::new(),
                    restart_limit: None,
                    retention: Retention::LatestOnly,
                    background: false,
                    schedule: Some(Schedule {
                        interval_seconds: interval,
                        jitter_seconds: jitter,
                        while_failing_seconds: None,
                        budget: BucketKey::new(own.source(core)),
                    }),
                    owner: None,
                }),
            )?,
        ];
        core.append(tx, entries)?;
        submitted.push(operation);
    }
    Ok(submitted)
}

/// One step of an own Operation, by where it stands. A due heartbeat runs at once; a due
/// compaction is handed to the transaction of its own that follows the step.
pub(crate) fn step(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<(), Abort> {
    let Some(own) = Own::of(&record.capability) else {
        return Ok(());
    };
    match ReadAt::of(record) {
        Some(ReadAt::Due) => match own {
            Own::Heartbeat => heartbeat(core, tx, record, now),
            Own::Compaction => {
                if !core.compactions_due.contains(&record.id) {
                    core.compactions_due.push(record.id);
                }
                Ok(())
            }
        },
        Some(ReadAt::Concluded) => schedule::schedule_next(core, tx, record, true, now),
        Some(
            ReadAt::Reading
            | ReadAt::ReadingTriggered
            | ReadAt::Queued
            | ReadAt::Waiting
            | ReadAt::Ended,
        )
        | None => Ok(()),
    }
}

/// Begins a run of `record`: its `effect_begun`, the kernel being the provider.
fn begun(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<(), Abort> {
    let entry = NewEntry::new(
        record.id,
        now,
        Body::EffectBegun(EffectBegun {
            provider: "kernel".into(),
            worker: format!("{}/{}", core.daemon, core.epoch),
            restart: record.restarts,
        }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(())
}

/// Publishes a run that ran nothing at a provider and waits for the next.
fn conclude(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    output: Map<String, Value>,
    summary: String,
    now: Timestamp,
) -> Result<(), Abort> {
    let _published = pipeline::publish(
        core,
        tx,
        record.id,
        Conclusion::checked(crate::interaction::Checked { output, summary }),
        now,
    )?;
    schedule::schedule_next(core, tx, record, true, now)
}

/// One heartbeat: the daemon's ID, epoch and build.
fn heartbeat(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<(), Abort> {
    if let Charged::Empty = schedule::charge(core, tx, record, now)? {
        return Ok(());
    }
    begun(core, tx, record, now)?;
    let mut output = Map::new();
    output.insert("daemon".into(), json!(core.daemon.to_string()));
    output.insert("epoch".into(), json!(core.epoch.get()));
    output.insert("build".into(), json!(core.config.build));
    let mut owned_resources: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for op in core.records.values() {
        if !crate::owner::is_owner(op) || op.settled() {
            continue;
        }
        let Some(resource) = op.arguments.get("id").and_then(Value::as_str) else {
            continue;
        };
        if matches!(
            crate::owner::OwnerAt::of(core, crate::lease::ResourceKind::Resource, resource),
            crate::owner::OwnerAt::Holding { owner, .. } if owner == op.id
        ) {
            owned_resources.insert(resource.to_owned());
        }
    }
    output.insert(
        "owned_resources".into(),
        json!(owned_resources.into_iter().collect::<Vec<_>>()),
    );
    let summary = format!(
        "{} at epoch {} runs {}.",
        core.daemon,
        core.epoch.get(),
        core.config.build
    );
    conclude(core, tx, record, output, summary, now)
}

/// One compaction run of `operation`, in its own transaction. Memory drops the entries it
/// deleted when the transaction commits, before it takes their resnapshots (F197).
pub(crate) fn compact(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    now: Timestamp,
) -> Result<(crate::compact::Deleted, usize), Abort> {
    let Some(record) = core.records.get(&operation).cloned() else {
        return Ok((crate::compact::Deleted::default(), 0));
    };
    if ReadAt::of(&record) != Some(ReadAt::Due) {
        return Ok((crate::compact::Deleted::default(), 0));
    }
    if let Charged::Empty = schedule::charge(core, tx, &record, now)? {
        return Ok((crate::compact::Deleted::default(), 0));
    }
    let plans: Vec<crate::compact::Plan> = core
        .records
        .values()
        .filter(|r| r.retention == Retention::LatestOnly && !r.effect_open && !r.awaiting)
        .filter_map(|r| crate::compact::plan(r, core.journal_of(r.id)))
        .collect();
    let journals: std::collections::BTreeMap<OperationId, Vec<Entry>> = plans
        .iter()
        .map(|p| (p.target, core.journal_of(p.target).to_vec()))
        .collect();
    let through = crate::kernel::cursor(core).seq;
    begun(core, tx, &record, now)?;
    let (mut deleted, appended) = crate::compact::delete(
        tx,
        &mut core.writer,
        &plans,
        &|id| journals.get(&id).cloned().unwrap_or_default(),
        now,
    )
    .map_err(|e| match e {
        crate::compact::CompactError::Store(e) => Abort::Store(e),
        crate::compact::CompactError::TooLarge(e) => e.into(),
    })?;
    core.taken(appended);
    core.deleted(&plans);
    let pruned = if let Some(policy) = core.config.artifact_retention {
        crate::compact::prune_settled_artifacts(core, tx, now, policy)?
    } else {
        crate::compact::PrunedArtifacts::default()
    };
    deleted.artifacts += pruned.count;
    let mut pruned_router = None;
    if core.router.as_ref().is_some_and(|r| r.has_expired(now))
        && let Some(mut cloned) = core.router.clone()
        && cloned.prune_expired(now) > 0
    {
        pruned_router = Some(cloned);
    }
    if pruned_router.is_some() {
        core.pending_router_prune = Some(now);
    }
    let router_for_snapshot = pruned_router.as_ref().or(core.router.as_ref());
    if deleted.entries > 0 {
        crate::snapshot::save_with_router(core, tx, through, router_for_snapshot)?;
    } else if let Some(router) = pruned_router.as_ref() {
        crate::snapshot::save_notifications_for(router, tx, through)?;
    }
    let mut output = Map::new();
    // A result's own members, such as its artifacts, sit beside its output, so the counts
    // are one member of their own.
    output.insert(
        "deleted".into(),
        json!({
            "operations": deleted.operations,
            "entries": deleted.entries,
            "artifacts": deleted.artifacts,
            "artifact_bytes": pruned.bytes,
        }),
    );
    let summary = if deleted.entries == 0 && deleted.artifacts > 0 {
        format!(
            "Pruned {} settled artifacts ({} bytes).",
            deleted.artifacts, pruned.bytes
        )
    } else if deleted.entries == 0 {
        "Nothing to compact.".to_owned()
    } else if pruned.count > 0 {
        format!(
            "Compacted {} Operations: deleted {} entries and {} artifacts ({} settled artifact bytes).",
            deleted.operations, deleted.entries, deleted.artifacts, pruned.bytes
        )
    } else {
        format!(
            "Compacted {} Operations: deleted {} entries and {} artifacts.",
            deleted.operations, deleted.entries, deleted.artifacts
        )
    };
    conclude(core, tx, &record, output, summary, now)?;
    let (pruned_keys, pruned_key_ops) = crate::retention::prune_expired_intent_keys(core, tx, now)?;
    core.pending_pruned_keys.extend(pruned_key_ops);
    let outbox_pruned = crate::compact::prune_outbox(tx, crate::compact::OUTBOX_RETAIN_ROWS)?;
    Ok((deleted, outbox_pruned.saturating_add(pruned_keys)))
}

/// Runs bounded incremental page reclamation on `store` once a compaction transaction
/// that deleted entries, artifacts, or outbox rows has committed (finding F206).
pub(crate) fn reclaim_after_compact(
    store: &mut sw_store::Store,
    deleted: &crate::compact::Deleted,
    outbox_pruned: usize,
) {
    if deleted.entries > 0 || deleted.artifacts > 0 || outbox_pruned > 0 {
        let _ = store.reclaim_pages(crate::compact::RECLAIM_PAGES);
    }
}

/// The newest heartbeat a log holds: when it ran.
pub(crate) fn last_heartbeat(core: &Core) -> Option<Timestamp> {
    let daemon = Principal::Daemon(core.daemon);
    core.records
        .values()
        .filter(|r| r.principal == daemon && r.capability.as_str() == HEARTBEAT)
        .filter_map(|r| {
            let seq = r.result_seq?;
            core.journal_of(r.id)
                .iter()
                .find(|e| e.seq == seq)
                .map(|e| e.at)
        })
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_moves_with_the_heartbeat_age() {
        let at: Timestamp = "2026-11-08T09:00:00Z".parse().unwrap();
        let later = |s: i64| at + jiff::SignedDuration::from_secs(s);
        assert_eq!(Health::of(None, at), Health::Unknown);
        assert_eq!(Health::of(Some(at), at), Health::Current);
        assert_eq!(Health::of(Some(at), later(44)), Health::Current);
        assert_eq!(Health::of(Some(at), later(45)), Health::Stale);
        assert_eq!(Health::of(Some(at), later(119)), Health::Stale);
        assert_eq!(Health::of(Some(at), later(120)), Health::Unavailable);
        assert_eq!(Health::of(Some(later(10)), at), Health::Current);
        assert_eq!(Health::Current.daemon_health(), "ok");
        assert_eq!(Health::Stale.freshness(), "stale");
        assert_eq!(Health::Unknown.daemon_health(), "unknown");
    }
}
