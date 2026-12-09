//! Recurring Operations (kernel.md, Operation; capabilities.md, "Observations and
//! notifications"; fixtures decision 26). A recurring capability is a repeatable read with a
//! [`Recurrence`]: one accepted Intent reads again on its schedule until it is cancelled,
//! keeping `latest_only`. Each read is charged one token of its source budget, the one
//! bucket `source:<instance>` every recurring Operation on that source shares. A read that
//! does not hold, when the capability declares a shorter interval while failing, reads again
//! at that interval until one holds. A trigger only schedules the next read early: the read
//! decides what changed, so polling stays the correctness path.
//!
//! Where a recurring Operation stands is [`ReadAt`], decided once per step from its record,
//! and the step does what the variant names. Its transitions are the functions here:
//!
//! - `Due` to `Reading`: [`begin`] charges the source budget and begins the read.
//! - `Due` to `Queued`: [`begin`] finds no token it may take and waits in line for one,
//!   recording how far that pushed the read past when it fell due.
//! - `Queued` to `Due`: the instant the bucket holds a token for it passes. A trigger finds
//!   its read due already and records nothing.
//! - `Reading` to `Waiting`: [`conclude_read`] publishes the read and waits for the next.
//! - `Reading` to `ReadingTriggered`: a trigger arrives while the read is in flight
//!   ([`trigger`]). The read may have read the source before what the trigger reports.
//! - `ReadingTriggered` to `Due`: [`conclude_read`] publishes the read, waits for the next
//!   and triggers that wait at once, so a read begins after every trigger.
//! - `Concluded` to `Waiting`: [`schedule_next`], for a read a store holds without its wait.
//! - `Waiting` to `Due`: the wait's instant passes, or a trigger arrives ([`trigger`]).
//! - any to `Ended`: a cancel, or a result that is not a read. A read that failed with a
//!   permanent reason ([`Persistence`](crate::reason::Persistence)), such as an unknown
//!   subject, is not a read: every read would fail alike, so it ends the Operation failed
//!   with that reason ([`classify`]). One that failed with a transient reason reads again.
//!
//! A source's tokens go first come, first served: a read the budget delayed takes a token
//! before any read that fell due after it, its own Operation's or another's, whether a
//! schedule or a trigger made it due. A read takes a token only when the bucket also holds
//! one for each read queued before it, so a source whose reads fall due faster than its
//! bucket refills delays every read in turn and starves none.

use jiff::{SignedDuration, Timestamp};
use sw_store::{Full, Txn};

pub use sw_kernel_types::schedule::{
    AdaptiveDelay, Holds, MAX_ADAPTIVE_INTERVAL_SECS, MIN_ADAPTIVE_INTERVAL_SECS,
    NEXT_INTERVAL_SECS_KEY, NEXT_JITTER_SECS_KEY, ReadCause, Recurrence, Schedule, ScheduleError,
    SourceBudget, SourceOf, SourceRefused, UNCHANGED_KEY, WhileFailing, is_unchanged,
};

use crate::bucket::BucketKey;
use crate::entry::{Admitted, Body, NewEntry, ResultError};
use crate::id::OperationId;
use crate::kernel::{Abort, Core};
use crate::operation::Operation;
use crate::pipeline::{self, Begin, Conclusion, Running};
use crate::principal::{CapabilityName, IntentKey};
use crate::state::{TerminalKind, WaitSubject};

/// Where a recurring Operation's read cycle stands across results, waits and triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadCycle {
    /// No next-read wait has followed the newest result yet (or none has run yet).
    Unscheduled,
    /// A next-read wait followed the newest result.
    Scheduled,
    /// A trigger arrived while the newest read was in flight, folded from the trigger entry.
    /// The next read's effect beginning clears it.
    TriggeredDuringRead,
}

impl ReadCycle {
    pub(crate) fn begin_read(&mut self, has_result: bool) {
        if *self == ReadCycle::TriggeredDuringRead {
            *self = if has_result {
                ReadCycle::Scheduled
            } else {
                ReadCycle::Unscheduled
            };
        }
    }
}

/// Consecutive transient failures at which a recurring schedule is surfaced as failing.
pub const FAILING_SCHEDULE_THRESHOLD: u32 = 3;

/// A recurring Operation whose reads have failed consecutively at or above
/// [`FAILING_SCHEDULE_THRESHOLD`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FailingSchedule {
    pub operation: OperationId,
    pub capability: CapabilityName,
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<crate::Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_at: Option<Timestamp>,
}

/// Every live recurring Operation at or above [`FAILING_SCHEDULE_THRESHOLD`] consecutive
/// failures, sorted by capability name then Operation ID.
pub(crate) fn failing(core: &Core) -> Vec<FailingSchedule> {
    let mut out: Vec<FailingSchedule> = core
        .records
        .values()
        .filter(|r| !r.settled())
        .filter_map(|record| {
            let schedule = record.schedule.as_ref()?;
            if schedule.consecutive_failures < FAILING_SCHEDULE_THRESHOLD {
                return None;
            }
            Some(FailingSchedule {
                operation: record.id,
                capability: record.capability.clone(),
                consecutive_failures: schedule.consecutive_failures,
                last_reason: schedule.last_failure_reason.clone(),
                last_failure_at: schedule.last_failure_at,
                next_at: schedule.next_at,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.capability
            .as_str()
            .cmp(b.capability.as_str())
            .then_with(|| a.operation.cmp(&b.operation))
    });
    out
}

/// A recurring Operation's schedule as its record folds it: the recorded schedule, and
/// from its latest wait the instant it next reads, why, how far an empty budget pushed
/// that read past its schedule, and consecutive failure tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleState {
    pub recorded: Schedule,
    pub next_at: Option<Timestamp>,
    pub cause: Option<ReadCause>,
    pub delayed_seconds: u32,
    /// Consecutive failed reads since the last succeeded read.
    pub consecutive_failures: u32,
    /// The `FORGE_*` reason of the most recent failed read, cleared on recovery.
    pub last_failure_reason: Option<crate::Reason>,
    /// Timestamp of the most recent failed read, cleared on recovery.
    pub last_failure_at: Option<Timestamp>,
    /// Where the read cycle stands between the latest result, its scheduled wait and any
    /// trigger during the in-flight read.
    pub(crate) cycle: ReadCycle,
    /// When the read the source budget delayed fell due, while it waits in line for a
    /// token: its place among the reads queued on the same budget. Its effect beginning, or
    /// a wait for another cause, takes it out of the line.
    pub(crate) queued_since: Option<Timestamp>,
}

impl ScheduleState {
    pub(crate) fn new(recorded: Schedule) -> Self {
        Self {
            recorded,
            next_at: None,
            cause: None,
            delayed_seconds: 0,
            consecutive_failures: 0,
            last_failure_reason: None,
            last_failure_at: None,
            cycle: ReadCycle::Unscheduled,
            queued_since: None,
        }
    }
}

/// Whether a result is one read, after which the Operation reads again: it succeeded, or
/// failed with a transient reason, such as an unavailable source. A failure with a
/// permanent reason, and any other end, ends the Operation.
pub(crate) fn read_outcome(state: TerminalKind, error: Option<&ResultError>) -> bool {
    match state {
        TerminalKind::Succeeded => true,
        TerminalKind::Failed => error.is_none_or(|e| e.persistence.is_transient()),
        TerminalKind::Cancelled | TerminalKind::Faulted | TerminalKind::OutcomeUnknown => false,
    }
}

/// A recurring read's conclusion with its failure's persistence recorded, as the
/// composition classifies the reason, so the result entry says whether it ends the
/// Operation and a fold of the journal agrees with the step that wrote it.
pub(crate) fn classify(core: &Core, mut conclusion: Conclusion) -> Conclusion {
    if conclusion.state == TerminalKind::Failed
        && let Some(error) = &mut conclusion.error
    {
        error.persistence = core.config.classes.of(&error.reason);
    }
    conclusion
}

/// Where a recurring Operation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadAt {
    /// Its first read, or the read its wait woke for, is due now.
    Due,
    /// Its read is due, but the source budget held no token it could take: it waits in
    /// line for one, behind every read queued before it and ahead of every read due after
    /// it.
    Queued,
    /// A read is in flight.
    Reading,
    /// A read is in flight and a trigger arrived after it began. The read may have read
    /// the source before what the trigger reports, so the next read is due as soon as it
    /// concludes.
    ReadingTriggered,
    /// Its last read concluded and its next is not scheduled yet.
    Concluded,
    /// It waits for its next read, or on a person.
    Waiting,
    /// It reads no more: a cancel was asked, a result that is not a read ended it, a
    /// failure with a permanent reason among them, or it settled.
    Ended,
}

impl ReadAt {
    /// Where `record` stands, or none when it does not recur.
    pub(crate) fn of(record: &Operation) -> Option<ReadAt> {
        let schedule = record.schedule.as_ref()?;
        Some(
            if record.settled()
                || record.cancel_requested
                || record
                    .result
                    .as_ref()
                    .is_some_and(|r| !read_outcome(r.state, r.error.as_ref()))
            {
                ReadAt::Ended
            } else if record.effect_open && schedule.cycle == ReadCycle::TriggeredDuringRead {
                ReadAt::ReadingTriggered
            } else if record.effect_open {
                ReadAt::Reading
            } else if record.waiting.is_some() && schedule.queued_since.is_some() {
                ReadAt::Queued
            } else if record.waiting.is_some() {
                ReadAt::Waiting
            } else if record.result.is_some() && schedule.cycle == ReadCycle::Unscheduled {
                ReadAt::Concluded
            } else {
                ReadAt::Due
            },
        )
    }
}

/// Whether `record` reads again: it recurs, has not settled and no result that is not a
/// read ended it. A cancel it was asked for ends it at the next step.
pub(crate) fn recurs(record: &Operation) -> bool {
    record.schedule.is_some()
        && !record.settled()
        && record
            .result
            .as_ref()
            .is_none_or(|r| read_outcome(r.state, r.error.as_ref()))
}

/// The restart count checked against `restart_limit`: per-run restarts for a recurring read,
/// lifetime restarts for every other Operation.
pub(crate) fn counted_restarts(record: &Operation) -> crate::attempt::RestartCount {
    if recurs(record) {
        record.run_restarts
    } else {
        record.restarts
    }
}

/// Whether `record` has reached its restart limit under [`counted_restarts`].
pub(crate) fn restart_limit_reached(record: &Operation) -> bool {
    record.restart_limit.reached(counted_restarts(record))
}

/// Folds an admitted `NextRead` entry onto `op`, setting its schedule wait state.
pub(crate) fn fold_next_read(
    op: &mut Operation,
    entry_at: Timestamp,
    at: Timestamp,
    cause: ReadCause,
    delayed_seconds: u32,
) -> bool {
    let Some(schedule) = &mut op.schedule else {
        return false;
    };
    // An unchanged recurring read closes its run directly at `NextRead` without writing a
    // duplicate `Result` entry, so clear the open-effect flags here too.
    op.effect_open = false;
    op.awaiting = false;
    op.run_restarts = crate::attempt::RestartCount::ZERO;
    schedule.next_at = Some(at);
    schedule.cause = Some(cause);
    schedule.delayed_seconds = delayed_seconds;
    schedule.cycle = ReadCycle::Scheduled;
    // A wait for a token holds the read's place in line from when it fell due, its
    // instant less its delay; a wait for any other cause is no place in line.
    schedule.queued_since = (cause == ReadCause::BudgetEmpty)
        .then(|| at - SignedDuration::from_secs(i64::from(delayed_seconds)));
    op.waiting = Some(crate::operation::Waiting {
        subjects: [WaitSubject::Time(at), WaitSubject::OperationTrigger(op.id)]
            .into_iter()
            .map(|subject| crate::operation::SubjectState {
                subject,
                satisfied: false,
                failed: false,
            })
            .collect(),
        policy: crate::state::WaitPolicy::Any,
        until: Some(at),
        ask: None,
        interaction: None,
        deadline: None,
        since: entry_at,
        purpose: None,
    });
    op.state = crate::state::OperationState::Live(crate::state::Live::Waiting);
    true
}

/// The bucket a recurring Operation reads under, defined from its capability's budget
/// when it does not exist yet.
fn budget_key(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<Option<BucketKey>, Abort> {
    let Some(schedule) = &record.schedule else {
        return Ok(None);
    };
    let key = schedule.recorded.budget.clone();
    let budget = core
        .registry
        .get(&record.capability)
        .and_then(|d| d.schedule.as_ref().map(|r| r.budget))
        .or_else(|| crate::own::budget(&record.capability));
    if let Some(budget) = budget {
        core.buckets
            .define(tx, &key, budget.capacity, budget.refill, now)?;
    }
    Ok(Some(key))
}

/// What charging the source budget found.
pub(crate) enum Charged {
    /// A token was taken: the read runs.
    Paid,
    /// The bucket holds no token this read may take, none at all or only those the reads
    /// queued before it wait for: the Operation now waits in line for one.
    Empty,
}

/// When `record`'s read fell due: when the budget first delayed it, while it waits in line;
/// otherwise its scheduled instant, or now when its first read or a trigger made it due.
fn due_since(record: &Operation, now: Timestamp) -> Timestamp {
    let Some(schedule) = &record.schedule else {
        return now;
    };
    schedule
        .queued_since
        .unwrap_or_else(|| schedule.next_at.map_or(now, |at| at.min(now)))
}

/// How many reads queued on `key` before a read that fell due at `due` still wait for a
/// token: each takes one first. A read whose effect began in this transaction has had its
/// token, and one no handler runs never takes its own, so neither holds a place.
fn queued_before(core: &Core, key: &BucketKey, record: &Operation, due: Timestamp) -> u32 {
    let ahead = core
        .records
        .values()
        .filter(|r| r.id != record.id)
        .filter(|r| {
            r.schedule.as_ref().is_some_and(|s| {
                s.recorded.budget == *key
                    && s.queued_since
                        .is_some_and(|since| (since, r.id) < (due, record.id))
            })
        })
        .filter(|r| matches!(ReadAt::of(r), Some(ReadAt::Due | ReadAt::Queued)))
        .filter(|r| !core.began_pending(r.id))
        .filter(|r| core.decl_for(r).is_some())
        .count();
    u32::try_from(ahead).unwrap_or(u32::MAX)
}

/// Charges one token of `record`'s source budget at `now`, when the bucket also holds one
/// for each read queued before it. Otherwise it appends the wait in line, until the bucket
/// holds a token for it, with how far that pushes the read past when it fell due.
pub(crate) fn charge(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<Charged, Abort> {
    let Some(key) = budget_key(core, tx, record, now)? else {
        return Ok(Charged::Paid);
    };
    let due = crate::entry::to_millisecond(due_since(record, now));
    let ahead = f64::from(queued_before(core, &key, record, due));
    let reserved = core
        .buckets
        .row(&key, now)
        .is_some_and(|b| b.tokens < ahead + 1.0);
    if !reserved && core.buckets.take(tx, &key, now, 1)?.is_ok() {
        return Ok(Charged::Paid);
    }
    let seconds = core.buckets.row(&key, now).map_or(1, |b| {
        let needed = (ahead + 1.0 - b.tokens).max(0.0);
        let per_second = b.refill.tokens_per_hour / 3600.0;
        if per_second > 0.0 {
            // Bounded by a day; the line ahead is asked again when the wait ends.
            (needed / per_second).ceil().clamp(1.0, 86_400.0) as i64
        } else {
            i64::from(
                record
                    .schedule
                    .as_ref()
                    .map_or(60, |s| s.recorded.interval_seconds),
            )
        }
    });
    // The wait ends a whole number of seconds after the read fell due, so the entry's
    // instant less its delay is exactly when it fell due, its place in line.
    let late = (now + SignedDuration::from_secs(seconds)).duration_since(due);
    let delayed = (late.as_secs() + i64::from(late.subsec_nanos() > 0)).max(1);
    let at = due + SignedDuration::from_secs(delayed);
    wait(
        core,
        tx,
        record.id,
        at,
        ReadCause::BudgetEmpty,
        u32::try_from(delayed).unwrap_or(u32::MAX),
        now,
    )?;
    Ok(Charged::Empty)
}

fn wait(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    at: Timestamp,
    cause: ReadCause,
    delayed_seconds: u32,
    now: Timestamp,
) -> Result<(), Abort> {
    let entry = NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted::NextRead {
            at: crate::entry::to_millisecond(at),
            cause,
            delayed_seconds,
        }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(())
}

/// `Due`: charges the source budget and begins the read, or waits for a token. While the
/// store's volume is below its floor the read stays `Due` and records nothing: it reads once
/// at the first step with room, however long that takes.
pub(crate) fn begin(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
    started: &mut Vec<Running>,
) -> Result<(), Abort> {
    if !core.headroom.admits() {
        return Ok(());
    }
    match charge(core, tx, record, now)? {
        Charged::Empty => Ok(()),
        Charged::Paid => crate::kernel::execute(
            core,
            tx,
            record,
            Begin::Run {
                restart: record.restarts,
                attempt: crate::attempt::RestartCount::ZERO,
            },
            now,
            started,
        ),
    }
}

/// The interval the next read waits, and why: an adaptive override when the read held and
/// supplied one, else the shorter interval while failing, else the recorded schedule.
fn next_interval(
    record: &Operation,
    holds: bool,
    adaptive: Option<AdaptiveDelay>,
) -> (u32, u32, ReadCause) {
    let Some(schedule) = &record.schedule else {
        return (60, 0, ReadCause::Scheduled);
    };
    let s = &schedule.recorded;
    if holds && let Some(delay) = adaptive {
        let jitter = delay.jitter_seconds.unwrap_or_else(|| {
            let scaled = u64::from(s.jitter_seconds)
                .saturating_mul(u64::from(delay.interval_seconds))
                / u64::from(s.interval_seconds.max(1));
            u32::try_from(scaled.min(u64::from(delay.interval_seconds / 4))).unwrap_or(0)
        });
        return (delay.interval_seconds, jitter, ReadCause::Scheduled);
    }
    match s.while_failing_seconds {
        Some(failing) if !holds && failing < s.interval_seconds => (
            failing,
            s.jitter_seconds.saturating_mul(failing) / s.interval_seconds.max(1),
            ReadCause::WhileFailing,
        ),
        _ => (s.interval_seconds, s.jitter_seconds, ReadCause::Scheduled),
    }
}

/// `Concluded` or a read's end: waits for the next read at the interval plus a jitter
/// drawn from the kernel's seeded random source.
pub(crate) fn schedule_next(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    holds: bool,
    now: Timestamp,
) -> Result<(), Abort> {
    schedule_next_with_delay(core, tx, record, holds, None, now)
}

pub(crate) fn schedule_next_with_delay(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    holds: bool,
    adaptive: Option<AdaptiveDelay>,
    now: Timestamp,
) -> Result<(), Abort> {
    let (interval, jitter, cause) = next_interval(record, holds, adaptive);
    let drawn = if jitter == 0 {
        0
    } else {
        u64::try_from(core.ids.random() % (u128::from(jitter) + 1)).unwrap_or(0)
    };
    let at =
        now + SignedDuration::from_secs(i64::from(interval) + i64::try_from(drawn).unwrap_or(0));
    wait(core, tx, record.id, at, cause, 0, now)
}

/// `Reading` to `Waiting`: publishes the read and waits for the next. `ReadingTriggered`
/// to `Due`: the same, and the wait is triggered at once, since the read may predate what
/// the trigger reported. A cancel asked while the read ran lets the read stand and then
/// ends the Operation cancelled.
pub(crate) fn conclude_read(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    conclusion: Conclusion,
    now: Timestamp,
) -> Result<(), Abort> {
    let output = conclusion
        .receipt
        .as_ref()
        .map(|(r, _)| r.output.clone())
        .or_else(|| conclusion.stated.as_ref().map(|c| c.output.clone()))
        .unwrap_or_default();
    let holds = core
        .registry
        .get(&record.capability)
        .and_then(|d| d.schedule.as_ref())
        .map_or(conclusion.state == TerminalKind::Succeeded, |r| {
            r.holds(conclusion.state, &output)
        });
    let succeeded = conclusion.state == TerminalKind::Succeeded;
    let adaptive = AdaptiveDelay::from_output(&output);
    let unchanged = succeeded
        && is_unchanged(&output)
        && record
            .result
            .as_ref()
            .is_some_and(|r| r.state == TerminalKind::Succeeded);
    // `record` is as it stood before this transaction, its read in flight.
    let again = ReadAt::of(record) == Some(ReadAt::ReadingTriggered);
    if unchanged {
        let source = conclusion
            .receipt
            .as_ref()
            .map(|(r, _)| r.provider.clone())
            .filter(|p| !p.is_empty())
            .or_else(|| {
                record
                    .receipts
                    .last()
                    .map(|r| r.provider.clone())
                    .filter(|p| !p.is_empty())
            })
            .or_else(|| {
                core.registry
                    .get(&record.capability)
                    .map(|d| d.provider.clone())
            })
            .unwrap_or_default();
        core.pending_verified.push((
            record.capability.clone(),
            record.arguments.clone(),
            source,
            now,
            record.context.clone(),
        ));
    } else {
        let _published = pipeline::publish(core, tx, record.id, conclusion, now)?;
        if succeeded
            && let Some(follow_up) = core
                .registry
                .get(&record.capability)
                .and_then(|d| d.follow_up.clone())
        {
            for spec in (follow_up.0)(&output) {
                core.follow_ups.push((record.id, spec));
            }
        }
    }
    if record.cancel_requested {
        return core.conclude(
            tx,
            record.id,
            Conclusion::failed(
                TerminalKind::Cancelled,
                crate::error::Code::Failed,
                crate::reason::SW_CANCELLED,
                "cancelled",
            ),
            now,
        );
    }
    schedule_next_with_delay(core, tx, record, holds, adaptive, now)?;
    if again {
        // The record shows the wait only once the transaction commits, so the trigger is
        // appended after it here rather than through `trigger`, which reads the record.
        let entry = NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Trigger {
                key: None,
                subject: WaitSubject::OperationTrigger(record.id),
            }),
        )?;
        core.append(tx, vec![entry])?;
    }
    Ok(())
}

/// Whether a trigger was recorded.
pub(crate) enum Triggered {
    /// The Operation waited for its next read: the trigger is recorded and the read runs.
    Recorded,
    /// A read is in flight, which may have read the source before what the trigger
    /// reports: the trigger is recorded, and the next read is due once that read concludes.
    AfterRead,
    /// Its read is due, waiting in line for a token included, or a read in flight already
    /// has a trigger since it began: that read or the one after it is the next anyway, and
    /// nothing is recorded.
    Already,
}

/// A trigger delivered to recurring `record`, keyed `key`.
pub(crate) fn trigger(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    key: Option<IntentKey>,
    now: Timestamp,
) -> Result<Triggered, Abort> {
    let subject = WaitSubject::OperationTrigger(record.id);
    let triggered = match ReadAt::of(record) {
        Some(ReadAt::Waiting)
            if record.waiting.as_ref().is_some_and(|w| {
                w.subjects
                    .iter()
                    .any(|s| s.subject == subject && !s.satisfied)
            }) =>
        {
            Triggered::Recorded
        }
        Some(ReadAt::Reading) => Triggered::AfterRead,
        // A read waiting in line for a token is due already: a trigger cannot move it ahead
        // of the reads queued before it.
        Some(
            ReadAt::Waiting
            | ReadAt::Due
            | ReadAt::Queued
            | ReadAt::ReadingTriggered
            | ReadAt::Concluded
            | ReadAt::Ended,
        )
        | None => return Ok(Triggered::Already),
    };
    let entry = NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Trigger { key, subject }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(triggered)
}

/// Triggers an early read of every recurring Operation whose capability is read again
/// once an Operation of `settled` settles in `settled_context`.
///
/// Non-default Context schedules only wake for their own `ContextId`; capabilities declaring
/// [`sw_kernel_types::TriggerScope::SameContext`] never fan out across Contexts even for the
/// default Context (P4).
pub(crate) fn fixed_by(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    settled: &CapabilityName,
    settled_context: &crate::context::ContextId,
    now: Timestamp,
) -> Result<(), Abort> {
    let due: Vec<Operation> = core
        .records
        .values()
        .filter(|r| {
            core.registry.get(&r.capability).is_some_and(|d| {
                d.triggered_by.contains(settled)
                    && (&r.context == settled_context
                        || (r.context.is_default()
                            && d.trigger_scope == sw_kernel_types::TriggerScope::AnyContext))
            })
        })
        .filter(|r| matches!(ReadAt::of(r), Some(ReadAt::Waiting | ReadAt::Reading)))
        .filter(|r| !core.pending_for(r.id))
        .cloned()
        .collect();
    for record in due {
        trigger(core, tx, &record, None, now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Map, Value};

    use super::*;
    use crate::bucket::Rate;
    use crate::state::{EffectClass, Retention};

    fn every(interval: i64) -> Recurrence {
        Recurrence {
            interval: SignedDuration::from_secs(interval),
            jitter: SignedDuration::from_secs(10),
            while_failing: None,
            source: Arc::new(|_| Ok("gitlab/gitlab.test".into())),
            budget: SourceBudget {
                capacity: 120,
                refill: Rate {
                    tokens_per_hour: 600.0,
                },
            },
        }
    }

    #[test]
    fn a_schedule_is_whole_seconds_on_a_read_that_keeps_latest_only() {
        let ok = every(60);
        assert!(
            ok.check(EffectClass::RepeatableRead, Retention::LatestOnly)
                .is_ok()
        );
        assert_eq!(
            ok.check(EffectClass::IdempotentWrite, Retention::LatestOnly),
            Err(ScheduleError::NotARead("idempotent_write"))
        );
        assert_eq!(
            ok.check(EffectClass::RepeatableRead, Retention::Full),
            Err(ScheduleError::Retention)
        );
        let mut half = every(60);
        half.interval = SignedDuration::from_millis(1500);
        assert_eq!(half.recorded_check(), Err(ScheduleError::Interval));
        let mut failing = every(60);
        failing.while_failing = Some(WhileFailing {
            interval: SignedDuration::from_secs(60),
            holds: None,
        });
        assert_eq!(failing.recorded_check(), Err(ScheduleError::WhileFailing));
        let mut broke = every(60);
        broke.budget.capacity = 0;
        assert_eq!(broke.recorded_check(), Err(ScheduleError::Budget));
        let recorded = ok.recorded(&Value::Null).unwrap();
        assert_eq!(recorded.budget.as_str(), "source:gitlab/gitlab.test");
        assert_eq!(
            (recorded.interval_seconds, recorded.jitter_seconds),
            (60, 10)
        );
        let ctx_a: crate::context::ContextId = "ctx-a".parse().unwrap();
        let ctx_b: crate::context::ContextId = "ctx-b".parse().unwrap();
        assert_eq!(
            ok.recorded_in(&Value::Null, &ctx_a)
                .unwrap()
                .budget
                .as_str(),
            "source:gitlab/gitlab.test@ctx:ctx-a"
        );
        assert_eq!(
            ok.recorded_in(&Value::Null, &ctx_b)
                .unwrap()
                .budget
                .as_str(),
            "source:gitlab/gitlab.test@ctx:ctx-b"
        );
    }

    #[test]
    fn only_a_succeeded_read_that_its_rule_says_holds_holds() {
        let mut r = every(300);
        r.while_failing = Some(WhileFailing {
            interval: SignedDuration::from_secs(60),
            holds: Some(Arc::new(|o| o.get("holds") == Some(&Value::Bool(true)))),
        });
        let mut yes = Map::new();
        yes.insert("holds".into(), Value::Bool(true));
        assert!(r.holds(TerminalKind::Succeeded, &yes));
        assert!(!r.holds(TerminalKind::Succeeded, &Map::new()));
        assert!(!r.holds(TerminalKind::Failed, &yes));
    }
}
