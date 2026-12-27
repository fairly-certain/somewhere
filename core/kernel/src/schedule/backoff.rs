//! Failing-schedule reporting and exponential backoff for persistently failing recurring reads.

use serde_json::Value;

use crate::kernel::Core;
use crate::operation::Operation;
use crate::schedule::{
    AdaptiveDelay, FAILING_SCHEDULE_THRESHOLD, FailingSchedule, MAX_FAILING_BACKOFF_SECS,
    ReadCause, Schedule,
};

fn trim_non_empty(s: &str) -> Option<String> {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Minimum consecutive failure count at which `next_interval` reaches its backoff cap,
/// clamped to `[FAILING_SCHEDULE_THRESHOLD, FAILING_SCHEDULE_THRESHOLD + 10]` so compacted
/// journals preserve exponential backoff level while staying O(1) bounded.
pub(crate) fn backoff_retain_results(schedule: &Schedule) -> usize {
    let base = schedule
        .while_failing_seconds
        .unwrap_or(schedule.interval_seconds)
        .max(1);
    let cap = MAX_FAILING_BACKOFF_SECS.max(schedule.interval_seconds);
    for shift in 1u32..=10 {
        if base.saturating_mul(1u32 << shift) >= cap {
            return usize::try_from(FAILING_SCHEDULE_THRESHOLD + shift - 1)
                .unwrap_or(FAILING_SCHEDULE_THRESHOLD as usize);
        }
    }
    usize::try_from(FAILING_SCHEDULE_THRESHOLD + 10)
        .unwrap_or(FAILING_SCHEDULE_THRESHOLD as usize + 10)
}

/// Every live recurring Operation at or above [`FAILING_SCHEDULE_THRESHOLD`] consecutive
/// failures, sorted deterministically by `(capability, instance, context, operation)`.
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
            let instance = record
                .arguments
                .get("instance")
                .and_then(Value::as_str)
                .and_then(trim_non_empty);
            let last_message = record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .and_then(|e| trim_non_empty(&e.message));
            Some(FailingSchedule {
                operation: record.id,
                capability: record.capability.clone(),
                instance,
                context: record.context.clone(),
                consecutive_failures: schedule.consecutive_failures,
                last_reason: schedule.last_failure_reason.clone(),
                last_message,
                last_failure_at: schedule.last_failure_at,
                next_at: schedule.next_at,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.capability
            .as_str()
            .cmp(b.capability.as_str())
            .then_with(|| a.instance.cmp(&b.instance))
            .then_with(|| a.context.as_str().cmp(b.context.as_str()))
            .then_with(|| a.operation.cmp(&b.operation))
    });
    out
}

/// The interval the next read waits, and why: an adaptive override when the read held and
/// supplied one, exponential backoff after [`FAILING_SCHEDULE_THRESHOLD`] consecutive failed
/// reads, else the shorter interval while failing, else the recorded schedule.
pub(super) fn next_interval(
    record: &Operation,
    holds: bool,
    adaptive: Option<AdaptiveDelay>,
    new_failures: u32,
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
    if new_failures >= FAILING_SCHEDULE_THRESHOLD {
        let shift = (new_failures - FAILING_SCHEDULE_THRESHOLD + 1).min(10);
        let base = s.while_failing_seconds.unwrap_or(s.interval_seconds).max(1);
        let backed_off = base.saturating_mul(1u32 << shift);
        let cap = MAX_FAILING_BACKOFF_SECS.max(s.interval_seconds);
        let interval = backed_off.min(cap);
        let scaled = u64::from(s.jitter_seconds).saturating_mul(u64::from(interval))
            / u64::from(s.interval_seconds.max(1));
        let jitter = u32::try_from(scaled.min(u64::from(interval / 4))).unwrap_or(0);
        let cause = if s.while_failing_seconds.is_some() {
            ReadCause::WhileFailing
        } else {
            ReadCause::Scheduled
        };
        return (interval, jitter, cause);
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
