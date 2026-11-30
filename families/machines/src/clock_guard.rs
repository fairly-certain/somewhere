//! Sleep and wall-clock jump staleness guard for the idle sweep (`families/machines`).
//!
//! Tracks `(monotonic_awake, wall_time)` samples across ticks and consults the daemon's own
//! recorded clock gaps ([`FamilyDaemon::clock_gaps_since`] and [`FamilyDaemon::last_clock_gap`]).
//! Whenever `|wall_delta - monotonic_delta| > 30s` (laptop sleep, VM pause, or NTP jump) or the
//! daemon recorded a [`ClockGap::Slept`] / [`ClockGap::WoundBack`] after a row's last fresh
//! verification timestamp, the row is classified as [`Measure::Stale`] so the idle sweep never
//! stops or deletes an active machine on a stale wall-clock reading and instead requests a fresh
//! `inventory.observe.v1` first.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sw_compose::FamilyDaemon;
use sw_compute::{Clock, IdleAction};
use sw_kernel_types::{ClockGap, RecordedClockGap};

use crate::idle::{ActivitySource, Measure, Verdict};

/// Extracts the newest freshness timestamp recorded on a `machines` View row, preferring
/// `last_verified_at` / `verified_at` when present and falling back to `received_at`.
pub fn row_read_at(row: &Value) -> Option<Timestamp> {
    row.get("last_verified_at")
        .or_else(|| row.get("verified_at"))
        .or_else(|| row.get("received_at"))
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<Timestamp>().ok())
}

/// Returns the oldest freshness timestamp among running rows on `instance`, or `UNIX_EPOCH`
/// when none carries one.
pub fn oldest_running_read(rows: &[Value], instance: &str) -> Timestamp {
    rows.iter()
        .filter(|row| {
            let Some(m) = row.get("current") else {
                return false;
            };
            m.pointer("/provider_instance").and_then(Value::as_str) == Some(instance)
                && m.pointer("/observed").and_then(Value::as_str) == Some("running")
        })
        .filter_map(row_read_at)
        .min()
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Combines provider-reported `idle_since` with daemon-tracked operation activity, falling back
/// to `activity` when the provider reports `None` and taking the newer timestamp when both exist.
pub(crate) fn effective_idle_since(
    reported: Option<Timestamp>,
    activity: Option<&dyn ActivitySource>,
    instance: &str,
    machine: &str,
) -> Option<Timestamp> {
    let tracked = activity.and_then(|src| src.last_activity_at(instance, machine));
    match (reported, tracked) {
        (Some(p), Some(a)) => Some(p.max(a)),
        (p, a) => p.or(a),
    }
}

/// Evaluates the idle verdict, reason string, and optional `stale_since` timestamp for one row.
pub(crate) fn evaluate_verdict(
    idle_since: Option<Timestamp>,
    current: Option<&str>,
    measure: Measure,
    now: Timestamp,
    timeout: SignedDuration,
    interval: SignedDuration,
    idle_action: IdleAction,
) -> (Verdict, String, Option<Timestamp>) {
    match (idle_since, current, measure) {
        (_, Some(why), _) => (Verdict::Skip, why.to_owned(), None),
        (_, None, Measure::Stale(at)) => (
            Verdict::Skip,
            format!(
                "the measure is from {at}, older than the sweep's {} s or invalidated by a clock jump; an inventory read measures it again",
                interval.as_secs()
            ),
            Some(at),
        ),
        (None, None, Measure::Fresh) => (
            Verdict::Skip,
            "idleness not measured in the last inventory read".into(),
            None,
        ),
        (Some(since), None, Measure::Fresh) if now.duration_since(since) < timeout => (
            Verdict::Skip,
            format!(
                "not idle long enough: idle since {since}, under machines.idle_timeout {} s",
                timeout.as_secs()
            ),
            None,
        ),
        (Some(since), None, Measure::Fresh) => {
            let action = match idle_action {
                IdleAction::Stop => Verdict::Stop,
                IdleAction::Delete => Verdict::Delete,
            };
            (
                action,
                format!(
                    "idle since {since}, past machines.idle_timeout {} s",
                    timeout.as_secs()
                ),
                None,
            )
        }
    }
}

/// Default wall-vs-monotonic divergence threshold beyond which a clock jump or host sleep is
/// declared and existing inventory rows become stale until re-verified.
pub const JUMP_THRESHOLD: SignedDuration = SignedDuration::from_secs(30);

/// Maximum number of locally detected clock-gap samples retained in memory.
const MAX_LOCAL_GAPS: usize = 64;

#[derive(Debug, Default)]
struct GuardState {
    last_sample: Option<(Duration, Timestamp)>,
    local_gaps: Vec<RecordedClockGap>,
}

/// Guards idle-sweep and reaper decisions against laptop sleep or wall-clock jumps.
#[derive(Debug)]
pub struct ClockJumpGuard {
    clock: Option<Arc<dyn Clock>>,
    threshold: SignedDuration,
    state: Mutex<GuardState>,
}

impl Default for ClockJumpGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockJumpGuard {
    /// Creates a guard using [`JUMP_THRESHOLD`] (30 s) and consulting daemon-recorded gaps plus
    /// any samples fed to [`Self::observe_sample`] or [`Self::tick_clock`].
    pub fn new() -> Self {
        Self {
            clock: None,
            threshold: JUMP_THRESHOLD,
            state: Mutex::new(GuardState::default()),
        }
    }

    /// Creates a guard with a custom divergence threshold.
    pub fn with_threshold(threshold: SignedDuration) -> Self {
        Self {
            clock: None,
            threshold: threshold.abs(),
            state: Mutex::new(GuardState::default()),
        }
    }

    /// Creates a guard attached to `clock` (`SystemClock` in production, `ManualClock` in tests)
    /// so [`Self::tick`] automatically samples `(clock.awake(), clock.now())`.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock: Some(clock),
            threshold: JUMP_THRESHOLD,
            state: Mutex::new(GuardState::default()),
        }
    }

    /// Creates a guard attached to `clock` with a custom divergence threshold.
    pub fn with_clock_and_threshold(clock: Arc<dyn Clock>, threshold: SignedDuration) -> Self {
        Self {
            clock: Some(clock),
            threshold: threshold.abs(),
            state: Mutex::new(GuardState::default()),
        }
    }

    /// The configured wall-vs-monotonic jump threshold.
    pub fn threshold(&self) -> SignedDuration {
        self.threshold
    }

    /// Samples the attached [`Clock`], if any, and returns any newly detected clock jump.
    pub fn tick(&self) -> Option<RecordedClockGap> {
        let clock = self.clock.as_deref()?;
        self.tick_clock(clock)
    }

    /// Samples `(clock.awake(), clock.now())` from `clock` and records any jump exceeding
    /// [`Self::threshold`].
    pub fn tick_clock(&self, clock: &dyn Clock) -> Option<RecordedClockGap> {
        self.observe_sample(clock.awake(), clock.now())
    }

    /// Observes one `(monotonic, wall)` tick sample. If `|wall_delta - monotonic_delta| > threshold`,
    /// records and returns the resulting [`RecordedClockGap`].
    pub fn observe_sample(&self, monotonic: Duration, wall: Timestamp) -> Option<RecordedClockGap> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = state.last_sample.replace((monotonic, wall))?;
        let (prev_mono, prev_wall) = prev;
        let wall_delta = wall.duration_since(prev_wall);
        let mono_delta = SignedDuration::try_from(monotonic.saturating_sub(prev_mono))
            .unwrap_or(SignedDuration::MAX);
        let drift = wall_delta.saturating_sub(mono_delta);
        let gap = if drift > self.threshold {
            ClockGap::Slept(drift)
        } else if drift < -self.threshold {
            ClockGap::WoundBack(drift.abs())
        } else {
            return None;
        };
        let recorded = RecordedClockGap { at: wall, gap };
        if state.local_gaps.len() >= MAX_LOCAL_GAPS {
            state.local_gaps.remove(0);
        }
        state.local_gaps.push(recorded);
        Some(recorded)
    }

    /// Snapshot of every clock jump detected locally by this guard in the current epoch.
    pub fn detected_gaps(&self) -> Vec<RecordedClockGap> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .local_gaps
            .clone()
    }

    /// Queries the daemon for timestamped clock gaps since `since` and the latest epoch gap.
    pub async fn query_daemon_gaps(
        &self,
        daemon: &FamilyDaemon,
        since: Timestamp,
    ) -> (Vec<RecordedClockGap>, Option<ClockGap>) {
        let gaps = daemon.clock_gaps_since(since).await.unwrap_or_default();
        let last = daemon.last_clock_gap().await.unwrap_or(None);
        (gaps, last)
    }

    /// Returns the newest clock jump recorded strictly after `since` (across both local tick
    /// samples and `daemon_gaps`), if any.
    pub fn jump_since(
        &self,
        since: Timestamp,
        daemon_gaps: &[RecordedClockGap],
    ) -> Option<RecordedClockGap> {
        let local = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .local_gaps
            .iter()
            .copied()
            .filter(|g| g.at > since)
            .max_by_key(|g| g.at);
        let daemon = daemon_gaps
            .iter()
            .copied()
            .filter(|g| g.at > since)
            .max_by_key(|g| g.at);
        match (local, daemon) {
            (Some(a), Some(b)) => Some(if b.at >= a.at { b } else { a }),
            (a, b) => a.or(b),
        }
    }

    /// Classifies a View row read at `read_at` and considered at `now` against `interval`,
    /// local clock-jump detections, and daemon-recorded clock gaps.
    ///
    /// Returns [`Measure::Stale`] whenever:
    /// - `read_at` is missing,
    /// - `now - read_at > interval` or `now < read_at` (clock wound back past the read),
    /// - any local or daemon-recorded [`ClockGap::Slept`] / [`ClockGap::WoundBack`] occurred at
    ///   or after `read_at`, or
    /// - `untracked_last_gap` indicates an untimestamped daemon gap was reported without
    ///   timestamped gap history.
    pub fn classify_row(
        &self,
        read_at: Option<Timestamp>,
        now: Timestamp,
        interval: SignedDuration,
        daemon_gaps: &[RecordedClockGap],
        untracked_last_gap: Option<ClockGap>,
    ) -> Measure {
        let Some(at) = read_at else {
            return Measure::Stale(Timestamp::UNIX_EPOCH);
        };
        let age = now.duration_since(at);
        if age > interval || age < SignedDuration::ZERO {
            return Measure::Stale(at);
        }
        if self.jump_since(at, daemon_gaps).is_some() {
            return Measure::Stale(at);
        }
        if untracked_last_gap.is_some() && daemon_gaps.is_empty() {
            return Measure::Stale(at);
        }
        Measure::Fresh
    }
}

#[cfg(test)]
mod tests {
    use sw_compute::ManualClock;

    use super::*;

    #[test]
    fn normal_ticks_within_threshold_report_no_jump_and_stay_fresh() {
        let t0: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let clock = Arc::new(ManualClock::new(t0));
        let guard = ClockJumpGuard::with_clock(clock.clone());
        assert_eq!(guard.tick(), None);

        clock.advance(SignedDuration::from_secs(60));
        assert_eq!(guard.tick(), None);

        // A small 10 s NTP slew stays inside the 30 s tolerance.
        let t2 = clock.doze(SignedDuration::from_secs(10));
        assert_eq!(guard.tick(), None);
        assert_eq!(
            guard.classify_row(Some(t0), t2, SignedDuration::from_secs(300), &[], None,),
            Measure::Fresh
        );
    }

    #[test]
    fn forward_sleep_and_backward_jump_mark_prior_rows_stale_until_fresh_read() {
        let t0: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let guard = ClockJumpGuard::new();
        assert_eq!(guard.observe_sample(Duration::from_secs(0), t0), None);

        // Simulate 2-hour laptop sleep: wall jumps +2h while monotonic advances only 1 s.
        let t1 = t0.checked_add(SignedDuration::from_hours(2)).unwrap();
        let gap = guard.observe_sample(Duration::from_secs(1), t1);
        assert_eq!(
            gap,
            Some(RecordedClockGap {
                at: t1,
                gap: ClockGap::Slept(SignedDuration::from_secs(7199)),
            })
        );
        // Even a row verified at t1 - 5s (well inside a 300s interval) is stale because a jump
        // occurred at t1 >= read_at.
        let before_wake = t1.checked_sub(SignedDuration::from_secs(5)).unwrap();
        assert_eq!(
            guard.classify_row(
                Some(before_wake),
                t1,
                SignedDuration::from_secs(300),
                &[],
                None,
            ),
            Measure::Stale(before_wake)
        );
        // After a fresh inventory read at t2 > t1, the row becomes Fresh again.
        let t2 = t1.checked_add(SignedDuration::from_secs(2)).unwrap();
        assert_eq!(guard.observe_sample(Duration::from_secs(3), t2), None);
        assert_eq!(
            guard.classify_row(Some(t2), t2, SignedDuration::from_secs(300), &[], None),
            Measure::Fresh
        );

        // Simulate backward wall-clock jump of -90 s.
        let t3 = t2.checked_sub(SignedDuration::from_secs(90)).unwrap();
        let back = guard.observe_sample(Duration::from_secs(4), t3);
        assert_eq!(
            back,
            Some(RecordedClockGap {
                at: t3,
                gap: ClockGap::WoundBack(SignedDuration::from_secs(91)),
            })
        );
        assert_eq!(
            guard.classify_row(Some(t2), t3, SignedDuration::from_secs(300), &[], None),
            Measure::Stale(t2)
        );
    }

    #[test]
    fn daemon_recorded_clock_gap_marks_row_stale() {
        let read_at: Timestamp = "2026-11-26T10:00:00Z".parse().unwrap();
        let gap_at: Timestamp = "2026-11-26T10:00:45Z".parse().unwrap();
        let now: Timestamp = "2026-11-26T10:01:00Z".parse().unwrap();
        let guard = ClockJumpGuard::new();
        let daemon_gaps = [RecordedClockGap {
            at: gap_at,
            gap: ClockGap::Slept(SignedDuration::from_secs(45)),
        }];
        assert_eq!(
            guard.classify_row(
                Some(read_at),
                now,
                SignedDuration::from_secs(300),
                &daemon_gaps,
                Some(daemon_gaps[0].gap),
            ),
            Measure::Stale(read_at)
        );
    }
}
