//! Automatic daemon-scheduled `--ttl` lease expiry evaluation for `machine.idle-sweep.v1`.
//!
//! Evaluates BOTH `running` and `stopped` non-deleted machine rows carrying
//! `metadata["sw.lease_until"]` (alongside `sw.managed = "true"` or explicit `sw.ttl_seconds` /
//! `sw.reap_action`), supporting sliding exec-activity extension (`sw.ttl_mode = "sliding"`, the
//! default) and fixed lifetimes (`sw.ttl_mode = "fixed"`).
//!
//! Safety guards fail closed:
//! - Stale or unverified View coverage skips reaping.
//! - Stale row freshness or any detected clock jump skips reaping and returns `stale_since` so
//!   the sweep requests a fresh `inventory.observe.v1` first.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sw_compute::ReapAction;
use sw_kernel_types::{ClockGap, RecordedClockGap};

use crate::clock_guard::{ClockJumpGuard, row_read_at};
use crate::idle::{ActivitySource, Measure, Verdict};
use crate::reap::{META_LEASE_UNTIL, META_MANAGED, parse_lease_until, parse_reap_action};

/// Metadata key storing the TTL window in seconds for sliding lease extension.
pub const META_TTL_SECONDS: &str = "sw.ttl_seconds";

/// Metadata key selecting lease expiry mode: `"sliding"` (default) or `"fixed"`.
pub const META_TTL_MODE: &str = "sw.ttl_mode";

/// Minimum and maximum allowed explicit TTL seconds (`60..=2_592_000`, 1 minute to 30 days).
pub const MIN_TTL_SECONDS: u64 = 60;
pub const MAX_TTL_SECONDS: u64 = 2_592_000;

/// Strict TTL lease mode resolved from machine metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseMode {
    Fixed,
    Sliding { ttl_secs: i64 },
}

fn meta_non_empty<'a>(metadata: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    metadata
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_valid_ttl_seconds(raw: &str) -> Option<i64> {
    let parsed = raw.parse::<i64>().ok()?;
    (1..=i64::try_from(MAX_TTL_SECONDS).ok()?)
        .contains(&parsed)
        .then_some(parsed)
}

fn row_metadata(machine: &Value) -> BTreeMap<String, String> {
    let Some(obj) = machine.get("metadata").and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    obj.iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
        .collect()
}

/// Strictly checks whether a machine carries affirmative `sw.managed = "true"` and a lease.
pub(crate) fn is_lease_managed(metadata: &BTreeMap<String, String>) -> bool {
    meta_non_empty(metadata, META_MANAGED) == Some("true")
        && meta_non_empty(metadata, META_LEASE_UNTIL).is_some()
}

/// Strictly validates lease metadata and computes `(effective_expiry, mode)` with sliding
/// exec-activity extension and daemon-restart deferral when pre-restart activity is unavailable.
pub(crate) fn resolve_lease_expiry(
    metadata: &BTreeMap<String, String>,
    instance: &str,
    machine_name: &str,
    activity: Option<&dyn ActivitySource>,
) -> Result<(Timestamp, LeaseMode), String> {
    if meta_non_empty(metadata, META_MANAGED) != Some("true") {
        return Err(format!("{META_MANAGED} must be \"true\""));
    }
    let Some(raw_lease) = meta_non_empty(metadata, META_LEASE_UNTIL) else {
        return Err(format!("missing {META_LEASE_UNTIL} metadata"));
    };
    let Some(lease_until) = parse_lease_until(raw_lease) else {
        return Err(format!(
            "invalid {META_LEASE_UNTIL} metadata: {raw_lease:?}"
        ));
    };
    let mode = match metadata.get(META_TTL_MODE).map(String::as_str) {
        Some(raw_mode) if raw_mode.trim().is_empty() => {
            return Err(format!("invalid {META_TTL_MODE} metadata: {raw_mode:?}"));
        }
        Some(raw_mode) if raw_mode.trim() == "fixed" => {
            if let Some(raw_secs) = metadata.get(META_TTL_SECONDS).map(String::as_str)
                && parse_valid_ttl_seconds(raw_secs.trim()).is_none()
            {
                return Err(format!(
                    "invalid {META_TTL_SECONDS} metadata for fixed lease: {raw_secs:?}"
                ));
            }
            LeaseMode::Fixed
        }
        Some(raw_mode) if raw_mode.trim() == "sliding" => {
            let Some(raw_secs) = metadata.get(META_TTL_SECONDS).map(String::as_str) else {
                return Err(format!(
                    "{META_TTL_MODE} is \"sliding\" but {META_TTL_SECONDS} is missing"
                ));
            };
            let Some(secs) = parse_valid_ttl_seconds(raw_secs.trim()) else {
                return Err(format!(
                    "invalid {META_TTL_SECONDS} metadata for sliding lease: {raw_secs:?}"
                ));
            };
            LeaseMode::Sliding { ttl_secs: secs }
        }
        None => match metadata.get(META_TTL_SECONDS).map(String::as_str) {
            None => LeaseMode::Fixed,
            Some(raw_secs) => {
                let Some(secs) = parse_valid_ttl_seconds(raw_secs.trim()) else {
                    return Err(format!("invalid {META_TTL_SECONDS} metadata: {raw_secs:?}"));
                };
                LeaseMode::Sliding { ttl_secs: secs }
            }
        },
        Some(other) => {
            return Err(format!(
                "unrecognised {META_TTL_MODE} metadata: {other:?} (expected \"sliding\" or \"fixed\")"
            ));
        }
    };
    let effective_expiry = match mode {
        LeaseMode::Fixed => lease_until,
        LeaseMode::Sliding { ttl_secs } => {
            let window = SignedDuration::from_secs(ttl_secs);
            let last_act = activity.and_then(|src| src.last_activity_at(instance, machine_name));
            let started_at = activity.and_then(ActivitySource::started_at);
            let unclean = activity.is_some_and(ActivitySource::requires_restart_deferral);
            let defer_floor = activity.and_then(ActivitySource::deferral_floor);
            let mut expiry = match last_act {
                Some(ts) => {
                    let extended = ts.checked_add(window).unwrap_or(Timestamp::MAX);
                    lease_until.max(extended)
                }
                None => lease_until,
            };
            if let Some(started) = started_at
                && (last_act.is_none() || (unclean && last_act.is_some_and(|ts| ts < started)))
            {
                // Activity history is unavailable, or loaded from an unclean snapshot with only
                // pre-restart timestamps: defer sliding expiry from daemon start.
                let deferred = started.checked_add(window).unwrap_or(Timestamp::MAX);
                expiry = expiry.max(deferred);
            }
            if let Some(floor) = defer_floor
                && last_act.is_none_or(|ts| ts < floor)
            {
                // Deferral floor from a prior unclean restart survives subsequent clean shutdowns
                // until fresh activity occurs at or after the floor.
                let deferred = floor.checked_add(window).unwrap_or(Timestamp::MAX);
                expiry = expiry.max(deferred);
            }
            expiry
        }
    };
    Ok((effective_expiry, mode))
}

/// Returns the oldest freshness timestamp across non-deleted rows on `instance` that are either
/// `running` or lease-managed (`sw.lease_until`).
pub(crate) fn oldest_considered_read(rows: &[Value], instance: &str) -> Timestamp {
    rows.iter()
        .filter(|row| {
            let Some(m) = row.get("current") else {
                return false;
            };
            if m.pointer("/provider_instance").and_then(Value::as_str) != Some(instance) {
                return false;
            }
            let observed = m
                .pointer("/observed")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(observed, "destroyed" | "deleted") {
                return false;
            }
            observed == "running" || is_lease_managed(&row_metadata(m))
        })
        .filter_map(row_read_at)
        .min()
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

/// Combines two optional [`ActivitySource`] handles, returning the newer timestamp for a machine.
#[derive(Debug)]
pub(crate) struct CombinedActivity {
    pub(crate) primary: Option<Arc<dyn ActivitySource>>,
    pub(crate) secondary: Option<Arc<dyn ActivitySource>>,
}

impl ActivitySource for CombinedActivity {
    fn last_activity_at(&self, instance: &str, machine: &str) -> Option<Timestamp> {
        let a = self
            .primary
            .as_deref()
            .and_then(|s| s.last_activity_at(instance, machine));
        let b = self
            .secondary
            .as_deref()
            .and_then(|s| s.last_activity_at(instance, machine));
        match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        }
    }
    fn started_at(&self) -> Option<Timestamp> {
        let a = self.primary.as_deref().and_then(ActivitySource::started_at);
        let b = self
            .secondary
            .as_deref()
            .and_then(ActivitySource::started_at);
        match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        }
    }
    fn requires_restart_deferral(&self) -> bool {
        self.primary
            .as_deref()
            .is_some_and(ActivitySource::requires_restart_deferral)
            || self
                .secondary
                .as_deref()
                .is_some_and(ActivitySource::requires_restart_deferral)
    }
    fn deferral_floor(&self) -> Option<Timestamp> {
        let a = self
            .primary
            .as_deref()
            .and_then(ActivitySource::deferral_floor);
        let b = self
            .secondary
            .as_deref()
            .and_then(ActivitySource::deferral_floor);
        match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        }
    }
}

/// Evaluates whether a machine row (`running` or `stopped`) carries an active or expired TTL
/// lease. Returns `None` when the row is deleted or not lease-managed.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_lease_expiry(
    machine: &Value,
    read_at: Option<Timestamp>,
    current: Option<&str>,
    instance: &str,
    now: Timestamp,
    interval: SignedDuration,
    activity: Option<&dyn ActivitySource>,
    clock_guard: &ClockJumpGuard,
    daemon_gaps: &[RecordedClockGap],
    last_gap: Option<ClockGap>,
) -> Option<(Verdict, String, Option<Timestamp>)> {
    evaluate_lease_expiry_with_deadline(
        machine,
        read_at,
        current,
        instance,
        now,
        interval,
        activity,
        clock_guard,
        daemon_gaps,
        last_gap,
    )
    .map(|(v, r, s, _)| (v, r, s))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_lease_expiry_with_deadline(
    machine: &Value,
    read_at: Option<Timestamp>,
    current: Option<&str>,
    instance: &str,
    now: Timestamp,
    interval: SignedDuration,
    activity: Option<&dyn ActivitySource>,
    clock_guard: &ClockJumpGuard,
    daemon_gaps: &[RecordedClockGap],
    last_gap: Option<ClockGap>,
) -> Option<(Verdict, String, Option<Timestamp>, Option<Timestamp>)> {
    let observed = machine
        .pointer("/observed")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if matches!(observed, "destroyed" | "deleted") {
        return None;
    }
    let metadata = row_metadata(machine);
    if !is_lease_managed(&metadata) {
        return None;
    }
    if !matches!(observed, "running" | "stopped") {
        return Some((
            Verdict::Skip,
            format!(
                "lease evaluation skipped: machine state {observed:?} is not running or stopped"
            ),
            None,
            None,
        ));
    }
    let machine_name = machine
        .pointer("/machine")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let effective_expiry = match resolve_lease_expiry(&metadata, instance, machine_name, activity) {
        Ok((expiry, _)) => expiry,
        Err(why) => {
            return Some((
                Verdict::Skip,
                format!("lease evaluation skipped: {why}"),
                None,
                None,
            ));
        }
    };
    if let Some(why) = current {
        return Some((Verdict::Skip, why.to_owned(), None, None));
    }
    if let Measure::Stale(at) =
        clock_guard.classify_row(read_at, now, interval, daemon_gaps, last_gap)
    {
        return Some((
            Verdict::Skip,
            format!(
                "lease measure is from {at}, older than the sweep's {} s or invalidated by a clock jump; an inventory read measures it again",
                interval.as_secs()
            ),
            Some(at),
            None,
        ));
    }
    if now < effective_expiry {
        return Some((
            Verdict::Skip,
            format!("lease active until {effective_expiry}"),
            None,
            None,
        ));
    }
    match parse_reap_action(&metadata) {
        ReapAction::Delete => Some((
            Verdict::Delete,
            format!("lease expired at {effective_expiry}; deleting scratch machine"),
            None,
            Some(effective_expiry),
        )),
        ReapAction::Stop if observed == "running" => Some((
            Verdict::Stop,
            format!("lease expired at {effective_expiry}; stopping machine"),
            None,
            Some(effective_expiry),
        )),
        ReapAction::Stop => Some((
            Verdict::Skip,
            format!("lease expired at {effective_expiry}; machine already stopped"),
            None,
            None,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use sw_compute::{Clock as _, ManualClock};
    use sw_kernel_types::ClockGap;

    use super::*;
    use crate::freshness::MachineActivityStore;
    use crate::idle::{INTERVAL, stops};
    use crate::reap::META_REAP_ACTION;

    fn scratch_row(
        machine: &str,
        observed: &str,
        lease_until: Timestamp,
        ttl_seconds: Option<&str>,
        ttl_mode: Option<&str>,
        reap_action: &str,
        read_at: Timestamp,
    ) -> Value {
        let mut meta = serde_json::Map::new();
        meta.insert(META_MANAGED.into(), json!("true"));
        meta.insert(META_LEASE_UNTIL.into(), json!(lease_until.to_string()));
        meta.insert(META_REAP_ACTION.into(), json!(reap_action));
        if let Some(secs) = ttl_seconds {
            meta.insert(META_TTL_SECONDS.into(), json!(secs));
        }
        if let Some(mode) = ttl_mode {
            meta.insert(META_TTL_MODE.into(), json!(mode));
        }
        json!({
            "current": {
                "machine": machine,
                "provider_instance": "boat",
                "observed": observed,
                "resource": {"generation": 7},
                "metadata": Value::Object(meta),
            },
            "received_at": read_at.to_string(),
        })
    }

    #[tokio::test]
    async fn sliding_ttl_extends_on_exec_activity_and_deletes_even_when_stopped_and_idle_off() {
        let t0: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let clock = ManualClock::new(t0);
        let guard = ClockJumpGuard::new();
        let activity = Arc::new(MachineActivityStore::new("boat"));
        let lease_until = t0.checked_add(SignedDuration::from_secs(3600)).unwrap();

        let sweep = crate::idle::Sweep {
            daemon: sw_compose::FamilyDaemonSlot::default(),
            timeout: None,
            idle_actions: BTreeMap::new(),
            activity: None,
            lease_activity: Some(activity.clone()),
            freshness_activity: None,
            clock_guard: Arc::new(guard),
            designated_reaper: false,
            designated_reaper_scopes: std::collections::BTreeSet::new(),
            reap_qualifications: BTreeMap::new(),
            owner_liveness: None,
        };

        // 1. Before expiry: NOT deleted.
        let r0 = scratch_row(
            "boat/sbx-1",
            "running",
            lease_until,
            Some("3600"),
            None,
            "delete",
            clock.now(),
        );
        let c0 = sweep.consider_with_gaps(
            &[r0],
            None,
            "boat",
            &sw_kernel_types::ContextId::default(),
            clock.now(),
            None,
            &[],
            None,
        );
        assert_eq!(c0.len(), 1);
        assert_eq!(c0[0].action, Verdict::Skip);
        assert!(c0[0].reason.contains("lease active until"), "{c0:?}");

        // 2. Record machine.exec.v1 activity at t0 + 45m -> extends expiry to t0 + 1h45m.
        let exec_at = clock.advance(SignedDuration::from_mins(45));
        activity.record_activity("boat", "boat/sbx-1", exec_at);

        // Advance past original lease_until (to t0 + 70m): still active!
        let t70 = clock.advance(SignedDuration::from_mins(25));
        let r70 = scratch_row(
            "boat/sbx-1",
            "running",
            lease_until,
            Some("3600"),
            Some("sliding"),
            "delete",
            t70,
        );
        let c70 = sweep.consider_with_gaps(
            &[r70],
            None,
            "boat",
            &sw_kernel_types::ContextId::default(),
            t70,
            None,
            &[],
            None,
        );
        assert_eq!(c70[0].action, Verdict::Skip, "{c70:?}");
        let extended = exec_at
            .checked_add(SignedDuration::from_secs(3600))
            .unwrap();
        assert!(c70[0].reason.contains(&extended.to_string()), "{c70:?}");

        // 3. Advance past extended expiry (t0 + 1h45m) while machine is STOPPED and idle_timeout=0.
        let t106 = clock.advance(SignedDuration::from_mins(36));
        let r106 = scratch_row(
            "boat/sbx-1",
            "stopped",
            lease_until,
            Some("3600"),
            Some("sliding"),
            "delete",
            t106,
        );
        let c106 = sweep.consider_with_gaps(
            &[r106],
            None,
            "boat",
            &sw_kernel_types::ContextId::default(),
            t106,
            None,
            &[],
            None,
        );
        assert_eq!(c106.len(), 1);
        assert_eq!(c106[0].action, Verdict::Delete, "{c106:?}");
        assert_eq!(c106[0].state, "stopped");
        let mut out = serde_json::Map::new();
        out.insert("instance".into(), json!("boat"));
        out.insert("considered".into(), serde_json::to_value(&c106).unwrap());
        let children = stops(&out);
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].capability.as_str(), crate::REAP);
        assert_eq!(children[0].arguments["local_ttl"], true);
        assert_eq!(children[0].arguments["resource_generation"], 7);
    }

    #[tokio::test]
    async fn fixed_ttl_ignores_activity_and_deletes_right_after_lease_until() {
        let t0: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let clock = ManualClock::new(t0);
        let activity = Arc::new(MachineActivityStore::new("boat"));
        let lease_until = t0.checked_add(SignedDuration::from_secs(3600)).unwrap();

        let sweep = crate::idle::Sweep {
            daemon: sw_compose::FamilyDaemonSlot::default(),
            timeout: None,
            idle_actions: BTreeMap::new(),
            activity: None,
            lease_activity: Some(activity.clone()),
            freshness_activity: None,
            clock_guard: Arc::new(ClockJumpGuard::new()),
            designated_reaper: false,
            designated_reaper_scopes: std::collections::BTreeSet::new(),
            reap_qualifications: BTreeMap::new(),
            owner_liveness: None,
        };

        let exec_at = clock.advance(SignedDuration::from_mins(50));
        activity.record_activity("boat", "boat/sbx-fixed", exec_at);

        let t61 = clock.advance(SignedDuration::from_mins(11));
        let row = scratch_row(
            "boat/sbx-fixed",
            "running",
            lease_until,
            Some("3600"),
            Some("fixed"),
            "delete",
            t61,
        );
        let considered = sweep.consider_with_gaps(
            &[row],
            None,
            "boat",
            &sw_kernel_types::ContextId::default(),
            t61,
            None,
            &[],
            None,
        );
        assert_eq!(considered.len(), 1);
        assert_eq!(considered[0].action, Verdict::Delete, "{considered:?}");
    }

    #[tokio::test]
    async fn stale_coverage_and_clock_jump_fail_closed_and_request_fresh_read() {
        let t0: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let expired = t0.checked_sub(SignedDuration::from_mins(10)).unwrap();
        let read_at = t0.checked_sub(SignedDuration::from_secs(45)).unwrap();
        let row = scratch_row(
            "boat/sbx-guard",
            "stopped",
            expired,
            Some("3600"),
            Some("fixed"),
            "delete",
            read_at,
        );

        let guard = Arc::new(ClockJumpGuard::new());
        // Stale coverage skips without requesting re-measure.
        let stale_cov = evaluate_lease_expiry(
            row.get("current").unwrap(),
            Some(read_at),
            Some("stale"),
            "boat",
            t0,
            INTERVAL,
            None,
            &guard,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(stale_cov.0, Verdict::Skip);
        assert_eq!(stale_cov.2, None);

        // Local clock jump skips and emits stale_since so sweep requests inventory.observe.v1.
        assert_eq!(guard.observe_sample(Duration::from_secs(0), read_at), None);
        let jumped = guard.observe_sample(Duration::from_secs(1), t0);
        assert!(matches!(jumped.map(|g| g.gap), Some(ClockGap::Slept(_))));
        let sweep = crate::idle::Sweep {
            daemon: sw_compose::FamilyDaemonSlot::default(),
            timeout: None,
            idle_actions: BTreeMap::new(),
            activity: None,
            lease_activity: None,
            freshness_activity: None,
            clock_guard: guard,
            designated_reaper: false,
            designated_reaper_scopes: std::collections::BTreeSet::new(),
            reap_qualifications: BTreeMap::new(),
            owner_liveness: None,
        };
        let considered = sweep.consider_with_gaps(
            &[row],
            None,
            "boat",
            &sw_kernel_types::ContextId::default(),
            t0,
            None,
            &[],
            None,
        );
        assert_eq!(considered.len(), 1);
        assert_eq!(considered[0].action, Verdict::Skip, "{considered:?}");
        assert_eq!(considered[0].stale_since, Some(read_at));
        let mut out = serde_json::Map::new();
        out.insert("instance".into(), json!("boat"));
        out.insert(
            "considered".into(),
            serde_json::to_value(&considered).unwrap(),
        );
        let children = stops(&out);
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].capability.as_str(), crate::INVENTORY);
    }

    #[test]
    fn strict_lease_eligibility_rejects_unmanaged_ineligible_state_and_bad_ttl_metadata() {
        let now: Timestamp = "2026-12-27T14:00:00Z".parse().unwrap();
        let expired = now.checked_sub(SignedDuration::from_mins(10)).unwrap();
        let guard = ClockJumpGuard::new();
        let eval = |row: Value| {
            evaluate_lease_expiry(
                row.get("current").unwrap(),
                Some(now),
                None,
                "boat",
                now,
                INTERVAL,
                None,
                &guard,
                &[],
                None,
            )
        };

        // Missing sw.managed -> None (ignored)
        let mut missing_managed = scratch_row(
            "boat/a",
            "running",
            expired,
            Some("3600"),
            Some("sliding"),
            "delete",
            now,
        );
        missing_managed["current"]["metadata"]
            .as_object_mut()
            .unwrap()
            .remove(META_MANAGED);
        assert_eq!(eval(missing_managed), None);

        // sw.managed = "false" -> None (ignored)
        let mut not_managed = scratch_row(
            "boat/a",
            "running",
            expired,
            Some("3600"),
            Some("sliding"),
            "delete",
            now,
        );
        not_managed["current"]["metadata"][META_MANAGED] = json!("false");
        assert_eq!(eval(not_managed), None);

        // Non-running/non-stopped states -> Skip with observable reason
        for state in [
            "creating", "starting", "stopping", "deleting", "moving", "broken", "unknown",
            "snapshot",
        ] {
            let row = scratch_row(
                "boat/a",
                state,
                expired,
                Some("3600"),
                Some("sliding"),
                "delete",
                now,
            );
            let res = eval(row).unwrap();
            assert_eq!(res.0, Verdict::Skip, "{state}: {res:?}");
            assert!(res.1.contains(state), "{state}: {res:?}");
        }

        // Sliding mode with missing or invalid sw.ttl_seconds -> Skip (never silently fixed)
        for bad_ttl in [None, Some("abc"), Some("0"), Some("-5"), Some("99999999")] {
            let row = scratch_row(
                "boat/a",
                "running",
                expired,
                bad_ttl,
                Some("sliding"),
                "delete",
                now,
            );
            let res = eval(row).unwrap();
            assert_eq!(res.0, Verdict::Skip, "{bad_ttl:?}: {res:?}");
            assert!(
                res.1.contains("lease evaluation skipped"),
                "{bad_ttl:?}: {res:?}"
            );
        }

        // Absent mode with invalid sw.ttl_seconds -> Skip
        let bad_legacy = scratch_row(
            "boat/a",
            "running",
            expired,
            Some("nope"),
            None,
            "delete",
            now,
        );
        let res = eval(bad_legacy).unwrap();
        assert_eq!(res.0, Verdict::Skip, "{res:?}");
        assert!(res.1.contains("invalid sw.ttl_seconds"), "{res:?}");

        // Absent mode AND absent sw.ttl_seconds -> legacy fixed lease expires cleanly
        let legacy_fixed = scratch_row("boat/a", "stopped", expired, None, None, "delete", now);
        assert_eq!(eval(legacy_fixed).unwrap().0, Verdict::Delete);

        // Unrecognised sw.ttl_mode -> Skip
        let bogus = scratch_row(
            "boat/a",
            "running",
            expired,
            Some("3600"),
            Some("bogus"),
            "delete",
            now,
        );
        let res = eval(bogus).unwrap();
        assert_eq!(res.0, Verdict::Skip, "{res:?}");
        assert!(res.1.contains("unrecognised sw.ttl_mode"), "{res:?}");
    }

    #[test]
    fn sliding_ttl_persists_activity_across_restart_and_defers_when_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("machine-activity.json");
        let t1200: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let lease_until = t1200.checked_add(SignedDuration::from_secs(3600)).unwrap();
        let t1245 = t1200.checked_add(SignedDuration::from_mins(45)).unwrap();
        let t1305 = t1200.checked_add(SignedDuration::from_mins(65)).unwrap();
        let t1346 = t1200.checked_add(SignedDuration::from_mins(106)).unwrap();

        // Pre-restart store records exec activity at 12:45 and persists to disk.
        let before = MachineActivityStore::open_durable("boat", path.clone(), Some(t1200));
        before.record_activity("boat", "boat/sbx-r", t1245);
        drop(before);

        // Case 1: Fresh store opened at 13:05 loads persisted 12:45 activity -> alive until 13:45.
        let restarted = MachineActivityStore::open_durable("boat", path, Some(t1305));
        let guard = ClockJumpGuard::new();
        let r1305 = scratch_row(
            "boat/sbx-r",
            "stopped",
            lease_until,
            Some("3600"),
            Some("sliding"),
            "delete",
            t1305,
        );
        let v1 = evaluate_lease_expiry(
            r1305.get("current").unwrap(),
            Some(t1305),
            None,
            "boat",
            t1305,
            INTERVAL,
            Some(&restarted),
            &guard,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(v1.0, Verdict::Skip, "{v1:?}");
        let expected_1345 = t1245.checked_add(SignedDuration::from_secs(3600)).unwrap();
        assert!(v1.1.contains(&expected_1345.to_string()), "{v1:?}");

        // Once clock passes 13:45 (at 13:46), machine IS deleted.
        let v2 = evaluate_lease_expiry(
            r1305.get("current").unwrap(),
            Some(t1346),
            None,
            "boat",
            t1346,
            INTERVAL,
            Some(&restarted),
            &guard,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(v2.0, Verdict::Delete, "{v2:?}");

        // Case 2: Missing activity file on restart at 13:05 defers to started_at + ttl_secs (14:05).
        let missing_path = dir.path().join("does-not-exist.json");
        let fresh_missing = MachineActivityStore::open_durable("boat", missing_path, Some(t1305));
        let v3 = evaluate_lease_expiry(
            r1305.get("current").unwrap(),
            Some(t1305),
            None,
            "boat",
            t1305,
            INTERVAL,
            Some(&fresh_missing),
            &guard,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(v3.0, Verdict::Skip, "{v3:?}");
        let deferred_1405 = t1305.checked_add(SignedDuration::from_secs(3600)).unwrap();
        assert!(v3.1.contains(&deferred_1405.to_string()), "{v3:?}");
    }

    #[test]
    fn fixed_ttl_mode_validates_ttl_seconds_when_present() {
        let lease_until: Timestamp = "2026-12-27T13:00:00Z".parse().unwrap();
        let make_meta = |secs: Option<&str>| {
            let mut m = BTreeMap::from([
                (META_MANAGED.into(), "true".into()),
                (META_LEASE_UNTIL.into(), lease_until.to_string()),
                (META_TTL_MODE.into(), "fixed".into()),
            ]);
            if let Some(s) = secs {
                m.insert(META_TTL_SECONDS.into(), s.into());
            }
            m
        };
        assert!(
            resolve_lease_expiry(&make_meta(Some("0")), "boat", "boat/a", None).is_err(),
            "fixed mode must reject 0"
        );
        assert!(
            resolve_lease_expiry(&make_meta(Some("abc")), "boat", "boat/a", None).is_err(),
            "fixed mode must reject non-numeric"
        );
        assert!(
            resolve_lease_expiry(&make_meta(Some("")), "boat", "boat/a", None).is_err(),
            "fixed mode must reject empty sw.ttl_seconds"
        );
        assert!(
            resolve_lease_expiry(&make_meta(Some("   ")), "boat", "boat/a", None).is_err(),
            "fixed mode must reject whitespace-only sw.ttl_seconds"
        );
        let mut blank_mode = make_meta(Some("3600"));
        blank_mode.insert(META_TTL_MODE.into(), "   ".into());
        assert!(
            resolve_lease_expiry(&blank_mode, "boat", "boat/a", None).is_err(),
            "whitespace-only sw.ttl_mode must be rejected"
        );
        let mut absent_mode_blank_secs = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_LEASE_UNTIL.into(), lease_until.to_string()),
            (META_TTL_SECONDS.into(), "   ".into()),
        ]);
        assert!(
            resolve_lease_expiry(&absent_mode_blank_secs, "boat", "boat/a", None).is_err(),
            "absent mode with whitespace-only sw.ttl_seconds must be rejected"
        );
        absent_mode_blank_secs.insert(META_TTL_SECONDS.into(), "".into());
        assert!(
            resolve_lease_expiry(&absent_mode_blank_secs, "boat", "boat/a", None).is_err(),
            "absent mode with empty sw.ttl_seconds must be rejected"
        );
        assert_eq!(
            resolve_lease_expiry(&make_meta(Some("3600")), "boat", "boat/a", None),
            Ok((lease_until, LeaseMode::Fixed))
        );
        assert_eq!(
            resolve_lease_expiry(&make_meta(None), "boat", "boat/a", None),
            Ok((lease_until, LeaseMode::Fixed))
        );
    }
}
