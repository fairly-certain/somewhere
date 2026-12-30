//! Durable per-person UTC-day PAYG spend ledger shared atomically between direct
//! `machine.create.v1` and `placement.apply.v1` / `offload.run.v1`.
//!
//! Direct machine creates record their committed/in-flight spend in `direct` (persisted
//! atomically via the caller's durable replace hook, e.g. `sw_store::durable::replace`),
//! while `placement.apply.v1` records its in-epoch floor beside the kernel's durable
//! `placements` View so concurrent direct creates and placement applies share one atomic
//! `max_usd_per_day` ceiling with zero double-charging when `offload.run.v1` dispatches a
//! child `machine.create.v1`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

type PersistFn = Arc<dyn Fn(&Path, &[u8]) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlacementOpHold {
    bucket_key: String,
    micro_usd: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedState {
    #[serde(default)]
    direct: BTreeMap<String, u64>,
    #[serde(default)]
    placements_floor: BTreeMap<String, u64>,
    #[serde(default)]
    placement_ops: BTreeMap<String, PlacementOpHold>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_migrated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unmigrated_direct: Option<BTreeMap<String, u64>>,
}

#[derive(Serialize)]
struct PersistedStateRef<'a> {
    direct: &'a BTreeMap<String, u64>,
    placements_floor: &'a BTreeMap<String, u64>,
    placement_ops: &'a BTreeMap<String, PlacementOpHold>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_migrated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unmigrated_direct: Option<&'a BTreeMap<String, u64>>,
}

fn bucket_date_ge(bucket_key: &str, utc_date: &str) -> bool {
    bucket_key.rsplit(':').next().is_some_and(|d| d >= utc_date)
}

fn decode_persisted(bytes: &[u8]) -> Option<TrackerState> {
    if let Ok(state) = serde_json::from_slice::<PersistedState>(bytes) {
        let (legacy_migrated, unmigrated_direct) =
            if state.legacy_migrated.is_none() && state.unmigrated_direct.is_none() {
                (Some(false), Some(state.direct.clone()))
            } else {
                (state.legacy_migrated, state.unmigrated_direct)
            };
        return Some(TrackerState {
            direct: state.direct,
            placements_floor: state.placements_floor,
            placement_ops: state.placement_ops,
            legacy_migrated,
            unmigrated_direct,
            last_persist_error: None,
        });
    }
    serde_json::from_slice::<BTreeMap<String, u64>>(bytes)
        .ok()
        .map(|direct| TrackerState {
            direct,
            placements_floor: BTreeMap::new(),
            placement_ops: BTreeMap::new(),
            legacy_migrated: Some(false),
            unmigrated_direct: None,
            last_persist_error: None,
        })
}

#[derive(Debug, Default)]
struct TrackerState {
    /// Persisted direct `machine.create.v1` micro-USD spend keyed by
    /// `daily_spend:<person>:<YYYY-MM-DD>`.
    direct: BTreeMap<String, u64>,
    /// Monotonic placement micro-USD floor keyed by `daily_spend:<person>:<YYYY-MM-DD>`,
    /// persisted alongside `direct` so restarts never lose admitted placement reservations
    /// before the `placements` View folds or when a store is compacted.
    placements_floor: BTreeMap<String, u64>,
    /// Per-Operation placement floor holds keyed by `operation_id` so retries and refunds are
    /// idempotent even if a daemon crashes between persisting `daily-spend.json` and committing
    /// SQLite.
    placement_ops: BTreeMap<String, PlacementOpHold>,
    /// Whether sibling `daily-spend-machines.json` has already been merged into `direct`.
    /// `Some(false)` marks a pending retryable import; `Some(true)` marks migration complete.
    legacy_migrated: Option<bool>,
    /// Snapshot of `direct` from an unmarked `PersistedState` envelope (`legacy_migrated: None`)
    /// preserved across intermediate reservations while sibling `daily-spend-machines.json` is
    /// unreadable, so keys absent from the original envelope still add legacy spend on recovery
    /// without double-counting keys already migrated before upgrade.
    unmigrated_direct: Option<BTreeMap<String, u64>>,
    /// Most recent persistence failure, cleared once a subsequent persist succeeds.
    last_persist_error: Option<String>,
}

/// Error returned when a daily-spend reservation cannot be recorded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReserveError {
    /// The projected daily spend exceeds the configured `max_day_micro` ceiling.
    #[error("daily spend limit exceeded (prior spend {prior_micro_usd} micro-USD)")]
    Exceeded { prior_micro_usd: u64 },
    /// Persisting the updated daily spend state failed; in-memory state was rolled back.
    #[error("persisting daily spend failed: {0}")]
    Persist(String),
}

/// Shared atomic per-person UTC-day PAYG spend tracker.
#[derive(Default)]
pub struct DailySpendTracker {
    path: Option<PathBuf>,
    persist: Option<PersistFn>,
    state: Mutex<TrackerState>,
}

impl std::fmt::Debug for DailySpendTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DailySpendTracker")
            .field("path", &self.path)
            .field("persistent", &self.persist.is_some())
            .finish_non_exhaustive()
    }
}

impl DailySpendTracker {
    /// Opens an in-memory tracker (optionally preloaded from `path`).
    pub fn open(path: Option<PathBuf>) -> Self {
        Self::open_inner(path, None)
    }

    /// Opens a tracker preloaded from `path` that persists updates atomically via `persist`
    /// (such as `sw_store::durable::replace`). Persistence errors are recorded and exposed via
    /// [`DailySpendTracker::last_persist_error`] rather than silently dropped.
    pub fn open_durable(
        path: Option<PathBuf>,
        persist: impl Fn(&Path, &[u8]) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        Self::open_inner(path, Some(Arc::new(persist)))
    }

    /// Returns the most recent persistence error, if the last durable write failed.
    pub fn last_persist_error(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_persist_error
            .clone()
    }

    fn open_inner(path: Option<PathBuf>, persist: Option<PersistFn>) -> Self {
        let mut state = path
            .as_ref()
            .and_then(|p| {
                std::fs::read(p)
                    .ok()
                    .and_then(|bytes| decode_persisted(&bytes))
            })
            .unwrap_or_default();
        let mut merged_legacy = false;
        if let Some(p) = &path
            && state.legacy_migrated != Some(true)
            && p.file_name() != Some(OsStr::new("daily-spend-machines.json"))
        {
            let legacy_path = p.with_file_name("daily-spend-machines.json");
            match std::fs::read(&legacy_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    state.unmigrated_direct = None;
                    state.legacy_migrated = Some(true);
                }
                Err(_) => {
                    state.legacy_migrated = Some(false);
                }
                Ok(bytes) => {
                    if let Some(legacy) = decode_persisted(&bytes) {
                        if let Some(prior_direct) = &state.unmigrated_direct {
                            for (k, v_leg) in legacy.direct {
                                if !prior_direct.contains_key(&k) {
                                    let entry = state.direct.entry(k).or_insert(0);
                                    *entry = entry.saturating_add(v_leg);
                                }
                            }
                        } else {
                            for (k, v_leg) in legacy.direct {
                                let entry = state.direct.entry(k).or_insert(0);
                                *entry = entry.saturating_add(v_leg);
                            }
                        }
                        for (k, v) in legacy.placements_floor {
                            let entry = state.placements_floor.entry(k).or_insert(0);
                            *entry = (*entry).max(v);
                        }
                        state.unmigrated_direct = None;
                        state.legacy_migrated = Some(true);
                        merged_legacy = true;
                    } else {
                        state.legacy_migrated = Some(false);
                    }
                }
            }
        }
        let tracker = Self {
            path,
            persist,
            state: Mutex::new(state),
        };
        if merged_legacy {
            let mut guard = tracker.state.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = tracker.persist_locked(&mut guard);
        }
        tracker
    }

    fn persist_locked(&self, state: &mut TrackerState) -> Result<(), String> {
        let (Some(path), Some(persist)) = (&self.path, &self.persist) else {
            return Ok(());
        };
        let bytes = match serde_json::to_vec(&PersistedStateRef {
            direct: &state.direct,
            placements_floor: &state.placements_floor,
            placement_ops: &state.placement_ops,
            legacy_migrated: state.legacy_migrated,
            unmigrated_direct: state.unmigrated_direct.as_ref(),
        }) {
            Ok(bytes) => bytes,
            Err(err) => {
                let msg = format!("encode {}: {err}", path.display());
                state.last_persist_error = Some(msg.clone());
                return Err(msg);
            }
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            let msg = format!("mkdir {}: {err}", parent.display());
            state.last_persist_error = Some(msg.clone());
            return Err(msg);
        }
        match persist(path, &bytes) {
            Ok(()) => {
                state.last_persist_error = None;
                Ok(())
            }
            Err(err) => {
                state.last_persist_error = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Returns the direct `machine.create.v1` micro-USD spend recorded for `bucket_key`.
    pub fn spent(&self, bucket_key: &str) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .direct
            .get(bucket_key)
            .copied()
            .unwrap_or(0)
    }

    /// Atomically checks `direct + max(view_placements, placements_floor) + micro_usd <= max_day_micro`
    /// and reserves `micro_usd` into `direct` for a direct `machine.create.v1`.
    ///
    /// Rolls back in-memory mutations and returns [`ReserveError::Persist`] if persistence fails.
    pub fn try_reserve(
        &self,
        bucket_key: &str,
        micro_usd: u64,
        utc_date: &str,
        view_placements_micro: u64,
        max_day_micro: u64,
    ) -> Result<(), ReserveError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key_kept = bucket_date_ge(bucket_key, utc_date);
        let local_direct = if key_kept {
            guard.direct.get(bucket_key).copied().unwrap_or(0)
        } else {
            0
        };
        let floor_placements = if key_kept {
            guard.placements_floor.get(bucket_key).copied().unwrap_or(0)
        } else {
            0
        };
        let placements = view_placements_micro.max(floor_placements);
        let prior = local_direct.saturating_add(placements);
        let projected = prior.saturating_add(micro_usd);
        if projected > max_day_micro {
            return Err(ReserveError::Exceeded {
                prior_micro_usd: prior,
            });
        }
        if micro_usd > 0 {
            let prev_direct = guard.direct.clone();
            let prev_floor = guard.placements_floor.clone();
            let prev_ops = guard.placement_ops.clone();
            guard.direct.retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placements_floor
                .retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placement_ops
                .retain(|_, hold| bucket_date_ge(&hold.bucket_key, utc_date));
            let entry = guard.direct.entry(bucket_key.to_owned()).or_insert(0);
            *entry = entry.saturating_add(micro_usd);
            if let Err(msg) = self.persist_locked(&mut guard) {
                guard.direct = prev_direct;
                guard.placements_floor = prev_floor;
                guard.placement_ops = prev_ops;
                return Err(ReserveError::Persist(msg));
            }
        } else {
            guard.direct.retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placements_floor
                .retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placement_ops
                .retain(|_, hold| bucket_date_ge(&hold.bucket_key, utc_date));
        }
        Ok(())
    }

    /// Refunds a failed direct `machine.create.v1` reservation without disturbing any other
    /// date's buckets (safe across UTC midnight).
    pub fn refund(&self, bucket_key: &str, micro_usd: u64) {
        if micro_usd == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.direct.get_mut(bucket_key) {
            *entry = entry.saturating_sub(micro_usd);
            if *entry == 0 {
                guard.direct.remove(bucket_key);
            }
            let _ = self.persist_locked(&mut guard);
        }
    }

    /// Atomically checks `direct + max(view_placements, placements_floor) + micro_usd <= max_day_micro`
    /// and advances `placements_floor` idempotently for `operation_id` (`placement.apply.v1`).
    ///
    /// Rolls back in-memory mutations and returns [`ReserveError::Persist`] if persistence fails.
    pub fn try_reserve_placement(
        &self,
        operation_id: &str,
        bucket_key: &str,
        micro_usd: u64,
        utc_date: &str,
        view_placements_micro: u64,
        max_day_micro: u64,
    ) -> Result<(), ReserveError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key_kept = bucket_date_ge(bucket_key, utc_date);
        let existing = guard
            .placement_ops
            .get(operation_id)
            .filter(|hold| bucket_date_ge(&hold.bucket_key, utc_date))
            .cloned();
        let local_direct = if key_kept {
            guard.direct.get(bucket_key).copied().unwrap_or(0)
        } else {
            0
        };
        let raw_floor = if key_kept {
            guard.placements_floor.get(bucket_key).copied().unwrap_or(0)
        } else {
            0
        };
        let floor_without_self = match &existing {
            Some(hold) if hold.bucket_key == bucket_key => raw_floor.saturating_sub(hold.micro_usd),
            _ => raw_floor,
        };
        let placements = view_placements_micro.max(floor_without_self);
        let prior = local_direct.saturating_add(placements);
        let projected = prior.saturating_add(micro_usd);
        if projected > max_day_micro {
            return Err(ReserveError::Exceeded {
                prior_micro_usd: prior,
            });
        }
        if micro_usd > 0 || existing.is_some() {
            let prev_direct = guard.direct.clone();
            let prev_floor = guard.placements_floor.clone();
            let prev_ops = guard.placement_ops.clone();
            guard.direct.retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placements_floor
                .retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placement_ops
                .retain(|_, hold| bucket_date_ge(&hold.bucket_key, utc_date));
            if let Some(prev) = &existing
                && prev.bucket_key != bucket_key
                && let Some(old_floor) = guard.placements_floor.get_mut(&prev.bucket_key)
            {
                *old_floor = old_floor.saturating_sub(prev.micro_usd);
                if *old_floor == 0 {
                    guard.placements_floor.remove(&prev.bucket_key);
                }
            }
            if micro_usd > 0 {
                guard
                    .placements_floor
                    .insert(bucket_key.to_owned(), placements.saturating_add(micro_usd));
                guard.placement_ops.insert(
                    operation_id.to_owned(),
                    PlacementOpHold {
                        bucket_key: bucket_key.to_owned(),
                        micro_usd,
                    },
                );
            } else {
                guard.placement_ops.remove(operation_id);
            }
            if let Err(msg) = self.persist_locked(&mut guard) {
                guard.direct = prev_direct;
                guard.placements_floor = prev_floor;
                guard.placement_ops = prev_ops;
                return Err(ReserveError::Persist(msg));
            }
        } else {
            guard.direct.retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placements_floor
                .retain(|k, _| bucket_date_ge(k, utc_date));
            guard
                .placement_ops
                .retain(|_, hold| bucket_date_ge(&hold.bucket_key, utc_date));
        }
        Ok(())
    }

    /// Idempotently refunds an uncommitted `placement.apply.v1` floor hold keyed by
    /// `operation_id`, without disturbing any other date's buckets.
    pub fn refund_placement(&self, operation_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(hold) = guard.placement_ops.remove(operation_id) else {
            return;
        };
        if let Some(entry) = guard.placements_floor.get_mut(&hold.bucket_key) {
            *entry = entry.saturating_sub(hold.micro_usd);
            if *entry == 0 {
                guard.placements_floor.remove(&hold.bucket_key);
            }
        }
        let _ = self.persist_locked(&mut guard);
    }

    /// Returns `direct + max(view_placements, placements_floor)` for `bucket_key`.
    pub fn combined_spent(&self, bucket_key: &str, view_placements_micro: u64) -> u64 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let local_direct = guard.direct.get(bucket_key).copied().unwrap_or(0);
        let floor_placements = guard.placements_floor.get(bucket_key).copied().unwrap_or(0);
        local_direct.saturating_add(view_placements_micro.max(floor_placements))
    }

    /// Returns `direct + max(view_placements, placements_floor - self_hold)` for `bucket_key`,
    /// excluding any prior floor hold recorded for `exclude_operation` so an unsettled retry
    /// neither double-counts nor refuses itself at the cap.
    pub fn combined_spent_excluding(
        &self,
        bucket_key: &str,
        view_placements_micro: u64,
        exclude_operation: &str,
    ) -> u64 {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let local_direct = guard.direct.get(bucket_key).copied().unwrap_or(0);
        let raw_floor = guard.placements_floor.get(bucket_key).copied().unwrap_or(0);
        let floor_without_self = match guard.placement_ops.get(exclude_operation) {
            Some(hold) if hold.bucket_key == bucket_key => raw_floor.saturating_sub(hold.micro_usd),
            _ => raw_floor,
        };
        local_direct.saturating_add(view_placements_micro.max(floor_without_self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_midnight_refund_preserves_new_day_charges() {
        let tracker = DailySpendTracker::open(None);
        let day1_key = "daily_spend:person:alice:2026-11-28";
        let day2_key = "daily_spend:person:alice:2026-11-29";
        tracker
            .try_reserve(day1_key, 100_000, "2026-11-28", 0, 500_000)
            .expect("day1 reserve");
        // Manually simulate day-2 charge arriving before day-1 failure refunds.
        {
            let mut g = tracker.state.lock().unwrap();
            g.direct.insert(day2_key.to_owned(), 250_000);
        }
        // Refunding day-1 MUST NOT wipe day-2's charge!
        tracker.refund(day1_key, 100_000);
        assert_eq!(tracker.spent(day1_key), 0);
        assert_eq!(
            tracker.spent(day2_key),
            250_000,
            "cross-midnight refund must preserve new UTC day charges"
        );
    }

    #[test]
    fn unified_direct_and_placement_reservations_enforce_both_orders() {
        let tracker = DailySpendTracker::open(None);
        let key = "daily_spend:person:alice:2026-11-28";
        let date = "2026-11-28";
        // Cap = $0.15 (150_000 micro-USD).
        // Direct reserves $0.10 -> placement $0.10 must be refused.
        tracker
            .try_reserve(key, 100_000, date, 0, 150_000)
            .expect("direct $0.10 fits");
        assert_eq!(
            tracker.try_reserve_placement("op-1", key, 100_000, date, 0, 150_000),
            Err(ReserveError::Exceeded {
                prior_micro_usd: 100_000
            })
        );
        // Refund direct, then reverse order: placement $0.10 -> direct $0.10 must be refused.
        tracker.refund(key, 100_000);
        tracker
            .try_reserve_placement("op-1", key, 100_000, date, 0, 150_000)
            .expect("placement $0.10 fits");
        assert_eq!(
            tracker.try_reserve(key, 100_000, date, 0, 150_000),
            Err(ReserveError::Exceeded {
                prior_micro_usd: 100_000
            })
        );
        // Refund placement floor restores full cap and is idempotent on repeat calls.
        tracker.refund_placement("op-1");
        tracker.refund_placement("op-1");
        assert_eq!(tracker.combined_spent(key, 0), 0);
    }

    #[test]
    fn cross_midnight_straggler_reservation_preserves_newer_day_buckets() {
        let tracker = DailySpendTracker::open(None);
        let day1_key = "daily_spend:person:alice:2026-11-28";
        let day2_key = "daily_spend:person:alice:2026-11-29";
        tracker
            .try_reserve(day2_key, 200_000, "2026-11-29", 0, 500_000)
            .expect("day2 direct reserve");
        tracker
            .try_reserve_placement("op-day2", day2_key, 150_000, "2026-11-29", 0, 500_000)
            .expect("day2 placement reserve");

        // A straggler caller that sampled yesterday's UTC date before an .await arrives now.
        tracker
            .try_reserve(day1_key, 50_000, "2026-11-28", 0, 500_000)
            .expect("day1 straggler direct reserve");
        tracker
            .try_reserve_placement("op-day1", day1_key, 75_000, "2026-11-28", 0, 500_000)
            .expect("day1 straggler placement reserve");

        // Today's (newer) direct and placement_floor buckets MUST remain intact!
        assert_eq!(tracker.spent(day2_key), 200_000);
        assert_eq!(tracker.combined_spent(day2_key, 0), 350_000);
        // Once a day3 call arrives, older day1 and day2 buckets are pruned monotonically.
        let day3_key = "daily_spend:person:alice:2026-11-30";
        tracker
            .try_reserve(day3_key, 10_000, "2026-11-30", 0, 500_000)
            .expect("day3 reserve");
        assert_eq!(tracker.spent(day1_key), 0);
        assert_eq!(tracker.spent(day2_key), 0);
        assert_eq!(tracker.combined_spent(day2_key, 0), 0);
        assert_eq!(tracker.spent(day3_key), 10_000);
    }

    #[test]
    fn placements_floor_persists_across_restart_and_merges_legacy_once() {
        let base =
            std::env::temp_dir().join(format!("forge-daily-spend-r7-{}", std::process::id()));
        let dir = base.join("primary");
        let legacy_merge_dir = base.join("legacy-merge");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir).expect("mkdir primary");
        std::fs::create_dir_all(&legacy_merge_dir).expect("mkdir legacy-merge");

        let path = dir.join("daily-spend.json");
        let persist = |p: &Path, bytes: &[u8]| -> Result<(), String> {
            std::fs::write(p, bytes).map_err(|e| e.to_string())
        };
        let key = "daily_spend:person:alice:2026-11-28";
        let date = "2026-11-28";

        let tracker = DailySpendTracker::open_durable(Some(path.clone()), persist);
        tracker
            .try_reserve(key, 60_000, date, 0, 200_000)
            .expect("direct reserve");
        tracker
            .try_reserve_placement("op-crash-retry", key, 90_000, date, 0, 150_000)
            .expect("placement reserve right at cap");
        drop(tracker);

        // Reopen from disk: BOTH direct and placements_floor survive restart, and retrying the
        // SAME unsettled operation_id right at the cap ($0.15) succeeds without double-charging!
        let reopened = DailySpendTracker::open_durable(Some(path.clone()), persist);
        assert_eq!(reopened.spent(key), 60_000);
        assert_eq!(reopened.combined_spent(key, 0), 150_000);
        assert_eq!(
            reopened.combined_spent_excluding(key, 0, "op-crash-retry"),
            60_000,
            "excluding own operation hold must yield prior spend only"
        );
        assert_eq!(
            reopened.try_reserve(key, 10_000, date, 0, 150_000),
            Err(ReserveError::Exceeded {
                prior_micro_usd: 150_000
            }),
            "persisted placements_floor must still count toward cap for other callers"
        );
        reopened
            .try_reserve_placement("op-crash-retry", key, 90_000, date, 0, 150_000)
            .expect(
                "retrying the same unsettled operation_id at the cap must succeed idempotently",
            );
        assert_eq!(
            reopened.combined_spent(key, 0),
            150_000,
            "retry must not double-add placements_floor"
        );
        // Refunding by operation_id clears only its own hold and is idempotent on repeat calls.
        reopened.refund_placement("op-crash-retry");
        reopened.refund_placement("op-crash-retry");
        assert_eq!(reopened.combined_spent(key, 0), 60_000);

        // Legacy merge: BOTH an existing flat-map `daily-spend.json` AND a sibling
        // `daily-spend-machines.json` exist -> merges once and persists flag so a subsequent
        // reopen NEVER double-counts `daily-spend-machines.json`!
        let merge_path = legacy_merge_dir.join("daily-spend.json");
        std::fs::write(&merge_path, format!(r#"{{"{key}":40000}}"#))
            .expect("write existing flat-map daily-spend.json");
        std::fs::write(
            legacy_merge_dir.join("daily-spend-machines.json"),
            format!(r#"{{"{key}":85000}}"#),
        )
        .expect("write legacy sibling");
        let merged = DailySpendTracker::open_durable(Some(merge_path.clone()), persist);
        assert_eq!(
            merged.spent(key),
            125_000,
            "must merge legacy sibling direct buckets with flat-map daily-spend.json"
        );
        drop(merged);
        let merged_again = DailySpendTracker::open_durable(Some(merge_path), persist);
        assert_eq!(
            merged_again.spent(key),
            125_000,
            "subsequent opens must NOT double-count daily-spend-machines.json"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn r8_unmarked_envelope_and_failed_legacy_read_are_safe() {
        let base =
            std::env::temp_dir().join(format!("forge-daily-spend-r8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let persist = |p: &Path, bytes: &[u8]| -> Result<(), String> {
            std::fs::write(p, bytes).map_err(|e| e.to_string())
        };
        let key = "daily_spend:person:alice:2026-11-28";
        let date = "2026-11-28";

        // (a1) W1-R6 unmarked envelope already seeded with legacy (125_000) + legacy (85_000)
        //      must open at 125_000 (NOT double-counted to 210_000).
        let d_seeded = base.join("unmarked-seeded");
        std::fs::create_dir_all(&d_seeded).expect("mkdir");
        let p_seeded = d_seeded.join("daily-spend.json");
        std::fs::write(
            &p_seeded,
            format!(r#"{{"direct":{{"{key}":125000}},"placements_floor":{{}}}}"#),
        )
        .expect("write unmarked envelope");
        std::fs::write(
            d_seeded.join("daily-spend-machines.json"),
            format!(r#"{{"{key}":85000}}"#),
        )
        .expect("write legacy");
        let seeded = DailySpendTracker::open_durable(Some(p_seeded.clone()), persist);
        assert_eq!(
            seeded.spent(key),
            125_000,
            "unmarked envelope with existing direct key must not double-count legacy"
        );
        drop(seeded);
        let seeded_reopened = DailySpendTracker::open_durable(Some(p_seeded), persist);
        assert_eq!(seeded_reopened.spent(key), 125_000);

        // (a2) W1-R6 placement-only unmarked envelope (direct: {}) + legacy (85_000) imports 85_000.
        let d_pl = base.join("unmarked-placement-only");
        std::fs::create_dir_all(&d_pl).expect("mkdir");
        let p_pl = d_pl.join("daily-spend.json");
        std::fs::write(
            &p_pl,
            format!(r#"{{"direct":{{}},"placements_floor":{{"{key}":40000}}}}"#),
        )
        .expect("write placement-only envelope");
        std::fs::write(
            d_pl.join("daily-spend-machines.json"),
            format!(r#"{{"{key}":85000}}"#),
        )
        .expect("write legacy");
        let pl = DailySpendTracker::open_durable(Some(p_pl), persist);
        assert_eq!(pl.spent(key), 85_000);
        assert_eq!(pl.combined_spent(key, 0), 125_000);

        // (b) Corrupt legacy file + 40_000 reservation must NOT stamp legacy_migrated: true;
        //     once legacy is repaired to 85_000, reopening merges to 125_000!
        let d_corrupt = base.join("corrupt-legacy");
        std::fs::create_dir_all(&d_corrupt).expect("mkdir");
        let p_corrupt = d_corrupt.join("daily-spend.json");
        let legacy_corrupt = d_corrupt.join("daily-spend-machines.json");
        std::fs::write(&legacy_corrupt, b"{corrupt-json").expect("write corrupt legacy");
        let t1 = DailySpendTracker::open_durable(Some(p_corrupt.clone()), persist);
        t1.try_reserve(key, 40_000, date, 0, 500_000)
            .expect("reserve 40k");
        drop(t1);
        let written = std::fs::read_to_string(&p_corrupt).expect("read written primary");
        assert!(
            !written.contains(r#""legacy_migrated":true"#),
            "corrupt legacy read must NOT stamp legacy_migrated=true: {written}"
        );
        std::fs::write(&legacy_corrupt, format!(r#"{{"{key}":85000}}"#))
            .expect("restore valid legacy");
        let t2 = DailySpendTracker::open_durable(Some(p_corrupt.clone()), persist);
        assert_eq!(
            t2.spent(key),
            125_000,
            "reopening after restoring valid legacy must merge 40_000 + 85_000 = 125_000"
        );
        drop(t2);
        let t3 = DailySpendTracker::open_durable(Some(p_corrupt), persist);
        assert_eq!(t3.spent(key), 125_000);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn r9_unmarked_placement_only_envelope_with_unreadable_legacy_and_reservation() {
        let base =
            std::env::temp_dir().join(format!("forge-daily-spend-r9-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let persist = |p: &Path, bytes: &[u8]| -> Result<(), String> {
            std::fs::write(p, bytes).map_err(|e| e.to_string())
        };
        let key = "daily_spend:alice:2026-11-28";
        let date = "2026-11-28";

        // (a) Unmarked placement-only envelope + corrupt legacy + 40_000 reservation -> restore
        //     legacy (85_000) -> reopen MUST yield 125_000 (40_000 + 85_000), NOT 40_000!
        let d_pl = base.join("unmarked-pl-unreadable");
        std::fs::create_dir_all(&d_pl).expect("mkdir");
        let p_pl = d_pl.join("daily-spend.json");
        let l_pl = d_pl.join("daily-spend-machines.json");
        std::fs::write(
            &p_pl,
            format!(r#"{{"direct":{{}},"placements_floor":{{"{key}":30000}}}}"#),
        )
        .expect("write placement-only unmarked envelope");
        std::fs::write(&l_pl, b"{corrupt").expect("write corrupt legacy");

        let t1 = DailySpendTracker::open_durable(Some(p_pl.clone()), persist);
        t1.try_reserve(key, 40_000, date, 0, 500_000)
            .expect("reserve 40k");
        drop(t1);

        std::fs::write(&l_pl, format!(r#"{{"{key}":85000}}"#)).expect("restore valid legacy");
        let t2 = DailySpendTracker::open_durable(Some(p_pl.clone()), persist);
        assert_eq!(
            t2.spent(key),
            125_000,
            "placement-only unmarked envelope + 40k reservation + restored 85k legacy must sum to 125k"
        );
        drop(t2);
        let t3 = DailySpendTracker::open_durable(Some(p_pl), persist);
        assert_eq!(t3.spent(key), 125_000);

        // (b) Unmarked already-seeded envelope (125_000) + corrupt legacy + 10_000 reservation ->
        //     restore legacy (85_000) -> reopen MUST yield 135_000 (NOT 220_000)!
        let d_seed = base.join("unmarked-seeded-unreadable");
        std::fs::create_dir_all(&d_seed).expect("mkdir");
        let p_seed = d_seed.join("daily-spend.json");
        let l_seed = d_seed.join("daily-spend-machines.json");
        std::fs::write(
            &p_seed,
            format!(r#"{{"direct":{{"{key}":125000}},"placements_floor":{{}}}}"#),
        )
        .expect("write seeded unmarked envelope");
        std::fs::write(&l_seed, b"{corrupt").expect("write corrupt legacy");

        let s1 = DailySpendTracker::open_durable(Some(p_seed.clone()), persist);
        s1.try_reserve(key, 10_000, date, 0, 500_000)
            .expect("reserve 10k");
        drop(s1);

        std::fs::write(&l_seed, format!(r#"{{"{key}":85000}}"#)).expect("restore valid legacy");
        let s2 = DailySpendTracker::open_durable(Some(p_seed.clone()), persist);
        assert_eq!(
            s2.spent(key),
            135_000,
            "already-seeded unmarked envelope + 10k reservation + restored 85k legacy must stay 135k"
        );
        drop(s2);
        let s3 = DailySpendTracker::open_durable(Some(p_seed), persist);
        assert_eq!(s3.spent(key), 135_000);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn failing_persist_callback_is_recorded_and_not_silently_dropped() {
        let dir = std::env::temp_dir().join(format!(
            "forge-daily-spend-persist-err-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("daily-spend.json");
        let fail_next = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = fail_next.clone();
        let tracker = DailySpendTracker::open_durable(Some(path), move |_p, _bytes| {
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                Err("injected ENOSPC".to_owned())
            } else {
                Ok(())
            }
        });
        let key = "daily_spend:person:alice:2026-11-28";
        let date = "2026-11-28";
        let err = tracker
            .try_reserve(key, 50_000, date, 0, 200_000)
            .expect_err("persist failure must fail closed with ReserveError::Persist");
        assert_eq!(err, ReserveError::Persist("injected ENOSPC".to_owned()));
        assert_eq!(
            tracker.spent(key),
            0,
            "failed persist must roll back in-memory direct spend"
        );
        assert_eq!(
            tracker.last_persist_error().as_deref(),
            Some("injected ENOSPC"),
            "persist failure must be surfaced, not silently dropped"
        );
        // Once persistence recovers, a subsequent reservation succeeds and clears the error.
        fail_next.store(false, std::sync::atomic::Ordering::SeqCst);
        tracker
            .try_reserve(key, 50_000, date, 0, 200_000)
            .expect("reservation succeeds once persistence recovers");
        assert_eq!(tracker.spent(key), 50_000);
        assert_eq!(tracker.last_persist_error(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
