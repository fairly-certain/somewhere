//! Hybrid Logical Clock (HLC) for causal ordering across federated Forge daemons.
//!
//! Each daemon maintains a monotonically advancing `(wall_ms, logical, daemon_id)` triple:
//! - Local events advance via [`Hlc::tick`], tracking wall-clock milliseconds while preserving
//!   monotonicity even if the physical clock stalls or steps backward.
//! - Inbound peer messages advance via [`Hlc::receive`], merging remote causality while
//!   rejecting extreme forward clock drift beyond a configurable bound
//!   ([`DEFAULT_MAX_DRIFT_MS`]) so a misconfigured peer cannot poison the cluster clock.
//!
//! Total ordering is lexicographic over `(wall_ms, logical, daemon_id)`, matching Rust's
//! derived `Ord`.

use std::fmt;
use std::sync::Mutex;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Default maximum forward drift accepted from a remote peer's HLC (60 seconds).
///
/// Comfortably tolerates `±45 s` clock skew across laptops/workstations while bounding
/// clock-poisoning risk from severely skewed hosts.
pub const DEFAULT_MAX_DRIFT_MS: u64 = 60_000;

/// Errors returned when advancing or merging an [`Hlc`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HlcError {
    #[error(
        "remote HLC wall time {remote_wall_ms} ms exceeds local clock {local_wall_ms} ms by {drift_ms} ms (max allowed {max_drift_ms} ms)"
    )]
    ExcessiveDrift {
        local_wall_ms: u64,
        remote_wall_ms: u64,
        drift_ms: u64,
        max_drift_ms: u64,
    },
    #[error("HLC logical counter overflow at wall_ms {wall_ms}")]
    LogicalOverflow { wall_ms: u64 },
}

/// Converts a [`Timestamp`] into non-negative Unix epoch milliseconds for HLC use.
pub fn timestamp_to_ms(ts: Timestamp) -> u64 {
    u64::try_from(ts.as_millisecond()).unwrap_or(0)
}

/// Hybrid Logical Clock timestamp with deterministic total order over
/// `(wall_ms, logical, daemon_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hlc {
    pub wall_ms: u64,
    pub logical: u32,
    pub daemon_id: String,
}

impl Hlc {
    /// Constructs an HLC from its explicit components.
    pub fn new(wall_ms: u64, logical: u32, daemon_id: impl Into<String>) -> Self {
        Self {
            wall_ms,
            logical,
            daemon_id: daemon_id.into(),
        }
    }

    /// Initial zero HLC owned by `daemon_id`.
    pub fn zero(daemon_id: impl Into<String>) -> Self {
        Self::new(0, 0, daemon_id)
    }

    /// Constructs an HLC at `ts` with logical counter `0`.
    pub fn from_timestamp(ts: Timestamp, daemon_id: impl Into<String>) -> Self {
        Self::new(timestamp_to_ms(ts), 0, daemon_id)
    }

    /// Returns the physical wall component as a [`Timestamp`], if representable.
    pub fn wall_timestamp(&self) -> Option<Timestamp> {
        i64::try_from(self.wall_ms)
            .ok()
            .and_then(|ms| Timestamp::from_millisecond(ms).ok())
    }

    /// Compact `(wall_ms, logical)` pair used in [`crate::crdt::SyncDigest`] clock vectors.
    pub fn cursor(&self) -> (u64, u32) {
        (self.wall_ms, self.logical)
    }

    /// Advances this clock for a local event at physical time `now_ms`.
    ///
    /// Guarantees the returned HLC is strictly greater than the previous value. If `logical`
    /// were ever to reach `u32::MAX`, rolls `wall_ms` forward by 1 ms to stay monotonic.
    pub fn tick(&mut self, now_ms: u64) -> Hlc {
        if now_ms > self.wall_ms {
            self.wall_ms = now_ms;
            self.logical = 0;
        } else if let Some(next) = self.logical.checked_add(1) {
            self.logical = next;
        } else if let Some(next_wall) = self.wall_ms.checked_add(1) {
            self.wall_ms = next_wall;
            self.logical = 0;
        }
        self.clone()
    }

    /// Fallible variant of [`Hlc::tick`] that reports logical overflow instead of rolling.
    pub fn try_tick(&mut self, now_ms: u64) -> Result<Hlc, HlcError> {
        if now_ms > self.wall_ms {
            self.wall_ms = now_ms;
            self.logical = 0;
            return Ok(self.clone());
        }
        self.logical = self
            .logical
            .checked_add(1)
            .ok_or(HlcError::LogicalOverflow {
                wall_ms: self.wall_ms,
            })?;
        Ok(self.clone())
    }

    /// Merges a remote peer's [`Hlc`] at physical time `now_ms` using [`DEFAULT_MAX_DRIFT_MS`].
    pub fn receive(&mut self, now_ms: u64, remote: &Hlc) -> Result<Hlc, HlcError> {
        self.receive_with_max_drift(now_ms, remote, DEFAULT_MAX_DRIFT_MS)
    }

    /// Merges a remote peer's [`Hlc`] at physical time `now_ms`, rejecting remote timestamps
    /// more than `max_drift_ms` ahead of `now_ms`.
    pub fn receive_with_max_drift(
        &mut self,
        now_ms: u64,
        remote: &Hlc,
        max_drift_ms: u64,
    ) -> Result<Hlc, HlcError> {
        let drift_ms = remote.wall_ms.saturating_sub(now_ms);
        if drift_ms > max_drift_ms {
            return Err(HlcError::ExcessiveDrift {
                local_wall_ms: now_ms,
                remote_wall_ms: remote.wall_ms,
                drift_ms,
                max_drift_ms,
            });
        }
        let prev_wall = self.wall_ms;
        let prev_logical = self.logical;
        let new_wall = prev_wall.max(remote.wall_ms).max(now_ms);
        let new_logical = if new_wall == prev_wall && new_wall == remote.wall_ms {
            prev_logical
                .max(remote.logical)
                .checked_add(1)
                .ok_or(HlcError::LogicalOverflow { wall_ms: new_wall })?
        } else if new_wall == prev_wall {
            prev_logical
                .checked_add(1)
                .ok_or(HlcError::LogicalOverflow { wall_ms: new_wall })?
        } else if new_wall == remote.wall_ms {
            remote
                .logical
                .checked_add(1)
                .ok_or(HlcError::LogicalOverflow { wall_ms: new_wall })?
        } else {
            0
        };
        self.wall_ms = new_wall;
        self.logical = new_logical;
        Ok(self.clone())
    }
}

impl fmt::Display for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}@{}", self.wall_ms, self.logical, self.daemon_id)
    }
}

/// Thread-safe local HLC generator for a daemon.
#[derive(Debug)]
pub struct HlcClock {
    state: Mutex<Hlc>,
    max_drift_ms: u64,
}

impl HlcClock {
    /// Creates a clock for `daemon_id` with [`DEFAULT_MAX_DRIFT_MS`].
    pub fn new(daemon_id: impl Into<String>) -> Self {
        Self::with_max_drift(daemon_id, DEFAULT_MAX_DRIFT_MS)
    }

    /// Creates a clock for `daemon_id` with an explicit drift bound.
    pub fn with_max_drift(daemon_id: impl Into<String>, max_drift_ms: u64) -> Self {
        Self {
            state: Mutex::new(Hlc::zero(daemon_id)),
            max_drift_ms,
        }
    }

    /// Returns the most recent HLC without advancing it.
    pub fn current(&self) -> Hlc {
        self.state
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
    }

    /// Advances the clock for a local event at `now_ms`.
    pub fn tick(&self, now_ms: u64) -> Hlc {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.tick(now_ms)
    }

    /// Advances the clock for a local event at [`Timestamp`] `now`.
    pub fn tick_at(&self, now: Timestamp) -> Hlc {
        self.tick(timestamp_to_ms(now))
    }

    /// Merges a remote [`Hlc`] at physical time `now_ms`.
    pub fn receive(&self, now_ms: u64, remote: &Hlc) -> Result<Hlc, HlcError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.receive_with_max_drift(now_ms, remote, self.max_drift_ms)
    }

    /// Merges a remote [`Hlc`] at [`Timestamp`] `now`.
    pub fn receive_at(&self, now: Timestamp, remote: &Hlc) -> Result<Hlc, HlcError> {
        self.receive(timestamp_to_ms(now), remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_order_compares_wall_then_logical_then_daemon() {
        let a = Hlc::new(1_000, 0, "dmn_a");
        let b = Hlc::new(1_000, 0, "dmn_b");
        let c = Hlc::new(1_000, 1, "dmn_a");
        let d = Hlc::new(1_001, 0, "dmn_a");

        assert!(a < b);
        assert!(b < c);
        assert!(c < d);
        assert_eq!(a.to_string(), "1000:0@dmn_a");
    }

    #[test]
    fn tick_stays_strictly_monotonic_when_wall_clock_stalls_or_regresses() {
        let mut clock = Hlc::zero("dmn_self");
        let t1 = clock.tick(10_000);
        assert_eq!((t1.wall_ms, t1.logical), (10_000, 0));

        // Same millisecond increments logical.
        let t2 = clock.tick(10_000);
        assert_eq!((t2.wall_ms, t2.logical), (10_000, 1));
        assert!(t2 > t1);

        // Backward physical clock still advances logical.
        let t3 = clock.tick(9_500);
        assert_eq!((t3.wall_ms, t3.logical), (10_000, 2));
        assert!(t3 > t2);

        // Forward physical clock resets logical to 0.
        let t4 = clock.tick(10_005);
        assert_eq!((t4.wall_ms, t4.logical), (10_005, 0));
        assert!(t4 > t3);
    }

    #[test]
    fn receive_preserves_causality_under_45s_clock_skew_and_rejects_excessive_drift() {
        let mut local = Hlc::new(100_000, 2, "dmn_local");

        // Remote is +45 s ahead (within default 60 s drift bound).
        let ahead = Hlc::new(145_000, 7, "dmn_remote");
        let merged = local.receive(100_000, &ahead).expect("45s ahead accepted");
        assert_eq!(merged.wall_ms, 145_000);
        assert_eq!(merged.logical, 8);
        assert_eq!(merged.daemon_id, "dmn_local");
        assert!(merged > ahead);

        // Remote is -45 s behind local physical time.
        let behind = Hlc::new(105_000, 99, "dmn_remote");
        let merged_behind = local
            .receive(150_000, &behind)
            .expect("45s behind accepted");
        assert_eq!(merged_behind.wall_ms, 150_000);
        assert_eq!(merged_behind.logical, 0);
        assert!(merged_behind > merged);
        assert!(merged_behind > behind);

        // Remote +61 s ahead exceeds the 60 s drift bound and leaves local untouched.
        let before = local.clone();
        let rogue = Hlc::new(211_001, 0, "dmn_rogue");
        let err = local.receive(150_000, &rogue).unwrap_err();
        assert!(matches!(
            err,
            HlcError::ExcessiveDrift {
                drift_ms: 61_001,
                max_drift_ms: DEFAULT_MAX_DRIFT_MS,
                ..
            }
        ));
        assert_eq!(local, before);
    }

    #[test]
    fn receive_equal_wall_times_takes_max_logical_plus_one() {
        let mut local = Hlc::new(50_000, 3, "dmn_a");
        let remote = Hlc::new(50_000, 9, "dmn_b");
        let out = local.receive(50_000, &remote).expect("same wall ms");
        assert_eq!((out.wall_ms, out.logical), (50_000, 10));
        assert!(out > remote);
    }

    #[test]
    fn hlc_clock_wrapper_ticks_and_receives_with_timestamps() {
        let clock = HlcClock::new("dmn_01M6FYH37WM416B4G08RYAJBBG");
        let t0 = Timestamp::from_second(1_794_000_000).expect("valid ts");
        let a = clock.tick_at(t0);
        let b = clock.tick_at(t0);
        assert!(b > a);
        assert_eq!(clock.current(), b);

        let remote = Hlc::new(a.wall_ms + 45_000, 4, "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW");
        let c = clock.receive_at(t0, &remote).expect("45s skew accepted");
        assert!(c > remote);
        assert!(c > b);
    }
}
