//! Event, history, outcome, and violation types for the fence-history linearizability checker.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_compute::ReapAction;
use sw_family_machines::reap::{
    DEFAULT_LEASE_EXPIRY_GRACE, DEFAULT_OWNER_LIVENESS_GRACE, ProviderReapQualification,
};

/// Lease expiration discipline recorded for a managed resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TtlMode {
    Fixed,
    Sliding,
}

/// Authoritative lifecycle state of a resource inside the checker ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceState {
    Running,
    Stopped,
    Deleted,
}

/// Single event in a deterministic cross-daemon reap history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    Create {
        machine: String,
        owner: String,
        generation: u64,
        account_scope: String,
        lease_until: Timestamp,
        ttl_mode: TtlMode,
    },
    RenewLease {
        machine: String,
        generation: u64,
        new_lease_until: Timestamp,
    },
    Partition {
        daemon_a: String,
        daemon_b: String,
    },
    HealPartition,
    ClockJump {
        daemon: String,
        delta_secs: i64,
        handled: bool,
    },
    Heartbeat {
        daemon: String,
        at: Timestamp,
    },
    Observe {
        observer: String,
        machine: String,
        generation: u64,
        lease_until: Timestamp,
        at: Timestamp,
    },
    ReapAttempt {
        reaper: String,
        machine: String,
        expected_generation: Option<u64>,
        action: ReapAction,
        at: Timestamp,
        attempt_key: String,
    },
    Reincarnate {
        machine: String,
        new_owner: String,
        new_generation: u64,
        lease_until: Timestamp,
    },
    LostReply {
        attempt_key: String,
    },
    PostStopTakeover {
        new_owner: String,
        machine: String,
        generation: u64,
        lease_until: Timestamp,
    },
    Delete {
        machine: String,
        generation: u64,
    },
}

/// Outcome claimed by an external execution trace for one `attempt_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ClaimedOutcome {
    Mutated { generation: u64, action: ReapAction },
    TargetChanged,
    TargetAbsent,
    Refused,
    ReplayedIdempotent,
}

/// Complete history fed to [`super::check_linearizability`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub provider_qualification: ProviderReapQualification,
    pub owner_liveness_grace: SignedDuration,
    pub lease_expiry_grace: SignedDuration,
    #[serde(default)]
    pub unmanaged_machines: BTreeSet<String>,
    #[serde(default)]
    pub claimed_outcomes: BTreeMap<String, ClaimedOutcome>,
    pub events: Vec<Event>,
}

impl History {
    /// Builds a history using the shipped defaults and a fully qualified provider.
    pub fn qualified(events: Vec<Event>) -> Self {
        Self {
            provider_qualification: ProviderReapQualification::qualified(),
            owner_liveness_grace: DEFAULT_OWNER_LIVENESS_GRACE,
            lease_expiry_grace: DEFAULT_LEASE_EXPIRY_GRACE,
            unmanaged_machines: BTreeSet::new(),
            claimed_outcomes: BTreeMap::new(),
            events,
        }
    }

    /// Marks `machine` as unmanaged (`sw.managed != "true"`).
    pub fn with_unmanaged(mut self, machine: impl Into<String>) -> Self {
        self.unmanaged_machines.insert(machine.into());
        self
    }

    /// Overrides the Layer-3 provider qualification flags.
    pub fn with_qualification(mut self, qualification: ProviderReapQualification) -> Self {
        self.provider_qualification = qualification;
        self
    }

    /// Records a claimed outcome produced by a system under test for `attempt_key`.
    pub fn with_claimed_outcome(
        mut self,
        attempt_key: impl Into<String>,
        outcome: ClaimedOutcome,
    ) -> Self {
        self.claimed_outcomes.insert(attempt_key.into(), outcome);
        self
    }
}

/// Linearized result of a single [`Event::ReapAttempt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReapOutcome {
    Mutated {
        machine: String,
        generation: u64,
        action: ReapAction,
        attempt_key: String,
    },
    ReplayedIdempotent {
        machine: String,
        generation: u64,
        action: ReapAction,
        attempt_key: String,
    },
    TargetChanged {
        machine: String,
        expected_generation: Option<u64>,
        live_generation: u64,
        attempt_key: String,
    },
    TargetAbsent {
        machine: String,
        expected_generation: Option<u64>,
        attempt_key: String,
    },
}

/// Category of linearizability invariant violation detected by [`super::check_linearizability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    UnmanagedMutation,
    OwnerLive,
    OwnerLiveUnderPartition,
    LeaseNotExpired,
    StaleGeneration,
    UnfencedReap,
    UnhandledClockJump,
    UnqualifiedProvider,
    LostReplyReapedWrongGeneration,
    GenerationDidNotAdvance,
    DoubleMutationAtGeneration,
    PostStopTakeoverClobbered,
    ClaimedOutcomeMismatch,
}

/// One invariant breach discovered while checking a [`History`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryViolation {
    pub event_index: usize,
    pub kind: ViolationKind,
    pub machine: String,
    pub attempt_key: Option<String>,
    pub detail: String,
}

/// Passing report returned by [`super::check_linearizability`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearizabilityReport {
    pub events_checked: usize,
    pub mutated_count: usize,
    pub replayed_count: usize,
    pub fenced_count: usize,
    pub outcomes: Vec<ReapOutcome>,
}

#[derive(Debug, Clone)]
pub(super) struct LiveResource {
    pub(super) owner: String,
    pub(super) generation: u64,
    pub(super) account_scope: String,
    pub(super) lease_until: Timestamp,
    pub(super) ttl_mode: TtlMode,
    pub(super) state: ResourceState,
    pub(super) taken_over_from: Option<u64>,
}

#[derive(Debug, Clone)]
pub(super) struct RecordedAttempt {
    pub(super) machine: String,
    pub(super) generation: u64,
    pub(super) action: ReapAction,
}

#[derive(Default)]
pub(super) struct Ledger {
    pub(super) resources: BTreeMap<String, LiveResource>,
    pub(super) max_generation: BTreeMap<String, u64>,
    pub(super) heartbeats: BTreeMap<String, Timestamp>,
    pub(super) partitions: BTreeSet<(String, String)>,
    pub(super) unhandled_clock_jumps: BTreeMap<String, i64>,
    pub(super) last_observed: BTreeMap<(String, String), (u64, Timestamp)>,
    pub(super) attempts: BTreeMap<String, RecordedAttempt>,
    pub(super) lost_replies: BTreeSet<String>,
    pub(super) mutated_generations: BTreeMap<(String, u64), String>,
    pub(super) stopped_generations: BTreeSet<(String, u64)>,
}

impl Ledger {
    pub(super) fn partition_pair(a: &str, b: &str) -> (String, String) {
        if a <= b {
            (a.to_owned(), b.to_owned())
        } else {
            (b.to_owned(), a.to_owned())
        }
    }

    pub(super) fn is_partitioned(&self, a: &str, b: &str) -> bool {
        self.partitions.contains(&Self::partition_pair(a, b))
    }

    pub(super) fn owner_is_live(&self, owner: &str, at: Timestamp, grace: SignedDuration) -> bool {
        let grace = grace.max(SignedDuration::ZERO);
        self.heartbeats
            .get(owner)
            .is_some_and(|hb| at.duration_since(*hb) <= grace)
    }

    pub(super) fn observe_renews_lease(
        &self,
        machine: &str,
        generation: u64,
        at: Timestamp,
        grace: SignedDuration,
    ) -> bool {
        let grace = grace.max(SignedDuration::ZERO);
        self.last_observed.iter().any(|((_, m), (g, lease))| {
            if m != machine || *g != generation {
                return false;
            }
            let reap_after = lease.checked_add(grace).unwrap_or(Timestamp::MAX);
            at <= reap_after
        })
    }
}

pub(super) fn violation(
    event_index: usize,
    kind: ViolationKind,
    machine: &str,
    attempt_key: Option<&str>,
    detail: impl Into<String>,
) -> HistoryViolation {
    HistoryViolation {
        event_index,
        kind,
        machine: machine.to_owned(),
        attempt_key: attempt_key.map(str::to_owned),
        detail: detail.into(),
    }
}

pub(super) struct ReapCtx<'a> {
    pub(super) idx: usize,
    pub(super) reaper: &'a str,
    pub(super) machine: &'a str,
    pub(super) expected_generation: Option<u64>,
    pub(super) action: ReapAction,
    pub(super) at: Timestamp,
    pub(super) attempt_key: &'a str,
}

pub(super) struct GenSpec<'a> {
    pub(super) idx: usize,
    pub(super) machine: &'a str,
    pub(super) owner: &'a str,
    pub(super) generation: u64,
    pub(super) lease_until: Timestamp,
    pub(super) account_scope: Option<&'a str>,
    pub(super) ttl_mode: Option<TtlMode>,
    pub(super) takeover: bool,
}
