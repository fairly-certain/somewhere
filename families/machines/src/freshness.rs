//! Freshness engine for the machines family (Wave 1b):
//! - **Tier 0**: shared [`MachineActivityStore`] (`ActivitySink`) tracking `last_activity_at`
//!   and projecting in-flight local transitions (`creating`, `starting`, `stopping`, `deleting`).
//! - **Tier 1**: adaptive backoff polling (`moving` 2→4→8→16→30s, `active` 90s±15s, `quiescent`
//!   1200s±180s), `If-None-Match` ETag tracking, and zero-churn canonical resource hashing.
//! - **Tier 3**: per-`(instance, query)` runtime-agnostic async [`Singleflight`] coalescer.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sw_compose::{ActivityPhase, ActivitySink, OperationActivity};
use sw_compute::MachineState;
use sw_kernel_types::schedule::AdaptiveDelay;
use sw_kernel_types::{OperationId, TerminalKind};

use crate::freshness_persist::{
    PersistedMachineActivity, invalidate_snapshot, load_persisted_activity, write_snapshot,
};
pub use crate::freshness_poll::{InventoryFreshness, PollDecision, PollFence};
use crate::handlers::Instances;
use crate::row::MachineRow;
pub use crate::singleflight::{InventoryFlightKey, Singleflight};
use crate::tombstone::DeletionTombstones;

/// Adaptive backoff schedule (seconds) while an instance has moving/in-flight resources.
pub const MOVING_BACKOFF_STEPS_SECS: &[u32] = &[2, 4, 8, 16, 30];
/// Steady-state polling interval (seconds) when an instance has >= 1 active/running machine.
pub const ACTIVE_INTERVAL_SECS: u32 = 90;
/// Jitter window (seconds) paired with [`ACTIVE_INTERVAL_SECS`].
pub const ACTIVE_JITTER_SECS: u32 = 15;
/// Quiescent polling interval (seconds, 15m–30m) when an instance has 0 running machines.
pub const QUIESCENT_INTERVAL_SECS: u32 = 1200;
/// Jitter window (seconds) paired with [`QUIESCENT_INTERVAL_SECS`].
pub const QUIESCENT_JITTER_SECS: u32 = 180;

const MACHINE_ACTIVITY_CAPABILITIES: &[&str] = &[
    sw_names::MACHINE_CREATE_V1,
    sw_names::MACHINE_START_V1,
    sw_names::MACHINE_STOP_V1,
    sw_names::MACHINE_DELETE_V1,
    sw_names::MACHINE_EXEC_V1,
    sw_names::MACHINE_FORWARD_V1,
];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `capability` counts as machine/workspace activity for `last_activity_at`.
pub fn is_machine_activity_capability(capability: &str) -> bool {
    MACHINE_ACTIVITY_CAPABILITIES.contains(&capability)
        || capability
            .strip_prefix("machine.")
            .and_then(|rest| rest.strip_suffix(".v1"))
            == Some("cp")
        || capability.starts_with("workspace.")
}

/// Local lifecycle write transition currently in flight on a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionKind {
    Creating,
    Starting,
    Stopping,
    Deleting,
}

impl TransitionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TransitionKind::Creating => "creating",
            TransitionKind::Starting => "starting",
            TransitionKind::Stopping => "stopping",
            TransitionKind::Deleting => "deleting",
        }
    }

    pub fn of_capability(capability: &str) -> Option<Self> {
        match capability {
            c if c == sw_names::MACHINE_CREATE_V1 => Some(TransitionKind::Creating),
            c if c == sw_names::MACHINE_START_V1 => Some(TransitionKind::Starting),
            c if c == sw_names::MACHINE_STOP_V1 => Some(TransitionKind::Stopping),
            c if c == sw_names::MACHINE_DELETE_V1 => Some(TransitionKind::Deleting),
            _ => None,
        }
    }
}

/// Active local lifecycle transition tracked between `Begun` and `Settled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightTransition {
    pub operation: OperationId,
    pub instance: String,
    pub machine: String,
    pub kind: TransitionKind,
    pub began_at: Timestamp,
}

#[derive(Debug, Default)]
struct ActivityState {
    last_by_machine: BTreeMap<(String, String), Timestamp>,
    in_flight_by_op: BTreeMap<OperationId, InFlightTransition>,
    in_flight_by_machine: BTreeMap<(String, String), InFlightTransition>,
    dirty: bool,
    loaded_unclean: bool,
    defer_from: Option<Timestamp>,
}

impl ActivityState {
    fn advance_defer_from(&mut self, at: Timestamp) {
        if self.defer_from.is_none_or(|prev| at > prev) {
            self.defer_from = Some(at);
        }
    }

    /// Records `at` for `(instance, bare)`, returning `true` when the stored timestamp advanced.
    fn touch(&mut self, instance: &str, bare: &str, at: Timestamp) -> bool {
        let key = (instance.to_owned(), bare.to_owned());
        match self.last_by_machine.get_mut(&key) {
            Some(entry) if at > *entry => {
                *entry = at;
                true
            }
            Some(_) => false,
            None => {
                self.last_by_machine.insert(key, at);
                true
            }
        }
    }

    fn to_persisted(&self, clean_shutdown: bool) -> PersistedMachineActivity {
        let last_activity_at = self
            .last_by_machine
            .iter()
            .map(|((inst, bare), ts)| (format!("{inst}/{bare}"), *ts))
            .collect();
        PersistedMachineActivity {
            last_activity_at,
            clean_shutdown,
            defer_from: self.defer_from,
        }
    }
}

/// Thread-safe shared store recording per-`(instance, machine)` operation activity instants and
/// in-flight local lifecycle transitions (`creating`, `starting`, `stopping`, `deleting`).
#[derive(Debug)]
pub struct MachineActivityStore {
    default_instance: Mutex<String>,
    qualifiers: Mutex<BTreeMap<String, String>>,
    tombstones: Option<Arc<DeletionTombstones>>,
    persistence_path: Mutex<Option<PathBuf>>,
    started_at: Mutex<Option<Timestamp>>,
    state: Mutex<ActivityState>,
}

impl Default for MachineActivityStore {
    fn default() -> Self {
        Self::new("local")
    }
}

impl MachineActivityStore {
    pub fn new(default_instance: impl Into<String>) -> Self {
        Self::with_wiring(default_instance, BTreeMap::new(), None)
    }

    /// Opens a durable activity store backed by `path` (atomic replace via `sw_store::durable`).
    pub fn open_durable(
        default_instance: impl Into<String>,
        path: PathBuf,
        started_at: Option<Timestamp>,
    ) -> Self {
        let store = Self::new(default_instance);
        store.configure_persistence(path, started_at);
        store
    }

    pub fn with_wiring(
        default_instance: impl Into<String>,
        qualifiers: BTreeMap<String, String>,
        tombstones: Option<Arc<DeletionTombstones>>,
    ) -> Self {
        Self {
            default_instance: Mutex::new(default_instance.into()),
            qualifiers: Mutex::new(qualifiers),
            tombstones,
            persistence_path: Mutex::new(None),
            started_at: Mutex::new(None),
            state: Mutex::new(ActivityState::default()),
        }
    }

    /// Configures durable persistence at `path`, loads any existing entries, and records `started_at`.
    pub fn configure_persistence(&self, path: PathBuf, started_at: Option<Timestamp>) {
        let mut active_snap = None;
        match load_persisted_activity(&path) {
            Ok(Some(loaded)) => {
                let mut st = lock(&self.state);
                for ((inst, bare), ts) in loaded.entries {
                    st.touch(&inst, &bare, ts);
                }
                if let Some(floor) = loaded.defer_from {
                    st.advance_defer_from(floor);
                }
                if loaded.clean_shutdown {
                    st.loaded_unclean = false;
                    active_snap = Some(st.to_persisted(false));
                } else {
                    st.loaded_unclean = true;
                }
            }
            Ok(None) => {
                lock(&self.state).loaded_unclean = true;
            }
            Err(err) => {
                lock(&self.state).loaded_unclean = true;
                tracing::warn!(error = %err, "machine-activity.json could not be loaded; sliding TTL expiry will defer from daemon start");
            }
        }
        *lock(&self.persistence_path) = Some(path);
        if let Some(snap) = active_snap
            && !self.persist_snapshot(&snap)
        {
            lock(&self.state).loaded_unclean = true;
        }
        let existing_started = *lock(&self.started_at);
        if let Some(at) = started_at {
            self.record_daemon_started(at);
        } else if let Some(at) = existing_started {
            let mut st = lock(&self.state);
            if st.loaded_unclean {
                st.advance_defer_from(at);
            }
        }
    }

    /// Returns whether this store loaded from an absent, corrupt, or unclean snapshot and must
    /// defer pre-restart sliding-TTL timestamps from daemon start.
    pub fn loaded_unclean(&self) -> bool {
        lock(&self.state).loaded_unclean
    }

    /// Returns the persisted deferral floor from the most recent unclean restart, if any.
    pub fn deferral_floor(&self) -> Option<Timestamp> {
        lock(&self.state).defer_from
    }

    /// Persists the current activity snapshot with `clean_shutdown: true` when persistence is
    /// configured and no write failed during this session (`!dirty`).
    pub fn flush_clean_shutdown(&self) {
        let Some(path) = lock(&self.persistence_path).clone() else {
            return;
        };
        let snap = {
            let st = lock(&self.state);
            (!st.dirty).then(|| st.to_persisted(true))
        };
        if let Some(snap) = snap
            && let Err(err) = write_snapshot(&path, &snap)
        {
            lock(&self.state).dirty = true;
            invalidate_snapshot(&path);
            tracing::warn!(path = %path.display(), error = %err, "failed to flush clean shutdown marker to machine-activity.json");
        }
    }

    /// Records the daemon start instant used to defer sliding-TTL expiry when activity history is unavailable.
    pub fn record_daemon_started(&self, at: Timestamp) {
        let effective = {
            let mut slot = lock(&self.started_at);
            if slot.is_none_or(|prev| at > prev) {
                *slot = Some(at);
            }
            *slot
        };
        if let Some(floor) = effective {
            let mut st = lock(&self.state);
            if st.loaded_unclean {
                st.advance_defer_from(floor);
            }
        }
    }

    /// Returns the recorded daemon start instant, if known.
    pub fn started_at(&self) -> Option<Timestamp> {
        *lock(&self.started_at)
    }

    fn persist_snapshot(&self, snapshot: &PersistedMachineActivity) -> bool {
        let Some(path) = lock(&self.persistence_path).clone() else {
            return true;
        };
        match write_snapshot(&path, snapshot) {
            Ok(()) => {
                lock(&self.state).dirty = false;
                true
            }
            Err(err) => {
                lock(&self.state).dirty = true;
                invalidate_snapshot(&path);
                tracing::warn!(path = %path.display(), error = %err, "failed to persist machine-activity.json");
                false
            }
        }
    }

    pub fn configure_instances(
        &self,
        default_instance: impl Into<String>,
        qualifiers: BTreeMap<String, String>,
    ) {
        *lock(&self.default_instance) = default_instance.into();
        lock(&self.qualifiers).extend(qualifiers);
    }

    pub fn record_activity(&self, instance: &str, machine: &str, at: Timestamp) {
        let snapshot = {
            let mut st = lock(&self.state);
            let changed = st.touch(instance, bare_name(machine), at);
            (changed || st.dirty).then(|| st.to_persisted(false))
        };
        if let Some(snap) = snapshot {
            self.persist_snapshot(&snap);
        }
    }

    /// Returns the newest observed activity timestamp for `(instance, machine)`, if any.
    pub fn last_activity(&self, instance: &str, machine: &str) -> Option<Timestamp> {
        let key = (instance.to_owned(), bare_name(machine).to_owned());
        lock(&self.state).last_by_machine.get(&key).copied()
    }

    pub fn begin_transition(
        &self,
        operation: OperationId,
        instance: &str,
        machine: &str,
        kind: TransitionKind,
        at: Timestamp,
    ) {
        let bare = bare_name(machine).to_owned();
        let tr = InFlightTransition {
            operation,
            instance: instance.to_owned(),
            machine: bare.clone(),
            kind,
            began_at: at,
        };
        let snapshot = {
            let mut st = lock(&self.state);
            let changed = st.touch(instance, &bare, at);
            st.in_flight_by_op.insert(operation, tr.clone());
            st.in_flight_by_machine
                .insert((instance.to_owned(), bare.clone()), tr);
            (changed || st.dirty).then(|| st.to_persisted(false))
        };
        if let Some(snap) = snapshot {
            self.persist_snapshot(&snap);
        }
        if kind == TransitionKind::Creating
            && let Some(tombstones) = &self.tombstones
        {
            tombstones.clear_resource(instance, &bare);
        }
    }

    pub fn settle_transition(&self, operation: OperationId, terminal: TerminalKind, at: Timestamp) {
        let (removed, snapshot) = {
            let mut st = lock(&self.state);
            let removed = st.in_flight_by_op.remove(&operation);
            let mut changed = false;
            if let Some(ref tr) = removed {
                changed = st.touch(&tr.instance, &tr.machine, at);
                let key = (tr.instance.clone(), tr.machine.clone());
                if st
                    .in_flight_by_machine
                    .get(&key)
                    .is_some_and(|c| c.operation == operation)
                {
                    st.in_flight_by_machine.remove(&key);
                }
            }
            (
                removed,
                (changed || st.dirty).then(|| st.to_persisted(false)),
            )
        };
        if let Some(snap) = snapshot {
            self.persist_snapshot(&snap);
        }
        if let Some(tr) = removed
            && terminal == TerminalKind::Succeeded
            && let Some(tombstones) = &self.tombstones
        {
            match tr.kind {
                TransitionKind::Deleting => {
                    tombstones.record_deleted(&tr.instance, &tr.machine, at);
                }
                TransitionKind::Creating => {
                    tombstones.clear_resource(&tr.instance, &tr.machine);
                }
                TransitionKind::Starting | TransitionKind::Stopping => {}
            }
        }
    }

    pub fn in_flight_for(&self, instance: &str, machine: &str) -> Option<InFlightTransition> {
        let key = (instance.to_owned(), bare_name(machine).to_owned());
        lock(&self.state).in_flight_by_machine.get(&key).cloned()
    }

    pub fn in_flight_for_instance(&self, instance: &str) -> Vec<InFlightTransition> {
        lock(&self.state)
            .in_flight_by_machine
            .values()
            .filter(|tr| tr.instance == instance)
            .cloned()
            .collect()
    }

    pub fn has_in_flight(&self, instance: &str) -> bool {
        lock(&self.state)
            .in_flight_by_machine
            .values()
            .any(|tr| tr.instance == instance)
    }

    pub fn in_flight_delete_for(&self, operation: OperationId) -> Option<(String, String)> {
        lock(&self.state)
            .in_flight_by_op
            .get(&operation)
            .filter(|tr| tr.kind == TransitionKind::Deleting)
            .map(|tr| (tr.instance.clone(), tr.machine.clone()))
    }

    /// Projects active in-flight transitions immediately onto `rows` for `instance`.
    pub fn project_rows(
        &self,
        instance: &str,
        host_name: &str,
        kind: &str,
        rows: &mut Vec<MachineRow>,
    ) {
        let transitions = self.in_flight_for_instance(instance);
        if transitions.is_empty() {
            return;
        }
        let mut seen = BTreeSet::new();
        for row in rows.iter_mut() {
            if let Some(tr) = transitions.iter().find(|t| t.machine == row.fleet.name) {
                let word = tr.kind.as_str().to_owned();
                row.observed = word.clone();
                row.fleet.state = word;
                row.can_wake = false;
                row.can_sleep = false;
                seen.insert(tr.machine.clone());
            }
        }
        for tr in transitions {
            if tr.kind == TransitionKind::Creating && !seen.contains(&tr.machine) {
                rows.push(MachineRow::creating(host_name, kind, instance, &tr.machine));
            }
        }
    }

    fn resolve_target(&self, target: &str) -> (String, String) {
        if let Some((qualifier, bare)) = target.split_once('/') {
            let instance = lock(&self.qualifiers)
                .get(qualifier)
                .cloned()
                .unwrap_or_else(|| qualifier.to_owned());
            (instance, bare.to_owned())
        } else {
            (lock(&self.default_instance).clone(), target.to_owned())
        }
    }
}

impl Drop for MachineActivityStore {
    fn drop(&mut self) {
        self.flush_clean_shutdown();
    }
}

impl crate::idle::ActivitySource for MachineActivityStore {
    fn last_activity_at(&self, instance: &str, machine: &str) -> Option<Timestamp> {
        self.last_activity(instance, machine)
    }

    fn started_at(&self) -> Option<Timestamp> {
        self.started_at()
    }

    fn requires_restart_deferral(&self) -> bool {
        self.loaded_unclean()
    }

    fn deferral_floor(&self) -> Option<Timestamp> {
        self.deferral_floor()
    }
}

impl std::fmt::Debug for Instances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Instances")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

// Use the same inventory as the effect. Picking the first instance of a kind here
// would create or clear a deletion tombstone on the wrong provider.
impl ActivitySink for Instances {
    fn on_operation_activity(&self, event: &OperationActivity) {
        self.freshness.activity.apply_activity(event, |machine| {
            let (id, _, name) = self.target(machine, None).ok()?;
            Some((id.to_string(), name.name))
        });
    }
}

impl ActivitySink for MachineActivityStore {
    fn on_operation_activity(&self, event: &OperationActivity) {
        self.apply_activity(event, |machine| Some(self.resolve_target(machine)));
    }
}

impl MachineActivityStore {
    fn apply_activity(
        &self,
        event: &OperationActivity,
        resolve: impl FnOnce(&str) -> Option<(String, String)>,
    ) {
        let cap = event.capability.as_str();
        let is_activity = is_machine_activity_capability(cap);
        let transition = TransitionKind::of_capability(cap);
        if !is_activity && transition.is_none() {
            return;
        }
        let target = event.target_machine.as_deref().and_then(resolve);
        match event.phase {
            ActivityPhase::Begun => {
                if let Some((inst, machine)) = target {
                    if let Some(kind) = transition {
                        self.begin_transition(event.operation, &inst, &machine, kind, event.at);
                    } else if is_activity {
                        self.record_activity(&inst, &machine, event.at);
                    }
                }
            }
            ActivityPhase::Settled(terminal) => {
                if transition.is_some()
                    && lock(&self.state)
                        .in_flight_by_op
                        .contains_key(&event.operation)
                {
                    self.settle_transition(event.operation, terminal, event.at);
                } else if let Some((inst, machine)) = target {
                    self.record_activity(&inst, &machine, event.at);
                    if terminal == TerminalKind::Succeeded
                        && let Some(tombstones) = &self.tombstones
                    {
                        match transition {
                            Some(TransitionKind::Deleting) => {
                                tombstones.record_deleted(&inst, &machine, event.at);
                            }
                            Some(TransitionKind::Creating) => {
                                tombstones.clear_resource(&inst, &machine);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// Adaptive polling regime selected after one inventory observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollRegime {
    Moving { step: usize },
    Active,
    Quiescent,
}

impl PollRegime {
    pub fn delay(self) -> AdaptiveDelay {
        match self {
            PollRegime::Moving { step } => AdaptiveDelay::new(
                MOVING_BACKOFF_STEPS_SECS[step.min(MOVING_BACKOFF_STEPS_SECS.len() - 1)],
                Some(0),
            ),
            PollRegime::Active => {
                AdaptiveDelay::new(ACTIVE_INTERVAL_SECS, Some(ACTIVE_JITTER_SECS))
            }
            PollRegime::Quiescent => {
                AdaptiveDelay::new(QUIESCENT_INTERVAL_SECS, Some(QUIESCENT_JITTER_SECS))
            }
        }
    }
}

/// Deterministic canonical SHA-256 hex digest of an instance's machine rows, sorted by
/// resource ID and ignoring ephemeral `observed_at` timestamps.
pub fn canonical_inventory_hash(rows: &[MachineRow]) -> String {
    let mut sorted: Vec<&MachineRow> = rows.iter().collect();
    sorted.sort_by(|a, b| {
        a.resource
            .id
            .cmp(&b.resource.id)
            .then_with(|| a.machine.cmp(&b.machine))
    });
    let mut values: Vec<Value> = sorted
        .into_iter()
        .filter_map(|r| serde_json::to_value(r).ok())
        .collect();
    values.iter_mut().for_each(strip_ephemeral_fields);
    let payload = serde_json::to_string(&values).unwrap_or_default();
    Sha256::digest(payload.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn strip_ephemeral_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("observed_at");
            map.values_mut().for_each(strip_ephemeral_fields);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_ephemeral_fields),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Shared handles wired into `families/machines` (and optionally exposed to `forged` or tests).
#[derive(Debug, Clone)]
pub struct FreshnessHandles {
    pub activity: Arc<MachineActivityStore>,
    pub tombstones: Arc<DeletionTombstones>,
}

impl Default for FreshnessHandles {
    fn default() -> Self {
        Self::new()
    }
}

impl FreshnessHandles {
    pub fn new() -> Self {
        let tombstones = Arc::new(DeletionTombstones::new());
        let activity = Arc::new(MachineActivityStore::with_wiring(
            "local",
            BTreeMap::new(),
            Some(tombstones.clone()),
        ));
        Self {
            activity,
            tombstones,
        }
    }
}

pub fn is_moving_state(state: &MachineState) -> bool {
    matches!(state, MachineState::Moving { .. }) || is_moving_word(state.word())
}

pub(super) fn is_moving_word(word: &str) -> bool {
    matches!(
        word,
        "creating" | "starting" | "stopping" | "deleting" | "moving"
    )
}

fn bare_name(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, bare)| bare)
}
