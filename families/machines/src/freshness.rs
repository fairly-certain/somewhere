//! Freshness engine for the machines family (Wave 1b):
//! - **Tier 0**: shared [`MachineActivityStore`] (`ActivitySink`) tracking `last_activity_at`
//!   and projecting in-flight local transitions (`creating`, `starting`, `stopping`, `deleting`).
//! - **Tier 1**: adaptive backoff polling (`moving` 2→4→8→16→30s, `active` 90s±15s, `quiescent`
//!   1200s±180s), `If-None-Match` ETag tracking, and zero-churn canonical resource hashing.
//! - **Tier 3**: per-`(instance, query)` runtime-agnostic async [`Singleflight`] coalescer.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sw_compose::{ActivityPhase, ActivitySink, OperationActivity};
use sw_compute::{InventoryPage, InventoryQuery, MachineState, ProviderError};
use sw_kernel_types::schedule::AdaptiveDelay;
use sw_kernel_types::{OperationId, TerminalKind};

use crate::row::MachineRow;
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
}

impl ActivityState {
    fn touch(&mut self, instance: &str, bare: &str, at: Timestamp) {
        let key = (instance.to_owned(), bare.to_owned());
        let entry = self.last_by_machine.entry(key).or_insert(at);
        if at > *entry {
            *entry = at;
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

    pub fn with_wiring(
        default_instance: impl Into<String>,
        qualifiers: BTreeMap<String, String>,
        tombstones: Option<Arc<DeletionTombstones>>,
    ) -> Self {
        Self {
            default_instance: Mutex::new(default_instance.into()),
            qualifiers: Mutex::new(qualifiers),
            tombstones,
            state: Mutex::new(ActivityState::default()),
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
        lock(&self.state).touch(instance, bare_name(machine), at);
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
        let mut st = lock(&self.state);
        st.touch(instance, &bare, at);
        st.in_flight_by_op.insert(operation, tr.clone());
        st.in_flight_by_machine
            .insert((instance.to_owned(), bare), tr);
    }

    pub fn settle_transition(&self, operation: OperationId, terminal: TerminalKind, at: Timestamp) {
        let removed = {
            let mut st = lock(&self.state);
            let removed = st.in_flight_by_op.remove(&operation);
            if let Some(ref tr) = removed {
                st.touch(&tr.instance, &tr.machine, at);
                let key = (tr.instance.clone(), tr.machine.clone());
                if st
                    .in_flight_by_machine
                    .get(&key)
                    .is_some_and(|c| c.operation == operation)
                {
                    st.in_flight_by_machine.remove(&key);
                }
            }
            removed
        };
        if let Some(tr) = removed
            && tr.kind == TransitionKind::Deleting
            && terminal == TerminalKind::Succeeded
            && let Some(tombstones) = &self.tombstones
        {
            tombstones.record_deleted(&tr.instance, &tr.machine, at);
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

impl ActivitySink for MachineActivityStore {
    fn on_operation_activity(&self, event: &OperationActivity) {
        let cap = event.capability.as_str();
        let is_activity = is_machine_activity_capability(cap);
        let transition = TransitionKind::of_capability(cap);
        if !is_activity && transition.is_none() {
            return;
        }
        let target = event
            .target_machine
            .as_deref()
            .map(|t| self.resolve_target(t));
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
                    if transition == Some(TransitionKind::Deleting)
                        && terminal == TerminalKind::Succeeded
                        && let Some(tombstones) = &self.tombstones
                    {
                        tombstones.record_deleted(&inst, &machine, event.at);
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

/// Normalized key for per-`(instance, query)` singleflight coalescing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InventoryFlightKey {
    pub instance: String,
    pub names: Vec<String>,
    pub if_none_match: Option<String>,
}

impl InventoryFlightKey {
    pub fn of(instance: &str, query: &InventoryQuery) -> Self {
        let mut names = query.names.clone();
        names.sort();
        names.dedup();
        Self {
            instance: instance.to_owned(),
            names,
            if_none_match: query.if_none_match.clone(),
        }
    }
}

#[derive(Debug)]
enum FlightSlot<V, E> {
    Running { wakers: Vec<Waker> },
    Done(Result<V, E>),
    Aborted,
}

#[derive(Debug)]
struct Flight<V, E>(Mutex<FlightSlot<V, E>>);

impl<V, E> Flight<V, E> {
    fn complete(&self, next: FlightSlot<V, E>) {
        let wakers = match std::mem::replace(&mut *lock(&self.0), next) {
            FlightSlot::Running { wakers } => wakers,
            FlightSlot::Done(_) | FlightSlot::Aborted => Vec::new(),
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

struct LeaderGuard<'a, K: Ord + Clone, V, E> {
    table: &'a Mutex<BTreeMap<K, Arc<Flight<V, E>>>>,
    key: K,
    flight: Arc<Flight<V, E>>,
    completed: bool,
}

impl<K: Ord + Clone, V, E> Drop for LeaderGuard<'_, K, V, E> {
    fn drop(&mut self) {
        if !self.completed {
            let mut map = lock(self.table);
            if map
                .get(&self.key)
                .is_some_and(|e| Arc::ptr_eq(e, &self.flight))
            {
                map.remove(&self.key);
            }
            drop(map);
            self.flight.complete(FlightSlot::Aborted);
        }
    }
}

struct WaitFlight<V, E>(Arc<Flight<V, E>>);

impl<V: Clone, E: Clone> Future for WaitFlight<V, E> {
    type Output = Option<Result<V, E>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *lock(&self.0.0) {
            FlightSlot::Running { wakers } => {
                wakers.push(cx.waker().clone());
                Poll::Pending
            }
            FlightSlot::Done(outcome) => Poll::Ready(Some(outcome.clone())),
            FlightSlot::Aborted => Poll::Ready(None),
        }
    }
}

/// Runtime-agnostic async singleflight coalescer sharing 1 upstream call across N callers.
#[derive(Debug)]
pub struct Singleflight<K: Ord, V, E> {
    in_flight: Mutex<BTreeMap<K, Arc<Flight<V, E>>>>,
}

impl<K: Ord, V, E> Default for Singleflight<K, V, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord, V, E> Singleflight<K, V, E> {
    pub fn new() -> Self {
        Self {
            in_flight: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn run<F, Fut>(&self, key: K, mut work: F) -> Result<V, E>
    where
        K: Clone,
        V: Clone,
        E: Clone,
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<V, E>>,
    {
        loop {
            let entry = {
                let mut map = lock(&self.in_flight);
                if let Some(existing) = map.get(&key) {
                    Err(existing.clone())
                } else {
                    let flight = Arc::new(Flight(Mutex::new(FlightSlot::Running {
                        wakers: Vec::new(),
                    })));
                    map.insert(key.clone(), flight.clone());
                    Ok(flight)
                }
            };
            match entry {
                Ok(flight) => {
                    let mut guard = LeaderGuard {
                        table: &self.in_flight,
                        key: key.clone(),
                        flight: flight.clone(),
                        completed: false,
                    };
                    let outcome = work().await;
                    let mut map = lock(&self.in_flight);
                    if map.get(&key).is_some_and(|e| Arc::ptr_eq(e, &flight)) {
                        map.remove(&key);
                    }
                    drop(map);
                    guard.completed = true;
                    flight.complete(FlightSlot::Done(outcome.clone()));
                    return outcome;
                }
                Err(existing) => {
                    if let Some(outcome) = WaitFlight(existing).await {
                        return outcome;
                    }
                }
            }
        }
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

#[derive(Debug, Default)]
struct InstancePollState {
    etag: Option<String>,
    last_hash: Option<String>,
    last_rows: Option<Vec<MachineRow>>,
    last_alerting: bool,
    moving_step: usize,
}

/// Outcome of recording one inventory poll cycle against [`InventoryFreshness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollDecision {
    pub regime: PollRegime,
    pub delay: AdaptiveDelay,
    pub unchanged: bool,
    pub hash: String,
}

/// Per-family freshness coordinator combining Tier 0 activity/write-through, Tier 1 adaptive +
/// hash/ETag skip, Tier 3 singleflight coalescing, and deletion tombstones.
#[derive(Debug)]
pub struct InventoryFreshness {
    pub activity: Arc<MachineActivityStore>,
    pub tombstones: Arc<DeletionTombstones>,
    pub singleflight: Singleflight<InventoryFlightKey, InventoryPage, ProviderError>,
    instances: Mutex<BTreeMap<String, InstancePollState>>,
}

impl InventoryFreshness {
    pub fn new(handles: FreshnessHandles) -> Self {
        Self {
            activity: handles.activity,
            tombstones: handles.tombstones,
            singleflight: Singleflight::new(),
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn last_etag(&self, instance: &str) -> Option<String> {
        lock(&self.instances)
            .get(instance)
            .and_then(|s| s.etag.clone())
    }

    pub fn last_rows(&self, instance: &str) -> Option<Vec<MachineRow>> {
        lock(&self.instances)
            .get(instance)
            .and_then(|s| s.last_rows.clone())
    }

    pub fn record_poll(
        &self,
        instance: &str,
        rows: &[MachineRow],
        raw_has_moving: bool,
        new_etag: Option<String>,
        not_modified: bool,
        alerting: bool,
    ) -> PollDecision {
        let has_moving = raw_has_moving
            || self.activity.has_in_flight(instance)
            || rows.iter().any(|r| is_moving_word(&r.observed));
        let has_running = rows
            .iter()
            .any(|r| !crate::AT_REST.contains(&r.observed.as_str()));
        let hash = canonical_inventory_hash(rows);
        let mut map = lock(&self.instances);
        let state = map.entry(instance.to_owned()).or_default();
        if let Some(etag) = new_etag {
            state.etag = Some(etag);
        } else if !not_modified {
            state.etag = None;
        }
        let alert_changed = alerting || state.last_alerting != alerting;
        let unchanged = !alert_changed && state.last_hash.as_deref() == Some(hash.as_str());
        state.last_alerting = alerting;
        if !unchanged || state.last_hash.is_none() {
            state.last_hash = Some(hash.clone());
            state.last_rows = Some(rows.to_vec());
        }
        let regime = if has_moving {
            let max_idx = MOVING_BACKOFF_STEPS_SECS.len() - 1;
            let step = state.moving_step.min(max_idx);
            state.moving_step = (state.moving_step + 1).min(max_idx);
            PollRegime::Moving { step }
        } else {
            state.moving_step = 0;
            if has_running {
                PollRegime::Active
            } else {
                PollRegime::Quiescent
            }
        };
        PollDecision {
            regime,
            delay: regime.delay(),
            unchanged,
            hash,
        }
    }
}

pub fn is_moving_state(state: &MachineState) -> bool {
    matches!(state, MachineState::Moving { .. }) || is_moving_word(state.word())
}

fn is_moving_word(word: &str) -> bool {
    matches!(
        word,
        "creating" | "starting" | "stopping" | "deleting" | "moving"
    )
}

fn bare_name(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, bare)| bare)
}
