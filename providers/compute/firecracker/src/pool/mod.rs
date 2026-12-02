//! One warm guest-control protocol v2 session per running machine, shared by every workspace
//! call to it (fast-agent-workspace-plan.md, section 4.3).
//!
//! A session is keyed by the machine and its boot: the runtime's launch attempt names the
//! boot before any connection, and `sw-machined` binds the session to the guest boot it
//! recorded for that launch. A new launch, a stop or a delete drops the session, and a session
//! whose connection ended is dialled again on its next call. A guest that speaks v1 only is
//! remembered for its boot, so its calls go to the executor fallback without a dial each.
//!
//! Concurrent callers arriving while a dial is in flight share that single dial's outcome —
//! including a failing handshake — bounded by each caller's own remaining deadline. Idle expiry
//! is measured from the last call's release rather than its start, and a lifecycle barrier
//! prevents concurrent callers from opening new sessions while a stop or delete is in progress.
//!
//! Every method blocks; callers run them off async workers.

pub(crate) mod dial;

use std::collections::HashMap;
use std::fmt;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use sw_compute::Clock;
use sw_guest_protocol::mux::MuxClient;

pub(crate) use dial::{Dial, DialError, RuntimeDial};

/// How long dialling and the session handshake may take.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a session stays open after its last call releases it.
pub(crate) const IDLE: SignedDuration = SignedDuration::from_secs(180);
/// How often the reaper looks for idle sessions.
const REAP_EVERY: Duration = Duration::from_secs(5);

/// A machine and the boot a session belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct BootKey {
    pub(crate) machine_id: String,
    pub(crate) boot: String,
}

/// Why acquiring a pooled v2 session failed without confirming a v1-only guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PoolError {
    /// The runtime reports that the machine moved to a different launch attempt.
    LaunchChanged(String),
    /// A stop or delete teardown barrier is active for this machine.
    Stopping(String),
    /// Waiting for an in-flight dial or completing the dial/handshake exceeded the deadline.
    Timeout,
    /// Transport, runtime HTTP, or handshake failure (never treated as v1 fallback).
    Transport(String),
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PoolError::LaunchChanged(message) => write!(f, "launch changed: {message}"),
            PoolError::Stopping(message) => f.write_str(message),
            PoolError::Timeout => f.write_str("guest session dial timed out"),
            PoolError::Transport(message) => f.write_str(message),
        }
    }
}

/// What a call to a machine goes through.
#[derive(Debug)]
pub(crate) enum Lease {
    V2(SessionLease),
    /// The guest speaks v1 only: the executor fallback serves the call.
    V1Only,
}

/// An active checkout of a pooled v2 session. Dropping it releases the session and records the
/// release instant as the start of its idle window.
pub(crate) struct SessionLease {
    slot: Arc<MachineSlot>,
    client: Arc<MuxClient>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for SessionLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionLease")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl SessionLease {
    pub(crate) fn client(&self) -> &Arc<MuxClient> {
        &self.client
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        let mut state = locked(&self.slot.state);
        state.in_use = state.in_use.saturating_sub(1);
        if let SlotKind::Live {
            client, idle_since, ..
        } = &mut state.kind
            && Arc::ptr_eq(client, &self.client)
        {
            *idle_since = self.clock.now();
        }
    }
}

/// Blocks new sessions from opening for a machine while a lifecycle teardown (`stop`, `delete`)
/// is running.
pub(crate) struct LifecycleGuard {
    slot: Arc<MachineSlot>,
}

impl Drop for LifecycleGuard {
    fn drop(&mut self) {
        let mut state = locked(&self.slot.state);
        state.barriers = state.barriers.saturating_sub(1);
    }
}

#[derive(Clone)]
enum DialResult {
    V2(Arc<MuxClient>),
    V1Only,
}

struct InFlightDial {
    outcome: Mutex<Option<Result<DialResult, PoolError>>>,
    done: Condvar,
    #[cfg(test)]
    waiters: (Mutex<usize>, Condvar),
}

impl InFlightDial {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            done: Condvar::new(),
            #[cfg(test)]
            waiters: (Mutex::new(0), Condvar::new()),
        }
    }

    fn finish(&self, result: Result<DialResult, PoolError>) {
        let mut guard = locked(&self.outcome);
        if guard.is_none() {
            *guard = Some(result);
            self.done.notify_all();
        }
    }

    fn wait(&self, timeout: Duration) -> Option<Result<DialResult, PoolError>> {
        let guard = locked(&self.outcome);
        if let Some(result) = guard.as_ref() {
            return Some(result.clone());
        }
        if timeout.is_zero() {
            return None;
        }
        #[cfg(test)]
        {
            *locked(&self.waiters.0) += 1;
            self.waiters.1.notify_all();
        }
        let (guard, _) = self
            .done
            .wait_timeout_while(guard, timeout, |state| state.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }
}

#[derive(Default)]
struct MachineSlot {
    state: Mutex<SlotState>,
}

#[derive(Default)]
struct SlotState {
    kind: SlotKind,
    barriers: usize,
    in_use: usize,
}

#[derive(Default)]
enum SlotKind {
    #[default]
    Empty,
    Dialing {
        boot: String,
        attempt: Arc<InFlightDial>,
    },
    Live {
        boot: String,
        client: Arc<MuxClient>,
        idle_since: Timestamp,
    },
    V1Only {
        boot: String,
    },
}

/// Ensures an abandoned or panicked dial clears the slot and wakes every waiter.
struct DialGuard {
    slot: Arc<MachineSlot>,
    attempt: Arc<InFlightDial>,
    armed: bool,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = locked(&self.slot.state);
        if matches!(&state.kind, SlotKind::Dialing { attempt, .. } if Arc::ptr_eq(attempt, &self.attempt))
        {
            state.kind = SlotKind::Empty;
        }
        drop(state);
        self.attempt.finish(Err(PoolError::Transport(
            "guest session dial ended unexpectedly".into(),
        )));
    }
}

/// The sessions of one instance's machines.
pub(crate) struct MuxPool {
    dial: Box<dyn Dial>,
    clock: Arc<dyn Clock>,
    idle: SignedDuration,
    slots: Mutex<HashMap<String, Arc<MachineSlot>>>,
    /// Ends the reaper when dropped; none while no reaper runs.
    reaper: Mutex<Option<mpsc::Sender<()>>>,
}

impl fmt::Debug for MuxPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxPool")
            .field("machines", &self.slots().len())
            .finish_non_exhaustive()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MuxPool {
    pub(crate) fn new(dial: Box<dyn Dial>, clock: Arc<dyn Clock>) -> Self {
        Self {
            dial,
            clock,
            idle: IDLE,
            slots: Mutex::new(HashMap::new()),
            reaper: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_idle(mut self, idle: SignedDuration) -> Self {
        self.idle = idle;
        self
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<String, Arc<MachineSlot>>> {
        locked(&self.slots)
    }

    #[cfg(test)]
    fn wait_for_dial_waiters(&self, machine_id: &str, expected: usize) {
        let attempt = {
            let slot = Arc::clone(self.slots().get(machine_id).expect("machine slot"));
            let state = locked(&slot.state);
            match &state.kind {
                SlotKind::Dialing { attempt, .. } => Arc::clone(attempt),
                _ => panic!("machine {machine_id} is not dialing"),
            }
        };
        let guard = locked(&attempt.waiters.0);
        drop(
            attempt
                .waiters
                .1
                .wait_while(guard, |count| *count < expected)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    fn remaining(&self, deadline: Timestamp) -> Result<Duration, PoolError> {
        let left = deadline.duration_since(self.clock.now());
        if left <= SignedDuration::ZERO {
            return Err(PoolError::Timeout);
        }
        Duration::try_from(left).map_err(|_| PoolError::Timeout)
    }

    /// Returns a lease on an already-live v2 session for `machine_id` without dialling or
    /// re-observing the runtime. Refuses with [`PoolError::Stopping`] while a stop or delete
    /// teardown barrier is active.
    #[cfg(test)]
    pub(crate) fn try_lease_warm(
        &self,
        machine_id: &str,
    ) -> Result<Option<SessionLease>, PoolError> {
        let Some(slot) = self.slots().get(machine_id).cloned() else {
            return Ok(None);
        };
        let mut state = locked(&slot.state);
        if state.barriers > 0 {
            return Err(PoolError::Stopping(format!(
                "machine {machine_id} is stopping or being deleted"
            )));
        }
        match &state.kind {
            SlotKind::Live { client, .. } if !client.is_closed() => {
                let client = Arc::clone(client);
                state.in_use += 1;
                Ok(Some(SessionLease {
                    slot: Arc::clone(&slot),
                    client,
                    clock: Arc::clone(&self.clock),
                }))
            }
            _ => Ok(None),
        }
    }

    /// Returns a lease on an already-live v2 session matching `key` (`machine_id` + `boot`)
    /// without dialling or re-observing the runtime. Refuses with [`PoolError::Stopping`] while
    /// a stop or delete teardown barrier is active.
    pub(crate) fn try_lease_warm_for(
        &self,
        key: &BootKey,
    ) -> Result<Option<SessionLease>, PoolError> {
        let Some(slot) = self.slots().get(&key.machine_id).cloned() else {
            return Ok(None);
        };
        let mut state = locked(&slot.state);
        if state.barriers > 0 {
            return Err(PoolError::Stopping(format!(
                "machine {} is stopping or being deleted",
                key.machine_id
            )));
        }
        match &state.kind {
            SlotKind::Live { boot, client, .. } if *boot == key.boot && !client.is_closed() => {
                let client = Arc::clone(client);
                state.in_use += 1;
                Ok(Some(SessionLease {
                    slot: Arc::clone(&slot),
                    client,
                    clock: Arc::clone(&self.clock),
                }))
            }
            _ => Ok(None),
        }
    }

    /// Whether `key` currently holds an open [`SlotKind::Live`] session with no active teardown
    /// barrier.
    pub(crate) fn is_live(&self, key: &BootKey) -> bool {
        let Some(slot) = self.slots().get(&key.machine_id).cloned() else {
            return false;
        };
        let state = locked(&slot.state);
        state.barriers == 0
            && matches!(
                &state.kind,
                SlotKind::Live { boot, client, .. } if *boot == key.boot && !client.is_closed()
            )
    }

    /// Leases the session for `key`: the warm one, or a new one dialled as `user`. Concurrent
    /// calls to one machine share a single in-flight dial — including its failure — bounded by
    /// `timeout`.
    pub(crate) fn lease(
        self: &Arc<Self>,
        key: &BootKey,
        user: &str,
        timeout: Duration,
    ) -> Result<Lease, PoolError> {
        if timeout.is_zero() {
            return Err(PoolError::Timeout);
        }
        let span = SignedDuration::try_from(timeout).unwrap_or(SignedDuration::MAX);
        let deadline = self.clock.now().checked_add(span).unwrap_or(Timestamp::MAX);
        let slot = Arc::clone(self.slots().entry(key.machine_id.clone()).or_default());
        let (attempt, is_dialer, old) = {
            let mut state = locked(&slot.state);
            if state.barriers > 0 {
                return Err(PoolError::Stopping(format!(
                    "machine {} is stopping or being deleted",
                    key.machine_id
                )));
            }
            match &state.kind {
                SlotKind::Live { boot, client, .. } if *boot == key.boot && !client.is_closed() => {
                    let client = Arc::clone(client);
                    state.in_use += 1;
                    return Ok(Lease::V2(SessionLease {
                        slot: Arc::clone(&slot),
                        client,
                        clock: Arc::clone(&self.clock),
                    }));
                }
                SlotKind::V1Only { boot } if *boot == key.boot => return Ok(Lease::V1Only),
                SlotKind::Dialing { boot, attempt } if *boot == key.boot => {
                    (Arc::clone(attempt), false, SlotKind::Empty)
                }
                SlotKind::Live { .. }
                | SlotKind::V1Only { .. }
                | SlotKind::Dialing { .. }
                | SlotKind::Empty => {
                    let old = std::mem::take(&mut state.kind);
                    let attempt = Arc::new(InFlightDial::new());
                    state.kind = SlotKind::Dialing {
                        boot: key.boot.clone(),
                        attempt: Arc::clone(&attempt),
                    };
                    (attempt, true, old)
                }
            }
        };
        // Drop any replaced session outside the slot lock.
        drop(old);
        if !is_dialer {
            return self.wait_for_dial(&slot, &attempt, key, deadline);
        }
        self.run_dial(&slot, &attempt, key, user, deadline)
    }

    fn wait_for_dial(
        &self,
        slot: &Arc<MachineSlot>,
        attempt: &Arc<InFlightDial>,
        key: &BootKey,
        deadline: Timestamp,
    ) -> Result<Lease, PoolError> {
        let left = self.remaining(deadline)?;
        let Some(result) = attempt.wait(left) else {
            return Err(PoolError::Timeout);
        };
        // Re-check clock in case a manual clock advanced past the deadline while waiting.
        let _ = self.remaining(deadline)?;
        match result? {
            DialResult::V1Only => Ok(Lease::V1Only),
            DialResult::V2(client) => {
                let mut state = locked(&slot.state);
                if state.barriers > 0 {
                    return Err(PoolError::Stopping(format!(
                        "machine {} is stopping or being deleted",
                        key.machine_id
                    )));
                }
                if matches!(&state.kind, SlotKind::Live { client: held, .. } if Arc::ptr_eq(held, &client))
                    && !client.is_closed()
                {
                    state.in_use += 1;
                    Ok(Lease::V2(SessionLease {
                        slot: Arc::clone(slot),
                        client,
                        clock: Arc::clone(&self.clock),
                    }))
                } else {
                    Err(PoolError::Transport(
                        "guest session closed before the caller could use it".into(),
                    ))
                }
            }
        }
    }

    fn run_dial(
        self: &Arc<Self>,
        slot: &Arc<MachineSlot>,
        attempt: &Arc<InFlightDial>,
        key: &BootKey,
        user: &str,
        deadline: Timestamp,
    ) -> Result<Lease, PoolError> {
        let mut guard = DialGuard {
            slot: Arc::clone(slot),
            attempt: Arc::clone(attempt),
            armed: true,
        };
        let dial_timeout = match self.remaining(deadline) {
            Ok(left) => left.min(HANDSHAKE_TIMEOUT),
            Err(err) => {
                guard.armed = false;
                self.finish_failed_dial(slot, attempt, err.clone());
                return Err(err);
            }
        };
        let dialed = self.dial.dial(key, user, dial_timeout);
        guard.armed = false;
        match dialed {
            Ok(client) => {
                let client = Arc::new(client);
                let installed = {
                    let mut state = locked(&slot.state);
                    let still_mine = matches!(
                        &state.kind,
                        SlotKind::Dialing { attempt: current, .. } if Arc::ptr_eq(current, attempt)
                    );
                    if state.barriers == 0 && still_mine {
                        state.kind = SlotKind::Live {
                            boot: key.boot.clone(),
                            client: Arc::clone(&client),
                            idle_since: self.clock.now(),
                        };
                        state.in_use += 1;
                        attempt.finish(Ok(DialResult::V2(Arc::clone(&client))));
                        Ok(())
                    } else if state.barriers > 0 {
                        let err = PoolError::Stopping(format!(
                            "machine {} is stopping or being deleted",
                            key.machine_id
                        ));
                        attempt.finish(Err(err.clone()));
                        Err(err)
                    } else {
                        let err = PoolError::Transport(
                            "guest session was replaced while dialling".into(),
                        );
                        attempt.finish(Err(err.clone()));
                        Err(err)
                    }
                };
                match installed {
                    Ok(()) => {
                        self.ensure_reaper();
                        Ok(Lease::V2(SessionLease {
                            slot: Arc::clone(slot),
                            client,
                            clock: Arc::clone(&self.clock),
                        }))
                    }
                    Err(err) => {
                        drop(client);
                        Err(err)
                    }
                }
            }
            Err(DialError::V1Only) => {
                let mut state = locked(&slot.state);
                if state.barriers == 0
                    && matches!(
                        &state.kind,
                        SlotKind::Dialing { attempt: current, .. } if Arc::ptr_eq(current, attempt)
                    )
                {
                    state.kind = SlotKind::V1Only {
                        boot: key.boot.clone(),
                    };
                }
                attempt.finish(Ok(DialResult::V1Only));
                Ok(Lease::V1Only)
            }
            Err(DialError::Pool(err)) => {
                self.finish_failed_dial(slot, attempt, err.clone());
                Err(err)
            }
        }
    }

    fn finish_failed_dial(
        &self,
        slot: &Arc<MachineSlot>,
        attempt: &Arc<InFlightDial>,
        err: PoolError,
    ) {
        let mut state = locked(&slot.state);
        if matches!(
            &state.kind,
            SlotKind::Dialing { attempt: current, .. } if Arc::ptr_eq(current, attempt)
        ) {
            state.kind = SlotKind::Empty;
        }
        drop(state);
        attempt.finish(Err(err));
    }

    /// Evicts any existing session for `machine_id` and blocks concurrent callers from opening a
    /// new session until the returned [`LifecycleGuard`] is dropped.
    pub(crate) fn begin_teardown(&self, machine_id: &str) -> LifecycleGuard {
        let slot = Arc::clone(self.slots().entry(machine_id.to_owned()).or_default());
        let old = {
            let mut state = locked(&slot.state);
            state.barriers += 1;
            std::mem::take(&mut state.kind)
        };
        drop(old);
        LifecycleGuard { slot }
    }

    /// Drops `client`'s session when it is still the machine's, so a session another call
    /// already dialled again survives.
    pub(crate) fn evict_session(&self, machine_id: &str, client: &Arc<MuxClient>) {
        let Some(slot) = self.slots().get(machine_id).cloned() else {
            return;
        };
        let old = {
            let mut state = locked(&slot.state);
            if matches!(&state.kind, SlotKind::Live { client: held, .. } if Arc::ptr_eq(held, client))
            {
                std::mem::take(&mut state.kind)
            } else {
                SlotKind::Empty
            }
        };
        drop(old);
    }

    /// Drops the machine's session: on a stop, a delete or a machine seen not running. The
    /// connection closes once no call holds it.
    pub(crate) fn evict(&self, machine_id: &str) {
        let mut slots = self.slots();
        let Some(slot) = slots.get(machine_id).cloned() else {
            return;
        };
        let old = {
            let mut state = locked(&slot.state);
            let old = std::mem::take(&mut state.kind);
            if state.barriers == 0 {
                slots.remove(machine_id);
            }
            old
        };
        drop(slots);
        drop(old);
    }

    /// Closes each session idle for [`IDLE`] since its last call released it. Answers how many
    /// sessions (or in-flight dials) remain active.
    pub(crate) fn reap(&self) -> usize {
        let now = self.clock.now();
        let slots: Vec<_> = self.slots().values().cloned().collect();
        let mut live = 0;
        for slot in slots {
            let Ok(mut state) = slot.state.try_lock() else {
                live += 1;
                continue;
            };
            let drop_kind = match &state.kind {
                SlotKind::Live {
                    client, idle_since, ..
                } => {
                    if state.in_use == 0
                        && Arc::strong_count(client) == 1
                        && now.duration_since(*idle_since) >= self.idle
                    {
                        std::mem::take(&mut state.kind)
                    } else {
                        live += 1;
                        SlotKind::Empty
                    }
                }
                SlotKind::Dialing { .. } => {
                    live += 1;
                    SlotKind::Empty
                }
                SlotKind::Empty | SlotKind::V1Only { .. } => SlotKind::Empty,
            };
            drop(state);
            drop(drop_kind);
        }
        live
    }

    /// Starts the reaper unless one runs. It ends when the pool is dropped or no session is
    /// left; the next session starts another.
    fn ensure_reaper(self: &Arc<Self>) {
        let mut reaper = locked(&self.reaper);
        if reaper.is_some() {
            return;
        }
        let (stop, wait) = mpsc::channel::<()>();
        let pool: Weak<Self> = Arc::downgrade(self);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): the pool's idle reaper; it ends within one tick of the pool's drop (its stop channel disconnects) or when no session is left, and holds the pool only weakly"
        )]
        let spawned = std::thread::Builder::new()
            .name("fc-pool-reaper".into())
            .spawn(move || {
                while let Err(RecvTimeoutError::Timeout) = wait.recv_timeout(REAP_EVERY) {
                    let Some(pool) = pool.upgrade() else { break };
                    if pool.reap() == 0 {
                        let mut reaper = locked(&pool.reaper);
                        if pool.reap() == 0 {
                            *reaper = None;
                            break;
                        }
                    }
                }
            });
        if spawned.is_ok() {
            *reaper = Some(stop);
        }
    }

    #[cfg(test)]
    pub(crate) fn live(&self) -> usize {
        self.slots()
            .values()
            .filter(|slot| matches!(&locked(&slot.state).kind, SlotKind::Live { .. }))
            .count()
    }
}

#[cfg(test)]
mod tests;
