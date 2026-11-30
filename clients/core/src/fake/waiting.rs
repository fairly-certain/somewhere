//! How a test waits on the fake daemon: every change made through its state's lock wakes the
//! waiters, and [`FakeDaemon::wait`] waits on that, with a bound, for what the test needs.

use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use super::{DaemonCounters, FakeDaemon, FakeOutputRead, Shared, State};

/// A listener generation's stop signal: wakes both the accept loop and any held stream when
/// the fake daemon retires.
pub(super) struct Stop {
    stopped: Mutex<bool>,
    changed: Condvar,
}

impl Stop {
    pub(super) fn new() -> Self {
        Self {
            stopped: Mutex::new(false),
            changed: Condvar::new(),
        }
    }

    pub(super) fn stop(&self) {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.changed.notify_all();
    }

    pub(super) fn is_stopped(&self) -> bool {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits up to `span`, returning true when stopped before `span` elapsed.
    pub(super) fn wait(&self, span: Duration) -> bool {
        let guard = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, span, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }
}

/// The fake's state behind its lock, with the condvar a change notifies.
pub(super) struct Watched {
    state: Mutex<State>,
    changed: Condvar,
}

impl Watched {
    pub(super) fn new(state: State) -> Self {
        Watched {
            state: Mutex::new(state),
            changed: Condvar::new(),
        }
    }
}

impl Shared {
    pub(super) fn state(&self) -> StateGuard<'_> {
        StateGuard {
            guard: self.state.state.lock().unwrap_or_else(|e| e.into_inner()),
            changed: &self.state.changed,
            mutated: false,
        }
    }
}

/// The fake's state, locked. A change made through it wakes every test waiting on the fake
/// ([`FakeDaemon::wait`]) when the lock is let go.
pub(super) struct StateGuard<'a> {
    guard: MutexGuard<'a, State>,
    changed: &'a Condvar,
    mutated: bool,
}

impl Deref for StateGuard<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.guard
    }
}

impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.mutated = true;
        &mut self.guard
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        if self.mutated {
            self.changed.notify_all();
        }
    }
}

/// What a test waiting on the fake reads of it.
#[derive(Debug)]
pub struct FakeSeen<'a> {
    /// The counters of the daemon now on the socket.
    pub counters: &'a DaemonCounters,
    /// The raw-output reads sent, in order.
    pub output_reads: &'a [FakeOutputRead],
}

impl FakeDaemon {
    /// Waits up to `bound` for `done` to hold of what the fake has seen, woken by each change
    /// of its state, and answers whether it held. The bound is a failure deadline, not a
    /// delay: the change ends the wait.
    pub fn wait(&self, bound: Duration, mut done: impl FnMut(&FakeSeen<'_>) -> bool) -> bool {
        let watched = &self.shared.state;
        let state = watched.state.lock().unwrap_or_else(|e| e.into_inner());
        let (state, waited) = watched
            .changed
            .wait_timeout_while(state, bound, |s| {
                !done(&FakeSeen {
                    counters: &s.daemon.counters,
                    output_reads: &s.output_reads,
                })
            })
            .unwrap_or_else(|e| e.into_inner());
        drop(state);
        !waited.timed_out()
    }
}
