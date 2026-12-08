//! Single awake attempt budget and pre-abort wait evidence shared from the driver through
//! every inner bundle, role, and provider call without depending on any async runtime.
//!
//! `Driver::spawn` constructs one [`AttemptBudget`] from `EffectRequest.timeout` at dispatch
//! (before bulkhead permit acquisition) and updates its deadline whenever host sleep
//! (`ClockGap::Slept`) shifts the running attempt's outer deadline. Every inner stage reads
//! the remaining awake budget via [`current_attempt_budget`] (or [`crate::EffectCall::budget`])
//! and records structured [`WaitEvidence`] before awaiting so an outer abort can report what
//! the attempt was waiting on.

use std::cell::RefCell;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

/// Wall-clock reader owned by the driver so inner stages measure remaining time against the
/// exact same clock (`SystemClock` in production, `ManualClock` in tests) that governs outer
/// expiry.
pub type BudgetClock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Structured pre-abort wait evidence captured right before an attempt awaits an inner stage
/// (bulkhead, link, configure, permit, stream, send, reply, or reconcile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitEvidence {
    pub bundle: String,
    pub role: String,
    pub method: String,
    pub stage: String,
    pub started_at: Timestamp,
}

impl WaitEvidence {
    /// How long the attempt has been waiting in this stage at `now`, clamped at zero.
    pub fn waited(&self, now: Timestamp) -> SignedDuration {
        let elapsed = now.duration_since(self.started_at);
        if elapsed < SignedDuration::ZERO {
            SignedDuration::ZERO
        } else {
            elapsed
        }
    }

    /// Elapsed wait time in whole milliseconds at `now`, saturated at zero.
    pub fn waited_ms(&self, now: Timestamp) -> u64 {
        u64::try_from(self.waited(now).as_millis().max(0)).unwrap_or(u64::MAX)
    }
}

#[derive(Debug)]
struct ActiveWait {
    id: u64,
    slept_at_start: SignedDuration,
    evidence: WaitEvidence,
}

#[derive(Debug)]
struct BudgetState {
    deadline: Timestamp,
    slept: SignedDuration,
    next_wait_id: u64,
    waits: Vec<ActiveWait>,
}

/// One attempt's shared awake-time deadline and live pre-abort wait evidence slot.
pub struct AttemptBudget {
    dispatched_at: Timestamp,
    timeout: SignedDuration,
    clock: Option<BudgetClock>,
    state: Mutex<BudgetState>,
}

impl fmt::Debug for AttemptBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("AttemptBudget")
            .field("dispatched_at", &self.dispatched_at)
            .field("timeout", &self.timeout)
            .field("deadline", &state.deadline)
            .field("slept", &state.slept)
            .field("wait", &state.waits.last().map(|w| &w.evidence))
            .finish()
    }
}

impl AttemptBudget {
    /// Creates a budget anchored at `dispatched_at` with duration `timeout`.
    pub fn new(dispatched_at: Timestamp, timeout: SignedDuration) -> Arc<Self> {
        let deadline = dispatched_at.checked_add(timeout).unwrap_or(dispatched_at);
        Arc::new(Self {
            dispatched_at,
            timeout,
            clock: None,
            state: Mutex::new(BudgetState {
                deadline,
                slept: SignedDuration::ZERO,
                next_wait_id: 0,
                waits: Vec::new(),
            }),
        })
    }

    /// Creates a budget anchored at `dispatched_at` with duration `timeout` and the driver's
    /// clock reader so inner callers always compare against the same clock.
    pub fn with_clock(
        dispatched_at: Timestamp,
        timeout: SignedDuration,
        clock: BudgetClock,
    ) -> Arc<Self> {
        let deadline = dispatched_at.checked_add(timeout).unwrap_or(dispatched_at);
        Arc::new(Self {
            dispatched_at,
            timeout,
            clock: Some(clock),
            state: Mutex::new(BudgetState {
                deadline,
                slept: SignedDuration::ZERO,
                next_wait_id: 0,
                waits: Vec::new(),
            }),
        })
    }

    /// When the driver dispatched this attempt (before bulkhead permit acquisition).
    pub fn dispatched_at(&self) -> Timestamp {
        self.dispatched_at
    }

    /// The capability timeout pinned on `EffectRequest.timeout`.
    pub fn timeout(&self) -> SignedDuration {
        self.timeout
    }

    /// Current awake-adjusted wall-clock deadline.
    pub fn deadline(&self) -> Timestamp {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .deadline
    }

    /// Extends the deadline by a positive host-sleep span, keeping inner and outer deadlines
    /// aligned when `ClockGap::Slept` fires.
    pub fn extend_for_sleep(&self, span: SignedDuration) -> Timestamp {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if span > SignedDuration::ZERO {
            state.deadline = state.deadline.checked_add(span).unwrap_or(state.deadline);
            state.slept = state.slept.saturating_add(span);
        }
        state.deadline
    }

    /// Reads the driver's clock when attached.
    pub fn now(&self) -> Option<Timestamp> {
        self.clock.as_ref().map(|clock| clock())
    }

    /// Remaining awake budget at `now`, clamped at zero.
    pub fn remaining(&self, now: Timestamp) -> SignedDuration {
        let left = self.deadline().duration_since(now);
        if left < SignedDuration::ZERO {
            SignedDuration::ZERO
        } else {
            left
        }
    }

    /// Remaining awake budget as a [`Duration`] at `now`, clamped at zero.
    pub fn remaining_duration(&self, now: Timestamp) -> Duration {
        Duration::try_from(self.remaining(now)).unwrap_or(Duration::ZERO)
    }

    /// Remaining awake budget using the attached driver clock, if any.
    pub fn remaining_now(&self) -> Option<Duration> {
        self.now().map(|now| self.remaining_duration(now))
    }

    /// Whether the attempt deadline has passed at `now`.
    pub fn expired(&self, now: Timestamp) -> bool {
        now >= self.deadline()
    }

    /// Records `evidence` under a unique token and returns a guard that removes only its own
    /// entry on drop, so overlapping or out-of-order concurrent calls never corrupt each other.
    pub fn enter_wait(self: &Arc<Self>, evidence: WaitEvidence) -> WaitGuard {
        let id = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.next_wait_id = state.next_wait_id.wrapping_add(1);
            let id = state.next_wait_id;
            let slept_at_start = state.slept;
            state.waits.push(ActiveWait {
                id,
                slept_at_start,
                evidence,
            });
            id
        };
        WaitGuard {
            budget: Some(Arc::clone(self)),
            id,
        }
    }

    /// Returns a snapshot of the most recent active wait stage, if any.
    pub fn wait_evidence(&self) -> Option<WaitEvidence> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waits
            .last()
            .map(|w| w.evidence.clone())
    }

    /// Returns the most recent active wait stage together with awake wait duration at `now`
    /// (excluding any host sleep recorded since that stage began).
    pub fn wait_waited_awake(&self, now: Timestamp) -> Option<(WaitEvidence, SignedDuration)> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let active = state.waits.last()?;
        let slept_during = state.slept.saturating_sub(active.slept_at_start);
        let raw = active.evidence.waited(now);
        let awake = raw.saturating_sub(slept_during);
        let awake = if awake < SignedDuration::ZERO {
            SignedDuration::ZERO
        } else {
            awake
        };
        Some((active.evidence.clone(), awake))
    }
}

/// Removes its own wait entry on drop (including cancellation, unwind, or out-of-order end).
#[derive(Debug)]
pub struct WaitGuard {
    budget: Option<Arc<AttemptBudget>>,
    id: u64,
}

impl WaitGuard {
    /// An inert guard used when no [`AttemptBudget`] is active.
    pub fn none() -> Self {
        Self {
            budget: None,
            id: 0,
        }
    }
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        if let Some(budget) = self.budget.take() {
            let mut state = budget.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(pos) = state.waits.iter().rposition(|w| w.id == self.id) {
                state.waits.remove(pos);
            }
        }
    }
}

thread_local! {
    static ACTIVE_BUDGET: RefCell<Option<Arc<AttemptBudget>>> = const { RefCell::new(None) };
}

struct ScopeGuard {
    previous: Option<Arc<AttemptBudget>>,
}

impl ScopeGuard {
    fn enter(budget: Arc<AttemptBudget>) -> Self {
        let previous = ACTIVE_BUDGET.with(|slot| slot.borrow_mut().replace(budget));
        Self { previous }
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ACTIVE_BUDGET.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

/// Returns the [`AttemptBudget`] active for the currently executing effect poll, if any.
pub fn current_attempt_budget() -> Option<Arc<AttemptBudget>> {
    ACTIVE_BUDGET.with(|slot| slot.borrow().clone())
}

/// Records wait evidence on the currently active [`AttemptBudget`], returning an inert guard
/// with zero allocation when no attempt budget is scoped.
pub fn enter_wait_if_active(
    bundle: impl Into<String>,
    role: impl Into<String>,
    method: impl Into<String>,
    stage: impl Into<String>,
    fallback_now: impl FnOnce() -> Timestamp,
) -> WaitGuard {
    let Some(budget) = current_attempt_budget() else {
        return WaitGuard::none();
    };
    let started_at = budget.now().unwrap_or_else(fallback_now);
    budget.enter_wait(WaitEvidence {
        bundle: bundle.into(),
        role: role.into(),
        method: method.into(),
        stage: stage.into(),
        started_at,
    })
}

/// Future combinator that installs an [`AttemptBudget`] for every poll of `inner`, surviving
/// task migration across threads without depending on any async runtime.
pub struct ScopedBudgetFuture<F> {
    budget: Arc<AttemptBudget>,
    inner: Pin<Box<F>>,
}

impl<F> fmt::Debug for ScopedBudgetFuture<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedBudgetFuture")
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

impl<F: Future> Future for ScopedBudgetFuture<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _guard = ScopeGuard::enter(Arc::clone(&self.budget));
        self.inner.as_mut().poll(cx)
    }
}

/// Runs `future` with `budget` installed as [`current_attempt_budget`] during every poll.
pub fn with_attempt_budget<F: Future>(
    budget: Arc<AttemptBudget>,
    future: F,
) -> ScopedBudgetFuture<F> {
    ScopedBudgetFuture {
        budget,
        inner: Box::pin(future),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::task::Waker;

    use super::*;

    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                Poll::Pending
            }
        }
    }

    #[test]
    fn budget_tracks_sleep_extension_awake_wait_and_overlapping_guards() {
        let base = Timestamp::from_second(1_700_000_000).unwrap();
        let now_secs = Arc::new(AtomicI64::new(1_700_000_000));
        let clock_secs = Arc::clone(&now_secs);
        let budget = AttemptBudget::with_clock(
            base,
            SignedDuration::from_secs(15),
            Arc::new(move || {
                Timestamp::from_second(clock_secs.load(Ordering::SeqCst)).unwrap_or(base)
            }),
        );

        assert_eq!(budget.remaining_now(), Some(Duration::from_secs(15)));
        now_secs.store(1_700_000_004, Ordering::SeqCst);
        assert_eq!(budget.remaining_now(), Some(Duration::from_secs(11)));

        let guard_a = budget.enter_wait(WaitEvidence {
            bundle: "vsware".into(),
            role: "ticket".into(),
            method: "ticket.resolve".into(),
            stage: "link".into(),
            started_at: Timestamp::from_second(1_700_000_004).unwrap(),
        });
        let guard_b = budget.enter_wait(WaitEvidence {
            bundle: "vsware".into(),
            role: "ticket".into(),
            method: "ticket.read".into(),
            stage: "reply".into(),
            started_at: Timestamp::from_second(1_700_000_006).unwrap(),
        });
        // Host sleeps 60 s while guard_b is waiting; awake wait time must exclude the 60 s sleep.
        let extended = budget.extend_for_sleep(SignedDuration::from_secs(60));
        assert_eq!(extended, Timestamp::from_second(1_700_000_075).unwrap());
        let (ev, awake_waited) = budget
            .wait_waited_awake(Timestamp::from_second(1_700_000_069).unwrap())
            .expect("active wait");
        assert_eq!(ev.stage, "reply");
        assert_eq!(awake_waited, SignedDuration::from_secs(3));

        // Dropping guard_a BEFORE guard_b (out-of-order) must keep guard_b active and never
        // resurrect guard_a when guard_b later drops.
        drop(guard_a);
        assert_eq!(budget.wait_evidence().unwrap().stage, "reply");
        drop(guard_b);
        assert!(budget.wait_evidence().is_none());
    }

    #[test]
    fn scoped_budget_future_survives_yield_cross_thread_migration_and_panic_unwind() {
        let base = Timestamp::from_second(1_700_000_000).unwrap();
        let budget = AttemptBudget::new(base, SignedDuration::from_secs(10));
        assert!(current_attempt_budget().is_none());

        let mut fut = Box::pin(with_attempt_budget(Arc::clone(&budget), async move {
            let active = current_attempt_budget().expect("budget active on poll 1");
            assert_eq!(active.timeout(), SignedDuration::from_secs(10));
            let _guard = enter_wait_if_active("pack", "ticket", "ticket.read", "reply", || base);
            YieldOnce(false).await;
            let active2 = current_attempt_budget().expect("budget active after migration");
            assert_eq!(active2.timeout(), SignedDuration::from_secs(10));
            assert_eq!(active2.wait_evidence().unwrap().stage, "reply");
            42
        }));

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert!(current_attempt_budget().is_none());
        assert_eq!(budget.wait_evidence().unwrap().stage, "reply");

        // Migrate the suspended future to another OS thread and poll to completion.
        let out = std::thread::spawn(move || {
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            fut.as_mut().poll(&mut cx)
        })
        .join()
        .expect("join thread");
        assert_eq!(out, Poll::Ready(42));
        assert!(budget.wait_evidence().is_none());

        // Panic inside a polled future must restore TLS cleanly and drop WaitGuard.
        let mut panicking = Box::pin(with_attempt_budget(Arc::clone(&budget), async move {
            let _guard = enter_wait_if_active("pack", "ticket", "ticket.read", "send", || base);
            panic!("boom");
        }));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = panicking.as_mut().poll(&mut cx);
        }));
        assert!(caught.is_err());
        assert!(current_attempt_budget().is_none());
        assert!(budget.wait_evidence().is_none());
    }
}
