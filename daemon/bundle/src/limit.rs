//! A module's call limit (provider-kinds-k2.md, "The limit and the queue"): the manifest's
//! places for verbs, two places apart for lookups so recovery never waits behind the effects
//! it recovers, and a queue in arrival order in front of each. A caller waits for a place up
//! to its deadline, behind at most [`WAITING_PER_PLACE`] times as many callers as places;
//! past either bound it is refused with nothing run.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// How many lookups one module runs at once, in places apart from its verbs', so recovery
/// never waits behind the effects it recovers.
pub const LOOKUP_PLACES: usize = 2;
/// How many callers may wait for a place, as a multiple of the places.
pub const WAITING_PER_PLACE: usize = 16;
/// The longest a read waits for a place.
pub const READ_WAIT: Duration = Duration::from_secs(30);

/// Which places a call takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Calls {
    /// A capability's invocation, or a provider's verb.
    Verb,
    /// A read after an effect, in its own places.
    Lookup,
}

/// Why a call found no place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Busy {
    #[error("{places} calls run and {waiting} wait already")]
    Full { places: usize, waiting: usize },
    #[error("no place came free before its deadline")]
    Deadline,
}

/// One kind of place: an optional fair semaphore (when bounded) so callers wait in arrival
/// order, and how many wait. `free == None` is unbounded.
#[derive(Debug)]
struct Places {
    free: Option<Arc<Semaphore>>,
    size: usize,
    waiting: std::sync::atomic::AtomicUsize,
}

impl Places {
    fn new(size: usize) -> Places {
        Places {
            free: Some(Arc::new(Semaphore::new(size))),
            size,
            waiting: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn unbounded() -> Places {
        Places {
            free: None,
            size: 0,
            waiting: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    async fn take(
        &self,
        until: tokio::time::Instant,
    ) -> Result<Option<OwnedSemaphorePermit>, Busy> {
        let Some(free) = &self.free else {
            return Ok(None);
        };
        if let Ok(place) = free.clone().try_acquire_owned() {
            return Ok(Some(place));
        }
        let bound = self.size * WAITING_PER_PLACE;
        let waiting = self.waiting.fetch_add(1, Ordering::SeqCst);
        // The count goes down however the wait ends, the caller's future dropped included.
        struct Waiting<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _waiting = Waiting(&self.waiting);
        if waiting >= bound {
            return Err(Busy::Full {
                places: self.size,
                waiting,
            });
        }
        match tokio::time::timeout_at(until, free.clone().acquire_owned()).await {
            Ok(Ok(place)) => Ok(Some(place)),
            Ok(Err(_)) | Err(_) => Err(Busy::Deadline),
        }
    }

    async fn take_for(&self, wait: Duration) -> Result<Option<OwnedSemaphorePermit>, Busy> {
        let Some(free) = &self.free else {
            return Ok(None);
        };
        if let Ok(place) = free.clone().try_acquire_owned() {
            return Ok(Some(place));
        }
        let bound = self.size * WAITING_PER_PLACE;
        let waiting = self.waiting.fetch_add(1, Ordering::SeqCst);
        struct Waiting<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _waiting = Waiting(&self.waiting);
        if waiting >= bound {
            return Err(Busy::Full {
                places: self.size,
                waiting,
            });
        }
        match tokio::time::timeout(wait, free.clone().acquire_owned()).await {
            Ok(Ok(place)) => Ok(Some(place)),
            Ok(Err(_)) | Err(_) => Err(Busy::Deadline),
        }
    }
}

/// A module's call limit: the manifest's places for verbs, [`LOOKUP_PLACES`] apart for
/// lookups, and at most [`WAITING_PER_PLACE`] times as many callers waiting for each.
#[derive(Debug)]
pub struct Limit {
    verbs: Places,
    lookups: Places,
    /// Number of verb [`Slot`] invocations currently live (including suspended slots parked
    /// on outbound `host.invoke` callbacks), so [`Limit::drain`] never declares a process
    /// drained while a suspended invocation is still running.
    live_invocations: AtomicUsize,
    live_notify: Notify,
}

impl Limit {
    pub fn new(in_flight: usize) -> Limit {
        Limit {
            verbs: Places::new(in_flight.max(1)),
            lookups: Places::new(LOOKUP_PLACES),
            live_invocations: AtomicUsize::new(0),
            live_notify: Notify::new(),
        }
    }

    /// An unbounded call limit: lets upstream providers enforce their own concurrency and
    /// subscription quotas while still tracking live invocations for clean drain.
    pub fn unbounded() -> Limit {
        Limit {
            verbs: Places::unbounded(),
            lookups: Places::unbounded(),
            live_invocations: AtomicUsize::new(0),
            live_notify: Notify::new(),
        }
    }

    /// How many verbs run at once (`0` when unbounded).
    pub fn in_flight(&self) -> usize {
        self.verbs.size
    }

    /// Waits up to `timeout` for all currently running verb slots (including suspended
    /// invocations parked on outbound callbacks) to finish.
    pub async fn drain(&self, timeout: Duration) -> Result<(), usize> {
        let Some(free) = &self.verbs.free else {
            let wait_unbounded = async {
                loop {
                    let notified = self.live_notify.notified();
                    if self.live_invocations.load(Ordering::SeqCst) == 0 {
                        return;
                    }
                    notified.await;
                }
            };
            return match tokio::time::timeout(timeout, wait_unbounded).await {
                Ok(()) => Ok(()),
                Err(_) => Err(self.live_invocations.load(Ordering::SeqCst).max(1)),
            };
        };
        let total = u32::try_from(self.verbs.size).unwrap_or(u32::MAX);
        if total == 0 {
            return Ok(());
        }
        let wait_all = async {
            loop {
                let notified = self.live_notify.notified();
                let permits = free.acquire_many(total).await.ok()?;
                if self.live_invocations.load(Ordering::SeqCst) == 0 {
                    drop(permits);
                    return Some(());
                }
                // Release semaphore permits before awaiting so suspended Slots can resume
                // and complete without deadlocking against drain.
                drop(permits);
                notified.await;
            }
        };
        match tokio::time::timeout(timeout, wait_all).await {
            Ok(Some(())) => Ok(()),
            _ => {
                let busy = self.verbs.size.saturating_sub(free.available_permits());
                let live = self.live_invocations.load(Ordering::SeqCst);
                Err(busy.max(live).max(1))
            }
        }
    }

    /// How many callers wait for a place of either kind: what a test waits on to know a
    /// caller has queued.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn waiting(&self) -> usize {
        self.verbs.waiting.load(Ordering::SeqCst) + self.lookups.waiting.load(Ordering::SeqCst)
    }

    /// A place for a call, waiting in arrival order until `until`; the place is held until
    /// the permit is dropped.
    pub async fn place(
        &self,
        calls: Calls,
        until: tokio::time::Instant,
    ) -> Result<Option<OwnedSemaphorePermit>, Busy> {
        match calls {
            Calls::Verb => self.verbs.take(until).await,
            Calls::Lookup => self.lookups.take(until).await,
        }
    }

    /// A place for a call, waiting in arrival order for at most `wait`; the place is held until
    /// the permit is dropped.
    pub async fn place_for(
        &self,
        calls: Calls,
        wait: Duration,
    ) -> Result<Option<OwnedSemaphorePermit>, Busy> {
        match calls {
            Calls::Verb => self.verbs.take_for(wait).await,
            Calls::Lookup => self.lookups.take_for(wait).await,
        }
    }

    /// Acquires a suspendable [`Slot`] for `calls`, waiting in arrival order until `until`.
    pub async fn slot(
        self: &Arc<Self>,
        calls: Calls,
        until: tokio::time::Instant,
    ) -> Result<Arc<Slot>, Busy> {
        let permit = self.place(calls, until).await?;
        let live_counted = calls == Calls::Verb;
        if live_counted {
            self.live_invocations.fetch_add(1, Ordering::SeqCst);
        }
        Ok(Arc::new(Slot {
            limit: Arc::clone(self),
            calls,
            state: Mutex::new(SlotState {
                permit,
                suspended: 0,
                released: false,
                live_counted,
            }),
        }))
    }
}

#[derive(Debug)]
struct SlotState {
    permit: Option<OwnedSemaphorePermit>,
    suspended: usize,
    released: bool,
    live_counted: bool,
}

/// A held concurrency place on a [`Limit`] that can be temporarily suspended while an
/// invocation parks on an outbound host callback (`host.invoke`), preventing self-deadlock
/// when `limits.in_flight = 1` and a bundle invokes a sibling capability or recursive verb.
#[derive(Debug)]
pub struct Slot {
    limit: Arc<Limit>,
    calls: Calls,
    state: Mutex<SlotState>,
}

impl Slot {
    /// Suspends this slot's concurrency permit while an outbound callback awaits child
    /// settlement, immediately freeing the semaphore place for sibling/child invocations.
    pub fn suspend(self: &Arc<Self>) -> SuspendedSlot {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.suspended += 1;
        let dropped_permit = if state.suspended == 1 {
            state.permit.take()
        } else {
            None
        };
        drop(state);
        drop(dropped_permit);
        SuspendedSlot {
            slot: Arc::clone(self),
            active: true,
        }
    }

    /// Permanently releases this slot's permit when the owning invocation completes or aborts.
    pub fn release(&self) {
        let (permit, decrement) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.released = true;
            let dec = std::mem::replace(&mut state.live_counted, false);
            (state.permit.take(), dec)
        };
        drop(permit);
        if decrement {
            self.limit.live_invocations.fetch_sub(1, Ordering::SeqCst);
            self.limit.live_notify.notify_waiters();
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let decrement = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.released = true;
            let _ = state.permit.take();
            std::mem::replace(&mut state.live_counted, false)
        };
        if decrement {
            self.limit.live_invocations.fetch_sub(1, Ordering::SeqCst);
            self.limit.live_notify.notify_waiters();
        }
    }
}

/// Guard returned by [`Slot::suspend`]; call [`SuspendedSlot::resume`] before returning a
/// callback reply to the subprocess so the invocation re-acquires its concurrency place.
#[derive(Debug)]
pub struct SuspendedSlot {
    slot: Arc<Slot>,
    active: bool,
}

impl SuspendedSlot {
    /// Ends this suspension and re-acquires the concurrency place when no other suspension
    /// remains and the owning invocation is still live.
    pub async fn resume(mut self, until: tokio::time::Instant) -> Result<(), Busy> {
        self.active = false;
        let should_acquire = {
            let mut state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.suspended = state.suspended.saturating_sub(1);
            state.suspended == 0 && !state.released && state.permit.is_none()
        };
        if !should_acquire {
            return Ok(());
        }
        let permit = self.slot.limit.place(self.slot.calls, until).await?;
        let mut state = self
            .slot
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.released || state.suspended > 0 || state.permit.is_some() {
            drop(state);
            drop(permit);
        } else {
            state.permit = permit;
        }
        Ok(())
    }
}

impl Drop for SuspendedSlot {
    fn drop(&mut self) {
        if self.active {
            let mut state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.suspended = state.suspended.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future as _;
    use tokio::sync::mpsc;

    fn soon(ms: u64) -> tokio::time::Instant {
        // ast-grep-ignore: no-real-time-in-tests -- ok(time): a deadline on tokio's paused clock, which every test here runs on
        tokio::time::Instant::now() + Duration::from_millis(ms)
    }

    /// Yields to the spawned callers until `n` of them wait for a verb's place.
    async fn queued(limit: &Limit, n: usize) {
        for _ in 0..10_000 {
            if limit.waiting() >= n {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            limit.waiting() >= n,
            "expected at least {n} queued callers, got {}",
            limit.waiting()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn callers_past_the_limit_wait_in_arrival_order() {
        let limit = Arc::new(Limit::new(1));
        let first = limit.place(Calls::Verb, soon(100)).await.expect("a place");
        let (order, mut heard) = mpsc::unbounded_channel();
        let mut waiting = Vec::new();
        for n in 0..3 {
            let (caller, order) = (limit.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let place = caller
                    .place(Calls::Verb, soon(5_000))
                    .await
                    .expect("a place");
                let _ = order.send(n);
                drop(place);
            }));
            // Each caller is waiting before the next arrives.
            queued(&limit, n + 1).await;
        }
        drop(first);
        for task in waiting {
            task.await.expect("the caller");
        }
        let got: Vec<usize> = std::iter::from_fn(|| heard.try_recv().ok()).collect();
        assert_eq!(got, vec![0, 1, 2]);
    }

    /// The paused clock moves only when every task waits, so the wait runs to its deadline
    /// exactly, at no cost in real time.
    #[tokio::test(start_paused = true)]
    async fn a_caller_waits_no_longer_than_its_deadline() {
        let limit = Limit::new(1);
        let _held = limit.place(Calls::Verb, soon(100)).await.expect("a place");
        let began = soon(0);
        let busy = limit.place(Calls::Verb, soon(50)).await.expect_err("busy");
        assert_eq!(busy, Busy::Deadline);
        assert_eq!(began.elapsed(), Duration::from_millis(50));
    }

    #[tokio::test(start_paused = true)]
    async fn past_four_times_the_limit_waiting_a_caller_is_refused_at_once() {
        let limit = Arc::new(Limit::new(2));
        let _a = limit.place(Calls::Verb, soon(100)).await.expect("a place");
        let _b = limit.place(Calls::Verb, soon(100)).await.expect("a place");
        let mut waiting = Vec::new();
        let waiters = 2 * WAITING_PER_PLACE;
        for _ in 0..waiters {
            let limit = limit.clone();
            waiting.push(tokio::spawn(async move {
                limit.place(Calls::Verb, soon(2_000)).await.map(drop)
            }));
        }
        queued(&limit, waiters).await;
        // The refusal is at once: the call answers at its first poll, with nothing awaited.
        let mut refusal = std::pin::pin!(limit.place(Calls::Verb, soon(2_000)));
        let polled = refusal
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        let std::task::Poll::Ready(answer) = polled else {
            panic!("the refusal waited");
        };
        assert_eq!(
            answer.expect_err("busy"),
            Busy::Full {
                places: 2,
                waiting: waiters
            }
        );
        // Lookups have their own places, free while every verb's are taken.
        let lookup = limit.place(Calls::Lookup, soon(10)).await;
        assert!(lookup.is_ok());
        for task in waiting {
            task.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slot_suspend_prevents_in_flight_one_self_deadlock() {
        let limit = Arc::new(Limit::new(1));
        let parent = limit
            .slot(Calls::Verb, soon(100))
            .await
            .expect("parent slot");
        // While parent holds the slot, a child cannot acquire immediately.
        assert_eq!(
            limit.place(Calls::Verb, soon(10)).await.expect_err("busy"),
            Busy::Deadline
        );
        // Suspending parent frees the permit so a sibling/child can acquire and finish.
        let suspended = parent.suspend();
        let child = limit
            .slot(Calls::Verb, soon(100))
            .await
            .expect("child slot");
        // Nested suspension (depth 2) also works without deadlock.
        let child_suspended = child.suspend();
        let grandchild = limit
            .slot(Calls::Verb, soon(100))
            .await
            .expect("grandchild slot");
        grandchild.release();
        child_suspended
            .resume(soon(100))
            .await
            .expect("child resumes");
        child.release();
        suspended.resume(soon(100)).await.expect("parent resumes");
        // Parent now holds the single slot again until released.
        assert_eq!(
            limit.place(Calls::Verb, soon(10)).await.expect_err("busy"),
            Busy::Deadline
        );
        parent.release();
        let after = limit.slot(Calls::Verb, soon(10)).await.expect("free again");
        after.release();
    }

    #[tokio::test(start_paused = true)]
    async fn drain_waits_for_suspended_slot_and_completes_once_released() {
        let limit = Arc::new(Limit::new(1));
        let slot = limit
            .slot(Calls::Verb, soon(100))
            .await
            .expect("parent slot");
        // Suspend the slot: semaphore permits are back to 1, but the invocation is still live.
        let suspended = slot.suspend();

        // Drain with a short timeout MUST fail while the suspended slot is still live.
        let err = limit
            .drain(Duration::from_millis(50))
            .await
            .expect_err("drain must not finish while a suspended slot is live");
        assert_eq!(err, 1);

        // Start a longer drain concurrently while resuming and finishing the slot.
        let drain_limit = Arc::clone(&limit);
        let drain_task =
            tokio::spawn(async move { drain_limit.drain(Duration::from_secs(5)).await });
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(
            !drain_task.is_finished(),
            "drain must still block while slot is suspended"
        );

        // Suspended slot MUST be able to resume without deadlocking against drain!
        suspended
            .resume(soon(1_000))
            .await
            .expect("suspended slot resumes cleanly while drain waits");
        slot.release();

        let drained = drain_task.await.expect("drain task");
        assert_eq!(
            drained,
            Ok(()),
            "drain completes immediately once slot ends"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unbounded_allows_arbitrary_concurrency_and_still_drains() {
        let limit = Arc::new(Limit::unbounded());
        assert_eq!(limit.in_flight(), 0);

        let mut slots = Vec::new();
        for _ in 0..100 {
            slots.push(limit.slot(Calls::Verb, soon(10)).await.expect("unbounded"));
        }
        let lookup = limit.place(Calls::Lookup, soon(10)).await.expect("lookup");
        assert!(lookup.is_none());

        assert_eq!(
            limit.drain(Duration::from_millis(20)).await,
            Err(100),
            "drain still tracks live invocations when unbounded"
        );

        let drain_limit = Arc::clone(&limit);
        let drain_task =
            tokio::spawn(async move { drain_limit.drain(Duration::from_secs(5)).await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!drain_task.is_finished());

        for slot in slots {
            slot.release();
        }
        assert_eq!(drain_task.await.expect("drain task"), Ok(()));
    }
}
