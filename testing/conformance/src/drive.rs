//! Future driving helpers for the conformance suite (`drive` and `poll_once`).
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use jiff::SignedDuration;
use sw_compute::ManualClock;
use sw_kernel_types::EffectFuture;

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Polls `future` with a thread-unparking waker, moving `clock` by `step` while it waits,
/// at most `limit` times. Returns `None` when it never answered.
pub(crate) fn drive<T>(
    mut future: EffectFuture<'_, T>,
    clock: &ManualClock,
    step: SignedDuration,
    limit: usize,
) -> Option<T> {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut context = Context::from_waker(&waker);
    for _ in 0..limit {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return Some(value);
        }
        thread::park_timeout(Duration::from_millis(2));
        clock.advance(step);
    }
    None
}

/// Polls `future` once; it answers or it is still waiting.
pub(crate) fn poll_once<T>(future: &mut EffectFuture<'_, T>) -> Option<T> {
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

/// The most kill points one write takes, spread evenly over its exchanges.
const KILL_POINTS: usize = 16;

/// The kill points of a write of `n` exchanges: after 0 to `n`, at most [`KILL_POINTS`].
pub(crate) fn kill_points(n: usize) -> Vec<u32> {
    let mut points: Vec<usize> = if n < KILL_POINTS {
        (0..=n).collect()
    } else {
        (0..KILL_POINTS)
            .map(|i| i * n / (KILL_POINTS - 1))
            .collect()
    };
    points.dedup();
    points
        .into_iter()
        .filter_map(|p| u32::try_from(p).ok())
        .collect()
}
