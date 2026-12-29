//! Clock utilities backed by `sw_compute::SystemClock` so repo tools add zero time lint marks.

use std::time::Duration;

use jiff::Timestamp;
use sw_compute::{Clock as _, SystemClock};

/// Returns the current wall-clock [`Timestamp`] in UTC.
pub fn now_utc() -> Timestamp {
    SystemClock.now()
}

/// Returns the monotonic awake elapsed duration since the first clock read in this process.
pub fn monotonic_elapsed() -> Duration {
    SystemClock.awake()
}

/// Sleeps synchronously for `duration` using the workspace's [`SystemClock`].
pub fn sleep_blocking(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let Ok(span) = jiff::SignedDuration::try_from(duration) else {
        return;
    };
    let fut = SystemClock.sleep(span);
    block_on_trivial(fut);
}

fn block_on_trivial<F: std::future::Future<Output = ()>>(fut: F) {
    use std::sync::{Arc, Condvar, Mutex};
    use std::task::{Context, Poll, Wake, Waker};

    struct ParkWaker {
        ready: Mutex<bool>,
        cv: Condvar,
    }

    impl Wake for ParkWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            if let Ok(mut guard) = self.ready.lock() {
                *guard = true;
                self.cv.notify_one();
            }
        }
    }

    let state = Arc::new(ParkWaker {
        ready: Mutex::new(false),
        cv: Condvar::new(),
    });
    let waker = Waker::from(Arc::clone(&state));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(()) = fut.as_mut().poll(&mut cx) {
            return;
        }
        if let Ok(mut guard) = state.ready.lock() {
            while !*guard {
                match state.cv.wait(guard) {
                    Ok(g) => guard = g,
                    Err(poisoned) => guard = poisoned.into_inner(),
                }
            }
            *guard = false;
        }
    }
}
