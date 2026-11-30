//! The daemon's clock as a provider process reads it from inbound RPC requests.

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use jiff::{SignedDuration, Timestamp};
use sw_compute::{Clock, SystemClock};
use sw_kernel_types::EffectFuture;

use crate::wire::WireClock;

/// The daemon's clock as the process reads it: the instant the last request carried, and
/// the time since on this host's monotonic clock, unless the daemon's clock moves only when
/// told, as a test's does.
#[derive(Debug, Default)]
pub struct DaemonClock {
    last: Mutex<Option<(WireClock, Instant)>>,
}

impl DaemonClock {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(time): DaemonClock pairs the daemon's instant with a local monotonic reading"
    )]
    pub(crate) fn observe(&self, clock: WireClock) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((clock, Instant::now()));
    }
}

impl Clock for DaemonClock {
    fn now(&self) -> Timestamp {
        match *self.last.lock().unwrap_or_else(PoisonError::into_inner) {
            Some((clock, _)) if clock.manual => clock.now,
            Some((clock, at)) => SignedDuration::try_from(at.elapsed())
                .ok()
                .and_then(|span| clock.now.checked_add(span).ok())
                .unwrap_or(clock.now),
            None => SystemClock.now(),
        }
    }

    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
        let span = std::time::Duration::try_from(span).unwrap_or_default();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): DaemonClock sleeps on tokio's timer"
        )]
        Box::pin(tokio::time::sleep(span))
    }
}
