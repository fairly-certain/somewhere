//! The clock and sleeper the core runs on, injectable so tests and fixture replays run
//! instantly, and the jitter source for the retry owner.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// The time the core reads and the sleep it waits with. The host passes its own to
/// replay a fixture on a manual clock; otherwise the core uses the system's.
#[uniffi::export(with_foreign)]
pub trait HostClock: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// Block the calling thread for `ms` milliseconds, or advance a manual clock by them.
    fn sleep_ms(&self, ms: u64);
}

/// The system clock and `std::thread::sleep`.
#[derive(Debug)]
pub struct SystemClock;

impl HostClock for SystemClock {
    fn now_ms(&self) -> i64 {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(time): the client's SystemClock reads the wall clock"
        )]
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn sleep_ms(&self, ms: u64) {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(time): the client's SystemClock sleeps"
        )]
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// A source of jitter in [0, 1).
pub trait Jitter: Send + Sync {
    fn next(&self) -> f64;
}

/// Jitter from a seeded or operating-system-seeded generator.
#[derive(Debug)]
pub struct RandomJitter(Mutex<StdRng>);

impl RandomJitter {
    pub fn new(seed: Option<u64>) -> Self {
        let rng = match seed {
            Some(seed) => StdRng::seed_from_u64(seed),
            None => rand::make_rng::<StdRng>(),
        };
        Self(Mutex::new(rng))
    }
}

impl Jitter for RandomJitter {
    fn next(&self) -> f64 {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .random::<f64>()
    }
}

/// What the core runs on.
#[derive(Clone)]
pub struct Runtime {
    pub clock: Arc<dyn HostClock>,
    pub jitter: Arc<dyn Jitter>,
    /// True when backed by [`SystemClock`], allowing cancelable `Condvar::wait_timeout` sleeps
    /// instead of routing through a foreign/manual [`HostClock::sleep_ms`].
    pub system_clock: bool,
}

impl Runtime {
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }
}

impl std::fmt::Debug for Runtime {
    /// The host's clock and jitter are trait objects; the time is what a reader needs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("now_ms", &self.now_ms())
            .finish_non_exhaustive()
    }
}
