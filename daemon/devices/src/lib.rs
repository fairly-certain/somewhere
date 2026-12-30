//! In-process host crate for seat coordination, device authorisation, screen sharing,
//! and USB forwarding policy (extracted from `swd` in A4).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod devices;
pub mod devices_agent;
pub mod devices_screen;

use std::path::Path;
use std::sync::Arc;

use sw_compute::Clock;
use sw_federation::Federation;

pub use devices::{Coordinator, SCREEN_CLEANUP_TIMEOUT, retry_screen_cleanups};

pub(crate) fn default_host_name() -> String {
    "localhost".to_owned()
}

pub fn adapter(
    federation: Arc<Federation>,
    home: &Path,
    clock: Arc<dyn Clock>,
) -> Arc<Coordinator> {
    adapter_with_host_name(federation, home, clock, default_host_name)
}

pub fn adapter_with_host_name(
    federation: Arc<Federation>,
    home: &Path,
    clock: Arc<dyn Clock>,
    host_name_fn: fn() -> String,
) -> Arc<Coordinator> {
    let coordinator =
        Arc::new(Coordinator::new(federation.clone(), home, clock).with_host_name_fn(host_name_fn));
    federation.set_seat_backend(coordinator.clone());
    coordinator
}
