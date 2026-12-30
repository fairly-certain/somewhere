//! Thin re-export shim for `sw_devices::devices` (extracted in A4).

// The OS pre-sleep hook lives beside this file, `serve/presleep.rs`, and is declared here so
// the composition root's `serve.rs` stays within its Rule 12 ceiling.
#[path = "presleep.rs"]
pub(super) mod presleep;

use std::path::Path;
use std::sync::Arc;

use sw_compute::Clock;
use sw_federation::Federation;

pub(super) use sw_devices::{Coordinator, retry_screen_cleanups};

pub(super) fn adapter(
    federation: Arc<Federation>,
    home: &Path,
    clock: Arc<dyn Clock>,
) -> Arc<Coordinator> {
    sw_devices::adapter_with_host_name(federation, home, clock, crate::config::short_host_name)
}
