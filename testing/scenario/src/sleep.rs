//! A host that sleeps (finding F50): `host_sleeps: {daemon, for}` moves the clock by the span
//! with nothing running on the daemon's host, as under a closed laptop lid, and then runs
//! the world, as the host does when it wakes. The daemon's kernel hears of the sleep as the
//! driver tells it, through `Kernel::clock_moved`. Wakes due in the span fire once, overdue,
//! at the first step after it.

use serde::Deserialize;

use crate::load::Span;
use crate::world::{World, WorldError};

/// `host_sleeps`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SleepSpec {
    pub daemon: String,
    #[serde(rename = "for")]
    pub for_: Span,
}

impl World {
    /// Carries out `host_sleeps`.
    pub(crate) fn host_sleeps(&mut self, spec: &SleepSpec) -> Result<(), WorldError> {
        let index = self.node(&spec.daemon)?;
        self.recover_swept()?;
        let woke = self.now.checked_add(spec.for_.0).unwrap_or(self.now);
        self.set_clock(woke);
        // The driver finds the wall clock ahead of the monotonic clock and tells the kernel.
        if let Some(kernel) = self.nodes[index].kernel.as_mut() {
            kernel.clock_moved(sw_kernel::ClockGap::Slept(spec.for_.0));
        }
        self.run()
    }
}
