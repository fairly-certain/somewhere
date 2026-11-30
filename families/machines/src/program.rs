//! An instance's custom lifecycle program hook for test harnesses and simulations:
//! shipped instances run staged guest provisioning directly over their compute verbs
//! (`stages::GuestProfile`), while test harnesses may attach a synthetic [`Provisioner`].

use std::sync::Arc;

use sw_compute::Ready;

use crate::stages::Provisioner;

/// An instance's synthetic lifecycle program: its stages, lookups and deletion, plus any
/// readiness steps appended after the instance's own.
#[derive(Clone)]
pub struct Program {
    pub provisioner: Arc<dyn Provisioner>,
    /// The program's own readiness steps, when it has any.
    pub ready: Option<Arc<dyn Ready>>,
}

impl std::fmt::Debug for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Program")
            .field("ready", &self.ready.as_ref().map(|r| r.steps()))
            .finish_non_exhaustive()
    }
}
