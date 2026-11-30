//! Post-step operation activity observer seam: lets the driver notify families (such as
//! `families/machines` updating `last_activity_at`) when Operations begin or settle,
//! without introducing cross-family imports (boundary.toml Rule 5).

use std::fmt;

use jiff::Timestamp;
use sw_kernel_types::{CapabilityName, OperationId, TerminalKind};

/// Lifecycle point at which an [`OperationActivity`] was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityPhase {
    /// The Operation's effect began running.
    Begun,
    /// The Operation settled with its terminal state.
    Settled(TerminalKind),
}

/// One observed activity event emitted by the driver after a kernel step publishes
/// operation lifecycle entries (`EffectBegun` or `Settled`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationActivity {
    pub operation: OperationId,
    pub capability: CapabilityName,
    /// Target machine or resource name extracted from the Operation's arguments, when present.
    pub target_machine: Option<String>,
    pub phase: ActivityPhase,
    pub at: Timestamp,
}

/// Zero-cross-family-import observer invoked by the driver after a kernel step publishes
/// operation activity. Implementations must stay fast and non-blocking.
pub trait ActivitySink: Send + Sync + fmt::Debug {
    fn on_operation_activity(&self, event: &OperationActivity);
}
