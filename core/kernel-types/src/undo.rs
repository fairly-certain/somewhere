//! Compensation declaration types (kernel.md, Operation and Generation; fixtures decision
//! 17, `operation-undo-compensation.json`).

use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::effect::ChildOutcome;
use crate::id::OperationId;
use crate::principal::CapabilityName;
use crate::state::TerminalKind;

/// What a compensation reads of the settled Operation it reverses.
#[derive(Debug, Clone, Copy)]
pub struct Undone<'a> {
    pub operation: OperationId,
    pub arguments: &'a Value,
    pub state: TerminalKind,
    pub summary: &'a str,
    pub output: &'a Map<String, Value>,
    /// How each child it dispatched ended: a composite cancelled before its own effect
    /// ran may still have made something through a child.
    pub children: &'a [ChildOutcome],
}

/// What a compensation makes of the Operation it reverses.
#[derive(Debug, Clone, PartialEq)]
pub enum Reverse {
    /// The compensating Operation's arguments.
    With(Value),
    /// It made nothing to reverse, and why.
    NoEffect(String),
}

/// Derives the reverse from the settled original, or says why it cannot.
pub type ReverseFn = Arc<dyn Fn(&Undone<'_>) -> Result<Reverse, String> + Send + Sync>;

/// A capability's compensation: the capability whose Operation reverses this one's
/// effect, and how that Operation's arguments derive from the settled original.
#[derive(Clone)]
pub struct Compensation {
    pub capability: CapabilityName,
    pub reverse: ReverseFn,
}

impl fmt::Debug for Compensation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Compensation")
            .field("capability", &self.capability)
            .finish_non_exhaustive()
    }
}
