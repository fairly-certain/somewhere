//! Intents (kernel.md, Intent): a root request or a child step, named by its parent and a
//! caller-chosen key, and the Intents delivered to an existing Operation.

use serde_json::Value;

pub use sw_kernel_types::{Intent, Scope};

use crate::entry::Accepted;
use crate::id::OperationId;
use crate::principal::IntentKey;
use crate::state::Reply;

/// The idempotency [`Scope`] of a recorded `(Accepted, Intent)` pair.
pub(crate) fn accepted_scope(accepted: &Accepted, parent: Option<OperationId>) -> Scope {
    match parent {
        Some(parent) => Scope::Child(parent),
        None => Scope::root_in(accepted.context.clone(), accepted.principal.clone()),
    }
}

/// An Intent delivered to an existing Operation (fixtures decision 17). Each is keyed, so
/// a retry is the same Intent.
#[derive(Debug, Clone, PartialEq)]
pub enum OperationIntent {
    /// Abort, bottom-up through owned children.
    Cancel { key: IntentKey },
    /// Replace argument members at the next safe boundary.
    Steer { key: IntentKey, arguments: Value },
    /// Replace argument members once the Operation is idle.
    Queue { key: IntentKey, arguments: Value },
    /// A person's answer to the open attempt, keyed by it (`attempt-1`): a reply to an ask,
    /// or for an interaction the one-time code its secret path sends, or nothing.
    Answer {
        key: IntentKey,
        reply: Option<Reply>,
        code: Option<crate::interaction::Secret>,
    },
    /// Create the compensating Operation of a settled one.
    Undo { key: IntentKey },
    /// Fail the Operation with a recorded consequence, releasing its children and Leases.
    Abandon { key: IntentKey, consequence: String },
    /// To the daemon's lifetime Operation: stop admitting, drain, release and exit.
    GiveWay { key: IntentKey },
    /// To a recurring Operation: read now rather than on the schedule. Only the read
    /// decides what changed.
    Trigger { key: IntentKey },
    /// An agent's note: shown apart from verified entries and never authoritative, written
    /// against `revision`, the number of notes the Operation already has.
    Note {
        key: IntentKey,
        text: String,
        revision: u32,
    },
    /// To a resource's owner: a person's resolution of an owned Operation that ended
    /// unknown, with the evidence it rests on (crate::owner).
    Resolve {
        key: IntentKey,
        resolution: crate::owner::Resolution,
        evidence: String,
        /// The unknown Operation a reopening resolution acts on; the latest when none.
        operation: Option<crate::id::OperationId>,
    },
    /// To a restored daemon's transfer: a person's evidence that the old owner is stopped
    /// and its access revoked, which establishes exclusive ownership (crate::restore).
    Establish { key: IntentKey, evidence: String },
}

// The Operation Intents' names that OperationIntent::capability gives, which describe.rs's
// OPERATION_INTENTS reads; the note, the resolve and the establish have theirs beside their records.
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const CANCEL: &str = "kernel.operation.cancel.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const STEER: &str = "kernel.operation.steer.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const QUEUE: &str = "kernel.operation.queue.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const ANSWER: &str = "kernel.operation.answer.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const UNDO: &str = "kernel.operation.undo.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const ABANDON: &str = "kernel.operation.abandon.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const GIVE_WAY: &str = "kernel.operation.give-way.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it
pub(crate) const TRIGGER: &str = "kernel.operation.trigger.v1";

impl OperationIntent {
    pub fn key(&self) -> &IntentKey {
        match self {
            OperationIntent::Cancel { key }
            | OperationIntent::Steer { key, .. }
            | OperationIntent::Queue { key, .. }
            | OperationIntent::Answer { key, .. }
            | OperationIntent::Undo { key }
            | OperationIntent::Abandon { key, .. }
            | OperationIntent::GiveWay { key }
            | OperationIntent::Trigger { key }
            | OperationIntent::Note { key, .. }
            | OperationIntent::Resolve { key, .. }
            | OperationIntent::Establish { key, .. } => key,
        }
    }

    /// The kernel capability that names it: `kernel.operation.<kind>.v1`.
    pub fn capability(&self) -> &'static str {
        match self {
            OperationIntent::Cancel { .. } => CANCEL,
            OperationIntent::Steer { .. } => STEER,
            OperationIntent::Queue { .. } => QUEUE,
            OperationIntent::Answer { .. } => ANSWER,
            OperationIntent::Undo { .. } => UNDO,
            OperationIntent::Abandon { .. } => ABANDON,
            OperationIntent::GiveWay { .. } => GIVE_WAY,
            OperationIntent::Trigger { .. } => TRIGGER,
            OperationIntent::Note { .. } => crate::describe::NOTE,
            OperationIntent::Resolve { .. } => crate::owner::RESOLVE,
            OperationIntent::Establish { .. } => crate::restore::ESTABLISH,
        }
    }
}
