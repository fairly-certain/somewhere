//! Workspace step types, constants and next-action hints (core-and-federation.md,
//! "Concurrent workspace access"; scenario S4).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_digest::{Digest, Payload};

use crate::id::{EvidenceId, OperationId};
use crate::reason::Reason;
use crate::wire;

/// How many touched paths a step entry lists; `touched_count` says how many there were, and
/// the snapshot holds every one.
pub const MAX_TOUCHED: usize = 32;

/// The most bytes of snapshot documents one effect is handed.
pub const MAX_HANDED: usize = 16 << 20;

/// The reason a step is refused when its Operation holds no writer Lease on the workspace.
pub const SW_WORKSPACE_NOT_WRITER: Reason = Reason::new("SW_WORKSPACE_NOT_WRITER");
/// The reason a step is refused when it names another Generation than the one it moves the
/// workspace to.
pub const SW_WORKSPACE_GENERATION: Reason = Reason::new("SW_WORKSPACE_GENERATION");

/// The next action of the workspace's reasons (crate::next).
pub const HINTS: &[crate::next::Hint] = &[
    crate::next::hint(
        "SW_WORKSPACE_NOT_WRITER",
        "Send the change through workspace.edit.v1 or workspace.revert.v1, which take the writer Lease; the generations View lists who holds it.",
    ),
    crate::next::hint(
        "SW_WORKSPACE_GENERATION",
        "Read the machine's checkout again with facts.observe.v1, then send the step again under a new key.",
    ),
];

/// The retained shadow snapshot a step entry names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRef {
    #[serde(rename = "ref")]
    pub reference: EvidenceId,
    pub operation: OperationId,
    #[serde(with = "wire::digest")]
    pub content: Digest<Payload>,
}

/// One step a writer's effect made: the workspace it holds the writer Lease on, the step's
/// key, every path it touched, the Generation it expects to move the workspace to (one past
/// the Generation its Lease is bound to), and its shadow snapshot's document.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceStep {
    pub workspace: String,
    pub key: String,
    pub touched: Vec<String>,
    pub generation: u64,
    pub snapshot: Value,
}

/// A step the log holds, in log order.
#[derive(Debug, Clone, PartialEq)]
pub struct StepRecord {
    pub operation: OperationId,
    pub key: String,
    pub generation: u64,
    pub touched: Vec<String>,
    pub touched_count: u32,
    pub snapshot: Option<SnapshotRef>,
}

/// A committed step as an effect is handed it: its record and, for a capability that reads
/// snapshots, the snapshot's document while the effect's share of [`MAX_HANDED`] lasts.
#[derive(Debug, Clone, PartialEq)]
pub struct CommittedStep {
    pub workspace: String,
    pub step: StepRecord,
    pub snapshot: Option<Value>,
}
