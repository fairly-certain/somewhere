//! Everything the family refuses with, and its reasons: one table gives each reason its
//! constant, whether it can pass with nothing changed by the caller, and the next action it
//! names (sw_kernel_types::next), and one enum gives each failure its code, reason, message and
//! retry flag. A failure of the checkout is the provider's own and keeps its code, reason and
//! message.

use sw_compute::ProviderError;
use sw_compute::workspace_fs::PatchProblem;
use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

/// The family's own reasons. The composition root adds their hints to the daemon's and
/// registers no classes for them (`daemon/swd/src/serve.rs`), so the kernel treats every
/// one as transient. The table names no class, and so writes no `CLASSES`: classifying a
/// reason, or registering the classes, is a behaviour change for the owner to decide.
pub(crate) mod reason {
    sw_verb::reasons! {
        /// Arguments that do not read, or a step handed no writer Lease.
        SW_WORKSPACE_ARGUMENTS => "Read sw://views/registry?capability=<capability> for the arguments the workspace capability takes and an example.",
        /// The machine is not running, and a step starts nothing.
        SW_WORKSPACE_AT_REST => "Start the machine with machine.start.v1, then retry the same call with the same key.",
        /// This daemon reaches no checkout of the machine named.
        SW_WORKSPACE_UNREACHABLE => "Read the machines View and name the machine as provider/name as it shows, such as apple/int-9313.",
        /// Combining workspaces needs a merge this build does not have.
        SW_WORKSPACE_COMBINE_NOT_YET_SUPPORTED => "Combine the branches in the checkout with workspace.edit.v1, or note it for the person with kernel.operation.note.v1.",
        /// A revert names an Operation that committed no step to the workspace.
        SW_WORKSPACE_STEP_UNKNOWN => "Read sw://views/operation?operation=<op_ID> of the step you meant: revert names the Operation that committed it.",
        /// The step's snapshot is missing or cannot restore what it touched.
        SW_WORKSPACE_NO_SNAPSHOT => "Read sw://views/operation?operation=<op_ID> for what the step changed, and change it back with workspace.edit.v1.",
        /// The step ran in another repository than the revert names.
        SW_WORKSPACE_STEP_REPOSITORY => "Read sw://views/operation?operation=<op_ID> for the repository the step ran in, and revert it there with workspace.revert.v1.",
        /// A later step changed some of the same paths.
        SW_WORKSPACE_STEP_OVERWRITTEN => "Revert the later step the message names first with workspace.revert.v1, then this one.",
        /// A later step has no snapshot to read.
        SW_WORKSPACE_CHAIN_BROKEN => "Read sw://views/operation?operation=<op_ID> for what the step changed, and change it back with workspace.edit.v1.",
        /// The paths changed outside Forge since the step.
        SW_WORKSPACE_CHANGED_OUTSIDE => "Read the machine's checkout with facts.observe.v1 for what changed, and note it for the person with kernel.operation.note.v1.",
        /// A patch batch was refused with nothing written: a stale digest, a missing or
        /// ambiguous target, a range out of bounds or a path outside the root.
        SW_WORKSPACE_PATCH_REFUSED => "Read the files again with workspace.read.v1 for their current sha256 and lines, then send the corrected batch to workspace.patch.v1.",
    }
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkspaceFailure {
    #[error("{0}")]
    Unreadable(#[from] Unreadable),
    /// The arguments name no machine, or a repository outside the guest user's home.
    #[error("{0}")]
    Arguments(String),
    #[error("an edit step names the command it runs")]
    NoCommand,
    #[error("the step holds no writer Lease")]
    NoWriterLease,
    #[error("a workspace step runs through interact")]
    OnlyThroughInteract,
    /// The step's snapshot did not serialise.
    #[error("{0}")]
    Snapshot(String),
    #[error(
        "this daemon reaches no checkout of {machine}: name the machine as provider/name, as the machines View does"
    )]
    Unreachable { machine: String },
    #[error(
        "{machine} is {state}; a workspace step starts nothing. Start it with machine.start.v1, then ask again."
    )]
    AtRest { machine: String, state: String },
    /// The checkout failed, as its provider says.
    #[error("{0}")]
    Provider(#[from] ProviderError),
    #[error("{operation} committed no step to {workspace}")]
    StepUnknown {
        operation: String,
        workspace: String,
    },
    #[error("the step of {operation} cannot be restored: {why}")]
    NoSnapshot { operation: String, why: String },
    #[error("the step ran in {ran}, not the repository named")]
    StepRepository { ran: String },
    #[error("step {key} (Generation {generation}) changed {} after the step; revert it first", .paths.join(", "))]
    StepOverwritten {
        key: String,
        generation: u64,
        paths: Vec<String>,
    },
    #[error(
        "the workspace moved past the step to Generation {generation} without a snapshot to read"
    )]
    ChainBroken { generation: u64 },
    #[error("{} changed since the step outside Somewhere; nothing was restored", .paths.join(", "))]
    ChangedOutside { paths: Vec<String> },
    /// The batch's problem as a model reads it, and the problem itself, whose fields the
    /// message carries again as one `patch_problem:` JSON line a client parses.
    #[error("the patch was refused with nothing written: {text}{}", structured(.problem.as_deref()))]
    PatchRefused {
        text: String,
        problem: Option<Box<PatchProblem>>,
    },
    #[error(
        "combining {} into {workspace} needs a three-way merge in a real repository, which this build does not have; nothing changed",
        .from.join(",")
    )]
    CombineUnsupported {
        from: Vec<String>,
        workspace: String,
    },
}

/// `problem`'s fields as the `patch_problem:` line a refusal's message ends with: its code,
/// path, edit, the matches found, their lines and the lines near a missed target.
fn structured(problem: Option<&PatchProblem>) -> String {
    let Some(problem) = problem else {
        return String::new();
    };
    let fields = serde_json::json!({
        "code": problem.code,
        "path": problem.path,
        "edit_index": problem.edit_index,
        "count": problem.count,
        "lines": problem.lines,
        "context": problem.context,
    });
    format!("\npatch_problem: {fields}")
}

impl From<WorkspaceFailure> for EffectError {
    fn from(failure: WorkspaceFailure) -> Self {
        let (code, reason) = match failure {
            // The checkout's own failure, converted as forge-compute converts it.
            WorkspaceFailure::Provider(e) => return EffectError::from(e),
            WorkspaceFailure::Unreadable(_)
            | WorkspaceFailure::Arguments(_)
            | WorkspaceFailure::NoCommand
            | WorkspaceFailure::NoWriterLease
            | WorkspaceFailure::OnlyThroughInteract
            | WorkspaceFailure::Snapshot(_) => (Code::Failed, reason::SW_WORKSPACE_ARGUMENTS),
            WorkspaceFailure::Unreachable { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_UNREACHABLE)
            }
            WorkspaceFailure::AtRest { .. } => (Code::Failed, reason::SW_WORKSPACE_AT_REST),
            WorkspaceFailure::StepUnknown { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_STEP_UNKNOWN)
            }
            WorkspaceFailure::NoSnapshot { .. } => (Code::Failed, reason::SW_WORKSPACE_NO_SNAPSHOT),
            WorkspaceFailure::StepRepository { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_STEP_REPOSITORY)
            }
            WorkspaceFailure::StepOverwritten { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_STEP_OVERWRITTEN)
            }
            WorkspaceFailure::ChainBroken { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_CHAIN_BROKEN)
            }
            WorkspaceFailure::ChangedOutside { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_CHANGED_OUTSIDE)
            }
            WorkspaceFailure::PatchRefused { .. } => {
                (Code::Failed, reason::SW_WORKSPACE_PATCH_REFUSED)
            }
            WorkspaceFailure::CombineUnsupported { .. } => (
                Code::CapabilityUnsupported,
                reason::SW_WORKSPACE_COMBINE_NOT_YET_SUPPORTED,
            ),
        };
        EffectError {
            code,
            reason,
            message: failure.to_string(),
            chain: Vec::new(),
            retryable: false,
        }
    }
}
