//! A writer step and its shadow snapshot (core-and-federation.md, "Concurrent workspace
//! access": "Agent edits are snapshotted per step in a shadow repository so a step can be
//! reverted to a boundary without touching files it did not change").
//!
//! A step reads the repository's state and the content of its changed files, runs its
//! change, reads the state again, and snapshots every path whose state moved: how it stood
//! before and after, and its content before, from the tree when it was changed then or from
//! the revision when it was clean. The kernel retains the snapshot, content-addressed, with
//! the step's entry.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sw_compute::GuestPath;

use crate::checkout::{Checkout, Contents, PathState, Reached, ReadAt, TreeState, Writes};
use crate::failure::WorkspaceFailure;
use serde::{Deserialize, Serialize};
use sw_kernel_types::workspace::CommittedStep;

/// The most content one snapshot keeps, a hypothesis sized for source edits rather than
/// generated trees, as Go's was.
pub(crate) const SNAPSHOT_LIMIT: usize = 4 << 20;

/// How a changed path stood, as the snapshot keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stood {
    pub(crate) status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) digest: Option<String>,
}

impl From<&PathState> for Stood {
    fn from(state: &PathState) -> Self {
        Self {
            status: state.status.clone(),
            digest: state.digest.clone(),
        }
    }
}

/// One touched path: how it stood before and after (none when it was clean), and its
/// content before as base64 (none when it was absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotFile {
    pub(crate) path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) before: Option<Stood>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) after: Option<Stood>,
    /// A patch step's file: its digest after the step, none when the step deleted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sha256_after: Option<String>,
    /// A patch step's file: its permission bits before the step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<u32>,
}

/// How a step's snapshot was taken: from the repository's state around a command, or from
/// the bytes a `workspace.patch.v1` batch replaced. A patch step's files carry their digest
/// after the step instead of a git status, and a revert checks them against the files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    #[default]
    Git,
    Patch,
}

impl Origin {
    fn is_git(&self) -> bool {
        *self == Origin::Git
    }
}

/// Why a snapshot cannot restore what its step touched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "gap")]
pub(crate) enum Gap {
    /// The touched files' content before the step was over the limit.
    OverLimit { limit: usize },
    /// The step moved the repository to another revision, which a revert cannot undo.
    RevisionMoved { from: String, to: String },
    /// The provider's reply did not describe these touched files before and after the step,
    /// so their content before it is unknown.
    Unreported { paths: Vec<String> },
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Gap::OverLimit { limit } => write!(
                f,
                "the changed files' content before the step was over {limit} bytes"
            ),
            Gap::RevisionMoved { from, to } => write!(
                f,
                "the step moved the repository from {from} to {to}; a revert cannot restore a commit"
            ),
            Gap::Unreported { paths } => write!(
                f,
                "the provider did not report the content before and after the step of {}",
                paths.join(", ")
            ),
        }
    }
}

/// A snapshot's standing: every touched path restorable, or the gap that keeps it from
/// being so. Decided once, when the step is snapshotted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "standing")]
pub(crate) enum SnapshotAt {
    Complete,
    Incomplete(Gap),
}

/// A writer step's shadow snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Snapshot {
    pub(crate) workspace: String,
    pub(crate) repository: String,
    pub(crate) revision: String,
    pub(crate) at: SnapshotAt,
    pub(crate) files: Vec<SnapshotFile>,
    #[serde(default, skip_serializing_if = "Origin::is_git")]
    pub(crate) origin: Origin,
}

/// One machine's repository, reached through its checkout.
#[derive(Clone)]
pub(crate) struct Repo {
    pub(crate) checkout: Arc<dyn Checkout>,
    pub(crate) machine: String,
    pub(crate) repository: GuestPath,
}

impl Repo {
    fn at_rest(&self, state: String) -> WorkspaceFailure {
        WorkspaceFailure::AtRest {
            machine: self.machine.clone(),
            state,
        }
    }

    pub(crate) async fn state(&self) -> Result<TreeState, WorkspaceFailure> {
        match self.checkout.state(&self.machine, &self.repository).await? {
            Reached::Answered(state) => Ok(state),
            Reached::AtRest { state } => Err(self.at_rest(state)),
        }
    }

    async fn read(&self, at: ReadAt, paths: Vec<String>) -> Result<Contents, WorkspaceFailure> {
        match self
            .checkout
            .read(&self.machine, &self.repository, at, paths, SNAPSHOT_LIMIT)
            .await?
        {
            Reached::Answered(contents) => Ok(contents),
            Reached::AtRest { state } => Err(self.at_rest(state)),
        }
    }

    pub(crate) async fn write(&self, writes: Writes) -> Result<(), WorkspaceFailure> {
        match self
            .checkout
            .write(&self.machine, &self.repository, writes)
            .await?
        {
            Reached::Answered(()) => Ok(()),
            Reached::AtRest { state } => Err(self.at_rest(state)),
        }
    }

    pub(crate) async fn run(&self, argv: Vec<String>) -> Result<i32, WorkspaceFailure> {
        match self
            .checkout
            .run(
                &self.machine,
                &self.repository,
                argv,
                crate::COMMAND_TIMEOUT,
            )
            .await?
        {
            Reached::Answered(out) => Ok(out.status),
            Reached::AtRest { state } => Err(self.at_rest(state)),
        }
    }
}

/// What a writer step made: the paths it touched and their snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Made {
    pub(crate) touched: Vec<String>,
    pub(crate) snapshot: Snapshot,
}

/// Runs `change` in `repo` as one writer step on `workspace` and snapshots what it touched.
pub(crate) async fn writer_step<F, Fut>(
    repo: &Repo,
    workspace: &str,
    change: F,
) -> Result<(Made, i32), WorkspaceFailure>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<i32, WorkspaceFailure>>,
{
    let before = repo.state().await?;
    let dirty: Vec<String> = before
        .changed
        .iter()
        .filter(|(_, s)| s.digest.is_some())
        .map(|(p, _)| p.clone())
        .collect();
    let prior = repo.read(ReadAt::Tree, dirty).await?;
    let exit = change().await?;
    let after = repo.state().await?;
    let touched = before.touched(&after);
    let clean: Vec<String> = touched
        .iter()
        .filter(|p| !before.changed.contains_key(*p))
        .cloned()
        .collect();
    let head = repo
        .read(ReadAt::Revision(before.revision.clone()), clean)
        .await?;
    let at = if after.revision != before.revision {
        SnapshotAt::Incomplete(Gap::RevisionMoved {
            from: before.revision.clone(),
            to: after.revision.clone(),
        })
    } else if !prior.complete || !head.complete {
        SnapshotAt::Incomplete(Gap::OverLimit {
            limit: SNAPSHOT_LIMIT,
        })
    } else {
        SnapshotAt::Complete
    };
    let files = touched
        .iter()
        .map(|p| {
            let was = before.changed.get(p);
            let content = match was {
                Some(_) => prior.files.get(p).cloned().flatten(),
                None => head.files.get(p).cloned().flatten(),
            };
            SnapshotFile {
                path: p.clone(),
                before: was.map(Stood::from),
                content: content.map(|bytes| STANDARD.encode(bytes)),
                after: after.changed.get(p).map(Stood::from),
                sha256_after: None,
                mode: None,
            }
        })
        .collect();
    Ok((
        Made {
            touched: touched.clone(),
            snapshot: Snapshot {
                workspace: workspace.to_owned(),
                repository: repo.repository.as_str().to_owned(),
                revision: before.revision,
                at,
                files,
                origin: Origin::Git,
            },
        },
        exit,
    ))
}

/// Where a revert of one step stands against the steps committed after it and the tree
/// now: decided once, before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RevertAt {
    /// Every path the step touched can be put back as it was before the step.
    Restorable(Writes),
    /// No step of the workspace was made by that Operation.
    NoStep,
    /// The step's snapshot is missing or cannot restore what it touched.
    NoSnapshot(String),
    /// The step ran in another repository than the revert names.
    OtherRepository(String),
    /// A later step changed some of the same paths: revert it first.
    Overwritten {
        key: String,
        generation: u64,
        paths: Vec<String>,
    },
    /// A later step has no snapshot to read, so its paths are unknown.
    ChainBroken { generation: u64 },
    /// The paths changed outside Forge since the step.
    ChangedOutside(Vec<String>),
}

impl RevertAt {
    /// The standing of a revert of the step `operation` committed to `workspace`, with
    /// `now` the repository's state now.
    pub(crate) fn of(
        steps: &[CommittedStep],
        workspace: &str,
        operation: &str,
        repository: &str,
        now: &TreeState,
    ) -> RevertAt {
        let target = match RevertAt::target(steps, workspace, operation, repository) {
            Ok(target) => target,
            Err(at) => return at,
        };
        let moved: Vec<String> = target
            .files
            .iter()
            .filter(|f| now.changed.get(&f.path).map(Stood::from) != f.after)
            .map(|f| f.path.clone())
            .collect();
        if !moved.is_empty() {
            return RevertAt::ChangedOutside(moved);
        }
        let mut writes = BTreeMap::new();
        for f in &target.files {
            let content = match &f.content {
                Some(text) => match STANDARD.decode(text) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => {
                        return RevertAt::NoSnapshot(format!("{} did not decode", f.path));
                    }
                },
                None => None,
            };
            writes.insert(f.path.clone(), content);
        }
        RevertAt::Restorable(writes)
    }

    /// The snapshot of the step `operation` committed to `workspace`, when every later step
    /// leaves its paths alone: what a revert restores, whichever way it was taken. Whether
    /// the paths changed outside Forge since is the caller's to check, against the tree or
    /// the files.
    pub(crate) fn target(
        steps: &[CommittedStep],
        workspace: &str,
        operation: &str,
        repository: &str,
    ) -> Result<Snapshot, RevertAt> {
        let chain: Vec<&CommittedStep> =
            steps.iter().filter(|s| s.workspace == workspace).collect();
        let Some(i) = chain
            .iter()
            .position(|s| s.step.operation.to_string() == operation)
        else {
            return Err(RevertAt::NoStep);
        };
        let target = snapshot_of(chain[i]).map_err(RevertAt::NoSnapshot)?;
        if target.repository != repository {
            return Err(RevertAt::OtherRepository(target.repository));
        }
        if let SnapshotAt::Incomplete(gap) = &target.at {
            return Err(RevertAt::NoSnapshot(gap.to_string()));
        }
        for later in chain.get(i + 1..).unwrap_or_default() {
            let Ok(next) = snapshot_of(later) else {
                return Err(RevertAt::ChainBroken {
                    generation: later.step.generation,
                });
            };
            let overlap: Vec<String> = next
                .files
                .iter()
                .filter(|f| {
                    next.repository == target.repository
                        && target.files.iter().any(|t| t.path == f.path)
                })
                .map(|f| f.path.clone())
                .collect();
            if !overlap.is_empty() {
                return Err(RevertAt::Overwritten {
                    key: later.step.key.clone(),
                    generation: later.step.generation,
                    paths: overlap,
                });
            }
        }
        Ok(target)
    }

    /// What a revert that stands so writes, or why it restores nothing.
    pub(crate) fn writes(
        self,
        operation: &str,
        workspace: &str,
    ) -> Result<Writes, WorkspaceFailure> {
        match self {
            RevertAt::Restorable(writes) => Ok(writes),
            other => Err(other.refusal(operation, workspace)),
        }
    }

    /// Why a revert that stands so restores nothing; a restorable one is refused as having no
    /// snapshot, which no caller asks.
    pub(crate) fn refusal(self, operation: &str, workspace: &str) -> WorkspaceFailure {
        let operation = operation.to_owned();
        match self {
            RevertAt::Restorable(_) => WorkspaceFailure::NoSnapshot {
                operation,
                why: "the step is restorable".into(),
            },
            RevertAt::NoStep => WorkspaceFailure::StepUnknown {
                operation,
                workspace: workspace.to_owned(),
            },
            RevertAt::NoSnapshot(why) => WorkspaceFailure::NoSnapshot { operation, why },
            RevertAt::OtherRepository(ran) => WorkspaceFailure::StepRepository { ran },
            RevertAt::Overwritten {
                key,
                generation,
                paths,
            } => WorkspaceFailure::StepOverwritten {
                key,
                generation,
                paths,
            },
            RevertAt::ChainBroken { generation } => WorkspaceFailure::ChainBroken { generation },
            RevertAt::ChangedOutside(paths) => WorkspaceFailure::ChangedOutside { paths },
        }
    }
}

/// A committed step's snapshot, as the kernel handed it.
fn snapshot_of(step: &CommittedStep) -> Result<Snapshot, String> {
    let body = step.snapshot.as_ref().ok_or_else(|| {
        format!(
            "step {} at Generation {} was handed no snapshot",
            step.step.key, step.step.generation
        )
    })?;
    serde_json::from_value(body.clone()).map_err(|e| e.to_string())
}
