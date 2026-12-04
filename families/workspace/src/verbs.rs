//! The family's three verbs. Each is a writer step on a workspace, which the kernel's
//! driver runs through its [`Interactive::step`]: the step answers with the receipt and the
//! [`WorkspaceStep`] the kernel commits with it. A caller outside the driver is refused
//! before its arguments are read ([`Interactive::undriven`]), as it always was. Every one is non-replayable, so the kernel never runs a step again on a
//! lookup's say-so (F147).

use serde_json::json;
use sw_kernel_types::workspace::WorkspaceStep;
use sw_kernel_types::{EffectCall, InteractionReply};
use sw_verb::{Answer, Asks, Described, Interactive, NonReplayable, Ran, Verb};

use crate::arguments::{CombineArguments, EditArguments, Request, RevertArguments};
use crate::failure::WorkspaceFailure;
use crate::output::Stepped;
use crate::step::{Made, Origin, RevertAt, writer_step};
use crate::{Instances, writer};

/// `workspace.edit.v1`: one command in a repository under the workspace's writer Lease.
pub(crate) struct Edit {
    pub(crate) instances: Instances,
}

/// `workspace.revert.v1`: restores the paths one edit's or patch's step touched.
pub(crate) struct Revert {
    pub(crate) instances: Instances,
}

/// `workspace.combine.v1`: refused until a merge exists.
pub(crate) struct Combine;

/// What the members every capability takes mean.
const COMMON: [(&str, &str); 4] = [
    (
        "machine",
        "As the machines View names it, such as apple/int-9313.",
    ),
    (
        "instance",
        "The provider instance; the host's own when absent.",
    ),
    (
        "repository",
        "Its path under ~/stack, such as services/api.",
    ),
    ("repositories", "Further repositories the workspace spans."),
];

/// A step needs its machine running: it starts nothing.
const RUNNING: &str = "the machine is running";

/// A writer step that ran: the workspace and the Generation it moves it to, the step's
/// key, what it made, its command's exit, and the Operation a revert reverted.
pub(crate) struct Outcome {
    pub(crate) workspace: String,
    pub(crate) generation: u64,
    pub(crate) key: String,
    pub(crate) made: Made,
    pub(crate) exit: i32,
    pub(crate) summary: String,
    pub(crate) reverted: Option<String>,
}

/// The step's result and the step the kernel commits.
pub(crate) fn stepped(ran: Outcome) -> Result<Answer<Stepped>, WorkspaceFailure> {
    let Outcome {
        workspace,
        generation,
        key,
        made,
        exit,
        summary,
        reverted,
    } = ran;
    let snapshot = serde_json::to_value(&made.snapshot)
        .map_err(|e| WorkspaceFailure::Snapshot(e.to_string()))?;
    let native = json!({"workspace": workspace, "touched": made.touched.len(), "exit_code": exit});
    let output = Stepped {
        workspace: workspace.clone(),
        generation,
        step: key.clone(),
        touched: made.touched.clone(),
        exit_code: exit,
        reverted,
    };
    Ok(Answer::Stepped(
        Ran::new(output, native, summary),
        WorkspaceStep {
            workspace,
            key,
            touched: made.touched,
            generation,
            snapshot,
        },
    ))
}

/// The request with a machine named and every repository under the guest user's home.
fn checked(request: Request) -> Result<Request, WorkspaceFailure> {
    request.checked().map_err(WorkspaceFailure::Arguments)
}

impl Verb for Edit {
    const NAME: &'static str = "workspace.edit.v1";
    type Input = EditArguments;
    type Output = Stepped;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Run one edit command in a checkout as its one writer; the touched files are snapshotted for a revert.",
            "Changing files another agent may also change: a second writer waits.",
        )
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "apple/int-9313", "repository": "services/api",
            "command": ["sed", "-i", "s/4.13/5.10/", "pom.xml"]}))
        .arguments(
            &[
                &COMMON[..],
                &[
                    ("command", "The argument vector to run."),
                    ("step", "A name for the step; the Intent key when absent."),
                ],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        _: EditArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<Stepped>, WorkspaceFailure> {
        Err(WorkspaceFailure::OnlyThroughInteract)
    }
}

impl Interactive for Edit {
    /// A caller outside the driver is refused before its arguments are read, as it was
    /// before the verb was typed.
    fn undriven(&self) -> Option<WorkspaceFailure> {
        Some(WorkspaceFailure::OnlyThroughInteract)
    }

    async fn step(
        &self,
        arguments: EditArguments,
        call: EffectCall<'_>,
        _latest: Option<&InteractionReply>,
    ) -> Result<Answer<Stepped>, WorkspaceFailure> {
        let request = checked(arguments.0)?;
        if request.command.first().is_none_or(|c| c.trim().is_empty()) {
            return Err(WorkspaceFailure::NoCommand);
        }
        let (workspace, bound) = writer(&call)?;
        let repo = self.instances.repo(&call, &request)?;
        let key = request.step.clone().unwrap_or_else(|| call.key.to_string());
        let argv = request.command.clone();
        let (made, exit) = writer_step(&repo, &workspace, || repo.run(argv)).await?;
        let generation = bound + 1;
        let summary = if exit == 0 {
            format!(
                "Step {key} touched {} files in {}; the workspace is at Generation {generation}.",
                made.touched.len(),
                request.repository
            )
        } else {
            format!(
                "Step {key} exited {exit} and touched {} files in {}; the workspace is at Generation {generation}.",
                made.touched.len(),
                request.repository
            )
        };
        stepped(Outcome {
            workspace,
            generation,
            key,
            made,
            exit,
            summary,
            reverted: None,
        })
    }
}

impl Verb for Revert {
    const NAME: &'static str = "workspace.revert.v1";
    type Input = RevertArguments;
    type Output = Stepped;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Restore only the files one edit's or patch's step touched.",
            "Undoing an agent's workspace.edit.v1 or workspace.patch.v1 step without touching other changes.",
        )
        .prerequisite(RUNNING, None)
        .example(
            json!({"machine": "apple/int-9313", "repository": "services/api",
            "operation": "op_01M6GZ0NM81S1D9JQ8GS4GHR68"}),
        )
        .arguments(
            &[
                &COMMON[..],
                &[
                    (
                        "root",
                        "Instead of the repository, the directory under the home a patch named, such as ~/work.",
                    ),
                    ("operation", "The edit or patch Operation to revert."),
                ],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        _: RevertArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<Stepped>, WorkspaceFailure> {
        Err(WorkspaceFailure::OnlyThroughInteract)
    }
}

impl Interactive for Revert {
    /// A caller outside the driver is refused before its arguments are read, as it was
    /// before the verb was typed.
    fn undriven(&self) -> Option<WorkspaceFailure> {
        Some(WorkspaceFailure::OnlyThroughInteract)
    }

    async fn step(
        &self,
        arguments: RevertArguments,
        call: EffectCall<'_>,
        _latest: Option<&InteractionReply>,
    ) -> Result<Answer<Stepped>, WorkspaceFailure> {
        if !call.arguments.is_object() {
            return Err(WorkspaceFailure::Arguments(
                "workspace.revert.v1 arguments must be a JSON object".into(),
            ));
        }
        let request = arguments
            .0
            .checked_revert()
            .map_err(WorkspaceFailure::Arguments)?;
        let operation = request.operation.clone().unwrap_or_default();
        let (workspace, bound) = writer(&call)?;
        // A patch step's snapshot holds the bytes it replaced and the digests it left, so it
        // is restored through the workspace calls with no git state read around it. A root
        // (or the default home scope) holds patch steps alone, and an instance with no checkout
        // has no edit step to read a tree for, so either is refused here with the step's standing.
        let scope = request.scope();
        let patches_only = request.root.is_some()
            || request.repository.is_empty()
            || !self.instances.checks_out(&scope);
        if patches_only {
            // A machine this daemon does not reach is refused as such, before its steps.
            self.instances.fs(&scope)?;
        }
        match RevertAt::target(call.steps, &workspace, &operation, &request.label()) {
            Ok(target) if target.origin == Origin::Patch => {
                return crate::fs::revert::patch_step(
                    &self.instances,
                    &call,
                    scope,
                    (workspace, bound),
                    operation,
                    target,
                )
                .await;
            }
            Ok(_) if patches_only => {
                return Err(WorkspaceFailure::NoSnapshot {
                    operation,
                    why: "an edit step is restored in a repository whose checkout this daemon reaches".into(),
                });
            }
            // An edit step's revert reads the tree for what changed outside Forge since.
            Ok(_) => {}
            // A step no snapshot restores is refused as such before any git state is read,
            // so a git failure never stands in for the step's own standing.
            Err(at) => return Err(at.refusal(&operation, &workspace)),
        }
        let repo = self.instances.repo(&call, &request)?;
        let now = repo.state().await?;
        let writes = RevertAt::of(
            call.steps,
            &workspace,
            &operation,
            &request.repository,
            &now,
        )
        .writes(&operation, &workspace)?;
        let count = writes.len();
        let key = format!("revert:{operation}");
        let (made, exit) = writer_step(&repo, &workspace, || async {
            repo.write(writes).await.map(|()| 0)
        })
        .await?;
        let generation = bound + 1;
        let summary = format!(
            "Restored {count} files the step of {operation} touched; nothing else changed. The workspace is at Generation {generation}."
        );
        stepped(Outcome {
            workspace,
            generation,
            key,
            made,
            exit,
            summary,
            reverted: Some(operation),
        })
    }
}

impl Verb for Combine {
    const NAME: &'static str = "workspace.combine.v1";
    type Input = CombineArguments;
    type Output = Stepped;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Combine another workspace's edits into this one; refused until a merge exists.",
            "Bringing another workspace's finished edits into this checkout; not for a first edit.",
        )
        .prerequisite(RUNNING, None)
        .example(
            json!({"machine": "apple/int-9313", "repository": "services/api",
            "from": ["frontend"]}),
        )
        .arguments(
            &[
                &COMMON[..],
                &[("from", "The other workspace's repositories.")],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        _: CombineArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<Stepped>, WorkspaceFailure> {
        Err(WorkspaceFailure::OnlyThroughInteract)
    }
}

impl Interactive for Combine {
    /// A caller outside the driver is refused before its arguments are read, as it was
    /// before the verb was typed.
    fn undriven(&self) -> Option<WorkspaceFailure> {
        Some(WorkspaceFailure::OnlyThroughInteract)
    }

    async fn step(
        &self,
        arguments: CombineArguments,
        call: EffectCall<'_>,
        _latest: Option<&InteractionReply>,
    ) -> Result<Answer<Stepped>, WorkspaceFailure> {
        let request = checked(arguments.0)?;
        Err(WorkspaceFailure::CombineUnsupported {
            from: request.from,
            workspace: writer(&call).map(|(w, _)| w).unwrap_or_default(),
        })
    }
}
