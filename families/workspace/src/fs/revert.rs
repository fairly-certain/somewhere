//! `workspace.revert.v1` of a `workspace.patch.v1` step: the paths the step touched are put
//! back as its snapshot holds them, by one patch batch through the workspace calls. Each
//! write is guarded by the digest the step left, and each file the step deleted must still be
//! absent, so a path changed outside Forge since refuses the whole revert with nothing
//! written. The revert's own patch returns the bytes it replaced, which are its own step's
//! snapshot, so a revert can itself be reverted.
//!
//! A file the step deleted is written again with a new file's mode, since no kind's patch
//! takes one, so the revert then sets the permission bits the snapshot holds with one
//! `chmod` step through the same workspace calls. A repository's patch and a root's patch
//! revert alike: the step's scope is the one the revert names.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::collections::BTreeMap;
use sw_compute::OperationContext;

use sw_compute::workspace_fs::{
    EditOp, ExecStep, PatchEdit, PatchRequest, SNAPSHOT_LIMIT, WarmExecRequest,
};
use sw_compute::{RunDir, WorkspaceFsReply};
use sw_kernel_types::EffectCall;
use sw_verb::Answer;

use super::patch::{patch_snapshot, problem_text, refused};
use super::{PATCH_TIMEOUT, Reached, Scope, running};
use crate::Instances;
use crate::failure::WorkspaceFailure;
use crate::output::Stepped;
use crate::step::{Made, Snapshot};
use crate::verbs::{Outcome, stepped};

/// The problems a guarded write answers when the path changed since the step.
const CHANGED: [&str; 4] = [
    "stale_digest",
    "exists",
    "not_found",
    "concurrent_modification",
];

/// What a revert writes: the edits that put back what the step's snapshot holds, and the
/// permission bits of each file it writes again after the step deleted it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Restoring {
    pub(crate) edits: Vec<PatchEdit>,
    pub(crate) modes: BTreeMap<String, u32>,
}

/// The edits that put back what `target` holds.
pub(crate) fn restoring(operation: &str, target: &Snapshot) -> Result<Restoring, WorkspaceFailure> {
    let mut restoring = Restoring::default();
    for file in &target.files {
        let before = match &file.content {
            Some(text) => {
                Some(
                    STANDARD
                        .decode(text)
                        .map_err(|_| WorkspaceFailure::NoSnapshot {
                            operation: operation.to_owned(),
                            why: format!("{} did not decode", file.path),
                        })?,
                )
            }
            None => None,
        };
        let (expected_sha256, op) = match (before, &file.sha256_after) {
            (Some(content), Some(after)) => (
                Some(after.clone()),
                EditOp::WriteFile {
                    content,
                    create_parents: true,
                    overwrite: true,
                },
            ),
            (Some(content), None) => {
                if let Some(mode) = file.mode {
                    restoring.modes.insert(file.path.clone(), mode & 0o7777);
                }
                (
                    None,
                    EditOp::WriteFile {
                        content,
                        create_parents: true,
                        overwrite: false,
                    },
                )
            }
            (None, Some(after)) => (Some(after.clone()), EditOp::DeleteFile),
            (None, None) => continue,
        };
        restoring.edits.push(PatchEdit {
            path: file.path.clone(),
            expected_sha256,
            op,
        });
    }
    Ok(restoring)
}

/// One `chmod` per mode over the files written again, none when there are none.
fn chmods(modes: &BTreeMap<String, u32>) -> Vec<ExecStep> {
    let mut by_mode: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for (path, mode) in modes {
        by_mode.entry(*mode).or_default().push(path.clone());
    }
    by_mode
        .into_iter()
        .map(|(mode, paths)| ExecStep {
            argv: [format!("{mode:04o}"), "--".into()]
                .into_iter()
                .chain(paths)
                .fold(vec!["chmod".to_owned()], |mut argv, a| {
                    argv.push(a);
                    argv
                }),
            env: BTreeMap::new(),
            timeout: None,
            directory: None,
        })
        .collect()
}

/// Sets the permission bits of the files the revert wrote again; what could not be set, as a
/// sentence for the summary, none when every one was.
async fn restore_modes(
    reached: &Reached,
    op: &sw_compute::OperationContext,
    root: RunDir,
    modes: &BTreeMap<String, u32>,
) -> Option<String> {
    let steps = chmods(modes);
    if steps.is_empty() {
        return None;
    }
    let request = WarmExecRequest {
        machine: reached.name.clone(),
        root,
        steps,
        stop_on_error: Some(false),
        env: BTreeMap::new(),
        step_timeout: None,
        max_output_bytes: Some(4 << 10),
        timeout: PATCH_TIMEOUT,
    };
    let paths = || modes.keys().cloned().collect::<Vec<_>>().join(", ");
    match reached.fs.warm_exec(op, request).await {
        Ok(WorkspaceFsReply::Ok(reply)) if reply.ok => None,
        Ok(WorkspaceFsReply::Ok(reply)) => {
            let why = reply
                .steps
                .iter()
                .find(|s| s.exit_code != 0)
                .map(|s| s.stderr.trim().to_owned())
                .unwrap_or_default();
            Some(format!("the mode of {} was not restored: {why}", paths()))
        }
        Ok(WorkspaceFsReply::NotRunning(state)) => Some(format!(
            "the mode of {} was not restored: the machine is {state}",
            paths()
        )),
        Err(e) => Some(format!("the mode of {} was not restored: {e}", paths())),
    }
}

/// Reverts the patch step of `operation`, whose snapshot is `target`, in `scope` as the
/// writer step on `workspace` at Generation `bound`.
pub(crate) async fn patch_step(
    instances: &Instances,
    call: &EffectCall<'_>,
    scope: Scope,
    (workspace, bound): (String, u64),
    operation: String,
    target: Snapshot,
) -> Result<Answer<Stepped>, WorkspaceFailure> {
    let Restoring { edits, modes } = restoring(&operation, &target)?;
    let count = edits.len();
    let reached = instances.fs(&scope)?;
    let root = scope.dir()?;
    let op = OperationContext::of(call, None);
    let reply = if edits.is_empty() {
        Default::default()
    } else {
        let patch = PatchRequest {
            machine: reached.name.clone(),
            root: root.clone(),
            edits,
            return_before_bytes_limit: Some(SNAPSHOT_LIMIT),
            fsync: false,
            timeout: PATCH_TIMEOUT,
        };
        running(&reached.machine, reached.fs.patch(&op, patch).await?)?
    };
    if !reply.applied && reply.touched.is_empty() && count > 0 {
        return Err(match reply.error {
            Some(problem) if CHANGED.contains(&problem.code.as_str()) => {
                WorkspaceFailure::ChangedOutside {
                    paths: problem.path.into_iter().collect(),
                }
            }
            problem => refused(problem, "the revert was not applied"),
        });
    }
    // A batch that stopped part-way wrote some files: its step keeps what they held before
    // the revert, so the revert itself can be reverted, and it is never reported restored.
    let partial = !reply.applied && count > 0;
    let modes: BTreeMap<String, u32> = modes
        .into_iter()
        .filter(|(path, _)| reply.applied && reply.touched.contains(path))
        .collect();
    let unrestored = restore_modes(&reached, &op, root, &modes).await;
    let snapshot = patch_snapshot(&workspace, &scope.label(), &reply);
    let generation = bound + 1;
    let summary = match (partial, unrestored) {
        (true, _) => format!(
            "The revert of {operation} stopped part-way after writing {} of {count} files ({}): {}. Nothing is reported restored; revert this step with workspace.revert.v1 to put them back as they were before it. The workspace is at Generation {generation}.",
            reply.touched.len(),
            reply.touched.join(", "),
            reply
                .error
                .as_ref()
                .map_or_else(|| "the provider named no problem".to_owned(), problem_text),
        ),
        (false, None) => format!(
            "Restored {count} files the patch of {operation} touched; nothing else changed. The workspace is at Generation {generation}."
        ),
        (false, Some(why)) => format!(
            "Restored {count} files the patch of {operation} touched, but {why}. The workspace is at Generation {generation}."
        ),
    };
    stepped(Outcome {
        workspace,
        generation,
        key: format!("revert:{operation}"),
        made: Made {
            touched: reply.touched,
            snapshot,
        },
        exit: i32::from(partial),
        summary,
        reverted: (!partial).then_some(operation),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::step::{Origin, SnapshotAt, SnapshotFile};

    fn file(
        path: &str,
        content: Option<&[u8]>,
        after: Option<&str>,
        mode: Option<u32>,
    ) -> SnapshotFile {
        SnapshotFile {
            path: path.into(),
            before: None,
            content: content.map(|c| STANDARD.encode(c)),
            after: None,
            sha256_after: after.map(str::to_owned),
            mode,
        }
    }

    #[test]
    fn a_deleted_file_is_written_again_with_the_mode_it_had() {
        let target = Snapshot {
            workspace: "ws:m#app".into(),
            repository: "app".into(),
            revision: String::new(),
            at: SnapshotAt::Complete,
            files: vec![
                file("bin/run.sh", Some(b"#!/bin/sh\n"), None, Some(0o100_755)),
                file("bin/tool", Some(b"x"), None, Some(0o755)),
                file("a.txt", Some(b"a"), Some("sha256:after"), Some(0o644)),
                file("new.txt", None, Some("sha256:new"), None),
            ],
            origin: Origin::Patch,
        };
        let r = restoring("op", &target).expect("restorable");
        assert_eq!(r.edits.len(), 4);
        assert_eq!(
            r.modes,
            BTreeMap::from([("bin/run.sh".into(), 0o755), ("bin/tool".into(), 0o755)]),
            "only the files written again carry a mode, its permission bits alone"
        );
        let steps = chmods(&r.modes);
        assert_eq!(steps.len(), 1, "one chmod per mode");
        assert_eq!(
            steps[0].argv,
            ["chmod", "0755", "--", "bin/run.sh", "bin/tool"]
        );
        assert!(chmods(&BTreeMap::new()).is_empty());
    }
}
