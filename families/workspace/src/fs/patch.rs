//! `workspace.patch.v1`: a batch of structured edits applied all or not at all, as one writer
//! step under the workspace's `exclusive_write` Lease. The patch returns each touched file's
//! bytes before it, and those become the step's shadow snapshot directly: no `git status`
//! runs before or after it, and `workspace.revert.v1` restores the step byte for byte.

use std::collections::{BTreeMap, BTreeSet};

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::OperationContext;
use sw_compute::workspace_fs::{BeforeSnapshot, EditOp, PatchEdit, PatchRequest, SNAPSHOT_LIMIT};
use sw_kernel_types::workspace::WorkspaceStep;
use sw_kernel_types::{EffectCall, InteractionReply};
use sw_verb::{Answer, Asks, Described, Interactive, NonReplayable, Ran, Verb};

use super::args::PatchArguments;
use super::out::{PatchOut, VerifyOut};
use super::read::{RUNNING, SCOPE};
use super::run::{OUTPUT_BYTES, StepExecution, StepFilterOverride, execute_steps};
use super::{PATCH_TIMEOUT, running};
use crate::failure::WorkspaceFailure;
use crate::{COMMAND_TIMEOUT, Instances, writer};

mod batch;

use batch::{Anchor, check_anchors, fresh_digests, patch_each_file};
pub(crate) use batch::{patch_snapshot, problem_text, refused};

/// Default timeout for post-patch verification steps.
const VERIFY_TIMEOUT: SignedDuration = SignedDuration::from_mins(5);
/// Maximum trailing lines kept per stream on post-patch verification output.
const VERIFY_TAIL_LINES: usize = 120;

/// `workspace.patch.v1`.
pub(crate) struct Patch {
    pub(crate) instances: Instances,
}

impl Verb for Patch {
    const NAME: &'static str = "workspace.patch.v1";
    type Input = PatchArguments;
    type Output = PatchOut;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Apply several structured edits to files in a running machine all or not at all, as the workspace's one writer; workspace.revert.v1 undoes the step.",
            "Editing guest source: exact replacements, line ranges, whole-file writes and deletes, guarded by each file's sha256 from workspace.read.v1.",
        )
        .avoid_when("Running a formatter or codemod, which is workspace.run.v1 or workspace.edit.v1.")
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "firecracker/int-9313", "repository": "frontends/frontend",
            "edits": [{"path": "src/app.ts", "op": "replace_exact", "expected_sha256": "sha256:<from workspace.read.v1>",
                "target": "const a = 1;", "replacement": "const a = 2;"}]}))
        .arguments(
            &[
                &SCOPE[..],
                &[
                    ("repositories", "Further repositories the workspace spans."),
                    (
                        "edits",
                        "Structured edits (replace_exact, replace_range, write_file, delete_file; see item fields). Pass expected_sha256 to guard against stale reads, and optional expected_first_line/expected_last_line to anchor replace_range.",
                    ),
                    ("fsync", "Sync each file before it replaces the old one."),
                    ("step", "A name for the step; the Intent key when absent."),
                    (
                        "verify",
                        "Optional commands run concurrently right after the patch under the same writer Lease (any \"{touched}\" argv item expands to the patched file paths); each step accepts optional strip_ansi and omit_stderr_on_success overrides.",
                    ),
                    (
                        "strip_ansi",
                        "True by default: strip ANSI escape codes and carriage-return progress redraws from verify stdout and stderr.",
                    ),
                    (
                        "omit_stderr_on_success",
                        "True by default: drop the stderr of a verify step that exits 0, keeping its stdout, while preserving stderr when verify fails.",
                    ),
                    (
                        "revert_on_verify_failure",
                        "When true and a verify step exits non-zero, automatically roll back the patched files from their pre-patch snapshots before releasing the Lease.",
                    ),
                    (
                        "best_effort",
                        "False by default: when true and the edits touch more than one file, apply each file's edits all or not at all on their own, answer the refused files in failed_edits, and commit one step of the files that changed.",
                    ),
                    (
                        "refresh_digests_after_verify",
                        "False by default: when true and verify passes, answer after_digests read after verify, so a formatter run as verify leaves usable expected_sha256 values.",
                    ),
                ],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        _: PatchArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<PatchOut>, WorkspaceFailure> {
        Err(WorkspaceFailure::OnlyThroughInteract)
    }
}

impl Interactive for Patch {
    fn undriven(&self) -> Option<WorkspaceFailure> {
        Some(WorkspaceFailure::OnlyThroughInteract)
    }

    async fn step(
        &self,
        arguments: PatchArguments,
        call: EffectCall<'_>,
        _latest: Option<&InteractionReply>,
    ) -> Result<Answer<PatchOut>, WorkspaceFailure> {
        let scope = arguments.scope();
        let root = scope.dir()?;
        if arguments.edits.is_empty() {
            return Err(WorkspaceFailure::Arguments(
                "a patch names at least one edit".into(),
            ));
        }
        let anchors: Vec<Anchor> = arguments
            .edits
            .iter()
            .enumerate()
            .filter_map(|(i, e)| Anchor::of(i, e))
            .collect();
        let edits = arguments
            .edits
            .into_iter()
            .enumerate()
            .map(|(i, e)| e.edit(i))
            .collect::<Result<Vec<_>, _>>()?;
        // Refuse `replace_range` when an earlier edit in the same batch already modified the
        // same file: earlier edits shift line numbers and would silently corrupt the range.
        let mut edited_paths = BTreeSet::new();
        for (i, edit) in edits.iter().enumerate() {
            if matches!(edit.op, EditOp::ReplaceRange { .. }) && edited_paths.contains(&edit.path) {
                return Err(WorkspaceFailure::Arguments(format!(
                    "edit {i} ({}): replace_range cannot follow an earlier edit to the same file in one batch because earlier edits shift line numbers; use replace_exact or split into separate patches",
                    edit.path
                )));
            }
            edited_paths.insert(edit.path.clone());
        }
        let mut step_filters = Vec::with_capacity(arguments.verify.len());
        let mut verify_steps = Vec::with_capacity(arguments.verify.len());
        for s in arguments.verify {
            step_filters.push(StepFilterOverride {
                strip_ansi: s.strip_ansi,
                omit_stderr_on_success: s.omit_stderr_on_success,
            });
            verify_steps.push(s.step(COMMAND_TIMEOUT)?);
        }
        let per_file = arguments.best_effort && edited_paths.len() > 1;
        let (workspace, bound) = writer(&call)?;
        let reached = self.instances.fs(&scope)?;
        let op = OperationContext::of(&call, None);
        let mismatched = if anchors.is_empty() {
            Vec::new()
        } else {
            check_anchors(&reached, &op, &root, &anchors).await?
        };
        if !per_file && let Some(problem) = mismatched.first() {
            return Err(refused(Some(problem.clone()), "an anchor did not match"));
        }
        let (mut reply, failed_edits) = if per_file {
            let (reply, failed) =
                patch_each_file(&reached, &op, &root, edits, mismatched, arguments.fsync).await?;
            if reply.touched.is_empty() {
                return Err(refused(
                    failed.into_iter().next(),
                    "no file's edits were applied",
                ));
            }
            (reply, failed)
        } else {
            let request = PatchRequest {
                machine: reached.name.clone(),
                root: root.clone(),
                edits,
                return_before_bytes_limit: Some(SNAPSHOT_LIMIT),
                fsync: arguments.fsync,
                timeout: PATCH_TIMEOUT,
            };
            let reply = running(&reached.machine, reached.fs.patch(&op, request).await?)?;
            if !reply.applied && reply.touched.is_empty() {
                return Err(refused(reply.error, "the patch was not applied"));
            }
            (reply, Vec::new())
        };

        let mut verify_out = None;
        let mut reverted = false;
        let mut revert_failed_reason: Option<String> = None;
        if reply.applied && !verify_steps.is_empty() {
            let expanded_steps: Vec<_> = verify_steps
                .into_iter()
                .map(|mut step| {
                    let mut argv = Vec::with_capacity(step.argv.len() + reply.touched.len());
                    for arg in step.argv {
                        if arg == "{touched}" {
                            argv.extend(reply.touched.iter().cloned());
                        } else {
                            argv.push(arg);
                        }
                    }
                    step.argv = argv;
                    step
                })
                .collect();
            let parallel = expanded_steps.len() > 1;
            let executed = execute_steps(
                &reached,
                &op,
                StepExecution {
                    root: root.clone(),
                    steps: expanded_steps,
                    stop_on_error: Some(false),
                    parallel,
                    strip_ansi: arguments.strip_ansi,
                    stdout_tail_lines: Some(VERIFY_TAIL_LINES),
                    stderr_tail_lines: Some(VERIFY_TAIL_LINES),
                    omit_stderr_on_success: arguments.omit_stderr_on_success,
                    step_filters,
                    grep: None,
                    context_lines: 0,
                    env: BTreeMap::new(),
                    max_output_bytes: OUTPUT_BYTES,
                    timeout: VERIFY_TIMEOUT,
                },
            )
            .await?;
            let verify_ok = executed.ok;
            verify_out = Some(VerifyOut {
                ok: verify_ok,
                exit_code: executed.exit_code,
                steps: executed.steps,
                duration_ms: executed.duration_ms,
            });
            if !verify_ok && arguments.revert_on_verify_failure {
                match build_restore_edits(&reply.before_snapshots) {
                    Ok(restore_edits) => {
                        let restore_req = PatchRequest {
                            machine: reached.name.clone(),
                            root: root.clone(),
                            edits: restore_edits,
                            return_before_bytes_limit: Some(0),
                            fsync: arguments.fsync,
                            timeout: PATCH_TIMEOUT,
                        };
                        let restore_reply =
                            running(&reached.machine, reached.fs.patch(&op, restore_req).await?)?;
                        if restore_reply.applied {
                            reverted = true;
                        } else {
                            revert_failed_reason = Some(match &restore_reply.error {
                                Some(problem) => {
                                    format!("rollback patch failed: {}", problem_text(problem))
                                }
                                None => "rollback patch was not applied".into(),
                            });
                        }
                    }
                    Err(reason) => {
                        revert_failed_reason = Some(reason);
                    }
                }
            }
        }

        if arguments.refresh_digests_after_verify
            && !reverted
            && verify_out.as_ref().is_some_and(|v| v.ok)
            && let Some(digests) = fresh_digests(&reached, &op, &root, &reply.touched).await
        {
            reply.after_digests = digests;
        }

        let key = arguments.step.unwrap_or_else(|| call.key.to_string());
        let label = scope.label();
        if reverted {
            let summary = format!(
                "Patched {} files in {label} on {}, verification failed, and all changes were rolled back.",
                reply.touched.len(),
                reached.machine
            );
            let output = PatchOut {
                machine: reached.machine,
                root: label,
                workspace: workspace.clone(),
                generation: bound,
                step: key,
                operation: call.attempt.operation.to_string(),
                applied: false,
                touched: Vec::new(),
                after_digests: Vec::new(),
                error: reply.error,
                verify: verify_out,
                reverted: true,
                reverted_files: Some(reply.touched),
                revert_failed_reason: None,
                failed_edits,
            };
            let native =
                json!({"workspace": workspace, "touched": 0, "applied": false, "reverted": true});
            return Ok(Answer::Done(Ran::new(output, native, summary)));
        }

        let snapshot = patch_snapshot(&workspace, &label, &reply);
        let snapshot = serde_json::to_value(&snapshot)
            .map_err(|e| WorkspaceFailure::Snapshot(e.to_string()))?;
        let generation = bound + 1;
        let verify_note = match &verify_out {
            Some(v) if v.ok => format!(" Verification passed in {} ms.", v.duration_ms),
            Some(v) => format!(" Verification failed (exit {}).", v.exit_code),
            None => String::new(),
        };
        let revert_note = match &revert_failed_reason {
            Some(reason) => {
                format!(" Automatic rollback failed ({reason}); patched files remain on disk.")
            }
            None => String::new(),
        };
        let failed_note = if failed_edits.is_empty() {
            String::new()
        } else {
            format!(
                " {} files were refused and left as they were; see failed_edits.",
                failed_edits.len()
            )
        };
        let summary = if reply.applied {
            format!(
                "Patched {} files in {label} on {}; the workspace is at Generation {generation}.{verify_note}{revert_note}{failed_note}",
                reply.touched.len(),
                reached.machine
            )
        } else {
            format!(
                "The patch stopped part-way after writing {} files in {label} on {}; revert the step with workspace.revert.v1. The workspace is at Generation {generation}.",
                reply.touched.len(),
                reached.machine
            )
        };
        let output = PatchOut {
            machine: reached.machine,
            root: label,
            workspace: workspace.clone(),
            generation,
            step: key.clone(),
            operation: call.attempt.operation.to_string(),
            applied: reply.applied,
            touched: reply.touched.clone(),
            after_digests: reply.after_digests,
            error: reply.error,
            verify: verify_out,
            reverted: false,
            reverted_files: None,
            revert_failed_reason,
            failed_edits,
        };
        let native = json!({"workspace": workspace, "touched": reply.touched.len(), "applied": output.applied});
        Ok(Answer::Stepped(
            Ran::new(output, native, summary),
            WorkspaceStep {
                workspace,
                key,
                touched: reply.touched,
                generation,
                snapshot,
            },
        ))
    }
}

/// Builds the inverse patch edits required to roll back `before_snapshots`, or returns the
/// reason automatic rollback cannot safely run.
fn build_restore_edits(before_snapshots: &[BeforeSnapshot]) -> Result<Vec<PatchEdit>, String> {
    if before_snapshots.is_empty() {
        return Err("pre-patch snapshots were unavailable".into());
    }
    let mut restore_edits = Vec::with_capacity(before_snapshots.len());
    for snap in before_snapshots {
        if snap.omitted {
            return Err(format!(
                "pre-patch snapshot for {} was omitted (exceeded snapshot size limit)",
                snap.path
            ));
        }
        if snap.existed {
            let Some(bytes) = &snap.content else {
                return Err(format!(
                    "pre-patch snapshot content for {} was unavailable",
                    snap.path
                ));
            };
            restore_edits.push(PatchEdit {
                path: snap.path.clone(),
                expected_sha256: None,
                op: EditOp::WriteFile {
                    content: bytes.clone(),
                    create_parents: true,
                    overwrite: true,
                },
            });
        } else {
            restore_edits.push(PatchEdit {
                path: snap.path.clone(),
                expected_sha256: None,
                op: EditOp::DeleteFile,
            });
        }
    }
    Ok(restore_edits)
}

#[cfg(test)]
mod tests {
    use sw_compute::workspace_fs::{AfterDigest, BeforeSnapshot, PatchReply};

    use super::*;
    use crate::step::{Gap, SnapshotAt};

    fn reply(omitted: bool, after: bool) -> PatchReply {
        PatchReply {
            applied: true,
            touched: vec!["a.txt".into()],
            before_snapshots: vec![BeforeSnapshot {
                path: "a.txt".into(),
                existed: true,
                sha256: None,
                mode: None,
                content: (!omitted).then(|| b"a".to_vec()),
                omitted,
            }],
            after_digests: if after {
                vec![AfterDigest {
                    path: "a.txt".into(),
                    exists: true,
                    sha256: Some("sha256:b".into()),
                }]
            } else {
                Vec::new()
            },
            error: None,
        }
    }

    #[test]
    fn a_snapshot_names_why_it_is_incomplete() {
        assert_eq!(
            patch_snapshot("ws", "app", &reply(false, true)).at,
            SnapshotAt::Complete
        );
        assert!(matches!(
            patch_snapshot("ws", "app", &reply(true, true)).at,
            SnapshotAt::Incomplete(Gap::OverLimit { .. })
        ));
        assert_eq!(
            patch_snapshot("ws", "app", &reply(false, false)).at,
            SnapshotAt::Incomplete(Gap::Unreported {
                paths: vec!["a.txt".into()]
            }),
            "a reply that does not describe a touched file is not over any limit"
        );
    }

    #[test]
    fn build_restore_edits_reports_why_rollback_cannot_run() {
        assert!(
            build_restore_edits(&[])
                .unwrap_err()
                .contains("unavailable")
        );
        let omitted = reply(true, true).before_snapshots;
        assert!(
            build_restore_edits(&omitted)
                .unwrap_err()
                .contains("omitted")
        );
        let missing_content = vec![BeforeSnapshot {
            path: "a.txt".into(),
            existed: true,
            sha256: None,
            mode: None,
            content: None,
            omitted: false,
        }];
        assert!(
            build_restore_edits(&missing_content)
                .unwrap_err()
                .contains("unavailable")
        );
        let ok = build_restore_edits(&reply(false, true).before_snapshots).unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].path, "a.txt");
    }
}

#[cfg(test)]
mod proptests {
    use proptest::prelude::*;
    use sw_compute::workspace_fs::{AfterDigest, BeforeSnapshot, EditOp, PatchReply};

    use super::{build_restore_edits, patch_snapshot};
    use crate::fs::revert::restoring;
    use crate::step::{Gap, SnapshotAt};

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn build_restore_edits_and_patch_snapshot_roundtrip_arbitrary_bytes(
            files in proptest::collection::vec(
                (
                    "[a-z]{1,6}/[a-z]{1,6}\\.txt",
                    any::<bool>(),
                    proptest::collection::vec(any::<u8>(), 0..256),
                    any::<bool>(),
                ),
                1..=8
            )
        ) {
            let mut seen = std::collections::BTreeSet::new();
            let unique: Vec<_> = files
                .into_iter()
                .filter(|(p, _, _, _)| seen.insert(p.clone()))
                .collect();

            let mut touched = Vec::new();
            let mut before_snapshots = Vec::new();
            let mut after_digests = Vec::new();
            for (path, existed, bytes, deleted_after) in &unique {
                touched.push(path.clone());
                before_snapshots.push(BeforeSnapshot {
                    path: path.clone(),
                    existed: *existed,
                    sha256: existed.then(|| "sha256:before".to_owned()),
                    mode: existed.then_some(0o644),
                    content: existed.then(|| bytes.clone()),
                    omitted: false,
                });
                after_digests.push(AfterDigest {
                    path: path.clone(),
                    exists: !deleted_after,
                    sha256: (!deleted_after).then(|| "sha256:after".to_owned()),
                });
            }

            let reply = PatchReply {
                applied: true,
                touched: touched.clone(),
                before_snapshots: before_snapshots.clone(),
                after_digests,
                error: None,
            };
            let snap = patch_snapshot("ws:m#app", "app", &reply);
            prop_assert_eq!(&snap.at, &SnapshotAt::Complete);
            prop_assert_eq!(snap.files.len(), unique.len());

            // Inverse edits from `build_restore_edits` match every pre-patch file state byte-for-byte.
            let restore = build_restore_edits(&before_snapshots).expect("restore edits");
            prop_assert_eq!(restore.len(), unique.len());
            for (edit, (path, existed, bytes, _)) in restore.iter().zip(&unique) {
                prop_assert_eq!(&edit.path, path);
                if *existed {
                    match &edit.op {
                        EditOp::WriteFile { content, overwrite, .. } => {
                            prop_assert_eq!(content, bytes);
                            prop_assert!(*overwrite);
                        }
                        other => panic!("expected WriteFile, got {other:?}"),
                    }
                } else {
                    prop_assert!(matches!(edit.op, EditOp::DeleteFile));
                }
            }

            // `restoring` from the committed shadow snapshot also produces valid inverse edits.
            let from_snap = restoring("op_1", &snap).expect("restoring from snapshot");
            let expected_edits = unique.iter().filter(|(_, ex, _, del)| *ex || !*del).count();
            prop_assert_eq!(from_snap.edits.len(), expected_edits);
        }

        #[test]
        fn omitted_or_missing_before_snapshots_never_produce_incomplete_rollback(
            path in "[a-z]{1,6}/[a-z]{1,6}\\.txt",
            omitted in any::<bool>(),
        ) {
            let reply = PatchReply {
                applied: true,
                touched: vec![path.clone()],
                before_snapshots: vec![BeforeSnapshot {
                    path: path.clone(),
                    existed: true,
                    sha256: None,
                    mode: None,
                    content: None,
                    omitted,
                }],
                after_digests: vec![AfterDigest {
                    path: path.clone(),
                    exists: true,
                    sha256: Some("sha256:after".to_owned()),
                }],
                error: None,
            };
            let snap = patch_snapshot("ws:m#app", "app", &reply);
            if omitted {
                let is_over = matches!(snap.at, SnapshotAt::Incomplete(Gap::OverLimit { .. }));
                prop_assert!(is_over);
            } else {
                prop_assert_eq!(snap.at, SnapshotAt::Incomplete(Gap::Unreported { paths: vec![path] }));
            }
            prop_assert!(build_restore_edits(&reply.before_snapshots).is_err());
        }
    }
}
