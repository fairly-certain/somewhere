use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sw_compute::workspace_fs::{
    AfterDigest, ContextLine, PatchEdit, PatchProblem, PatchReply, PatchRequest, ReadItem,
    ReadRequest, SNAPSHOT_LIMIT, StatRequest,
};
use sw_compute::{OperationContext, RunDir, WorkspaceFsReply};

use crate::failure::WorkspaceFailure;
use crate::fs::args::{EditArgument, EditKind};
use crate::fs::prefetch::Wanted;
use crate::fs::{PATCH_TIMEOUT, READ_TIMEOUT, Reached, at_rest, running};
use crate::step::{Gap, Origin, Snapshot, SnapshotAt, SnapshotFile};

/// A refused batch's problem as a model reads it: its code, message, the edit and path, the
/// matches found and the lines near a missed target.
pub(crate) fn problem_text(problem: &PatchProblem) -> String {
    let mut text = format!("{}: {}", problem.code, problem.message);
    if let Some(index) = problem.edit_index {
        text.push_str(&format!(" (edit {index}"));
        if let Some(path) = &problem.path {
            text.push_str(&format!(", {path}"));
        }
        text.push(')');
    }
    if let Some(count) = problem.count {
        text.push_str(&format!("; {count} matches"));
    }
    if !problem.lines.is_empty() {
        let lines: Vec<String> = problem.lines.iter().map(u64::to_string).collect();
        text.push_str(&format!(" on lines {}", lines.join(", ")));
    }
    for line in &problem.context {
        text.push_str(&format!("\n{:>6}\t{}", line.line, line.text));
    }
    text
}

/// The refusal of a batch that wrote nothing: its problem as text and as its fields, or
/// `otherwise` when the reply names none.
pub(crate) fn refused(problem: Option<PatchProblem>, otherwise: &str) -> WorkspaceFailure {
    match problem {
        Some(problem) => WorkspaceFailure::PatchRefused {
            text: problem_text(&problem),
            problem: Some(Box::new(problem)),
        },
        None => WorkspaceFailure::PatchRefused {
            text: otherwise.to_owned(),
            problem: None,
        },
    }
}

/// The step's shadow snapshot from what the patch returned: each touched file's content
/// before it, none for a file it created, and its digest after, none for a file it deleted.
/// A file whose content before was over the limit leaves the snapshot incomplete
/// [`Gap::OverLimit`], and one the reply does not describe [`Gap::Unreported`]; a revert of
/// either is refused.
pub(crate) fn patch_snapshot(workspace: &str, label: &str, reply: &PatchReply) -> Snapshot {
    let mut over = false;
    let mut unreported = Vec::new();
    let files = reply
        .touched
        .iter()
        .map(|path| {
            let before = reply.before_snapshots.iter().find(|b| &b.path == path);
            let after = reply.after_digests.iter().find(|a| &a.path == path);
            if before.is_some_and(|b| b.omitted) {
                over = true;
            } else if !(before.is_some_and(|b| b.content.is_some() || !b.existed)
                && after.is_some_and(|a| !a.exists || a.sha256.is_some()))
            {
                unreported.push(path.clone());
            }
            SnapshotFile {
                path: path.clone(),
                before: None,
                content: before
                    .and_then(|b| b.content.as_ref())
                    .map(|bytes| STANDARD.encode(bytes)),
                after: None,
                sha256_after: after.filter(|a| a.exists).and_then(|a| a.sha256.clone()),
                mode: before.and_then(|b| b.mode),
            }
        })
        .collect();
    Snapshot {
        workspace: workspace.to_owned(),
        repository: label.to_owned(),
        revision: String::new(),
        at: if over {
            SnapshotAt::Incomplete(Gap::OverLimit {
                limit: usize::try_from(SNAPSHOT_LIMIT).unwrap_or(usize::MAX),
            })
        } else if !unreported.is_empty() {
            SnapshotAt::Incomplete(Gap::Unreported { paths: unreported })
        } else {
            SnapshotAt::Complete
        },
        files,
        origin: Origin::Patch,
    }
}

/// A `replace_range` edit's expected first and last lines, checked before the batch is sent.
#[derive(Debug, Clone)]
pub(super) struct Anchor {
    index: usize,
    path: String,
    start_line: u64,
    end_line: u64,
    first: Option<String>,
    last: Option<String>,
}

impl Anchor {
    pub(super) fn of(index: usize, edit: &EditArgument) -> Option<Self> {
        if edit.op != EditKind::ReplaceRange
            || (edit.expected_first_line.is_none() && edit.expected_last_line.is_none())
        {
            return None;
        }
        Some(Self {
            index,
            path: edit.path.clone(),
            start_line: edit.start_line?,
            end_line: edit.end_line?,
            first: edit.expected_first_line.clone(),
            last: edit.expected_last_line.clone(),
        })
    }
}

/// Surrounding lines read on each side of an anchored line for 1-turn recovery on mismatch.
const ANCHOR_CONTEXT_LINES: u64 = 3;

/// The `anchor_mismatch` problem of each anchored `replace_range` edit whose lines are not
/// the ones it expects, read in one batch with ±3 surrounding lines; none when every anchor holds.
pub(super) async fn check_anchors(
    reached: &Reached,
    op: &OperationContext,
    root: &RunDir,
    anchors: &[Anchor],
) -> Result<Vec<PatchProblem>, WorkspaceFailure> {
    // Each wanted line: the anchor it checks, its line number and the text it expects.
    let mut wanted: Vec<(&Anchor, u64, &str)> = Vec::new();
    for anchor in anchors {
        if let Some(first) = &anchor.first {
            wanted.push((anchor, anchor.start_line, first));
        }
        if let Some(last) = &anchor.last {
            wanted.push((anchor, anchor.end_line, last));
        }
    }
    let items = wanted
        .iter()
        .map(|(anchor, line, _)| {
            let start = line.saturating_sub(ANCHOR_CONTEXT_LINES).max(1);
            let end = line.saturating_add(ANCHOR_CONTEXT_LINES);
            ReadItem {
                path: anchor.path.clone(),
                start_line: Some(start),
                end_line: Some(end),
                byte_offset: None,
                max_bytes: None,
            }
        })
        .collect();
    let request = ReadRequest {
        machine: reached.name.clone(),
        root: root.clone(),
        items,
        max_total_bytes: Some(64 << 10),
        include_line_numbers: false,
        timeout: READ_TIMEOUT,
    };
    // A read only: the pre-read may be answered from one guest command, never the patch.
    let fs = reached
        .prefetched(op, &[Wanted::Read(request.clone())], None)
        .await?;
    let reply = running(&reached.machine, fs.read(op, request).await?)?;
    let mut problems: Vec<PatchProblem> = Vec::new();
    for (i, (anchor, line, expected)) in wanted.iter().enumerate() {
        let item = reply.items.get(i);
        let window_start = line.saturating_sub(ANCHOR_CONTEXT_LINES).max(1);
        let numbered: Vec<(u64, &str)> = match item {
            Some(item) if item.exists && item.error.is_none() => {
                let base = item.start_line.unwrap_or(window_start);
                item.content
                    .lines()
                    .enumerate()
                    .map(|(offset, text)| (base + offset as u64, text))
                    .collect()
            }
            _ => Vec::new(),
        };
        let actual = if *line >= 1 {
            numbered
                .iter()
                .find(|(n, _)| *n == *line)
                .map(|(_, text)| text.trim().to_owned())
        } else {
            None
        };
        if actual.as_deref() == Some(expected.trim()) {
            continue;
        }
        if problems
            .iter()
            .any(|p| p.edit_index == Some(anchor.index as u64))
        {
            continue;
        }
        let shown = actual.as_deref().map_or_else(
            || {
                let why = item
                    .and_then(|i| i.error.as_ref())
                    .map_or("missing", |e| e.code.as_str());
                format!("<{why}>")
            },
            |a| format!("{a:?}"),
        );
        let context: Vec<ContextLine> = numbered
            .iter()
            .map(|(n, text)| ContextLine {
                line: *n,
                text: (*text).to_owned(),
            })
            .collect();
        problems.push(PatchProblem {
            code: "anchor_mismatch".into(),
            message: format!(
                "line {line} is {shown}, expected {:?}; inspect surrounding context and resend the range",
                expected.trim()
            ),
            edit_index: Some(anchor.index as u64),
            path: Some(anchor.path.clone()),
            lines: vec![*line],
            context,
            ..PatchProblem::default()
        });
    }
    Ok(problems)
}

/// What a best-effort batch did, one file at a time: the files it changed, merged into one
/// reply, and why each refused file was left as it was.
pub(super) async fn patch_each_file(
    reached: &Reached,
    op: &OperationContext,
    root: &RunDir,
    edits: Vec<PatchEdit>,
    refused_files: Vec<PatchProblem>,
    fsync: bool,
) -> Result<(PatchReply, Vec<PatchProblem>), WorkspaceFailure> {
    let mut groups: Vec<(String, Vec<(usize, PatchEdit)>)> = Vec::new();
    for (index, edit) in edits.into_iter().enumerate() {
        match groups.iter_mut().find(|(path, _)| *path == edit.path) {
            Some((_, group)) => group.push((index, edit)),
            None => groups.push((edit.path.clone(), vec![(index, edit)])),
        }
    }
    let mut merged = PatchReply::default();
    let mut failed = refused_files;
    for (path, group) in groups {
        if failed
            .iter()
            .any(|p| p.path.as_deref() == Some(path.as_str()))
        {
            continue;
        }
        let indices: Vec<usize> = group.iter().map(|(i, _)| *i).collect();
        let request = PatchRequest {
            machine: reached.name.clone(),
            root: root.clone(),
            edits: group.into_iter().map(|(_, e)| e).collect(),
            return_before_bytes_limit: Some(SNAPSHOT_LIMIT),
            fsync,
            timeout: PATCH_TIMEOUT,
        };
        let reply = match reached.fs.patch(op, request).await {
            Ok(WorkspaceFsReply::Ok(reply)) => reply,
            // Nothing is written yet: the call fails as a single batch would.
            Ok(WorkspaceFsReply::NotRunning(state)) if merged.touched.is_empty() => {
                return Err(at_rest(&reached.machine, &state));
            }
            Err(e) if merged.touched.is_empty() => return Err(e.into()),
            // Files are written: keep them, so the step records what changed, and stop.
            Ok(WorkspaceFsReply::NotRunning(state)) => {
                failed.push(PatchProblem {
                    code: "not_running".into(),
                    message: format!("the machine is {state}"),
                    path: Some(path),
                    ..PatchProblem::default()
                });
                break;
            }
            Err(e) => {
                failed.push(PatchProblem {
                    code: "provider_failed".into(),
                    message: e.to_string(),
                    path: Some(path),
                    ..PatchProblem::default()
                });
                break;
            }
        };
        merged.touched.extend(reply.touched);
        merged.before_snapshots.extend(reply.before_snapshots);
        merged.after_digests.extend(reply.after_digests);
        if let Some(mut problem) = reply.error {
            // The file's call numbered its edits from 0; name the batch's own index.
            problem.edit_index = problem
                .edit_index
                .and_then(|i| indices.get(usize::try_from(i).ok()?).copied())
                .map(|i| i as u64);
            problem.path.get_or_insert(path);
            failed.push(problem);
        }
    }
    merged.applied = !merged.touched.is_empty();
    failed.sort_by_key(|p| p.edit_index);
    Ok((merged, failed))
}

/// Each of `touched`'s digests now, after a verify step that may have changed them, in one
/// call that sends no file's bytes; none when the call fails, so the patch still answers.
pub(super) async fn fresh_digests(
    reached: &Reached,
    op: &OperationContext,
    root: &RunDir,
    touched: &[String],
) -> Option<Vec<AfterDigest>> {
    let request = StatRequest {
        machine: reached.name.clone(),
        root: root.clone(),
        paths: touched.to_vec(),
        include_sha256: true,
        timeout: READ_TIMEOUT,
    };
    match reached.fs.stat(op, request).await {
        Ok(WorkspaceFsReply::Ok(reply)) => Some(
            reply
                .items
                .into_iter()
                .map(|meta| AfterDigest {
                    path: meta.path,
                    exists: meta.exists,
                    sha256: meta.sha256,
                })
                .collect(),
        ),
        _ => None,
    }
}
