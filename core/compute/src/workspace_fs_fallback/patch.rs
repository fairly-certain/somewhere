//! `patch` in two phases: every edit is validated against the files as read, and nothing is
//! written unless all pass. Then each changed file is written to a sibling temporary file and
//! renamed into place, after the guest checks the file still has the digest read.

use std::collections::BTreeMap;

use crate::error::ProviderError;
use crate::identity::MachineState;
use crate::workspace_fs::{
    AfterDigest, BeforeSnapshot, ContextLine, EditOp, FsMeta, PatchProblem, PatchReply,
    PatchRequest, SNAPSHOT_LIMIT, WorkspaceFsReply,
};

use super::read::{is_binary, line_starts, load};
use super::{
    Call, MAX_CONCURRENT, NO_LINKS, ROOT_ESCAPE_EXIT, check_path, hex_digest,
    map_bounded_drain_on_err, meta, ran, tagged, try_map_bounded,
};

const MAX_REPORTED_LINES: usize = 50;
const NEAREST: usize = 3;

/// Parameters: relative path, make parents (1), expected SHA-256 hex (empty: file must not
/// exist), preserved octal mode (empty: default umask), sync (1), and expected `size|mode|mtime`
/// signature (empty: none). Standard input is the new content. Stages into an exclusively
/// created sibling temp file (`mktemp`), re-checks symlink confinement, digest and metadata
/// immediately before commit rename (or atomic `ln` for new files), and preserves mode. Exits 7
/// on symlink escape, 8 when the parent directory is missing, 9 when the file changed.
const WRITE_BODY: &str = r#"set -e; raw=$1; no_links "$raw" || exit 7; p="./$raw"; d=$(dirname -- "$p"); if [ "$2" = 1 ]; then mkdir -p -- "$d"; fi; no_links "$raw" || exit 7; [ -d "$d" ] || exit 8; if [ -n "$3" ]; then [ ! -L "$p" ] && [ -f "$p" ] && [ "$(sha256sum < "$p" | cut -c1-64)" = "$3" ] || exit 9; if [ -n "$6" ]; then [ "$(stat -c '%s|%a|%Y' -- "$p" 2>/dev/null)" = "$6" ] || exit 9; fi; elif [ -e "$p" ] || [ -L "$p" ]; then exit 9; fi; t=$(mktemp "$d/.sw-patch.XXXXXXXXXX"); trap 'rm -f -- "$t"' EXIT; cat > "$t"; if [ -n "$4" ]; then chmod "$4" "$t"; else u=$(umask); chmod "$(printf '%04o' $((0666 & ~0$u)))" "$t"; fi; if [ "$5" = 1 ]; then sync -- "$t" 2>/dev/null || sync; fi; no_links "$raw" || exit 7; if [ -n "$3" ]; then [ ! -L "$p" ] && [ -f "$p" ] && [ "$(sha256sum < "$p" | cut -c1-64)" = "$3" ] || exit 9; if [ -n "$6" ]; then [ "$(stat -c '%s|%a|%Y' -- "$p" 2>/dev/null)" = "$6" ] || exit 9; fi; mv -f -- "$t" "$p"; else ln -- "$t" "$p" 2>/dev/null || { if [ -e "$p" ] || [ -L "$p" ]; then exit 9; fi; exit 1; }; rm -f -- "$t"; fi"#;

/// Parameters: relative path, expected SHA-256 hex, and expected `size|mode|mtime` signature.
/// Exits 7 on symlink escape, 9 when the file changed.
const DELETE_BODY: &str = r#"set -e; raw=$1; no_links "$raw" || exit 7; p="./$raw"; [ ! -L "$p" ] && [ -f "$p" ] && [ "$(sha256sum < "$p" | cut -c1-64)" = "$2" ] || exit 9; if [ -n "$3" ]; then [ "$(stat -c '%s|%a|%Y' -- "$p" 2>/dev/null)" = "$3" ] || exit 9; fi; rm -f -- "$p""#;

type Refused = Box<PatchProblem>;

fn error(code: &str, path: &str, message: impl Into<String>) -> Refused {
    Box::new(PatchProblem {
        code: code.to_owned(),
        message: message.into(),
        path: Some(path.to_owned()),
        ..PatchProblem::default()
    })
}

/// A file as the batch found it.
struct Original {
    data: Option<Vec<u8>>,
    mode: Option<u32>,
    size: Option<u64>,
    mtime_s: Option<i64>,
}

impl Original {
    fn meta_sig(&self) -> String {
        match (self.size, self.mode, self.mtime_s) {
            (Some(size), Some(mode), Some(mtime_s)) => format!("{size}|{mode:o}|{mtime_s}"),
            _ => String::new(),
        }
    }
}

fn refused(index: usize, problem: PatchProblem) -> WorkspaceFsReply<PatchReply> {
    WorkspaceFsReply::Ok(PatchReply {
        error: Some(PatchProblem {
            edit_index: Some(index as u64),
            ..problem
        }),
        ..PatchReply::default()
    })
}

fn same_digest(expected: &str, actual: &str) -> bool {
    let bare = |d: &str| {
        let d = d.trim();
        d.strip_prefix("sha256:").unwrap_or(d).to_ascii_lowercase()
    };
    bare(expected) == bare(actual)
}

fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(dir, _)| dir)
}

pub(super) async fn patch(
    call: &Call<'_>,
    request: &PatchRequest,
) -> Result<WorkspaceFsReply<PatchReply>, ProviderError> {
    let mut paths: Vec<String> = Vec::new();
    let mut stat_paths: Vec<String> = Vec::new();
    for (index, edit) in request.edits.iter().enumerate() {
        if let Err(p) = check_path(&edit.path) {
            ran!(call.probe_running().await?);
            return Ok(refused(index, *error(&p.code, &edit.path, p.message)));
        }
        if !paths.contains(&edit.path) {
            paths.push(edit.path.clone());
            stat_paths.push(edit.path.clone());
        }
        if let (
            EditOp::WriteFile {
                create_parents: false,
                ..
            },
            Some(dir),
        ) = (&edit.op, parent(&edit.path))
            && !stat_paths.iter().any(|p| p == dir)
        {
            stat_paths.push(dir.to_owned());
        }
    }
    let metas: BTreeMap<String, FsMeta> = ran!(meta::stat(call, &stat_paths, false).await?)
        .into_iter()
        .map(|m| (m.path.clone(), m))
        .collect();
    let first_edit = |path: &str| {
        request
            .edits
            .iter()
            .position(|e| e.path == path)
            .unwrap_or(0)
    };
    enum PreloadAbort {
        Provider(ProviderError),
        NotRunning(MachineState),
    }
    let mut to_load: Vec<&str> = Vec::new();
    let mut meta_refusal: Option<(usize, PatchProblem)> = None;
    for path in &paths {
        let meta = metas.get(path).cloned().unwrap_or_default();
        match (meta.exists, meta.kind.as_deref(), meta.error) {
            (_, _, Some(p)) => {
                meta_refusal = Some((first_edit(path), *error(&p.code, path, p.message)));
                break;
            }
            (false, _, None) => {}
            (true, Some("file"), None) => to_load.push(path.as_str()),
            (true, _, None) => {
                let message = format!("{path} is not a regular file");
                meta_refusal = Some((first_edit(path), *error("not_regular", path, message)));
                break;
            }
        }
    }
    let loaded_files = match try_map_bounded(to_load.clone(), MAX_CONCURRENT, |path| async move {
        match load(call, path).await {
            Ok(Ok(loaded)) => Ok(loaded),
            Ok(Err(state)) => Err(PreloadAbort::NotRunning(state)),
            Err(err) => Err(PreloadAbort::Provider(err)),
        }
    })
    .await
    {
        Ok(loaded) => loaded,
        Err(PreloadAbort::NotRunning(state)) => return Ok(WorkspaceFsReply::NotRunning(state)),
        Err(PreloadAbort::Provider(err)) => return Err(err),
    };
    let mut loaded_by_path: BTreeMap<&str, Option<Vec<u8>>> = BTreeMap::new();
    for (path, loaded) in to_load.into_iter().zip(loaded_files) {
        match loaded {
            Ok(data) => {
                loaded_by_path.insert(path, data);
            }
            Err(p) => {
                return Ok(refused(first_edit(path), *error(&p.code, path, p.message)));
            }
        }
    }
    if let Some((index, problem)) = meta_refusal {
        return Ok(refused(index, problem));
    }
    let mut originals: BTreeMap<String, Original> = BTreeMap::new();
    for path in &paths {
        let meta = metas.get(path).cloned().unwrap_or_default();
        let data = loaded_by_path.remove(path.as_str()).flatten();
        originals.insert(
            path.clone(),
            Original {
                data,
                mode: meta.mode,
                size: meta.size,
                mtime_s: meta.mtime_ms.map(|ms| ms / 1000),
            },
        );
    }
    let mut current: BTreeMap<&str, Option<Vec<u8>>> = originals
        .iter()
        .map(|(path, o)| (path.as_str(), o.data.clone()))
        .collect();
    for (index, edit) in request.edits.iter().enumerate() {
        let path = edit.path.as_str();
        let original = originals.get(path).and_then(|o| o.data.as_deref());
        if let Some(expected) = &edit.expected_sha256 {
            let actual = original.map(tagged);
            if !actual.as_deref().is_some_and(|a| same_digest(expected, a)) {
                let found = actual.unwrap_or_else(|| "a missing file".into());
                let message = format!("{path} is {found}, not {expected}; read it again");
                return Ok(refused(index, *error("stale_digest", path, message)));
            }
        }
        if let (
            EditOp::WriteFile {
                create_parents: false,
                ..
            },
            Some(dir),
        ) = (&edit.op, parent(path))
            && !metas
                .get(dir)
                .is_some_and(|m| m.kind.as_deref() == Some("directory"))
        {
            let message = format!("{dir} does not exist and create_parents is false");
            return Ok(refused(index, *error("parent_not_found", path, message)));
        }
        let now = current.get(path).cloned().flatten();
        match apply(&edit.op, now.as_deref(), path) {
            Ok(next) => {
                current.insert(path, next);
            }
            Err(problem) => return Ok(refused(index, *problem)),
        }
    }
    commit(call, request, &paths, &originals, &current).await
}

struct PendingWrite {
    path: String,
    snapshot: BeforeSnapshot,
    after: AfterDigest,
    expected: String,
    meta_sig: String,
    mode: Option<u32>,
    parents: bool,
    bytes: Option<Vec<u8>>,
}

async fn commit(
    call: &Call<'_>,
    request: &PatchRequest,
    paths: &[String],
    originals: &BTreeMap<String, Original>,
    current: &BTreeMap<&str, Option<Vec<u8>>>,
) -> Result<WorkspaceFsReply<PatchReply>, ProviderError> {
    let limit = request.return_before_bytes_limit.unwrap_or(SNAPSHOT_LIMIT);
    let mut kept = 0u64;
    let mut pending = Vec::new();
    for path in paths {
        let (Some(original), Some(next)) = (originals.get(path), current.get(path.as_str())) else {
            continue;
        };
        if original.data == *next {
            continue;
        }
        let before = original.data.as_deref();
        let fits = before.is_some_and(|b| kept + b.len() as u64 <= limit);
        if fits {
            kept += before.map_or(0, |b| b.len() as u64);
        }
        let snapshot = BeforeSnapshot {
            path: path.clone(),
            existed: before.is_some(),
            sha256: before.map(tagged),
            mode: original.mode,
            content: before.filter(|_| fits).map(<[u8]>::to_vec),
            omitted: before.is_some() && !fits,
        };
        let after = AfterDigest {
            path: path.clone(),
            exists: next.is_some(),
            sha256: next.as_deref().map(tagged),
        };
        let expected = before.map(hex_digest).unwrap_or_default();
        let meta_sig = if before.is_some() {
            original.meta_sig()
        } else {
            String::new()
        };
        let parents = request.edits.iter().any(|e| {
            e.path == *path
                && matches!(
                    e.op,
                    EditOp::WriteFile {
                        create_parents: true,
                        ..
                    }
                )
        });
        pending.push(PendingWrite {
            path: path.clone(),
            snapshot,
            after,
            expected,
            meta_sig,
            mode: original.mode,
            parents,
            bytes: next.clone(),
        });
    }
    let fsync = request.fsync;
    let outcomes = map_bounded_drain_on_err(pending, MAX_CONCURRENT, |write| async move {
        let path = write.path.clone();
        let output = match write.bytes {
            Some(bytes) => {
                let args = [
                    path.clone(),
                    if write.parents { "1" } else { "0" }.into(),
                    write.expected,
                    write.mode.map(|m| format!("{m:o}")).unwrap_or_default(),
                    if fsync { "1" } else { "0" }.into(),
                    write.meta_sig,
                ];
                let script = format!("{NO_LINKS} {WRITE_BODY}");
                call.sh("sw-patch", &script, args, Some(bytes)).await
            }
            None => {
                let script = format!("{NO_LINKS} {DELETE_BODY}");
                call.sh(
                    "sw-delete",
                    &script,
                    [path.clone(), write.expected, write.meta_sig],
                    None,
                )
                .await
            }
        };
        let problem = match output {
            Ok(Ok(output)) if output.succeeded() => None,
            Ok(Ok(output)) => Some(match output.status {
                7 | ROOT_ESCAPE_EXIT => error(
                    "escape_refused",
                    &path,
                    format!("{path} traverses or names a symbolic link"),
                ),
                8 => error(
                    "parent_not_found",
                    &path,
                    format!("the parent of {path} is missing"),
                ),
                9 => error(
                    "concurrent_modification",
                    &path,
                    format!("{path} changed after it was read; read it again"),
                ),
                _ => error(
                    "io",
                    &path,
                    format!("writing {path}: {}", output.last_error_line()),
                ),
            }),
            Ok(Err(state)) => Some(error(
                "io",
                &path,
                format!("the machine stopped ({state}) while writing {path}"),
            )),
            Err(failed) => Some(error("io", &path, format!("writing {path}: {failed}"))),
        };
        match problem {
            None => Ok((path, write.snapshot, write.after)),
            Some(problem) => Err(problem),
        }
    })
    .await;
    let mut reply = PatchReply::default();
    for outcome in outcomes.into_iter().flatten() {
        match outcome {
            Ok((path, snapshot, after)) => {
                reply.touched.push(path);
                reply.before_snapshots.push(snapshot);
                reply.after_digests.push(after);
            }
            Err(problem) => {
                if reply.error.is_none() {
                    reply.error = Some(*problem);
                }
            }
        }
    }
    if reply.error.is_none() {
        reply.applied = true;
    }
    Ok(WorkspaceFsReply::Ok(reply))
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut at = 0;
    while !needle.is_empty() && at + needle.len() <= haystack.len() {
        if haystack
            .get(at..)
            .is_some_and(|rest| rest.starts_with(needle))
        {
            found.push(at);
            at += needle.len();
        } else {
            at += 1;
        }
    }
    found
}

fn line_of(data: &[u8], offset: usize) -> u64 {
    data.get(..offset)
        .map_or(0, |d| d.iter().filter(|b| **b == b'\n').count()) as u64
        + 1
}

fn text_only(data: &[u8], path: &str) -> Result<(), Refused> {
    if is_binary(data) || std::str::from_utf8(data).is_err() {
        return Err(error(
            "binary_file",
            path,
            format!("{path} is binary; use write_file"),
        ));
    }
    Ok(())
}

/// The file's new bytes (`None`: deleted) after `op`, or why the edit is refused.
pub(super) fn apply(
    op: &EditOp,
    current: Option<&[u8]>,
    path: &str,
) -> Result<Option<Vec<u8>>, Refused> {
    let existing =
        || current.ok_or_else(|| error("not_found", path, format!("{path} does not exist")));
    match op {
        EditOp::ReplaceExact {
            target,
            replacement,
            expected_matches,
            replace_all,
        } => {
            let data = existing()?;
            text_only(data, path)?;
            if target.is_empty() {
                return Err(error(
                    "invalid_edit",
                    path,
                    "replace_exact needs a non-empty target",
                ));
            }
            let found = find_all(data, target.as_bytes());
            if found.is_empty() {
                return Err(Box::new(PatchProblem {
                    context: nearest(data, target),
                    count: Some(0),
                    ..*error(
                        "target_not_found",
                        path,
                        format!("the target does not occur in {path}"),
                    )
                }));
            }
            let wanted = match (expected_matches, replace_all) {
                (None, true) => found.len() as u64,
                (expected, _) => expected.unwrap_or(1),
            };
            if found.len() as u64 != wanted {
                let code = if found.len() as u64 > wanted {
                    "ambiguous_match"
                } else {
                    "match_count_mismatch"
                };
                let message = format!(
                    "expected {wanted} occurrence(s) of the target, found {}",
                    found.len()
                );
                return Err(Box::new(PatchProblem {
                    count: Some(found.len() as u64),
                    lines: found
                        .iter()
                        .take(MAX_REPORTED_LINES)
                        .map(|at| line_of(data, *at))
                        .collect(),
                    ..*error(code, path, message)
                }));
            }
            let mut out = Vec::with_capacity(data.len() + found.len() * replacement.len());
            let mut copied = 0;
            for at in found {
                out.extend_from_slice(data.get(copied..at).unwrap_or_default());
                out.extend_from_slice(replacement.as_bytes());
                copied = at + target.len();
            }
            out.extend_from_slice(data.get(copied..).unwrap_or_default());
            Ok(Some(out))
        }
        EditOp::ReplaceRange {
            start_line,
            end_line,
            replacement,
        } => {
            let data = existing()?;
            text_only(data, path)?;
            replace_range(data, *start_line, *end_line, replacement, path).map(Some)
        }
        EditOp::WriteFile {
            content, overwrite, ..
        } => {
            if current.is_some() && !overwrite {
                return Err(error(
                    "exists",
                    path,
                    format!("{path} exists and overwrite is false"),
                ));
            }
            Ok(Some(content.clone()))
        }
        EditOp::DeleteFile => existing().map(|_| None),
    }
}

fn replace_range(
    data: &[u8],
    start: u64,
    end: u64,
    replacement: &str,
    path: &str,
) -> Result<Vec<u8>, Refused> {
    let starts = line_starts(data);
    let total = starts.len() as u64;
    if start == 0 || start > total + 1 || end + 1 < start || end > total {
        return Err(error(
            "range_out_of_bounds",
            path,
            format!("lines {start}..={end} do not fit a file of {total} lines"),
        ));
    }
    let line_start = |line: u64| starts.get(line as usize - 1).copied().unwrap_or(data.len());
    let from = line_start(start);
    let to = if end >= start {
        line_start(end + 1)
    } else {
        from
    };
    let mut text = replacement.as_bytes().to_vec();
    let ends_line =
        (to > from && data.get(to - 1) == Some(&b'\n')) || (to == from && from < data.len());
    if !text.is_empty() && !text.ends_with(b"\n") && ends_line {
        text.push(b'\n');
    }
    let mut out = data.get(..from).unwrap_or_default().to_vec();
    if from == data.len() && !data.is_empty() && !data.ends_with(b"\n") && !text.is_empty() {
        out.push(b'\n');
    }
    out.extend_from_slice(&text);
    out.extend_from_slice(data.get(to..).unwrap_or_default());
    Ok(out)
}

/// The lines most like the target's first non-blank line, each with a line either side, or
/// with no line like it the file's first [`HEAD`] lines, so a missed target always shows what
/// the file holds and the next batch can be corrected in one turn.
fn nearest(data: &[u8], target: &str) -> Vec<ContextLine> {
    let near = similar(data, target);
    if !near.is_empty() {
        return near;
    }
    String::from_utf8_lossy(data)
        .lines()
        .take(HEAD)
        .enumerate()
        .map(|(index, text)| ContextLine {
            line: index as u64 + 1,
            text: text.to_owned(),
        })
        .collect()
}

/// How many of a file's first lines a missed target with nothing like it shows.
const HEAD: usize = 5;

/// The lines most like the target's first non-blank line, each with a line either side.
fn similar(data: &[u8], target: &str) -> Vec<ContextLine> {
    let Some(needle) = target.lines().map(str::trim).find(|line| !line.is_empty()) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.lines().collect();
    let common = |line: &str| {
        line.chars()
            .zip(needle.chars())
            .take_while(|(a, b)| a == b)
            .count()
    };
    let mut best: Vec<(usize, usize)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let line = line.trim();
        let score = if line == needle {
            10_000
        } else if !line.is_empty() && (line.contains(needle) || needle.contains(line)) {
            5_000 + line.len().min(needle.len())
        } else {
            common(line)
        };
        if score < needle.chars().count().min(8) {
            continue;
        }
        let at = best
            .iter()
            .position(|(s, _)| *s < score)
            .unwrap_or(best.len());
        best.insert(at, (score, index));
        best.truncate(NEAREST);
    }
    let mut keep = vec![false; lines.len()];
    for (_, index) in best {
        let last = (index + 1).min(lines.len().saturating_sub(1));
        for flag in keep.iter_mut().take(last + 1).skip(index.saturating_sub(1)) {
            *flag = true;
        }
    }
    lines
        .iter()
        .zip(keep)
        .enumerate()
        .filter(|(_, (_, k))| *k)
        .map(|(index, (text, _))| ContextLine {
            line: index as u64 + 1,
            text: (*text).to_owned(),
        })
        .collect()
}
