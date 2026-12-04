//! `read` over `cat`: each item's whole file comes back once, and its digest, line range and
//! budget are worked out here as a native kind works them out in the guest.

use crate::error::ProviderError;
use crate::identity::MachineState;
use crate::workspace_fs::{
    FsProblem, READ_HARD_CAP_BYTES, READ_ITEM_BYTES, READ_TOTAL_BYTES, ReadItem, ReadReply,
    ReadRequest, ReadResult, WorkspaceFsReply,
};

use super::{
    Call, MAX_CONCURRENT, NO_LINKS, ROOT_CD_FAILED_EXIT, ROOT_ESCAPE_EXIT, ROOT_NOT_DIR_EXIT,
    check_path, io_problem, ran, tagged, try_map_bounded,
};

/// A NUL byte in this prefix marks a file binary, as git and rg judge it.
const BINARY_PROBE: usize = 8000;

/// Exits 3 for a directory, 4 for a missing path, 5 for one that is not a regular file, 6 for
/// one the user cannot read and 7 for a symbolic link traversal or target; otherwise prints the
/// file, prefixed with `./` so a filename `-` is never read as stdin.
const LOAD: &str = r#"no_links "$1" || exit 7; p="./$1"; if [ -d "$p" ]; then exit 3; elif [ ! -e "$p" ]; then exit 4; elif [ ! -f "$p" ]; then exit 5; elif [ ! -r "$p" ]; then exit 6; fi; exec cat -- "$p""#;

/// A file's bytes, `None` when it does not exist, or why it cannot be read.
pub(super) type Loaded = Result<Option<Vec<u8>>, FsProblem>;

/// Reads one file whole through the instance's executor.
pub(super) async fn load(
    call: &Call<'_>,
    path: &str,
) -> Result<Result<Loaded, MachineState>, ProviderError> {
    if let Err(problem) = check_path(path) {
        return Ok(Ok(Err(problem)));
    }
    let script = format!("{NO_LINKS} {LOAD}");
    let output = match call
        .sh("forge-read", &script, [path.to_owned()], None)
        .await?
    {
        Ok(output) => output,
        Err(state) => return Ok(Err(state)),
    };
    let problem = |code: &str, what: &str| Err(FsProblem::new(code, format!("{path} {what}")));
    Ok(Ok(match output.status {
        0 if output.truncated => problem("too_large", "is larger than the kind returns"),
        0 => Ok(Some(output.stdout)),
        3 => problem("is_directory", "is a directory"),
        4 => Ok(None),
        5 => problem("not_regular", "is not a regular file"),
        6 => problem("permission_denied", "cannot be read by the guest user"),
        7 => problem("escape_refused", "traverses or names a symbolic link"),
        ROOT_ESCAPE_EXIT => Err(FsProblem::new(
            "escape_refused",
            "workspace root traverses or names a symbolic link",
        )),
        ROOT_NOT_DIR_EXIT => Err(FsProblem::new(
            "not_directory",
            "workspace root is not a directory",
        )),
        ROOT_CD_FAILED_EXIT => Err(FsProblem::new("not_found", "workspace root does not exist")),
        _ => Err(io_problem(path, &output)),
    }))
}

enum LoadAbort {
    Provider(ProviderError),
    NotRunning(MachineState),
}

pub(super) async fn read(
    call: &Call<'_>,
    request: &ReadRequest,
) -> Result<WorkspaceFsReply<ReadReply>, ProviderError> {
    let mut budget = request
        .max_total_bytes
        .unwrap_or(READ_TOTAL_BYTES)
        .min(READ_HARD_CAP_BYTES);
    let mut reply = ReadReply::default();
    let probed = request
        .items
        .iter()
        .any(|item| check_path(&item.path).is_ok());
    let paths: Vec<&str> = request.items.iter().map(|i| i.path.as_str()).collect();
    let loaded_items = match try_map_bounded(paths, MAX_CONCURRENT, |path| async move {
        match load(call, path).await {
            Ok(Ok(loaded)) => Ok(loaded),
            Ok(Err(state)) => Err(LoadAbort::NotRunning(state)),
            Err(err) => Err(LoadAbort::Provider(err)),
        }
    })
    .await
    {
        Ok(items) => items,
        Err(LoadAbort::NotRunning(state)) => return Ok(WorkspaceFsReply::NotRunning(state)),
        Err(LoadAbort::Provider(err)) => return Err(err),
    };
    for (item, loaded) in request.items.iter().zip(loaded_items) {
        let (result, used) = slice(item, loaded, budget, request.include_line_numbers);
        budget = budget.saturating_sub(used);
        reply.total_bytes += used;
        reply.items.push(result);
    }
    if !probed {
        ran!(call.probe_running().await?);
    }
    Ok(WorkspaceFsReply::Ok(reply))
}

/// The byte offset at which each line starts.
pub(super) fn line_starts(data: &[u8]) -> Vec<usize> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut starts = vec![0];
    starts.extend(
        data.iter()
            .enumerate()
            .filter(|(_, b)| **b == b'\n')
            .map(|(at, _)| at + 1)
            .filter(|at| *at < data.len()),
    );
    starts
}

pub(super) fn is_binary(data: &[u8]) -> bool {
    data.get(..data.len().min(BINARY_PROBE))
        .is_some_and(|probe| probe.contains(&0))
}

/// The 1-based line holding byte `offset`.
fn line_of(starts: &[usize], offset: usize) -> u64 {
    starts.partition_point(|start| *start <= offset).max(1) as u64
}

fn floor_char(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn ceil_char(text: &str, mut at: usize) -> usize {
    while at < text.len() && !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

fn number_lines(text: &str, first: u64) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for (index, line) in text.split_inclusive('\n').enumerate() {
        out.push_str(&format!("{:>6}\t{line}", first + index as u64));
    }
    out
}

/// One item's result from its file's bytes, and the bytes it spent of `budget`.
pub(super) fn slice(
    item: &ReadItem,
    loaded: Loaded,
    budget: u64,
    numbers: bool,
) -> (ReadResult, u64) {
    let mut result = ReadResult {
        path: item.path.clone(),
        ..ReadResult::default()
    };
    let data = match loaded {
        Ok(Some(data)) => data,
        Ok(None) => {
            result.error = Some(FsProblem::new(
                "not_found",
                format!("{} does not exist", item.path),
            ));
            return (result, 0);
        }
        Err(problem) => {
            result.exists = matches!(
                problem.code.as_str(),
                "is_directory" | "not_regular" | "too_large" | "permission_denied"
            );
            result.error = Some(problem);
            return (result, 0);
        }
    };
    result.exists = true;
    result.size = Some(data.len() as u64);
    result.sha256 = Some(tagged(&data));
    let text = match std::str::from_utf8(&data) {
        Ok(text) if !is_binary(&data) => text,
        _ => {
            result.error = Some(FsProblem::new(
                "binary_file",
                format!("{} is binary or not UTF-8; read its digest only", item.path),
            ));
            return (result, 0);
        }
    };
    let starts = line_starts(&data);
    let total = starts.len() as u64;
    result.total_lines = Some(total);
    let (start, end) = match item.byte_offset {
        Some(offset) => (
            ceil_char(
                text,
                usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(text.len()),
            ),
            text.len(),
        ),
        None => {
            let first = item.start_line.unwrap_or(1).max(1);
            let last = item.end_line.unwrap_or(total).min(total);
            if total == 0 {
                (0, 0)
            } else if first > total || last < first {
                result.error = Some(FsProblem::new(
                    "range_out_of_bounds",
                    format!("lines {first}..={last} are outside 1..={total}"),
                ));
                return (result, 0);
            } else {
                let at = |line: u64| starts.get(line as usize).copied();
                (at(first - 1).unwrap_or(0), at(last).unwrap_or(text.len()))
            }
        }
    };
    let limit = item
        .max_bytes
        .unwrap_or(READ_ITEM_BYTES)
        .min(READ_HARD_CAP_BYTES)
        .min(budget) as usize;
    let mut cut = end;
    if end - start > limit {
        let hard = floor_char(text, start + limit);
        // Whole lines while any fit; otherwise as many whole characters as fit.
        cut = match text.get(start..hard).and_then(|span| span.rfind('\n')) {
            Some(at) => start + at + 1,
            None => hard,
        };
        result.truncated = true;
        result.next_byte_offset = Some(cut as u64);
    }
    let content = text.get(start..cut).unwrap_or_default();
    if !content.is_empty() {
        let first = line_of(&starts, start);
        result.start_line = Some(first);
        result.end_line = Some(line_of(&starts, cut - 1));
        result.content = if numbers {
            number_lines(content, first)
        } else {
            content.to_owned()
        };
    }
    (result, (cut - start) as u64)
}
