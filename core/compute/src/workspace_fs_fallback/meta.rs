//! `stat` and `list` over `stat -c` and `find -P`, one command each, with symlink confinement,
//! safe `./` prefixing, NUL-delimited listing records and truncation propagation.

use crate::error::ProviderError;
use crate::identity::MachineState;
use crate::workspace_fs::{FsMeta, FsProblem, ListReply, ListRequest, WorkspaceFsReply};

use super::{
    Call, NO_LINKS, NO_PARENT_LINKS, ROOT_CD_FAILED_EXIT, ROOT_ESCAPE_EXIT, ROOT_NOT_DIR_EXIT,
    check_path, io_problem, ran,
};

const MAX_DEPTH: u64 = 16;
const DEFAULT_ENTRIES: u64 = 1000;
const MAX_ENTRIES: u64 = 20_000;
const DEFAULT_SKIP: &[&str] = &[".git", "node_modules"];

/// Prints one line per path after the first parameter: `E` when a parent component is a
/// symlink, `-` for a missing path, `?` for one `stat` could not read, else
/// `type|size|mode|mtime|` and, when the first parameter is 1 and the path is a regular file,
/// its SHA-256. Each operand is prefixed with `./` so `-` is never treated as an option/stdin.
const STAT_BODY: &str = r#"sha=$1; shift; for raw do if ! no_parent_links "$raw"; then printf 'E\n'; continue; fi; p="./$raw"; if [ -e "$p" ] || [ -L "$p" ]; then s=$(stat -c '%F|%s|%a|%Y' -- "$p" 2>/dev/null) || s='?'; h=; if [ "$sha" = 1 ] && [ -f "$p" ] && [ ! -L "$p" ]; then h=$(sha256sum < "$p" 2>/dev/null | cut -c1-64); fi; printf '%s|%s\n' "$s" "$h"; else printf -- '-\n'; fi; done"#;

/// `stat -c %F` / BSD `stat -f %HT`'s words in the kinds a reply names.
fn kind(word: &str) -> &'static str {
    match word {
        "regular file" | "regular empty file" | "Regular File" => "file",
        "directory" | "Directory" => "directory",
        "symbolic link" | "Symbolic Link" => "symlink",
        "fifo" | "Fifo File" => "fifo",
        "socket" | "Socket" => "socket",
        "character special file" | "Character Device" => "char_device",
        "block special file" | "Block Device" => "block_device",
        _ => "other",
    }
}

/// `type|size|mode|mtime` as metadata of `path`.
fn parse_meta(path: &str, line: &str) -> FsMeta {
    let mut meta = FsMeta {
        path: path.to_owned(),
        exists: true,
        ..FsMeta::default()
    };
    let fields: Vec<&str> = line.splitn(4, '|').collect();
    if let [word, size, mode, mtime] = fields.as_slice() {
        meta.kind = Some(kind(word).to_owned());
        meta.size = size.parse().ok();
        meta.mode = u32::from_str_radix(mode, 8).ok();
        meta.mtime_ms = mtime.parse::<i64>().ok().map(|s| s.saturating_mul(1000));
    } else {
        meta.error = Some(FsProblem::new(
            "permission_denied",
            format!("{path} cannot be described by the guest user"),
        ));
    }
    meta
}

/// Metadata of each path, in order. Always verifies running state even on empty or all-invalid
/// path lists.
pub(super) async fn stat(
    call: &Call<'_>,
    paths: &[String],
    sha: bool,
) -> Result<Result<Vec<FsMeta>, MachineState>, ProviderError> {
    let mut items: Vec<FsMeta> = paths
        .iter()
        .map(|path| FsMeta {
            path: path.clone(),
            error: check_path(path).err(),
            ..FsMeta::default()
        })
        .collect();
    let asked: Vec<String> = items
        .iter()
        .filter(|m| m.error.is_none())
        .map(|m| m.path.clone())
        .collect();
    if asked.is_empty() {
        return match call.probe_running().await? {
            Ok(_) => Ok(Ok(items)),
            Err(state) => Ok(Err(state)),
        };
    }
    let script = format!("{NO_LINKS} {NO_PARENT_LINKS} {STAT_BODY}");
    let args = std::iter::once(if sha { "1" } else { "0" }.to_owned()).chain(asked);
    let output = match call.sh("forge-stat", &script, args, None).await? {
        Ok(output) => output,
        Err(state) => return Ok(Err(state)),
    };
    if output.status == ROOT_ESCAPE_EXIT {
        for item in items.iter_mut().filter(|m| m.error.is_none()) {
            item.error = Some(FsProblem::new(
                "escape_refused",
                "workspace root traverses or names a symbolic link",
            ));
        }
        return Ok(Ok(items));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines();
    for item in items.iter_mut().filter(|m| m.error.is_none()) {
        match lines.next() {
            Some("E") => {
                item.error = Some(FsProblem::new(
                    "escape_refused",
                    format!("{} traverses a symbolic link", item.path),
                ));
            }
            Some("-") => {}
            Some(line) => {
                let (fields, hash) = line.rsplit_once('|').unwrap_or((line, ""));
                *item = parse_meta(&item.path, fields);
                if hash.len() == 64 {
                    item.sha256 = Some(format!("sha256:{hash}"));
                }
            }
            None => item.error = Some(io_problem(&item.path, &output)),
        }
    }
    Ok(Ok(items))
}

/// Exits 4 when the target directory is missing, 5 when it is not a directory, and 7 when any
/// component of the target directory is a symlink; then lists it with `find -P` emitting
/// NUL-delimited (`\0`) `E|type|size|mode|mtime|path` or `S|path` records.
///
/// Probes GNU `stat --printf` once up front so Linux/GNU guests emit NUL-delimited records in one
/// batched `stat` process per `find` chunk (zero per-entry shell forks). Guests without GNU
/// `stat --printf` fall back to BSD `stat -f` or a POSIX `stat -c` loop.
const LIST_BODY: &str = r#"raw=$1; d=$2; shift 2; if [ -n "$raw" ]; then no_links "$raw" || exit 7; fi; if [ ! -e "$d" ]; then exit 4; elif [ ! -d "$d" ]; then exit 5; fi; if stat --printf '' -- . >/dev/null 2>&1; then exec find -P "$d" "$@" -exec stat --printf 'E|%F|%s|%a|%Y|%n\0' -- {} +; elif stat -f '%HT' -- . >/dev/null 2>&1; then exec find -P "$d" "$@" -exec sh -c 'for f do s=$(stat -f "%HT|%z|%Lp|%m" -- "$f" 2>/dev/null) || continue; printf "E|%s|%s\0" "$s" "$f"; done' _ {} +; else exec find -P "$d" "$@" -exec sh -c 'for f do s=$(stat -c "%F|%s|%a|%Y" -- "$f" 2>/dev/null) || continue; printf "E|%s|%s\0" "$s" "$f"; done' _ {} +; fi"#;

pub(super) async fn list(
    call: &Call<'_>,
    request: &ListRequest,
) -> Result<WorkspaceFsReply<ListReply>, ProviderError> {
    let mut reply = ListReply::default();
    // Check for absolute paths before trimming trailing slashes so "/" or "/etc" is always
    // refused with `escape_refused` instead of being silently rewritten to a relative path.
    if request.path.starts_with('/') {
        ran!(call.probe_running().await?);
        reply.error = check_path(&request.path).err();
        return Ok(WorkspaceFsReply::Ok(reply));
    }
    let dir = request.path.trim_end_matches('/');
    if !dir.is_empty()
        && let Err(problem) = check_path(dir)
    {
        ran!(call.probe_running().await?);
        reply.error = Some(problem);
        return Ok(WorkspaceFsReply::Ok(reply));
    }
    let start = if dir.is_empty() {
        ".".to_owned()
    } else {
        format!("./{dir}")
    };
    let depth = request.depth.unwrap_or(1).clamp(1, MAX_DEPTH);
    let limit = request
        .max_entries
        .unwrap_or(DEFAULT_ENTRIES)
        .min(MAX_ENTRIES) as usize;
    let skip: Vec<String> = request
        .skip
        .clone()
        .unwrap_or_else(|| DEFAULT_SKIP.iter().map(|s| (*s).to_owned()).collect());
    let mut args = vec![
        dir.to_owned(),
        start,
        "-mindepth".into(),
        "1".into(),
        "-maxdepth".into(),
        depth.to_string(),
    ];
    if !request.include_hidden.unwrap_or(true) {
        args.extend(["-name".into(), ".*".into(), "-prune".into(), "-o".into()]);
    }
    if !skip.is_empty() {
        args.push("(".into());
        for (index, name) in skip.iter().enumerate() {
            if index > 0 {
                args.push("-o".into());
            }
            args.extend(["-name".into(), name.clone()]);
        }
        args.extend([")".into(), "-prune".into()]);
        args.extend(["-exec", "printf", "S|%s\\0", "{}", "+", "-o"].map(String::from));
    }
    let script = format!("{NO_LINKS} {LIST_BODY}");
    let output = ran!(call.sh("forge-list", &script, args, None).await?);
    match output.status {
        0 => {}
        4 => reply.error = Some(FsProblem::new("not_found", format!("{dir} does not exist"))),
        5 => {
            reply.error = Some(FsProblem::new(
                "not_directory",
                format!("{dir} is not a directory"),
            ))
        }
        7 => {
            reply.error = Some(FsProblem::new(
                "escape_refused",
                format!("{dir} traverses or names a symbolic link"),
            ))
        }
        ROOT_ESCAPE_EXIT => {
            reply.error = Some(FsProblem::new(
                "escape_refused",
                "workspace root traverses or names a symbolic link",
            ))
        }
        ROOT_NOT_DIR_EXIT => {
            reply.error = Some(FsProblem::new(
                "not_directory",
                "workspace root is not a directory",
            ))
        }
        ROOT_CD_FAILED_EXIT => {
            reply.error = Some(FsProblem::new("not_found", "workspace root does not exist"))
        }
        _ if output.stdout.is_empty() => reply.error = Some(io_problem(dir, &output)),
        _ => {}
    }
    if output.truncated {
        reply.truncated = true;
    }
    let relative = |path: &str| path.strip_prefix("./").unwrap_or(path).to_owned();
    let complete = match output.stdout.iter().rposition(|b| *b == 0) {
        Some(end) => &output.stdout[..end],
        None => &[],
    };
    if !complete.is_empty() {
        for raw in complete.split(|b| *b == 0) {
            let record = String::from_utf8_lossy(raw);
            if let Some(path) = record.strip_prefix("S|") {
                reply.skipped.push(relative(path));
            } else if let Some(rest) = record.strip_prefix("E|") {
                let fields: Vec<&str> = rest.splitn(5, '|').collect();
                if let [word, size, mode, mtime, path] = fields.as_slice() {
                    let line = format!("{word}|{size}|{mode}|{mtime}");
                    reply.entries.push(parse_meta(&relative(path), &line));
                }
            }
        }
    }
    reply.entries.sort_by(|a, b| a.path.cmp(&b.path));
    reply.skipped.sort();
    if reply.entries.len() > limit {
        reply.entries.truncate(limit);
        reply.truncated = true;
    }
    Ok(WorkspaceFsReply::Ok(reply))
}
