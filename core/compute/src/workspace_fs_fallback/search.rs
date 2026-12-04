//! `search` over the guest's `rg --json`, or `grep -rn` where `rg` is absent. With `grep`,
//! hidden entries and `node_modules` are dropped and globs applied here, and no context
//! lines are returned.

use serde_json::Value;

use crate::error::ProviderError;
use crate::workspace_fs::{FsProblem, SearchMatch, SearchReply, SearchRequest, WorkspaceFsReply};

use super::{Call, ROOT_CD_FAILED_EXIT, ROOT_ESCAPE_EXIT, ROOT_NOT_DIR_EXIT, io_problem, ran};

const DEFAULT_MATCHES: u64 = 200;
const MAX_MATCHES: u64 = 5000;
const MAX_CONTEXT: u64 = 10;
const DEFAULT_BYTES: u64 = 64 << 10;
const MAX_BYTES: u64 = 1 << 20;
/// Exit status for a guest without `rg`.
const NO_RG: i32 = 200;

const RG: &str = r#"command -v rg >/dev/null 2>&1 || exit 200; exec rg "$@""#;

/// Runs `grep` only on regular files under `.` via `find -P` so symlinks are never followed.
/// `/dev/null` forces `grep` to print the filename even when a batch holds one file.
const GREP_FIND: &str = r#"exec find -P . -type f -exec grep -nI "$@" -- /dev/null {} +"#;

pub(super) async fn search(
    call: &Call<'_>,
    request: &SearchRequest,
) -> Result<WorkspaceFsReply<SearchReply>, ProviderError> {
    let mut reply = SearchReply::default();
    if request.pattern.is_empty() {
        ran!(call.probe_running().await?);
        reply.error = Some(FsProblem::new(
            "invalid_pattern",
            "a search names its pattern",
        ));
        return Ok(WorkspaceFsReply::Ok(reply));
    }
    let max_matches = request
        .max_matches
        .unwrap_or(DEFAULT_MATCHES)
        .clamp(1, MAX_MATCHES) as usize;
    let max_bytes = request.max_bytes.unwrap_or(DEFAULT_BYTES).min(MAX_BYTES) as usize;
    let context = request.context_lines.unwrap_or(0).min(MAX_CONTEXT);
    let insensitive = !request.case_sensitive.unwrap_or(true);
    let mut args: Vec<String> = vec![
        "--json".into(),
        "--no-messages".into(),
        "--no-follow".into(),
        "--no-config".into(),
    ];
    if request.literal {
        args.push("-F".into());
    }
    if insensitive {
        args.push("-i".into());
    }
    if context > 0 {
        args.extend(["-C".into(), context.to_string()]);
    }
    for glob in &request.globs {
        args.extend(["-g".into(), glob.clone()]);
    }
    args.extend([
        "-e".into(),
        request.pattern.clone(),
        "--".into(),
        ".".into(),
    ]);
    let output = ran!(call.sh("forge-search", RG, args, None).await?);
    match output.status {
        ROOT_ESCAPE_EXIT => {
            reply.error = Some(FsProblem::new(
                "escape_refused",
                "workspace root traverses or names a symbolic link",
            ));
            return Ok(WorkspaceFsReply::Ok(reply));
        }
        ROOT_NOT_DIR_EXIT => {
            reply.error = Some(FsProblem::new(
                "not_a_directory",
                "workspace root is not a directory",
            ));
            return Ok(WorkspaceFsReply::Ok(reply));
        }
        ROOT_CD_FAILED_EXIT => {
            reply.error = Some(FsProblem::new("not_found", "workspace root does not exist"));
            return Ok(WorkspaceFsReply::Ok(reply));
        }
        _ => {}
    }
    let (found, files, output_truncated) = match output.status {
        NO_RG => {
            reply.engine = "grep".into();
            let mut args: Vec<String> = vec![if request.literal { "-F" } else { "-E" }.into()];
            if insensitive {
                args.push("-i".into());
            }
            args.extend(["-e".into(), request.pattern.clone()]);
            let grep = ran!(call.sh("forge-grep", GREP_FIND, args, None).await?);
            if grep.status > 1 && grep.stdout.is_empty() {
                reply.error = Some(io_problem("grep", &grep));
            }
            let stdout = if grep.truncated {
                match grep.stdout.iter().rposition(|b| *b == b'\n') {
                    Some(end) => &grep.stdout[..=end],
                    None => &[],
                }
            } else {
                &grep.stdout
            };
            (grep_matches(stdout, request), 0, grep.truncated)
        }
        0 | 1 => {
            reply.engine = "rg".into();
            let (found, files) = rg_matches(&output.stdout, context as usize);
            (found, files, output.truncated)
        }
        _ => {
            reply.engine = "rg".into();
            let (found, files) = rg_matches(&output.stdout, context as usize);
            if found.is_empty() {
                reply.error = Some(io_problem("rg", &output));
            }
            (found, files, output.truncated)
        }
    };
    reply.files_searched = files;
    let mut bytes = 0usize;
    for found in found {
        let size = found.text.len()
            + found.context_before.iter().map(String::len).sum::<usize>()
            + found.context_after.iter().map(String::len).sum::<usize>();
        if reply.matches.len() >= max_matches || bytes + size > max_bytes {
            reply.truncated = true;
            break;
        }
        bytes += size;
        reply.matches.push(found);
    }
    reply.truncated |= output_truncated;
    Ok(WorkspaceFsReply::Ok(reply))
}

fn text_of(value: &Value) -> Option<String> {
    value
        .get("text")
        .and_then(Value::as_str)
        .map(|t| t.trim_end_matches(['\n', '\r']).to_owned())
}

fn relative(path: &str) -> String {
    path.strip_prefix("./").unwrap_or(path).to_owned()
}

/// The matches of `rg --json` output with their context lines, and the files it searched.
pub(super) fn rg_matches(stdout: &[u8], context: usize) -> (Vec<SearchMatch>, u64) {
    let mut matches: Vec<SearchMatch> = Vec::new();
    let mut before: Vec<String> = Vec::new();
    let mut files = 0;
    for line in stdout.split(|b| *b == b'\n') {
        let Ok(event) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let data = &event["data"];
        match event["type"].as_str() {
            Some("begin") => before.clear(),
            Some("match") => {
                let column = data["submatches"]
                    .get(0)
                    .and_then(|m| m["start"].as_u64())
                    .map_or(1, |start| start + 1);
                matches.push(SearchMatch {
                    path: text_of(&data["path"])
                        .map(|p| relative(&p))
                        .unwrap_or_default(),
                    line: data["line_number"].as_u64().unwrap_or(0),
                    column,
                    text: text_of(&data["lines"]).unwrap_or_default(),
                    context_before: std::mem::take(&mut before),
                    context_after: Vec::new(),
                });
            }
            Some("context") => {
                let text = text_of(&data["lines"]).unwrap_or_default();
                let line = data["line_number"].as_u64().unwrap_or(0);
                let path = text_of(&data["path"])
                    .map(|p| relative(&p))
                    .unwrap_or_default();
                match matches.last_mut() {
                    Some(last)
                        if last.path == path
                            && line > last.line
                            && before.is_empty()
                            && last.context_after.len() < context =>
                    {
                        last.context_after.push(text);
                    }
                    _ => before.push(text),
                }
            }
            Some("summary") => {
                files = data["stats"]["searches"].as_u64().unwrap_or(0);
            }
            _ => {}
        }
    }
    (matches, files)
}

/// The matches of `grep -rn` output (`./path:line:text`) that the request's globs select.
pub(super) fn grep_matches(stdout: &[u8], request: &SearchRequest) -> Vec<SearchMatch> {
    let text = String::from_utf8_lossy(stdout);
    text.lines()
        .filter_map(|line| {
            let line = line.strip_prefix("./").unwrap_or(line);
            // The first `:<digits>:` ends the path.
            let mut at = 0;
            loop {
                let colon = at + line.get(at..)?.find(':')?;
                let rest = line.get(colon + 1..)?;
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                if digits > 0 && rest.as_bytes().get(digits) == Some(&b':') {
                    let path = line.get(..colon)?.to_owned();
                    let number = rest.get(..digits)?.parse().ok()?;
                    let text = rest.get(digits + 1..)?.to_owned();
                    return Some((path, number, text));
                }
                at = colon + 1;
            }
        })
        .filter(|(path, _, _)| selected(path, &request.globs))
        .map(|(path, line, text)| {
            let column = if request.literal && request.case_sensitive.unwrap_or(true) {
                text.find(&request.pattern).map_or(1, |at| at as u64 + 1)
            } else {
                1
            };
            SearchMatch {
                path,
                line,
                column,
                text,
                ..SearchMatch::default()
            }
        })
        .collect()
}

/// Whether `path` is searched: no hidden part or `node_modules` unless a glob names it, and
/// selected by the globs as `rg` selects (the last matching glob decides; `!` excludes).
fn selected(path: &str, globs: &[String]) -> bool {
    let named = |part: &str| globs.iter().any(|g| g.contains(part));
    let hidden = path
        .split('/')
        .any(|part| (part.starts_with('.') || part == "node_modules") && !named(part));
    if hidden {
        return false;
    }
    let positive = globs.iter().any(|g| !g.starts_with('!'));
    let mut keep = !positive;
    for glob in globs {
        let (negated, pattern) = match glob.strip_prefix('!') {
            Some(pattern) => (true, pattern),
            None => (false, glob.as_str()),
        };
        let name = path.rsplit('/').next().unwrap_or(path);
        let target = if pattern.contains('/') { path } else { name };
        if glob_match(pattern.as_bytes(), target.as_bytes()) {
            keep = !negated;
        }
    }
    keep
}

/// `*` matches within a path part, `**` across parts, `?` one byte.
pub(super) fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    match pattern {
        [] => text.is_empty(),
        [b'*', b'*', rest @ ..] => {
            let rest = rest.strip_prefix(b"/").unwrap_or(rest);
            (0..=text.len()).any(|at| text.get(at..).is_some_and(|t| glob_match(rest, t)))
        }
        [b'*', rest @ ..] => (0..=text.len())
            .take_while(|at| at == &0 || text.get(at - 1) != Some(&b'/'))
            .any(|at| text.get(at..).is_some_and(|t| glob_match(rest, t))),
        [b'?', rest @ ..] => text.split_first().is_some_and(|(_, t)| glob_match(rest, t)),
        [c, rest @ ..] => text
            .split_first()
            .is_some_and(|(t, tail)| t == c && glob_match(rest, tail)),
    }
}
