//! Bounded `stat`, `list`, and `search` confined to an enrolled `hostdir` root.

use std::collections::BTreeSet;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Component, Path};

use jiff::{SignedDuration, Timestamp};
use sw_compute::Clock;
use sw_compute::workspace_fs::{
    FsMeta, FsProblem, ListReply, ListRequest, SearchMatch, SearchReply, SearchRequest,
};

use crate::fs::{has_forbidden_subpath, is_binary, resolve_path_confined, sha256_tagged};

const DEFAULT_DEPTH: u64 = 1;
const MAX_DEPTH: u64 = 16;
const DEFAULT_ENTRIES: u64 = 1000;
const MAX_ENTRIES: u64 = 20_000;
const DEFAULT_SEARCH_MATCHES: usize = 200;
const MAX_SEARCH_MATCHES: usize = 5000;
const DEFAULT_SEARCH_BYTES: usize = 64 << 10;
const MAX_SEARCH_BYTES: usize = 1 << 20;
const MAX_SEARCH_FILE_BYTES: u64 = 8 << 20;
pub(crate) const DEFAULT_SEARCH_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
const DEFAULT_SKIP: &[&str] = &[".git", "node_modules"];
const SEARCH_DEFAULT_SKIP: &[&str] = &[".git", "node_modules", "target"];

fn meta_kind(ft: std::fs::FileType) -> &'static str {
    if ft.is_file() {
        "file"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_symlink() {
        "symlink"
    } else if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else if ft.is_char_device() {
        "char_device"
    } else if ft.is_block_device() {
        "block_device"
    } else {
        "other"
    }
}

pub(crate) fn stat_one(rel: &str, abs: &Path, include_sha256: bool) -> FsMeta {
    let meta = match std::fs::symlink_metadata(abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return FsMeta {
                path: rel.to_owned(),
                exists: false,
                ..FsMeta::default()
            };
        }
        Err(e) => {
            return FsMeta {
                path: rel.to_owned(),
                error: Some(FsProblem::new("io", e.to_string())),
                ..FsMeta::default()
            };
        }
    };
    let ft = meta.file_type();
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| jiff::Timestamp::try_from(t).ok())
        .map(|ts| ts.as_millisecond());
    let sha256 = if include_sha256 && ft.is_file() {
        std::fs::read(abs).ok().map(|b| sha256_tagged(&b))
    } else {
        None
    };
    FsMeta {
        path: rel.to_owned(),
        exists: true,
        kind: Some(meta_kind(ft).to_owned()),
        size: Some(meta.len()),
        mode: Some(meta.permissions().mode() & 0o7777),
        mtime_ms,
        sha256,
        error: None,
    }
}

pub(crate) fn list_dir(
    canonical_root: &Path,
    base_root: &Path,
    request: &ListRequest,
) -> ListReply {
    let mut reply = ListReply::default();
    let start_dir = match resolve_path_confined(canonical_root, base_root, &request.path, true) {
        Ok(p) => p,
        Err(p) => {
            reply.error = Some(p);
            return reply;
        }
    };
    if !start_dir.is_dir() {
        reply.error = Some(FsProblem::new(
            "not_found",
            format!("directory {} does not exist", request.path),
        ));
        return reply;
    }
    let max_depth = request.depth.unwrap_or(DEFAULT_DEPTH).clamp(1, MAX_DEPTH);
    let max_entries = request
        .max_entries
        .unwrap_or(DEFAULT_ENTRIES)
        .clamp(1, MAX_ENTRIES) as usize;
    let include_hidden = request.include_hidden.unwrap_or(true);
    let skip: BTreeSet<&str> = match &request.skip {
        Some(list) => list.iter().map(String::as_str).collect(),
        None => DEFAULT_SKIP.iter().copied().collect(),
    };
    walk_list(
        canonical_root,
        base_root,
        &start_dir,
        1,
        max_depth,
        max_entries,
        include_hidden,
        &skip,
        &mut reply,
    );
    reply
}

#[expect(
    clippy::too_many_arguments,
    reason = "bounded recursive directory walk avoids duplicating state structs"
)]
fn walk_list(
    canonical_root: &Path,
    base_root: &Path,
    dir: &Path,
    depth: u64,
    max_depth: u64,
    max_entries: usize,
    include_hidden: bool,
    skip: &BTreeSet<&str>,
    reply: &mut ListReply,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = rd.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        let rel = path
            .strip_prefix(base_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let rel_root = path.strip_prefix(canonical_root).unwrap_or(&path);
        if has_forbidden_subpath(rel_root)
            || skip.contains(name_str.as_ref())
            || (!include_hidden && name_str.starts_with('.'))
        {
            reply.skipped.push(rel);
            continue;
        }
        if reply.entries.len() >= max_entries {
            reply.truncated = true;
            return;
        }
        let meta = stat_one(&rel, &path, false);
        let is_dir = meta.kind.as_deref() == Some("directory");
        reply.entries.push(meta);
        if is_dir && depth < max_depth {
            walk_list(
                canonical_root,
                base_root,
                &path,
                depth + 1,
                max_depth,
                max_entries,
                include_hidden,
                skip,
                reply,
            );
            if reply.truncated {
                return;
            }
        }
    }
}

pub(crate) fn search_dir(
    canonical_root: &Path,
    base_root: &Path,
    request: &SearchRequest,
    clock: &dyn Clock,
    deadline: Option<Timestamp>,
) -> SearchReply {
    let mut reply = SearchReply {
        engine: "hostdir-rs".to_owned(),
        ..SearchReply::default()
    };
    if request.pattern.is_empty() {
        reply.error = Some(FsProblem::new(
            "invalid_pattern",
            "pattern must not be empty",
        ));
        return reply;
    }
    let sensitive = request.case_sensitive.unwrap_or(true);
    let needle_lower = request.pattern.to_ascii_lowercase();
    let regex = if request.literal {
        None
    } else {
        let flags = if sensitive { "" } else { "i" };
        match regress::Regex::with_flags(&request.pattern, flags) {
            Ok(re) => Some(re),
            Err(e) => {
                reply.error = Some(FsProblem::new("invalid_pattern", e.to_string()));
                return reply;
            }
        }
    };
    let (includes, excludes) = split_globs(&request.globs);
    let max_matches = request.max_matches.map_or(DEFAULT_SEARCH_MATCHES, |m| {
        m.clamp(1, MAX_SEARCH_MATCHES as u64) as usize
    });
    let max_bytes = request.max_bytes.map_or(DEFAULT_SEARCH_BYTES, |b| {
        b.min(MAX_SEARCH_BYTES as u64) as usize
    });
    let ctx = request.context_lines.unwrap_or(0).min(10) as usize;
    let mut used_bytes = 0usize;
    let mut stack = vec![base_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if deadline.is_some_and(|d| clock.now() >= d) {
            reply.truncated = true;
            return reply;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if deadline.is_some_and(|d| clock.now() >= d) {
                reply.truncated = true;
                return reply;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let path = entry.path();
            let rel_root = path.strip_prefix(canonical_root).unwrap_or(&path);
            if is_security_forbidden_search_path(rel_root, &name_str) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            let rel = path
                .strip_prefix(base_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let is_hidden_or_skipped =
                name_str.starts_with('.') || SEARCH_DEFAULT_SKIP.contains(&name_str.as_ref());
            if ft.is_dir() {
                if !is_hidden_or_skipped || dir_matches_explicit_glob(&rel, &includes) {
                    stack.push(path);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            if is_hidden_or_skipped && !file_matches_explicit_glob(&rel, &name_str, &includes) {
                continue;
            }
            if !matches_split_globs(&rel, &includes, &excludes) {
                continue;
            }
            if meta.len() > MAX_SEARCH_FILE_BYTES {
                reply.truncated = true;
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if is_binary(&bytes) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            reply.files_searched += 1;
            let lines: Vec<&str> = text.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if idx.is_multiple_of(256) && deadline.is_some_and(|d| clock.now() >= d) {
                    reply.truncated = true;
                    return reply;
                }
                let col = if let Some(re) = &regex {
                    re.find(line).map(|m| m.start() + 1)
                } else if sensitive {
                    line.find(&request.pattern).map(|i| i + 1)
                } else {
                    line.to_ascii_lowercase().find(&needle_lower).map(|i| i + 1)
                };
                if let Some(column) = col {
                    let before: Vec<String> = lines[idx.saturating_sub(ctx)..idx]
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect();
                    let after: Vec<String> = lines
                        [(idx + 1).min(lines.len())..(idx + 1 + ctx).min(lines.len())]
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect();
                    let match_bytes = line
                        .len()
                        .saturating_add(before.iter().map(String::len).sum::<usize>())
                        .saturating_add(after.iter().map(String::len).sum::<usize>());
                    if reply.matches.len() >= max_matches
                        || used_bytes.saturating_add(match_bytes) > max_bytes
                    {
                        reply.truncated = true;
                        return reply;
                    }
                    used_bytes = used_bytes.saturating_add(match_bytes);
                    reply.matches.push(SearchMatch {
                        path: rel.clone(),
                        line: (idx + 1) as u64,
                        column: column as u64,
                        text: (*line).to_owned(),
                        context_before: before,
                        context_after: after,
                    });
                }
            }
        }
    }
    reply
}

/// Sensitive paths always blocked in search, even when an explicit caller glob names them.
fn is_security_forbidden_search_path(rel_root: &Path, name: &str) -> bool {
    if has_forbidden_subpath(rel_root) {
        return true;
    }
    if name == ".env" || name.starts_with(".env.") {
        return true;
    }
    let parts: Vec<&str> = rel_root
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    parts.len() >= 2 && parts[..2] == [".git", "objects"]
}

fn split_globs(globs: &[String]) -> (Vec<&str>, Vec<&str>) {
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    for g in globs {
        if let Some(neg) = g.strip_prefix('!') {
            excludes.push(neg);
        } else {
            includes.push(g.as_str());
        }
    }
    (includes, excludes)
}

fn matches_split_globs(rel: &str, includes: &[&str], excludes: &[&str]) -> bool {
    if excludes.iter().any(|p| glob_match(p, rel)) {
        return false;
    }
    includes.is_empty() || includes.iter().any(|p| glob_match(p, rel))
}

fn dir_matches_explicit_glob(rel_dir: &str, includes: &[&str]) -> bool {
    let d_segs: Vec<&str> = rel_dir.split('/').filter(|s| !s.is_empty()).collect();
    if d_segs.is_empty() {
        return false;
    }
    for pat in includes {
        if !pat.contains('/') {
            continue;
        }
        let p_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        if p_segs.is_empty() || p_segs[0] == "**" {
            continue;
        }
        let mut matched = true;
        for (i, d_seg) in d_segs.iter().enumerate() {
            let Some(p_seg) = p_segs.get(i) else {
                matched = false;
                break;
            };
            if *p_seg == "**" {
                break;
            }
            if !glob_match_inner(p_seg.as_bytes(), d_seg.as_bytes()) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

fn file_matches_explicit_glob(rel: &str, name: &str, includes: &[&str]) -> bool {
    includes.iter().any(|pat| {
        if pat.contains('/') {
            glob_match(pat, rel)
        } else {
            name.starts_with('.') && glob_match_inner(pat.as_bytes(), name.as_bytes())
        }
    })
}

fn glob_match(pat: &str, text: &str) -> bool {
    let file_name = Path::new(text)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(text);
    let target = if pat.contains('/') { text } else { file_name };
    glob_match_inner(pat.as_bytes(), target.as_bytes())
}

fn glob_match_inner(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            while pi < pat.len() && pat[pi] == b'*' {
                pi += 1;
            }
            star_p = Some(pi);
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}
