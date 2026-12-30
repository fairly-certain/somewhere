//! C7: per-file non-test `json!(...)` macro ratchet across `clients/cli-*` and `clients/core`.
//!
//! Counts non-test `json!(...)` invocations (excluding `fake.rs`, comments, string literals, and
//! `#[cfg(test)]` items) against `clients/json-args-baseline.json`. Any file exceeding its
//! baseline count or any unlisted file with count > 0 fails loudly.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::GuardError;
use crate::model::{Finding, Severity};

/// Rules evaluated by the `json!` ratchet.
pub const RULES: &[&str] = &["C7"];

/// Relative path to the committed baseline JSON file.
pub const BASELINE_FILE: &str = "clients/json-args-baseline.json";

/// Directories scanned for non-test `json!` invocations.
pub const SCANNED_DIRS: &[&str] = &[
    "clients/cli-admin/src",
    "clients/cli-compute/src",
    "clients/cli-core/src",
    "clients/cli-updater/src",
    "clients/cli-workspace/src",
    "clients/core/src",
];

/// Committed ratchet baseline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonArgsBaseline {
    /// Total allowed `json!` sites across all listed files.
    pub total: usize,
    /// Per-file allowed counts keyed by repo-relative path with forward slashes.
    pub files: BTreeMap<String, usize>,
}

/// Runs C7 against `root`.
pub fn check(root: &Path) -> Result<Vec<Finding>, GuardError> {
    let mut findings = Vec::new();
    let baseline_path = root.join(BASELINE_FILE);
    if !baseline_path.is_file() {
        return Ok(findings);
    }

    let text = std::fs::read_to_string(&baseline_path).map_err(|source| GuardError::Io {
        path: baseline_path.clone(),
        source,
    })?;
    let baseline: JsonArgsBaseline = serde_json::from_str(&text)
        .map_err(|e| GuardError::JsonParse(format!("{BASELINE_FILE}: {e}")))?;

    let counts = scan_repo(root)?;
    for (rel, count) in &counts {
        if *count == 0 {
            continue;
        }
        match baseline.files.get(rel) {
            Some(limit) if count <= limit => {}
            Some(limit) => findings.push(Finding::new(
                "C7",
                "cli-json-args-ratchet",
                Severity::Error,
                rel.clone(),
                format!(
                    "non-test json! count grew from baseline {limit} to {count}; migrate to sw-intent-types instead of adding raw json!"
                ),
            )),
            None => findings.push(Finding::new(
                "C7",
                "cli-json-args-ratchet",
                Severity::Error,
                rel.clone(),
                format!(
                    "unlisted file has {count} non-test json! call(s) (baseline allows 0); use sw-intent-types"
                ),
            )),
        }
    }

    let actual_total: usize = counts.values().sum();
    if actual_total > baseline.total {
        findings.push(Finding::new(
            "C7",
            "cli-json-args-ratchet",
            Severity::Error,
            BASELINE_FILE,
            format!(
                "total non-test json! count {actual_total} exceeds baseline {}",
                baseline.total
            ),
        ));
    }

    Ok(findings)
}

/// Scans all client directories and returns `rel_path -> non_test_json_macro_count`.
pub fn scan_repo(root: &Path) -> Result<BTreeMap<String, usize>, GuardError> {
    let mut counts = BTreeMap::new();
    for dir_rel in SCANNED_DIRS {
        let dir = root.join(dir_rel);
        if !dir.is_dir() {
            continue;
        }
        let mut files: Vec<PathBuf> = WalkDir::new(&dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "rs"))
            .map(|e| e.into_path())
            .collect();
        files.sort();
        for path in files {
            if path.file_name().is_some_and(|n| n == "fake.rs") {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path).map_err(|source| GuardError::Io {
                path: path.clone(),
                source,
            })?;
            if !text.contains("json!") {
                continue;
            }
            let count = count_non_test_json_macros(&text);
            if count > 0 {
                counts.insert(rel, count);
            }
        }
    }
    Ok(counts)
}

/// Counts `json!(...)` / `json![...]` / `json!{...}` invocations outside comments, strings,
/// and `#[cfg(test)]` items.
pub fn count_non_test_json_macros(src: &str) -> usize {
    let b = src.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    let mut count = 0usize;

    while i < len {
        // Line comment
        if b[i] == b'/' && i + 1 < len && b[i + 1] == b'/' {
            i = skip_line_comment(b, i + 2);
            continue;
        }
        // Block comment (supports nesting)
        if b[i] == b'/' && i + 1 < len && b[i + 1] == b'*' {
            i = skip_block_comment(b, i + 2);
            continue;
        }
        // Raw string literal r"..." / r#"..."# / br#"..."#
        if (b[i] == b'r' || (b[i] == b'b' && i + 1 < len && b[i + 1] == b'r'))
            && let Some(next) = try_skip_raw_string(b, i)
        {
            i = next;
            continue;
        }
        // Normal or byte string literal
        if b[i] == b'"' || (b[i] == b'b' && i + 1 < len && b[i + 1] == b'"') {
            let start = if b[i] == b'b' { i + 2 } else { i + 1 };
            i = skip_string(b, start);
            continue;
        }
        // Char literal (skip carefully so lifetimes like `'a` aren't treated as strings)
        if b[i] == b'\''
            && let Some(next) = try_skip_char_lit(b, i)
        {
            i = next;
            continue;
        }
        // Attribute: skip the following item if it is `#[cfg(test)]`
        if b[i] == b'#'
            && let Some(after_attr) = try_match_cfg_test_attr(b, i)
        {
            i = skip_item_after_attr(b, after_attr);
            continue;
        }
        // Identifier token
        if is_ident_start(b[i]) {
            let start = i;
            i += 1;
            while i < len && is_ident_cont(b[i]) {
                i += 1;
            }
            if &b[start..i] == b"json" {
                let mut j = i;
                while j < len && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && b[j] == b'!' {
                    j += 1;
                    while j < len && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < len && matches!(b[j], b'(' | b'[' | b'{') {
                        count += 1;
                        i = j;
                    }
                }
            }
            continue;
        }
        i += 1;
    }

    count
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident_cont(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn skip_line_comment(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(b: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i < b.len() && depth > 0 {
        if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if b[i] == b'*' && i + 1 < b.len() && b[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_string(b: &[u8], mut i: usize) -> usize {
    while i < b.len() {
        if b[i] == b'\\' {
            i = (i + 2).min(b.len());
        } else if b[i] == b'"' {
            return i + 1;
        } else {
            i += 1;
        }
    }
    i
}

fn try_skip_raw_string(b: &[u8], start: usize) -> Option<usize> {
    let mut i = if b[start] == b'b' {
        start + 2
    } else {
        start + 1
    };
    let mut hashes = 0usize;
    while i < b.len() && b[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    i += 1;
    while i < b.len() {
        if b[i] == b'"' {
            let mut ok = true;
            for h in 0..hashes {
                if i + 1 + h >= b.len() || b[i + 1 + h] != b'#' {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(b.len())
}

fn try_skip_char_lit(b: &[u8], start: usize) -> Option<usize> {
    let i = start + 1;
    if i >= b.len() {
        return None;
    }
    if b[i] == b'\\' {
        let mut j = i + 1;
        if j < b.len() && b[j] == b'u' && j + 1 < b.len() && b[j + 1] == b'{' {
            j += 2;
            while j < b.len() && b[j] != b'}' {
                j += 1;
            }
            if j + 1 < b.len() && b[j + 1] == b'\'' {
                return Some(j + 2);
            }
            return None;
        }
        if j + 1 < b.len() && b[j + 1] == b'\'' {
            return Some(j + 2);
        }
        return None;
    }
    if i + 1 < b.len() && b[i + 1] == b'\'' {
        return Some(i + 2);
    }
    None
}

fn try_match_cfg_test_attr(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() || b[i] != b'[' {
        return None;
    }
    let mut j = i + 1;
    let mut depth = 1usize;
    while j < b.len() && depth > 0 {
        match b[j] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if depth != 0 {
        return None;
    }
    let inner = std::str::from_utf8(&b[i + 1..j - 1]).ok()?;
    let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact == "cfg(test)" {
        Some(j)
    } else {
        None
    }
}

fn skip_item_after_attr(b: &[u8], mut i: usize) -> usize {
    let len = b.len();
    let mut brace_depth = 0usize;
    while i < len {
        if b[i] == b'/' && i + 1 < len && b[i + 1] == b'/' {
            i = skip_line_comment(b, i + 2);
            continue;
        }
        if b[i] == b'/' && i + 1 < len && b[i + 1] == b'*' {
            i = skip_block_comment(b, i + 2);
            continue;
        }
        if (b[i] == b'r' || (b[i] == b'b' && i + 1 < len && b[i + 1] == b'r'))
            && let Some(next) = try_skip_raw_string(b, i)
        {
            i = next;
            continue;
        }
        if b[i] == b'"' || (b[i] == b'b' && i + 1 < len && b[i + 1] == b'"') {
            let start = if b[i] == b'b' { i + 2 } else { i + 1 };
            i = skip_string(b, start);
            continue;
        }
        if b[i] == b'\''
            && let Some(next) = try_skip_char_lit(b, i)
        {
            i = next;
            continue;
        }
        match b[i] {
            b'{' => {
                brace_depth += 1;
                i += 1;
            }
            b'}' => {
                i += 1;
                if brace_depth > 0 {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        return i;
                    }
                }
            }
            b';' if brace_depth == 0 => return i + 1,
            _ => i += 1,
        }
    }
    i
}
