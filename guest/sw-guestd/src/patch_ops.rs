//! One `fs.patch` edit applied to a file's bytes in memory, with the diagnostics an agent
//! needs to fix a refused edit on its next turn: every match's line for an ambiguous target,
//! and the nearest lines to a target that was not found.

use crate::fs_read::{MAX_FILE_BYTES, is_binary, line_starts};
use sw_guest_protocol::wire::{ContextLine, EditOp, PatchError};

const MAX_REPORTED_LINES: usize = 50;
const NEAREST: usize = 3;

/// A refused edit, boxed: the diagnostics make it large.
pub(crate) type Refused = Box<PatchError>;

pub(crate) fn error(code: &str, path: &str, message: impl Into<String>) -> Refused {
    Box::new(PatchError {
        path: Some(path.to_owned()),
        ..PatchError::new(code, message)
    })
}

/// Calls `found` with the offset of each non-overlapping occurrence of `needle`, in order,
/// until it returns false. Text is searched with std's linear-time string search; only bytes
/// that are not UTF-8 fall back to a byte-by-byte scan.
pub(crate) fn each_match(haystack: &[u8], needle: &str, mut found: impl FnMut(usize) -> bool) {
    if needle.is_empty() || needle.len() > haystack.len() {
        return;
    }
    if let Ok(text) = std::str::from_utf8(haystack) {
        for (at, _) in text.match_indices(needle) {
            if !found(at) {
                return;
            }
        }
        return;
    }
    let needle = needle.as_bytes();
    let mut at = 0;
    while at + needle.len() <= haystack.len() {
        if haystack[at..].starts_with(needle) {
            if !found(at) {
                return;
            }
            at += needle.len();
        } else {
            at += 1;
        }
    }
}

/// The offsets of the first `limit` non-overlapping occurrences of `needle`.
pub(crate) fn find_first(haystack: &[u8], needle: &str, limit: usize) -> Vec<usize> {
    let mut found = Vec::new();
    each_match(haystack, needle, |at| {
        found.push(at);
        found.len() < limit
    });
    found
}

fn line_of(data: &[u8], offset: usize) -> u64 {
    data[..offset].iter().filter(|b| **b == b'\n').count() as u64 + 1
}

/// The file's new bytes (`None`: deleted) after `op`, or why the edit is refused.
pub(crate) fn apply(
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
            let mut count = 0u64;
            each_match(data, target, |_| {
                count += 1;
                true
            });
            if count == 0 {
                return Err(Box::new(PatchError {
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
                (None, true) => count,
                (expected, _) => expected.unwrap_or(1),
            };
            if count != wanted {
                let code = if count > wanted {
                    "ambiguous_match"
                } else {
                    "match_count_mismatch"
                };
                return Err(Box::new(PatchError {
                    count: Some(count),
                    lines: find_first(data, target, MAX_REPORTED_LINES)
                        .into_iter()
                        .map(|at| line_of(data, at))
                        .collect(),
                    ..*error(
                        code,
                        path,
                        format!("expected {wanted} occurrence(s) of the target, found {count}"),
                    )
                }));
            }
            // The size is known before anything is allocated: refuse what could not be written.
            let size = (data.len() as u64 - count * target.len() as u64)
                .saturating_add(count.saturating_mul(replacement.len() as u64));
            if size > MAX_FILE_BYTES {
                return Err(error(
                    "too_large",
                    path,
                    format!("the edit makes {path} over {MAX_FILE_BYTES} bytes"),
                ));
            }
            let mut out = Vec::with_capacity(size as usize);
            let mut copied = 0;
            each_match(data, target, |at| {
                out.extend_from_slice(&data[copied..at]);
                out.extend_from_slice(replacement.as_bytes());
                copied = at + target.len();
                true
            });
            out.extend_from_slice(&data[copied..]);
            Ok(Some(out))
        }
        EditOp::ReplaceRange {
            start_line,
            end_line,
            replacement,
        } => {
            let data = existing()?;
            text_only(data, path)?;
            Ok(Some(replace_range(
                data,
                *start_line,
                *end_line,
                replacement,
                path,
            )?))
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

fn text_only(data: &[u8], path: &str) -> Result<(), Refused> {
    if is_binary(data) {
        return Err(error(
            "binary_file",
            path,
            format!("{path} is binary; use write_file"),
        ));
    }
    Ok(())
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
    let ends_line = (to > from && data[to - 1] == b'\n') || (to == from && from < data.len());
    if !text.is_empty() && !text.ends_with(b"\n") && ends_line {
        text.push(b'\n');
    }
    let mut out = data[..from].to_vec();
    if from == data.len() && !data.is_empty() && !data.ends_with(b"\n") && !text.is_empty() {
        out.push(b'\n');
    }
    out.extend_from_slice(&text);
    out.extend_from_slice(&data[to..]);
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
    // The best few (score, line index), best first; ties keep the earlier line.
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
        keep[index.saturating_sub(1)..=last].fill(true);
    }
    let picked = keep
        .iter()
        .enumerate()
        .filter(|(_, k)| **k)
        .map(|(index, _)| index);
    picked
        .into_iter()
        .map(|index| ContextLine {
            line: index as u64 + 1,
            text: lines[index].to_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exact(target: &str, replacement: &str, expected: Option<u64>, all: bool) -> EditOp {
        EditOp::ReplaceExact {
            target: target.into(),
            replacement: replacement.into(),
            expected_matches: expected,
            replace_all: all,
        }
    }

    fn range(start: u64, end: u64, replacement: &str) -> EditOp {
        EditOp::ReplaceRange {
            start_line: start,
            end_line: end,
            replacement: replacement.into(),
        }
    }

    fn text(op: &EditOp, data: &str) -> Result<String, Refused> {
        apply(op, Some(data.as_bytes()), "f").map(|out| String::from_utf8(out.unwrap()).unwrap())
    }

    #[test]
    fn exact_replacement_counts_matches() {
        assert_eq!(text(&exact("b", "B", None, false), "abc").unwrap(), "aBc");
        let ambiguous = text(&exact("x", "y", None, false), "x\nz\nx\n").unwrap_err();
        assert_eq!(
            (ambiguous.code.as_str(), ambiguous.count),
            ("ambiguous_match", Some(2))
        );
        assert_eq!(ambiguous.lines, [1, 3]);
        assert_eq!(
            text(&exact("x", "y", None, true), "x\nz\nx\n").unwrap(),
            "y\nz\ny\n"
        );
        assert_eq!(text(&exact("x", "y", Some(2), false), "xx").unwrap(), "yy");
        let short = text(&exact("x", "y", Some(3), false), "xx").unwrap_err();
        assert_eq!(short.code, "match_count_mismatch");
        assert_eq!(find_first(b"aaaa", "aa", 10), [0, 2]);
        assert_eq!(find_first(b"a\xffaa\xffaa", "aa", 10), [2, 5]);
        assert_eq!(
            text(&exact("", "y", None, false), "x").unwrap_err().code,
            "invalid_edit"
        );
    }

    #[test]
    fn a_replacement_past_the_size_limit_is_refused_before_it_is_built() {
        // 1 MiB of one-byte matches, each made 64 bytes: 64 MiB, over the 32 MiB file limit.
        let data = vec![b'x'; 1 << 20];
        let grow = exact("x", &"y".repeat(64), None, true);
        let refused = apply(&grow, Some(&data), "f").unwrap_err();
        assert_eq!(refused.code, "too_large");
        // Many matches report only the first lines, without a list of every offset.
        let ambiguous = apply(&exact("x", "y", None, false), Some(&data), "f").unwrap_err();
        assert_eq!(ambiguous.count, Some(1 << 20));
        assert_eq!(ambiguous.lines.len(), MAX_REPORTED_LINES);
    }

    #[test]
    fn a_missed_target_reports_the_nearest_lines() {
        let file = "fn main() {\n    let status = ready();\n    println!(\"{status}\");\n}\n";
        let missed = text(&exact("let status = ready ();", "x", None, false), file).unwrap_err();
        assert_eq!(missed.code, "target_not_found");
        let lines: Vec<u64> = missed.context.iter().map(|c| c.line).collect();
        assert!(lines.contains(&2), "{:?}", missed.context);
        assert_eq!(missed.context[1].text, "    let status = ready();");
        // With no line like the target, the file's first lines.
        let unlike = text(&exact("zzz qqq", "x", None, false), file).unwrap_err();
        let head: Vec<u64> = unlike.context.iter().map(|c| c.line).collect();
        assert_eq!(head, [1, 2, 3, 4], "{:?}", unlike.context);
    }

    #[test]
    fn line_ranges_replace_insert_and_append() {
        let file = "a\nb\nc\n";
        assert_eq!(text(&range(2, 2, "B"), file).unwrap(), "a\nB\nc\n");
        assert_eq!(text(&range(2, 3, ""), file).unwrap(), "a\n");
        assert_eq!(text(&range(2, 1, "new"), file).unwrap(), "a\nnew\nb\nc\n");
        assert_eq!(text(&range(4, 3, "d"), file).unwrap(), "a\nb\nc\nd");
        assert_eq!(text(&range(2, 2, "x"), "a\nb").unwrap(), "a\nx");
        assert_eq!(text(&range(2, 1, "x"), "a").unwrap(), "a\nx");
        for (start, end) in [(0, 0), (5, 4), (2, 4), (3, 1)] {
            assert_eq!(
                text(&range(start, end, "x"), file).unwrap_err().code,
                "range_out_of_bounds"
            );
        }
    }

    #[test]
    fn whole_file_ops_respect_existence_and_binary_content() {
        let write = |overwrite| EditOp::WriteFile {
            content: b"new".to_vec(),
            create_parents: false,
            overwrite,
        };
        assert_eq!(
            apply(&write(false), None, "f").unwrap(),
            Some(b"new".to_vec())
        );
        assert_eq!(
            apply(&write(false), Some(b"old"), "f").unwrap_err().code,
            "exists"
        );
        assert_eq!(apply(&EditOp::DeleteFile, Some(b"x"), "f").unwrap(), None);
        assert_eq!(
            apply(&EditOp::DeleteFile, None, "f").unwrap_err().code,
            "not_found"
        );
        let binary = apply(&exact("a", "b", None, false), Some(b"a\0"), "f").unwrap_err();
        assert_eq!(binary.code, "binary_file");
    }
}
