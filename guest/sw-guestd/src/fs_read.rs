//! `fs.read` in the workspace worker: a batch of line- or byte-range reads under one byte
//! budget. Each item reports the whole file's SHA-256, so a later `fs.patch` can name it.

use crate::path_guard::{self, Root};
use std::io::Read;
use sw_guest_protocol::sha256;
use sw_guest_protocol::wire::fs_read::{DEFAULT_ITEM_BYTES, DEFAULT_TOTAL_BYTES, HARD_CAP_BYTES};
use sw_guest_protocol::wire::{Problem, ReadItem, ReadRequest, ReadResponse, ReadResult};

/// Files larger than this are refused rather than read into memory.
pub(crate) const MAX_FILE_BYTES: u64 = 32 << 20;
/// A NUL byte in this prefix marks a file binary, as git and rg judge it.
pub(crate) const BINARY_PROBE: usize = 8000;

pub(crate) fn handle(home: &str, request: &ReadRequest) -> Result<ReadResponse, Problem> {
    let root = path_guard::open_root(home, &request.root)?;
    let mut budget = request
        .max_total_bytes
        .unwrap_or(DEFAULT_TOTAL_BYTES)
        .min(HARD_CAP_BYTES);
    let mut response = ReadResponse::default();
    for item in &request.items {
        let (result, used) = read_item(&root, item, budget, request.include_line_numbers);
        budget = budget.saturating_sub(used);
        response.total_bytes += used;
        response.items.push(result);
    }
    Ok(response)
}

/// Reads a whole regular file under the size limit: its bytes and metadata, or the problem.
pub(crate) fn load(
    root: &Root,
    path: &str,
) -> Result<(Vec<u8>, crate::fsys::Stat, String), Problem> {
    let (file, stat, canonical) = root.open_file(path)?;
    if stat.size > MAX_FILE_BYTES {
        return Err(path_guard::problem(
            "too_large",
            format!(
                "{path} is {} bytes; the limit is {MAX_FILE_BYTES}",
                stat.size
            ),
        ));
    }
    let mut data = Vec::with_capacity(stat.size as usize);
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| path_guard::io_problem(&e, path))?;
    Ok((data, stat, canonical))
}

pub(crate) fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(BINARY_PROBE)].contains(&0)
}

/// The byte offset at which each line starts.
pub(crate) fn line_starts(data: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    starts.extend(
        data.iter()
            .enumerate()
            .filter(|(_, b)| **b == b'\n')
            .map(|(at, _)| at + 1)
            .filter(|at| *at < data.len()),
    );
    if data.is_empty() {
        starts.clear();
    }
    starts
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

fn read_item(root: &Root, item: &ReadItem, budget: u64, numbers: bool) -> (ReadResult, u64) {
    let mut result = ReadResult {
        path: item.path.clone(),
        ..ReadResult::default()
    };
    let (data, stat, _) = match load(root, &item.path) {
        Ok(loaded) => loaded,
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
    result.size = Some(stat.size);
    result.sha256 = Some(sha256::tagged(&data));
    let text = match std::str::from_utf8(&data) {
        Ok(text) if !is_binary(&data) => text,
        _ => {
            result.error = Some(path_guard::problem(
                "binary_file",
                format!("{} is binary or not UTF-8; read its digest only", item.path),
            ));
            return (result, 0);
        }
    };
    let starts = line_starts(&data);
    let total = starts.len() as u64;
    result.total_lines = Some(total);
    // The requested span, in bytes.
    let (start, end) = match item.byte_offset {
        Some(offset) => (
            ceil_char(text, (offset as usize).min(text.len())),
            text.len(),
        ),
        None => {
            let first = item.start_line.unwrap_or(1).max(1);
            let last = item.end_line.unwrap_or(total).min(total);
            if total == 0 {
                (0, 0)
            } else if first > total || last < first {
                result.error = Some(path_guard::problem(
                    "range_out_of_bounds",
                    format!("lines {first}..={last} are outside 1..={total}"),
                ));
                return (result, 0);
            } else {
                let end = starts.get(last as usize).copied().unwrap_or(text.len());
                (starts[first as usize - 1], end)
            }
        }
    };
    let limit = item
        .max_bytes
        .unwrap_or(DEFAULT_ITEM_BYTES)
        .min(HARD_CAP_BYTES)
        .min(budget) as usize;
    let mut cut = end;
    if end - start > limit {
        let hard = floor_char(text, start + limit);
        // Whole lines while any fit; otherwise as many whole characters as fit.
        cut = match text[start..hard].rfind('\n') {
            Some(at) => start + at + 1,
            None => hard,
        };
        result.truncated = true;
        result.next_byte_offset = Some(cut as u64);
    }
    let content = &text[start..cut];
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(name: &str) -> (PathBuf, String) {
        let base = std::env::temp_dir().join(format!("forge-read-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        let write = |name: &str, data: &[u8]| std::fs::write(base.join(name), data).unwrap();
        write("lines.txt", b"one\ntwo\nthree\nfour\n");
        write("bin.dat", b"\x7fELF\0\0");
        write("latin1.txt", b"\xe9t\xe9\n");
        write("empty", b"");
        write("wide.txt", "αβγδ\n".as_bytes());
        let display = base.to_str().unwrap().to_owned();
        (base, display)
    }

    fn item(path: &str) -> ReadItem {
        ReadItem {
            path: path.into(),
            ..ReadItem::default()
        }
    }

    #[test]
    fn reads_ranges_with_digests_and_per_item_errors() {
        let (base, root) = fixture("t1");
        let request = ReadRequest {
            root: root.clone(),
            items: vec![
                ReadItem {
                    start_line: Some(2),
                    end_line: Some(3),
                    ..item("lines.txt")
                },
                item("missing.txt"),
                item("bin.dat"),
                item("latin1.txt"),
                item("empty"),
                item("../etc/passwd"),
                ReadItem {
                    start_line: Some(9),
                    ..item("lines.txt")
                },
            ],
            include_line_numbers: true,
            ..ReadRequest::default()
        };
        let response = handle("/", &request).unwrap();
        let items = &response.items;
        assert_eq!(items[0].content, "     2\ttwo\n     3\tthree\n");
        assert_eq!((items[0].start_line, items[0].end_line), (Some(2), Some(3)));
        assert_eq!(items[0].total_lines, Some(4));
        assert_eq!(
            items[0].sha256,
            Some(sha256::tagged(b"one\ntwo\nthree\nfour\n"))
        );
        assert!(!items[0].truncated);
        let codes: Vec<_> = items[1..]
            .iter()
            .map(|i| i.error.as_ref().map(|e| e.code.as_str()))
            .collect();
        assert_eq!(
            codes,
            [
                Some("not_found"),
                Some("binary_file"),
                Some("binary_file"),
                None,
                Some("escape_refused"),
                Some("range_out_of_bounds")
            ]
        );
        assert!(!items[1].exists && items[2].exists && items[2].sha256.is_some());
        assert_eq!(
            (items[4].total_lines, items[4].content.as_str()),
            (Some(0), "")
        );
        assert_eq!(response.total_bytes, 10);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn budgets_truncate_at_line_then_character_boundaries() {
        let (base, root) = fixture("t2");
        let read = |item: ReadItem, total: Option<u64>| {
            let request = ReadRequest {
                root: root.clone(),
                items: vec![item],
                max_total_bytes: total,
                ..ReadRequest::default()
            };
            handle("/", &request).unwrap().items.remove(0)
        };
        let first = read(item("lines.txt"), Some(10));
        assert_eq!(
            (first.content.as_str(), first.truncated),
            ("one\ntwo\n", true)
        );
        assert_eq!(first.next_byte_offset, Some(8));
        let rest = read(
            ReadItem {
                byte_offset: first.next_byte_offset,
                ..item("lines.txt")
            },
            None,
        );
        assert_eq!(
            (rest.content.as_str(), rest.start_line),
            ("three\nfour\n", Some(3))
        );
        // One long line: whole characters only.
        let wide = read(
            ReadItem {
                max_bytes: Some(5),
                ..item("wide.txt")
            },
            None,
        );
        assert_eq!(
            (wide.content.as_str(), wide.next_byte_offset),
            ("αβ", Some(4))
        );
        // A mid-character offset moves to the next character.
        let mid = read(
            ReadItem {
                byte_offset: Some(1),
                ..item("wide.txt")
            },
            None,
        );
        assert_eq!(mid.content, "βγδ\n");
        let _ = std::fs::remove_dir_all(&base);
    }
}
