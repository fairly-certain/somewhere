//! `fs.read` in the workspace worker: a batch of line- or byte-range reads under one byte
//! budget. Each item reports the whole file's SHA-256, so a later `fs.patch` can name it.
//!
//! File metadata (whole-file SHA-256, text validity, total line count, and 64 KiB line
//! checkpoints) is cached by `(dev, ino, size, mtime_ns, ctime_ns)` in [`fs_stat_cache`], so
//! paging through a large file seeks directly to the requested byte/line range instead of
//! re-reading and re-hashing the whole file on every page.

use crate::fs_stat_cache::{self, ReadMeta};
use crate::path_guard::{self, Root};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
#[cfg(test)]
use sw_guest_protocol::sha256;
use sw_guest_protocol::sha256::Sha256;
use sw_guest_protocol::wire::fs_read::{DEFAULT_ITEM_BYTES, DEFAULT_TOTAL_BYTES, HARD_CAP_BYTES};
use sw_guest_protocol::wire::{Problem, ReadItem, ReadRequest, ReadResponse, ReadResult};

/// Files larger than this are refused rather than read into memory.
pub(crate) const MAX_FILE_BYTES: u64 = 32 << 20;
/// A NUL byte in this prefix marks a file binary, as git and rg judge it.
pub(crate) const BINARY_PROBE: usize = 8000;
/// Streaming buffer and checkpoint spacing for indexed metadata scans.
const SCAN_CHUNK_BYTES: usize = 64 << 10;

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

fn floor_char(text: &[u8], mut at: usize) -> usize {
    at = at.min(text.len());
    while at > 0 && (text[at] & 0xC0) == 0x80 {
        at -= 1;
    }
    at
}

fn ceil_char_len(slice: &[u8]) -> usize {
    let mut skip = 0usize;
    while skip < slice.len() && (slice[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    skip
}

fn number_lines(text: &str, first: u64) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for (index, line) in text.split_inclusive('\n').enumerate() {
        out.push_str(&format!("{:>6}\t{line}", first + index as u64));
    }
    out
}

fn count_newlines(bytes: &[u8]) -> u64 {
    bytes.iter().filter(|b| **b == b'\n').count() as u64
}

fn hex_tagged(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

/// Validates streaming UTF-8 chunks, retaining an incomplete trailing sequence in `pending`.
fn check_utf8_chunk(pending: &mut Vec<u8>, chunk: &[u8], valid: &mut bool) {
    if !*valid {
        return;
    }
    let slice = if pending.is_empty() {
        chunk
    } else {
        pending.extend_from_slice(chunk);
        pending.as_slice()
    };
    match std::str::from_utf8(slice) {
        Ok(_) => pending.clear(),
        Err(err) if err.error_len().is_none() => {
            let tail = slice[err.valid_up_to()..].to_vec();
            pending.clear();
            pending.extend_from_slice(&tail);
        }
        Err(_) => {
            *valid = false;
            pending.clear();
        }
    }
}

/// Scans `file` once in constant memory up to `max_bytes`, returning cached [`ReadMeta`].
fn scan_meta(file: &mut File, size: u64, path: &str) -> Result<ReadMeta, Problem> {
    scan_meta_capped(file, size, MAX_FILE_BYTES, path)
}

fn scan_meta_capped(
    file: &mut File,
    size: u64,
    max_bytes: u64,
    path: &str,
) -> Result<ReadMeta, Problem> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| path_guard::io_problem(&e, path))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];
    let mut pending = Vec::with_capacity(SCAN_CHUNK_BYTES + 4);
    let mut is_valid_utf8 = true;
    let mut has_nul = false;
    let mut offset = 0u64;
    let mut newlines = 0u64;
    let mut last_byte = 0u8;
    let mut checkpoints = Vec::new();
    if size > 0 {
        checkpoints.push((0, 1));
    }
    let mut next_cp = SCAN_CHUNK_BYTES as u64;

    loop {
        let remaining = max_bytes.saturating_add(1).saturating_sub(offset);
        if remaining == 0 {
            return Err(path_guard::problem(
                "too_large",
                format!("{path} grew past the {max_bytes}-byte limit while reading"),
            ));
        }
        let want = (buf.len() as u64).min(remaining) as usize;
        let n = file
            .read(&mut buf[..want])
            .map_err(|e| path_guard::io_problem(&e, path))?;
        if n == 0 {
            break;
        }
        offset = offset.saturating_add(n as u64);
        if offset > max_bytes {
            return Err(path_guard::problem(
                "too_large",
                format!("{path} grew past the {max_bytes}-byte limit while reading"),
            ));
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        if offset.saturating_sub(n as u64) < BINARY_PROBE as u64 {
            let start_off = offset.saturating_sub(n as u64);
            let probe_len = ((BINARY_PROBE as u64) - start_off).min(n as u64) as usize;
            if chunk[..probe_len].contains(&0) {
                has_nul = true;
            }
        }
        check_utf8_chunk(&mut pending, chunk, &mut is_valid_utf8);
        newlines = newlines.saturating_add(count_newlines(chunk));
        last_byte = chunk[n - 1];
        if offset < size && offset >= next_cp {
            let line_at_offset = newlines + 1;
            checkpoints.push((offset, line_at_offset));
            next_cp = offset.saturating_add(SCAN_CHUNK_BYTES as u64);
        }
    }
    if !pending.is_empty() {
        is_valid_utf8 = false;
    }
    let total_lines = if offset == 0 {
        0
    } else if last_byte == b'\n' {
        newlines
    } else {
        newlines + 1
    };
    Ok(ReadMeta {
        sha256_tagged: hex_tagged(&hasher.finish()),
        is_text: !has_nul && is_valid_utf8,
        total_lines,
        checkpoints,
    })
}

fn read_exact_up_to(file: &mut File, buf: &mut [u8], path: &str) -> Result<usize, Problem> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file
            .read(&mut buf[filled..])
            .map_err(|e| path_guard::io_problem(&e, path))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Computes the 1-based line number of byte `offset` by counting `\n` from the nearest checkpoint.
fn line_of_offset(
    file: &mut File,
    checkpoints: &[(u64, u64)],
    offset: u64,
    path: &str,
) -> Result<u64, Problem> {
    if offset == 0 || checkpoints.is_empty() {
        return Ok(1);
    }
    let idx = checkpoints
        .partition_point(|&(cp_off, _)| cp_off <= offset)
        .saturating_sub(1);
    let (mut cur, mut line) = checkpoints[idx];
    if cur == offset {
        return Ok(line);
    }
    file.seek(SeekFrom::Start(cur))
        .map_err(|e| path_guard::io_problem(&e, path))?;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES.min((offset - cur) as usize)];
    while cur < offset {
        let want = (offset - cur).min(buf.len() as u64) as usize;
        let n = read_exact_up_to(file, &mut buf[..want], path)?;
        if n == 0 {
            break;
        }
        line = line.saturating_add(count_newlines(&buf[..n]));
        cur = cur.saturating_add(n as u64);
    }
    Ok(line)
}

/// Finds the byte offset where 1-based line `target_line` begins.
fn offset_of_line(
    file: &mut File,
    checkpoints: &[(u64, u64)],
    target_line: u64,
    file_size: u64,
    path: &str,
) -> Result<u64, Problem> {
    if target_line <= 1 || checkpoints.is_empty() {
        return Ok(0);
    }
    let idx = checkpoints
        .partition_point(|&(_, cp_line)| cp_line < target_line)
        .saturating_sub(1);
    let (mut cur, mut line) = checkpoints[idx];
    let mut buf = [0u8; SCAN_CHUNK_BYTES];
    file.seek(SeekFrom::Start(cur))
        .map_err(|e| path_guard::io_problem(&e, path))?;
    // If the checkpoint landed mid-line on `line == target_line`, scan back isn't needed because
    // partition_point picked the last checkpoint with `cp_line < target_line` (or idx 0 => off 0).
    while line < target_line && cur < file_size {
        let want = (file_size - cur).min(buf.len() as u64) as usize;
        let n = read_exact_up_to(file, &mut buf[..want], path)?;
        if n == 0 {
            break;
        }
        for (i, &b) in buf[..n].iter().enumerate() {
            if b == b'\n' {
                line += 1;
                if line == target_line {
                    return Ok(cur + i as u64 + 1);
                }
            }
        }
        cur = cur.saturating_add(n as u64);
    }
    Ok(cur.min(file_size))
}

enum SliceOutcome {
    Ok(u64),
    Changed,
}

/// Reads from `start` up to `end` (bounded by `limit`) and formats the slice.
fn read_slice(
    file: &mut File,
    meta: &ReadMeta,
    span_range: (u64, u64),
    limit: usize,
    numbers: bool,
    path: &str,
    result: &mut ReadResult,
) -> Result<SliceOutcome, Problem> {
    let (start, end) = span_range;
    if start >= end {
        return Ok(SliceOutcome::Ok(0));
    }
    let span = end - start;
    let over_limit = span > limit as u64;
    let read_len = span.min(limit as u64) as usize;
    file.seek(SeekFrom::Start(start))
        .map_err(|e| path_guard::io_problem(&e, path))?;
    let mut buf = vec![0u8; read_len];
    let got = read_exact_up_to(file, &mut buf, path)?;
    if got < read_len {
        return Ok(SliceOutcome::Changed);
    }

    let cut = if over_limit {
        let hard = if read_len > 0 {
            // Look one byte ahead when checking if `read_len` splits a UTF-8 sequence.
            let mut next = [0u8; 1];
            let peek = file
                .read(&mut next)
                .map_err(|e| path_guard::io_problem(&e, path))?;
            if peek == 1 && (next[0] & 0xC0) == 0x80 {
                floor_char(&buf, buf.len().saturating_sub(1))
            } else {
                buf.len()
            }
        } else {
            buf.len()
        };
        let cut = match buf[..hard].iter().rposition(|&b| b == b'\n') {
            Some(at) => at + 1,
            None => hard,
        };
        result.truncated = true;
        result.next_byte_offset = Some(start + cut as u64);
        cut
    } else {
        buf.len()
    };

    if cut == 0 {
        return Ok(SliceOutcome::Ok(0));
    }
    let content_bytes = &buf[..cut];
    let content = std::str::from_utf8(content_bytes)
        .map_err(|_| path_guard::problem("binary_file", format!("{path} is not valid UTF-8")))?;
    let first = line_of_offset(file, &meta.checkpoints, start, path)?;
    let last = first + count_newlines(&content_bytes[..cut - 1]);
    result.start_line = Some(first);
    result.end_line = Some(last);
    result.content = if numbers {
        number_lines(content, first)
    } else {
        content.to_owned()
    };
    Ok(SliceOutcome::Ok(cut as u64))
}

fn read_item(root: &Root, item: &ReadItem, budget: u64, numbers: bool) -> (ReadResult, u64) {
    for attempt in 0..2 {
        match read_item_once(root, item, budget, numbers) {
            Ok(done) => return done,
            Err(retry) if attempt == 0 && retry => continue,
            Err(_) => {
                return (
                    ReadResult {
                        path: item.path.clone(),
                        exists: true,
                        error: Some(path_guard::problem(
                            "file_changed",
                            format!("{} changed while reading", item.path),
                        )),
                        ..ReadResult::default()
                    },
                    0,
                );
            }
        }
    }
    unreachable!()
}

fn read_item_once(
    root: &Root,
    item: &ReadItem,
    budget: u64,
    numbers: bool,
) -> Result<(ReadResult, u64), bool> {
    let mut result = ReadResult {
        path: item.path.clone(),
        ..ReadResult::default()
    };
    let (mut file, stat, _) = match root.open_file(&item.path) {
        Ok(opened) => opened,
        Err(problem) => {
            result.exists = matches!(
                problem.code.as_str(),
                "is_directory" | "not_regular" | "too_large" | "permission_denied"
            );
            result.error = Some(problem);
            return Ok((result, 0));
        }
    };
    if stat.size > MAX_FILE_BYTES {
        result.exists = true;
        result.error = Some(path_guard::problem(
            "too_large",
            format!(
                "{} is {} bytes; the limit is {MAX_FILE_BYTES}",
                item.path, stat.size
            ),
        ));
        return Ok((result, 0));
    }
    result.exists = true;
    result.size = Some(stat.size);

    let (meta, from_cache) = if let Some(cached) = fs_stat_cache::lookup_read_meta(stat) {
        (cached, true)
    } else {
        let scanned = match scan_meta(&mut file, stat.size, &item.path) {
            Ok(m) => m,
            Err(problem) => {
                result.error = Some(problem);
                return Ok((result, 0));
            }
        };
        (scanned, false)
    };

    let finish_cache = |file: &File| -> bool {
        let Ok(post_stat) = crate::fsys::fstat(file) else {
            fs_stat_cache::invalidate_read_meta(stat);
            return false;
        };
        if !fs_stat_cache::same_identity(stat, post_stat) {
            fs_stat_cache::invalidate_read_meta(stat);
            return false;
        }
        if !from_cache && post_stat.size <= MAX_FILE_BYTES {
            fs_stat_cache::store_read_meta(post_stat, meta.clone());
        }
        true
    };

    result.sha256 = Some(meta.sha256_tagged.clone());
    if !meta.is_text {
        if !finish_cache(&file) {
            return Err(true);
        }
        result.error = Some(path_guard::problem(
            "binary_file",
            format!("{} is binary or not UTF-8; read its digest only", item.path),
        ));
        return Ok((result, 0));
    }
    let total = meta.total_lines;
    result.total_lines = Some(total);

    let (start, end) = match item.byte_offset {
        Some(offset) => {
            let clamped = offset.min(stat.size);
            if clamped >= stat.size {
                (stat.size, stat.size)
            } else {
                if let Err(problem) = file
                    .seek(SeekFrom::Start(clamped))
                    .map_err(|e| path_guard::io_problem(&e, &item.path))
                {
                    result.error = Some(problem);
                    return Ok((result, 0));
                }
                let mut lead = [0u8; 4];
                let got = match read_exact_up_to(&mut file, &mut lead, &item.path) {
                    Ok(n) => n,
                    Err(problem) => {
                        result.error = Some(problem);
                        return Ok((result, 0));
                    }
                };
                if got == 0 {
                    fs_stat_cache::invalidate_read_meta(stat);
                    return Err(true);
                }
                let aligned = (clamped + ceil_char_len(&lead[..got]) as u64).min(stat.size);
                (aligned, stat.size)
            }
        }
        None => {
            let first = item.start_line.unwrap_or(1).max(1);
            let last = item.end_line.unwrap_or(total).min(total);
            if total == 0 {
                (0, 0)
            } else if first > total || last < first {
                if !finish_cache(&file) {
                    return Err(true);
                }
                result.error = Some(path_guard::problem(
                    "range_out_of_bounds",
                    format!("lines {first}..={last} are outside 1..={total}"),
                ));
                return Ok((result, 0));
            } else {
                let start = match offset_of_line(
                    &mut file,
                    &meta.checkpoints,
                    first,
                    stat.size,
                    &item.path,
                ) {
                    Ok(off) => off,
                    Err(problem) => {
                        result.error = Some(problem);
                        return Ok((result, 0));
                    }
                };
                let end = if last >= total {
                    stat.size
                } else {
                    match offset_of_line(
                        &mut file,
                        &meta.checkpoints,
                        last + 1,
                        stat.size,
                        &item.path,
                    ) {
                        Ok(off) => off,
                        Err(problem) => {
                            result.error = Some(problem);
                            return Ok((result, 0));
                        }
                    }
                };
                (start, end)
            }
        }
    };

    let limit = item
        .max_bytes
        .unwrap_or(DEFAULT_ITEM_BYTES)
        .min(HARD_CAP_BYTES)
        .min(budget) as usize;
    let used = match read_slice(
        &mut file,
        &meta,
        (start, end),
        limit,
        numbers,
        &item.path,
        &mut result,
    ) {
        Ok(SliceOutcome::Ok(used)) => used,
        Ok(SliceOutcome::Changed) => {
            fs_stat_cache::invalidate_read_meta(stat);
            return Err(true);
        }
        Err(problem) => {
            result.error = Some(problem);
            return Ok((result, 0));
        }
    };
    if !finish_cache(&file) {
        return Err(true);
    }
    Ok((result, used))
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

    #[test]
    fn pages_large_multibyte_file_across_checkpoints_accurately() {
        let base = std::env::temp_dir().join(format!("forge-read-pages-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let mut content = String::new();
        // ~200 KiB crossing multiple 64 KiB checkpoints with multi-byte UTF-8 characters.
        for i in 1..=4500u32 {
            content.push_str(&format!("line {i:04}: café αβγδ 0123456789abcdef\n"));
        }
        std::fs::write(base.join("big.txt"), content.as_bytes()).unwrap();
        let expected_sha = sha256::tagged(content.as_bytes());
        let root = base.to_str().unwrap().to_owned();

        let mut offset = 0u64;
        let mut reassembled = String::new();
        let mut expected_line = 1u64;
        let mut pages = 0u32;
        loop {
            let req = ReadRequest {
                root: root.clone(),
                items: vec![ReadItem {
                    byte_offset: Some(offset),
                    max_bytes: Some(4096),
                    ..item("big.txt")
                }],
                ..ReadRequest::default()
            };
            let res = handle("/", &req).unwrap().items.remove(0);
            assert_eq!(res.sha256.as_deref(), Some(expected_sha.as_str()));
            assert_eq!(res.total_lines, Some(4500));
            assert_eq!(res.start_line, Some(expected_line));
            expected_line = res.end_line.unwrap() + 1;
            reassembled.push_str(&res.content);
            pages += 1;
            if !res.truncated {
                break;
            }
            offset = res.next_byte_offset.unwrap();
        }
        assert!(pages > 40);
        assert_eq!(reassembled, content);

        // Cached line-range read across checkpoints returns exact lines and line numbers.
        let slice_req = ReadRequest {
            root,
            items: vec![ReadItem {
                start_line: Some(3000),
                end_line: Some(3001),
                ..item("big.txt")
            }],
            include_line_numbers: true,
            ..ReadRequest::default()
        };
        let slice_res = handle("/", &slice_req).unwrap().items.remove(0);
        assert_eq!(
            (slice_res.start_line, slice_res.end_line),
            (Some(3000), Some(3001))
        );
        assert_eq!(
            slice_res.content,
            "  3000\tline 3000: café αβγδ 0123456789abcdef\n  3001\tline 3001: café αβγδ 0123456789abcdef\n"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_meta_enforces_size_cap_and_read_slice_detects_short_read() {
        let base = std::env::temp_dir().join(format!("forge-read-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("grow.txt");
        std::fs::write(&path, b"0123456789").unwrap();
        let mut file = File::open(&path).unwrap();

        // Cap at 10 bytes succeeds; cap at 9 bytes fails with `too_large` even if declared size is 5.
        let ok = scan_meta_capped(&mut file, 10, 10, "grow.txt").unwrap();
        assert_eq!(ok.total_lines, 1);
        let err = scan_meta_capped(&mut file, 5, 9, "grow.txt").unwrap_err();
        assert_eq!(err.code, "too_large");

        // read_slice asking for bytes past EOF returns Changed instead of silent short read.
        let mut res = ReadResult::default();
        let outcome =
            read_slice(&mut file, &ok, (0, 20), 100, false, "grow.txt", &mut res).unwrap();
        assert!(matches!(outcome, SliceOutcome::Changed));

        let _ = std::fs::remove_dir_all(&base);
    }
}
