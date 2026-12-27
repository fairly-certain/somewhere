//! Bounded streaming `read` helper for `HostdirWorkspaceFs`.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom};
use std::path::Path;

use sha2::{Digest as _, Sha256};
use sw_compute::workspace_fs::{
    FsProblem, READ_HARD_CAP_BYTES, READ_ITEM_BYTES, ReadItem, ReadResult,
};

use crate::fs::{BINARY_PROBE, is_binary, resolve_path_confined};

/// Files up to this size get streaming `sha256` and exact `total_lines` counted without
/// loading the entire file into memory. Larger files stop as soon as the requested slice ends.
const MAX_FULL_SCAN_BYTES: u64 = 16 << 20;

pub(crate) fn read_one(
    canonical_root: &Path,
    base_root: &Path,
    item: &ReadItem,
    budget: u64,
    line_numbers: bool,
) -> (ReadResult, u64) {
    let mut out = ReadResult {
        path: item.path.clone(),
        ..ReadResult::default()
    };
    let abs = match resolve_path_confined(canonical_root, base_root, &item.path, false) {
        Ok(p) => p,
        Err(p) => {
            out.error = Some(p);
            return (out, 0);
        }
    };
    let meta = match std::fs::metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.error = Some(FsProblem::new(
                "not_found",
                format!("{} does not exist", item.path),
            ));
            return (out, 0);
        }
        Err(e) => {
            out.error = Some(FsProblem::new("io", e.to_string()));
            return (out, 0);
        }
    };
    out.exists = true;
    if meta.is_dir() {
        out.error = Some(FsProblem::new(
            "is_directory",
            format!("{} is a directory", item.path),
        ));
        return (out, 0);
    }
    if !meta.file_type().is_file() {
        out.error = Some(FsProblem::new(
            "not_regular",
            format!("{} is not a regular file", item.path),
        ));
        return (out, 0);
    }
    let file_size = meta.len();
    out.size = Some(file_size);

    let mut file = match File::open(&abs) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            out.error = Some(FsProblem::new("permission_denied", e.to_string()));
            return (out, 0);
        }
        Err(e) => {
            out.error = Some(FsProblem::new("io", e.to_string()));
            return (out, 0);
        }
    };

    let mut probe = vec![0u8; BINARY_PROBE.min(file_size as usize)];
    if !probe.is_empty() {
        let mut read = 0usize;
        while read < probe.len() {
            match file.read(&mut probe[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(e) => {
                    out.error = Some(FsProblem::new("io", e.to_string()));
                    return (out, 0);
                }
            }
        }
        probe.truncate(read);
        if is_binary(&probe) {
            out.error = Some(FsProblem::new(
                "binary_file",
                format!("{} is binary", item.path),
            ));
            return (out, 0);
        }
        if let Err(e) = file.seek(SeekFrom::Start(0)) {
            out.error = Some(FsProblem::new("io", e.to_string()));
            return (out, 0);
        }
    }

    let limit = item
        .max_bytes
        .unwrap_or(READ_ITEM_BYTES)
        .min(READ_HARD_CAP_BYTES)
        .min(budget) as usize;

    if let Some(off) = item.byte_offset {
        return read_from_offset(file, file_size, off, limit, &item.path, out);
    }

    let full_scan = file_size <= MAX_FULL_SCAN_BYTES;
    read_line_range(file, file_size, item, limit, line_numbers, full_scan, out)
}

fn read_from_offset(
    mut file: File,
    file_size: u64,
    off: u64,
    limit: usize,
    display_path: &str,
    mut out: ReadResult,
) -> (ReadResult, u64) {
    let start = off.min(file_size);
    if let Err(e) = file.seek(SeekFrom::Start(start)) {
        out.error = Some(FsProblem::new("io", e.to_string()));
        return (out, 0);
    }
    let to_read = (file_size.saturating_sub(start)).min(limit.saturating_add(1) as u64) as usize;
    let mut buf = vec![0u8; to_read];
    let mut filled = 0usize;
    while filled < to_read {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => {
                out.error = Some(FsProblem::new("io", e.to_string()));
                return (out, 0);
            }
        }
    }
    buf.truncate(filled);
    if is_binary(&buf) {
        out.error = Some(FsProblem::new(
            "binary_file",
            format!("{display_path} is binary"),
        ));
        return (out, 0);
    }
    let has_more = buf.len() > limit || start.saturating_add(buf.len() as u64) < file_size;
    let mut cut = buf.len().min(limit);
    while cut > 0 && !is_utf8_prefix_boundary(&buf, cut) {
        cut -= 1;
    }
    if has_more && let Some(nl) = buf[..cut].iter().rposition(|b| *b == b'\n') {
        cut = nl + 1;
    }
    let slice = &buf[..cut];
    let Ok(text) = std::str::from_utf8(slice) else {
        out.error = Some(FsProblem::new(
            "binary_file",
            format!("{display_path} is not UTF-8"),
        ));
        return (out, 0);
    };
    out.content = text.to_owned();
    if has_more {
        out.truncated = true;
        out.next_byte_offset = Some(start.saturating_add(cut as u64));
    }
    (out, cut as u64)
}

fn read_line_range(
    file: File,
    file_size: u64,
    item: &ReadItem,
    limit: usize,
    line_numbers: bool,
    full_scan: bool,
    mut out: ReadResult,
) -> (ReadResult, u64) {
    let first_req = item.start_line.unwrap_or(1).max(1);
    let last_req = item.end_line.unwrap_or(u64::MAX);
    let mut reader = BufReader::with_capacity(8192, file);
    let mut hasher = full_scan.then(Sha256::new);
    let mut line_buf = Vec::new();
    let mut kept = Vec::new();
    let mut line_no = 0u64;
    let mut offset = 0u64;
    let mut first_kept: Option<u64> = None;
    let mut last_kept: Option<u64> = None;
    let mut hit_limit = false;

    loop {
        line_buf.clear();
        if !full_scan && (hit_limit || line_no >= last_req) {
            break;
        }
        let read_res = reader.read_until(b'\n', &mut line_buf);
        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                out.error = Some(FsProblem::new("io", e.to_string()));
                return (out, 0);
            }
        };
        let line_start = offset;
        offset = offset.saturating_add(n as u64);
        line_no += 1;
        if let Some(h) = &mut hasher {
            h.update(&line_buf);
        }
        if line_no < first_req || line_no > last_req || hit_limit {
            continue;
        }
        if is_binary(&line_buf) {
            out.error = Some(FsProblem::new(
                "binary_file",
                format!("{} is binary", item.path),
            ));
            return (out, 0);
        }
        if kept.len().saturating_add(line_buf.len()) > limit {
            hit_limit = true;
            out.truncated = true;
            out.next_byte_offset = Some(if kept.is_empty() {
                let mut take = limit.min(line_buf.len());
                while take > 0 && !is_utf8_prefix_boundary(&line_buf, take) {
                    take -= 1;
                }
                kept.extend_from_slice(&line_buf[..take]);
                first_kept.get_or_insert(line_no);
                last_kept = Some(line_no);
                line_start.saturating_add(take as u64)
            } else {
                line_start
            });
            continue;
        }
        kept.extend_from_slice(&line_buf);
        first_kept.get_or_insert(line_no);
        last_kept = Some(line_no);
    }

    if let Some(h) = hasher {
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        out.sha256 = Some(format!("sha256:{hex}"));
        out.total_lines = Some(line_no);
        if file_size > 0 && (first_req > line_no || last_req < first_req) {
            out.error = Some(FsProblem::new(
                "range_out_of_bounds",
                format!("lines {first_req}..={last_req} are outside 1..={line_no}"),
            ));
            return (out, 0);
        }
    } else if file_size > 0 && first_kept.is_none() && !hit_limit && first_req > line_no {
        out.error = Some(FsProblem::new(
            "range_out_of_bounds",
            format!("start line {first_req} is past end of file ({line_no} lines)"),
        ));
        return (out, 0);
    }

    let Ok(text) = std::str::from_utf8(&kept) else {
        out.error = Some(FsProblem::new(
            "binary_file",
            format!("{} is not UTF-8", item.path),
        ));
        return (out, 0);
    };
    let used = kept.len() as u64;
    if !text.is_empty() {
        let first = first_kept.unwrap_or(1);
        out.start_line = Some(first);
        out.end_line = last_kept.or(Some(first));
        out.content = if line_numbers {
            text.split_inclusive('\n')
                .enumerate()
                .map(|(i, line)| format!("{:>6}\t{line}", first + i as u64))
                .collect()
        } else {
            text.to_owned()
        };
    }
    (out, used)
}

fn is_utf8_prefix_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || idx == bytes.len() || (bytes[idx] & 0b1100_0000) != 0b1000_0000
}
