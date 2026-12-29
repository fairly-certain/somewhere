//! Daemon log line parsing and offset-based tail reading.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use jiff::Timestamp;

use crate::DrillError;
use crate::types::LogLine;

/// Parses lines from a daemon log that contain a `daemon.<event>` token.
pub fn parse_log(text: &str) -> Vec<LogLine> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        let Some(event) = find_daemon_event(line) else {
            continue;
        };
        let at = line
            .split_whitespace()
            .next()
            .and_then(|tok| tok.parse::<Timestamp>().ok());
        let fields = parse_log_fields(line);
        out.push(LogLine {
            at,
            text: line.trim().to_owned(),
            event,
            fields,
        });
    }
    out
}

/// Reads the daemon's log starting at `offset`, or from byte 0 if the log was truncated.
pub fn log_since(path: &Path, mut offset: i64) -> Result<Vec<LogLine>, DrillError> {
    let mut file = File::open(path)
        .map_err(|e| DrillError::Message(format!("open {}: {e}", path.display())))?;
    if let Ok(meta) = file.metadata()
        && let Ok(len) = i64::try_from(meta.len())
        && len < offset
    {
        offset = 0;
    }
    let seek_pos = u64::try_from(offset.max(0)).unwrap_or(0);
    file.seek(SeekFrom::Start(seek_pos))
        .map_err(|e| DrillError::Message(format!("seek {}: {e}", path.display())))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| DrillError::Message(format!("read {}: {e}", path.display())))?;
    let text = String::from_utf8_lossy(&buf);
    Ok(parse_log(&text))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_lower_or_underscore(b: u8) -> bool {
    b.is_ascii_lowercase() || b == b'_'
}

/// Matches Go's `\b(daemon\.[a-z_]+)\b`.
fn find_daemon_event(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let needle = b"daemon.";
    let mut pos = 0;
    while pos + needle.len() < bytes.len() {
        let rel = line[pos..].find("daemon.")?;
        let start = pos + rel;
        let prev_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let mut end = start + needle.len();
        while end < bytes.len() && is_lower_or_underscore(bytes[end]) {
            end += 1;
        }
        let next_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if prev_ok && end > start + needle.len() && next_ok {
            return Some(line[start..end].to_owned());
        }
        pos = start + 1;
    }
    None
}

/// Matches Go's `\b([a-z_]+)=("[^"]*"|\S+)`.
fn parse_log_fields(line: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !is_lower_or_underscore(bytes[i]) || (i > 0 && is_word_byte(bytes[i - 1])) {
            i += 1;
            continue;
        }
        let key_start = i;
        while i < bytes.len() && is_lower_or_underscore(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        let key = &line[key_start..i];
        i += 1;
        if i >= bytes.len() {
            break;
        }
        let val_start = i;
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                let val = &line[val_start + 1..i];
                fields.insert(key.to_owned(), val.to_owned());
                i += 1;
            } else {
                // Unclosed quote falls back to \S+ matching.
                let mut j = val_start;
                while j < bytes.len() && !bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let val = line[val_start..j].trim_matches('"');
                fields.insert(key.to_owned(), val.to_owned());
                i = j;
            }
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i > val_start {
                let val = line[val_start..i].trim_matches('"');
                fields.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    fields
}
