//! Local upgrade receipts read from `~/.local/state/somewhere/upgrade-receipts.jsonl`
//! and folded into the `updates` View as bounded `upgrade_receipt:<id>` rows.

use std::path::{Component, Path};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::components_io::read_regular_file_under;

/// Relative path under `$HOME` written by the Go host updater.
pub(super) const RECEIPTS_REL_PATH: &str = ".local/state/somewhere/upgrade-receipts.jsonl";

/// Maximum file size read from `upgrade-receipts.jsonl`.
pub(super) const MAX_RECEIPTS_FILE_BYTES: usize = 1024 * 1024;

/// Maximum number of valid receipt rows folded into the `updates` View.
pub(super) const MAX_RECEIPT_ROWS: usize = 20;

/// Maximum length of a sanitized receipt ID used in `upgrade_receipt:<id>`.
const MAX_RECEIPT_ID_LEN: usize = 128;

/// Maximum length of the bounded error message on `upgrade_receipt:error`.
const MAX_ERROR_LEN: usize = 512;

/// One structured upgrade receipt line (`schema_version: 1`) written by `sw update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct UpgradeReceipt {
    pub schema_version: u32,
    pub id: String,
    pub timestamp: String,
    pub host_os: String,
    pub host_arch: String,
    pub from_version: String,
    pub to_version: String,
    pub from_digest: String,
    pub to_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub duration_ms: u64,
    pub health_gate_ms: u64,
    pub rolled_back: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_ok: Option<bool>,
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn sanitize_receipt_id(raw_id: &str, raw_line: &str) -> String {
    let sanitized: String = raw_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_RECEIPT_ID_LEN)
        .collect();
    let trimmed = sanitized.trim_matches('.');
    if !trimmed.is_empty() && trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        return trimmed.to_owned();
    }
    let digest = Sha256::digest(raw_line.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn error_row(message: &str) -> Value {
    json!({
        "key": "upgrade_receipt:error",
        "kind": "upgrade_receipt_error",
        "error": truncate_str(message, MAX_ERROR_LEN),
    })
}

fn receipt_to_row(receipt: UpgradeReceipt, key_id: String) -> Value {
    let mut map = Map::new();
    map.insert("key".into(), json!(format!("upgrade_receipt:{key_id}")));
    map.insert("kind".into(), json!("upgrade_receipt"));
    map.insert("schema_version".into(), json!(receipt.schema_version));
    map.insert("from_version".into(), json!(receipt.from_version));
    map.insert("to_version".into(), json!(receipt.to_version));
    map.insert("from_digest".into(), json!(receipt.from_digest));
    map.insert("to_digest".into(), json!(receipt.to_digest));
    if let Some(channel) = receipt.channel {
        map.insert("channel".into(), json!(channel));
    }
    map.insert("duration_ms".into(), json!(receipt.duration_ms));
    map.insert("health_gate_ms".into(), json!(receipt.health_gate_ms));
    map.insert("rolled_back".into(), json!(receipt.rolled_back));
    map.insert("reason".into(), json!(receipt.reason));
    if let Some(detail) = receipt.detail {
        map.insert("detail".into(), json!(detail));
    }
    if let Some(rollback_ok) = receipt.rollback_ok {
        map.insert("rollback_ok".into(), json!(rollback_ok));
    }
    map.insert("timestamp".into(), json!(receipt.timestamp));
    map.insert("host_os".into(), json!(receipt.host_os));
    map.insert("host_arch".into(), json!(receipt.host_arch));
    Value::Object(map)
}

fn validate_under_home(home: &Path, path: &Path) -> Result<(), String> {
    let rel = path.strip_prefix(home).map_err(|_| {
        format!(
            "{} is outside expected home root {}",
            path.display(),
            home.display()
        )
    })?;
    if rel
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
    {
        return Err(format!(
            "{}: path traversal outside {} is refused",
            path.display(),
            home.display()
        ));
    }
    Ok(())
}

/// Reads and parses `~/.local/state/somewhere/upgrade-receipts.jsonl` under `home`.
///
/// - Absent file: returns an empty `Vec`.
/// - Valid receipts: capped to the most recent [`MAX_RECEIPT_ROWS`] entries.
/// - Symlink, path escape, oversize file, invalid UTF-8, or malformed JSON lines:
///   emits a bounded `upgrade_receipt:error` row rather than silently dropping corruption.
pub(super) fn read_upgrade_receipts(home: &Path) -> Vec<Value> {
    let path = home.join(RECEIPTS_REL_PATH);
    read_upgrade_receipts_at(home, &path)
}

pub(super) fn read_upgrade_receipts_at(home: &Path, path: &Path) -> Vec<Value> {
    if let Err(err) = validate_under_home(home, path) {
        return vec![error_row(&err)];
    }
    let text = match read_regular_file_under(home, path, MAX_RECEIPTS_FILE_BYTES) {
        Ok(Some(text)) => text,
        Ok(None) => return Vec::new(),
        Err(err) => return vec![error_row(&err)],
    };
    parse_upgrade_receipts(&text)
}

fn parse_strict_rfc3339(raw: &str) -> Result<Timestamp, String> {
    if !is_strict_rfc3339_syntax(raw) {
        return Err(
            "expected strict RFC3339 timestamp YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)".into(),
        );
    }
    raw.parse::<Timestamp>().map_err(|e| e.to_string())
}

fn is_strict_rfc3339_syntax(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits = |slice: &[u8]| slice.iter().all(u8::is_ascii_digit);
    if !digits(&b[0..4])
        || b[4] != b'-'
        || !digits(&b[5..7])
        || b[7] != b'-'
        || !digits(&b[8..10])
        || !matches!(b[10], b'T' | b't')
        || !digits(&b[11..13])
        || b[13] != b':'
        || !digits(&b[14..16])
        || b[16] != b':'
        || !digits(&b[17..19])
    {
        return false;
    }
    let hour = (b[11] - b'0') * 10 + (b[12] - b'0');
    let minute = (b[14] - b'0') * 10 + (b[15] - b'0');
    let second = (b[17] - b'0') * 10 + (b[18] - b'0');
    if hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let mut rest = &b[19..];
    if rest.first() == Some(&b'.') {
        let frac_len = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if !(1..=9).contains(&frac_len) {
            return false;
        }
        rest = &rest[1 + frac_len..];
    }
    if rest.len() == 1 && matches!(rest[0], b'Z' | b'z') {
        return true;
    }
    if rest.len() == 6
        && matches!(rest[0], b'+' | b'-')
        && digits(&rest[1..3])
        && rest[3] == b':'
        && digits(&rest[4..6])
    {
        let off_h = (rest[1] - b'0') * 10 + (rest[2] - b'0');
        let off_m = (rest[4] - b'0') * 10 + (rest[5] - b'0');
        return off_h <= 23 && off_m <= 59;
    }
    false
}

pub(super) fn parse_upgrade_receipts(text: &str) -> Vec<Value> {
    let mut valid: Vec<(Timestamp, usize, String, UpgradeReceipt)> = Vec::new();
    let mut bad_count: usize = 0;
    let mut first_bad: Option<String> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed = match serde_json::from_str::<UpgradeReceipt>(line) {
            Ok(r) if r.schema_version == 1 => r,
            Ok(r) => {
                bad_count += 1;
                if first_bad.is_none() {
                    first_bad = Some(format!(
                        "line {}: unsupported schema_version {}",
                        idx + 1,
                        r.schema_version
                    ));
                }
                continue;
            }
            Err(e) => {
                bad_count += 1;
                if first_bad.is_none() {
                    first_bad = Some(format!("line {}: {e}", idx + 1));
                }
                continue;
            }
        };
        let ts = match parse_strict_rfc3339(&parsed.timestamp) {
            Ok(ts) => ts,
            Err(e) => {
                bad_count += 1;
                if first_bad.is_none() {
                    first_bad = Some(format!(
                        "line {}: invalid RFC3339 timestamp {:?}: {e}",
                        idx + 1,
                        parsed.timestamp
                    ));
                }
                continue;
            }
        };
        let key_id = sanitize_receipt_id(&parsed.id, line);
        valid.push((ts, idx, key_id, parsed));
    }

    // Total, transitive chronological order with file append index breaking ties so taking
    // the last MAX_RECEIPT_ROWS keeps the most recent receipts deterministically.
    valid.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let start = valid.len().saturating_sub(MAX_RECEIPT_ROWS);
    let mut rows: Vec<Value> = valid
        .into_iter()
        .skip(start)
        .map(|(_, _, key_id, receipt)| receipt_to_row(receipt, key_id))
        .collect();

    if bad_count > 0 {
        let first = first_bad.unwrap_or_else(|| "malformed JSON line".into());
        let msg = if bad_count == 1 {
            format!("upgrade-receipts.jsonl has 1 malformed line: {first}")
        } else {
            format!("upgrade-receipts.jsonl has {bad_count} malformed lines (first: {first})")
        };
        rows.push(error_row(&msg));
    }

    rows
}

#[cfg(test)]
#[path = "receipts_tests.rs"]
mod tests;
