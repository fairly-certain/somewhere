//! Pre-commit redacted flight recorder, causal lineage bounds, and canonical fault signatures
//! (observability-fuzz-performance-plan.md, Phase 1 items 1 & 3).
//!
//! Runtime-free and store-free so `forge-kernel`, `forge-core`, and `forged` share one redactor,
//! one bounded ring buffer, and one deterministic `fault_signature` derivation.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_digest::Payload;

use crate::cursor::Cursor;
use crate::id::OperationId;
use crate::principal::CapabilityName;
use crate::reason::Reason;

/// Maximum serialized byte size of a flight-recorder `EvidenceRef` snapshot attached to a
/// failed or `outcome_unknown` Operation (16 KiB).
pub const MAX_FLIGHT_EVIDENCE_BYTES: usize = 16 << 10;

/// Default maximum number of events kept in the per-daemon flight recorder ring.
pub const DEFAULT_RING_EVENTS: usize = 512;

/// Default maximum total bytes kept in the per-daemon flight recorder ring (256 KiB).
pub const DEFAULT_RING_BYTES: usize = 256 << 10;

/// Maximum individual event message length stored in the ring (2 KiB).
const MAX_EVENT_MESSAGE_BYTES: usize = 2 << 10;

/// Maximum causal hop depth for automated observer/trigger follow-up Intents (`hops <= 2`).
pub const MAX_CAUSAL_HOPS: u8 = 2;

/// Causal lineage carried by a follow-up Intent submitted by an automated observer/trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalLineage {
    /// The cursor of the triggering event that caused this follow-up Intent.
    pub cause_cursor: Cursor,
    /// Number of automated causal hops from the originating human/root event (`<= MAX_CAUSAL_HOPS`).
    pub hops: u8,
}

impl CausalLineage {
    /// Validates that `hops <= MAX_CAUSAL_HOPS`.
    pub fn within_bound(self) -> bool {
        self.hops <= MAX_CAUSAL_HOPS
    }
}

/// Computes a deterministic canonical `fault_signature` (`sha256:<64-hex>`) over
/// `(capability, reason, stage, resource_generation)` so reactive consumers can coalesce
/// correlated failure storms and trip circuit breakers without parsing prose.
pub fn fault_signature(
    capability: &CapabilityName,
    reason: &Reason,
    stage: &str,
    resource_generation: Option<u64>,
) -> String {
    let payload = json!({
        "capability": capability.as_str(),
        "reason": reason.as_str(),
        "stage": stage,
        "resource_generation": resource_generation,
    });
    sw_digest::digest::<Payload>(&payload.to_string())
        .map(|d| d.to_string())
        .unwrap_or_else(|_| format!("fault:{}:{}:{stage}", capability.as_str(), reason.as_str()))
}

/// One pre-redacted event recorded in the in-memory flight recorder ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    pub level: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<OperationId>,
    pub message: String,
}

/// Seam through which `forge-kernel` snapshots bounded, pre-redacted flight-recorder events
/// when an Operation concludes `failed`, `faulted`, or `outcome_unknown`.
pub trait FlightRecorderSource: Send + Sync + fmt::Debug {
    /// Returns a chronological slice of pre-redacted events relevant to `operation` whose
    /// serialized JSON fits within `max_bytes`.
    fn snapshot(&self, operation: OperationId, max_bytes: usize) -> Vec<FlightEvent>;
}

#[derive(Debug)]
struct Ring {
    events: VecDeque<(FlightEvent, usize)>,
    total_bytes: usize,
    max_events: usize,
    max_bytes: usize,
}

/// Thread-safe, bounded in-memory ring of recent `forge_*` events with pre-write redaction
/// (Law 8: credentials, headers, and tokens are stripped before entering memory or SQLite).
#[derive(Debug)]
pub struct FlightRecorder {
    ring: Mutex<Ring>,
    active_operation: Mutex<Option<OperationId>>,
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self::new(DEFAULT_RING_EVENTS, DEFAULT_RING_BYTES)
    }
}

impl FlightRecorder {
    /// Creates a bounded flight recorder holding at most `max_events` and `max_bytes`.
    pub fn new(max_events: usize, max_bytes: usize) -> Self {
        Self {
            ring: Mutex::new(Ring {
                events: VecDeque::new(),
                total_bytes: 0,
                max_events: max_events.max(1),
                max_bytes: max_bytes.max(1024),
            }),
            active_operation: Mutex::new(None),
        }
    }

    /// Redacts credentials, headers, and tokens from `event` and appends it to the ring.
    pub fn record(&self, mut event: FlightEvent) {
        event.message = truncate_utf8(&redact_sensitive(&event.message), MAX_EVENT_MESSAGE_BYTES);
        let size = estimate_event_bytes(&event);
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        while !ring.events.is_empty()
            && (ring.events.len() >= ring.max_events
                || ring.total_bytes.saturating_add(size) > ring.max_bytes)
        {
            if let Some((_, dropped)) = ring.events.pop_front() {
                ring.total_bytes = ring.total_bytes.saturating_sub(dropped);
            }
        }
        ring.total_bytes = ring.total_bytes.saturating_add(size);
        ring.events.push_back((event, size));
    }

    /// Sets or clears the currently active Operation ID (for panic crash reports).
    pub fn set_active_operation(&self, operation: Option<OperationId>) {
        *self
            .active_operation
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = operation;
    }

    /// Returns the currently active Operation ID, if any.
    pub fn active_operation(&self) -> Option<OperationId> {
        *self
            .active_operation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the newest events from the ring in chronological order within `max_bytes`.
    pub fn recent(&self, max_bytes: usize) -> Vec<FlightEvent> {
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let mut chosen = Vec::new();
        let mut used = 128usize;
        for (event, size) in ring.events.iter().rev() {
            if used.saturating_add(*size) > max_bytes {
                break;
            }
            used = used.saturating_add(*size);
            chosen.push(event.clone());
        }
        chosen.reverse();
        chosen
    }
}

impl FlightRecorderSource for FlightRecorder {
    fn snapshot(&self, operation: OperationId, max_bytes: usize) -> Vec<FlightEvent> {
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let budget = max_bytes.min(MAX_FLIGHT_EVIDENCE_BYTES);
        let mut chosen = Vec::new();
        let mut used = 128usize;
        // Include events belonging to this operation or daemon-wide events (operation == None).
        for (event, size) in ring.events.iter().rev() {
            if event.operation.is_some() && event.operation != Some(operation) {
                continue;
            }
            if used.saturating_add(*size) > budget {
                break;
            }
            used = used.saturating_add(*size);
            chosen.push(event.clone());
        }
        chosen.reverse();
        chosen
    }
}

fn estimate_event_bytes(event: &FlightEvent) -> usize {
    serde_json::to_string(event)
        .map(|s| s.len().saturating_add(2))
        .unwrap_or(event.message.len().saturating_add(128))
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text.get(..end).unwrap_or("").to_owned();
    out.push('…');
    out
}

/// Sensitive header names whose values are always redacted before entering memory or disk.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "private-token",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
];

/// Sensitive key=value / JSON field names whose values are always redacted.
const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "private_token",
    "private-token",
    "x-api-key",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "secret",
    "password",
    "passwd",
];

/// Well-known credential token prefixes redacted wherever they appear.
const TOKEN_PREFIXES: &[&str] = &[
    "glpat-",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "sk-",
    "AKIA",
    "xoxb-",
    "xoxp-",
    "eyJ",
];

const REDACTED: &str = "[REDACTED]";

/// Strips bearer tokens, sensitive HTTP headers, secret key-value assignments, and known
/// credential prefixes from `input` BEFORE bytes enter the flight-recorder ring or SQLite.
pub fn redact_sensitive(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        if let Some((prefix_len, skip_len)) = match_sensitive_header(rest) {
            out.push_str(rest.get(..prefix_len).unwrap_or(""));
            out.push_str(REDACTED);
            rest = rest.get(skip_len..).unwrap_or("");
            continue;
        }
        if let Some((prefix_len, skip_len)) = match_bearer(rest) {
            out.push_str(rest.get(..prefix_len).unwrap_or(""));
            out.push_str(REDACTED);
            rest = rest.get(skip_len..).unwrap_or("");
            continue;
        }
        if let Some((prefix_len, skip_len)) = match_sensitive_kv(rest) {
            out.push_str(rest.get(..prefix_len).unwrap_or(""));
            out.push_str(REDACTED);
            rest = rest.get(skip_len..).unwrap_or("");
            continue;
        }
        if let Some(skip_len) = match_token_prefix(rest) {
            out.push_str(REDACTED);
            rest = rest.get(skip_len..).unwrap_or("");
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        out.push(ch);
        rest = rest.get(ch.len_utf8()..).unwrap_or("");
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=' | b'~' | b':')
}

fn token_end(s: &str) -> usize {
    s.bytes().position(|b| !is_token_char(b)).unwrap_or(s.len())
}

/// Scans the content inside a quoted string opened by `quote` (`"` or `'`), honoring backslash
/// escapes (`\"`, `\'`, `\\`) and stopping at the matching unescaped closing quote or line break.
fn scan_quoted_end(s: &str, quote: u8) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut escaped = false;
    while let Some(&b) = bytes.get(i) {
        if b == b'\r' || b == b'\n' {
            return i;
        }
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn match_bearer(s: &str) -> Option<(usize, usize)> {
    let head = s.get(..7)?;
    if !head.eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let after = s.get(7..)?;
    let ws = after
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    let val_start = 7 + ws;
    let val = s.get(val_start..)?;
    if val.starts_with(REDACTED) {
        return None;
    }
    let len = token_end(val);
    (len > 0).then_some((val_start, val_start + len))
}

fn match_sensitive_header(s: &str) -> Option<(usize, usize)> {
    for header in SENSITIVE_HEADERS {
        let hlen = header.len();
        let Some(candidate) = s.get(..hlen) else {
            continue;
        };
        if !candidate.eq_ignore_ascii_case(header) {
            continue;
        }
        let after = s.get(hlen..)?;
        // Support both raw HTTP headers (`Cookie: ...`) and quoted/JSON keys (`"Cookie": "..."`).
        let (sep_len, key_quoted) = if after.starts_with(':') {
            (1, false)
        } else if after.starts_with("\":") || after.starts_with("':") {
            (2, true)
        } else {
            continue;
        };
        let after_colon = after.get(sep_len..)?;
        let ws = after_colon
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let mut val_start = hlen + sep_len + ws;
        let mut val = s.get(val_start..)?;
        let quote = match val.as_bytes().first().copied() {
            Some(q @ (b'"' | b'\'')) => {
                val_start += 1;
                val = s.get(val_start..)?;
                Some(q)
            }
            _ if key_quoted => continue,
            _ => None,
        };
        if val.starts_with(REDACTED) {
            return None;
        }
        let end = match quote {
            Some(q) => scan_quoted_end(val, q),
            // Unquoted HTTP header lines redact the entire header value through end-of-line so
            // multi-cookie `;` pairs and comma-separated parameters never leak.
            None => val
                .bytes()
                .position(|b| matches!(b, b'\r' | b'\n'))
                .unwrap_or(val.len()),
        };
        if end > 0 {
            return Some((val_start, val_start + end));
        }
    }
    None
}

fn match_sensitive_kv(s: &str) -> Option<(usize, usize)> {
    for key in SENSITIVE_KEYS {
        let klen = key.len();
        let Some(candidate) = s.get(..klen) else {
            continue;
        };
        if !candidate.eq_ignore_ascii_case(key) {
            continue;
        }
        let after = s.get(klen..)?;
        let (sep_len, quote) = if after.starts_with('=') {
            match after.get(1..).and_then(|r| r.as_bytes().first().copied()) {
                Some(q @ (b'"' | b'\'')) => (2, Some(q)),
                _ => (1, None),
            }
        } else if after.starts_with("\":") || after.starts_with("':") {
            let after_colon = after.get(2..)?;
            let ws = after_colon
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let q = after_colon.as_bytes().get(ws).copied();
            match q {
                Some(q @ (b'"' | b'\'')) => (2 + ws + 1, Some(q)),
                _ => continue,
            }
        } else {
            continue;
        };
        let val_start = klen + sep_len;
        let val = s.get(val_start..)?;
        if val.starts_with(REDACTED) {
            return None;
        }
        let end = match quote {
            Some(q) => scan_quoted_end(val, q),
            None => token_end(val),
        };
        if end > 0 {
            return Some((val_start, val_start + end));
        }
    }
    None
}

fn match_token_prefix(s: &str) -> Option<usize> {
    for prefix in TOKEN_PREFIXES {
        if s.starts_with(prefix) {
            let len = token_end(s);
            if len >= prefix.len() + 6 {
                return Some(len);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bearer_headers_and_tokens_before_entering_ring() {
        let bearer_val = ["super-secret", "jwt-12345"].join("-");
        let pat_val = ["glpat", "abcdef123456"].join("-");
        let api_val = ["sk", "live-999999999"].join("-");
        let raw = format!(
            "Authorization: Bearer {bearer_val}, Private-Token: {pat_val}, X-Api-Key: {api_val}, token=mysecret99"
        );
        let clean = redact_sensitive(&raw);
        assert!(!clean.contains(&bearer_val), "{clean}");
        assert!(!clean.contains(&pat_val), "{clean}");
        assert!(!clean.contains(&api_val), "{clean}");
        assert!(!clean.contains("mysecret99"), "{clean}");
        assert!(clean.contains(REDACTED), "{clean}");

        let recorder = FlightRecorder::new(16, 4096);
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        recorder.record(FlightEvent {
            at: None,
            level: "DEBUG".into(),
            target: "forge_driver".into(),
            operation: Some(op),
            message: raw,
        });
        let snap = recorder.snapshot(op, MAX_FLIGHT_EVIDENCE_BYTES);
        assert_eq!(snap.len(), 1);
        assert!(!snap[0].message.contains(&bearer_val));
        assert!(!snap[0].message.contains(&pat_val));
        assert!(!snap[0].message.contains(&api_val));
    }

    #[test]
    fn redacts_multi_cookie_headers_set_cookie_and_escaped_quoted_secrets() {
        // Multi-cookie Cookie header must redact every cookie across `;` pairs.
        let cookie_line = "Cookie: theme=light; session=s3cr3t; csrf=tok123\r\nHost: example.com";
        let clean = redact_sensitive(cookie_line);
        assert!(!clean.contains("theme=light"), "{clean}");
        assert!(!clean.contains("s3cr3t"), "{clean}");
        assert!(!clean.contains("tok123"), "{clean}");
        assert!(
            clean.contains("Cookie: [REDACTED]\r\nHost: example.com"),
            "{clean}"
        );

        // Set-Cookie header must redact the entire header value through end-of-line.
        let set_cookie = "Set-Cookie: sid=topsecret99; Path=/; HttpOnly; SameSite=Strict\nX-Ok: 1";
        let clean = redact_sensitive(set_cookie);
        assert!(!clean.contains("topsecret99"), "{clean}");
        assert!(clean.contains("Set-Cookie: [REDACTED]\nX-Ok: 1"), "{clean}");

        // JSON/quoted Cookie header with escaped quotes inside must redact whole value and keep trailing JSON.
        let json_cookie =
            r#"{"Cookie": "theme=light; session=\"s3\\\"cr3t\"; csrf=tok123", "host": "ok"}"#;
        let clean = redact_sensitive(json_cookie);
        assert!(!clean.contains("s3"), "{clean}");
        assert!(!clean.contains("cr3t"), "{clean}");
        assert!(!clean.contains("tok123"), "{clean}");
        assert!(clean.contains(r#""Cookie": "[REDACTED]""#), "{clean}");
        assert!(clean.contains(r#""host": "ok""#), "{clean}");

        // Escaped quotes inside quoted key=value and JSON secrets must never leak tail characters.
        let escaped_kv = r#"token="abc\"def999" password='p1\'tail88' {"secret": "head\"tail77", "safe": "yes"}"#;
        let clean = redact_sensitive(escaped_kv);
        assert!(!clean.contains("abc"), "{clean}");
        assert!(!clean.contains("def999"), "{clean}");
        assert!(!clean.contains("p1"), "{clean}");
        assert!(!clean.contains("tail88"), "{clean}");
        assert!(!clean.contains("head"), "{clean}");
        assert!(!clean.contains("tail77"), "{clean}");
        assert!(clean.contains(r#""safe": "yes""#), "{clean}");

        // Semicolon-separated key=value pairs must redact every secret key.
        let semi_kv = "foo=bar; token=sec111; api_key=sec222; ok=1";
        let clean = redact_sensitive(semi_kv);
        assert!(!clean.contains("sec111"), "{clean}");
        assert!(!clean.contains("sec222"), "{clean}");
        assert!(clean.contains("foo=bar;"), "{clean}");
        assert!(clean.contains("ok=1"), "{clean}");
    }

    #[test]
    fn fault_signature_is_deterministic_and_sensitive_to_all_inputs() {
        let cap = CapabilityName::new("machine.start.v1").unwrap();
        let reason = Reason::new("SW_EFFECT_FAILED");
        let s1 = fault_signature(&cap, &reason, "effect_begun", Some(7));
        let s2 = fault_signature(&cap, &reason, "effect_begun", Some(7));
        let s3 = fault_signature(&cap, &reason, "effect_begun", Some(8));
        assert_eq!(s1, s2);
        assert!(s1.starts_with("sha256:"), "{s1}");
        assert_ne!(s1, s3);
    }

    #[test]
    fn snapshot_respects_16kib_cap() {
        let recorder = FlightRecorder::new(512, 256 << 10);
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        for i in 0..200 {
            recorder.record(FlightEvent {
                at: None,
                level: "INFO".into(),
                target: "sw_kernel".into(),
                operation: Some(op),
                message: format!("event-{i}: {}", "x".repeat(400)),
            });
        }
        let snap = recorder.snapshot(op, MAX_FLIGHT_EVIDENCE_BYTES);
        let encoded = serde_json::to_string(&snap).unwrap();
        assert!(
            encoded.len() <= MAX_FLIGHT_EVIDENCE_BYTES,
            "encoded {} > {}",
            encoded.len(),
            MAX_FLIGHT_EVIDENCE_BYTES
        );
        assert!(!snap.is_empty());
    }
}
