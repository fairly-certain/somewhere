//! View budget, continuation, omissions, and paging cut (kernel.md, View).

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sw_digest::{Digest, Fold};

use crate::cursor::{Cursor, Seq};
use crate::evidence::{Contradiction, EvidenceRef};
use crate::fold::{Coverage, Freshness};
use crate::wire;

/// A View's size limit, a query parameter (fixtures decision 7). `None` is no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<usize>,
}

impl Budget {
    /// 16 KiB, for a lifecycle or fleet View.
    pub const FLEET: Budget = Budget {
        rows: None,
        bytes: Some(16 << 10),
    };
    /// 8 KiB, for an agent packet or resume View.
    pub const PACKET: Budget = Budget {
        rows: None,
        bytes: Some(8 << 10),
    };
}

/// Where a cut View resumes: its cursor and the rows already returned, written
/// `cursor+offset`. Clients store and return it as an opaque string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Continuation {
    pub at: Cursor,
    pub offset: usize,
}

impl fmt::Display for Continuation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}+{}", self.at, self.offset)
    }
}

/// Why a text is not a continuation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a continuation is cursor+offset")]
pub struct ParseContinuationError;

impl FromStr for Continuation {
    type Err = ParseContinuationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (cursor, offset) = text.split_once('+').ok_or(ParseContinuationError)?;
        Ok(Self {
            at: cursor.parse().map_err(|_| ParseContinuationError)?,
            offset: offset.parse().map_err(|_| ParseContinuationError)?,
        })
    }
}

impl Serialize for Continuation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Continuation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// What the budget cut: rows and their canonical bytes, and where to resume.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Omissions {
    pub rows: usize,
    pub bytes: usize,
    pub continuation: Option<Continuation>,
    /// What was cut and why, for a compiled fold that says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One page of rows: the indices kept, in the order returned, and what was cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub kept: Vec<usize>,
    pub omissions: Omissions,
}

/// Fits rows, already in the fold's order, to `budget`, starting `offset` rows into that
/// order. Pinned rows (an unknown value or a contradiction) move first, keeping their
/// order, and are never cut. The others are kept in order until the next would pass a
/// limit; it and every later row are omitted, counted with their sizes, and the
/// continuation resumes at the first of them. A page always holds at least one row, so
/// following continuations always advances and reads every row.
pub fn cut<T>(
    rows: &[T],
    size: impl Fn(&T) -> usize,
    pinned: impl Fn(&T) -> bool,
    budget: Budget,
    at: Cursor,
    offset: usize,
) -> Cut {
    let order = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| pinned(r))
        .chain(rows.iter().enumerate().filter(|(_, r)| !pinned(r)));
    let mut out = Cut {
        kept: Vec::new(),
        omissions: Omissions::default(),
    };
    let mut used = 0usize;
    for (position, (index, row)) in order.enumerate().skip(offset) {
        // A row is sized only when a byte budget or an omission counts it: a catalogue reads
        // every replica's fold with no budget, and sizing each row there was most of a read.
        if budget.bytes.is_none()
            && out.omissions.continuation.is_none()
            && (pinned(row)
                || out.kept.is_empty()
                || budget.rows.is_none_or(|max| out.kept.len() < max))
        {
            out.kept.push(index);
            continue;
        }
        let n = size(row);
        let over = budget.rows.is_some_and(|max| out.kept.len() >= max)
            || budget.bytes.is_some_and(|max| used.saturating_add(n) > max);
        if out.omissions.continuation.is_none() && (pinned(row) || !over || out.kept.is_empty()) {
            out.kept.push(index);
            used = used.saturating_add(n);
            continue;
        }
        if out.omissions.continuation.is_none() {
            out.omissions.continuation = Some(Continuation {
                at,
                offset: position,
            });
        }
        out.omissions.rows += 1;
        out.omissions.bytes = out.omissions.bytes.saturating_add(n);
    }
    out
}

/// One keyed-latest row as a View shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LatestRow<'a> {
    pub key: &'a str,
    pub source: &'a str,
    pub current: &'a Value,
    pub previous: Option<&'a Value>,
    pub changes: u64,
    pub runs: u64,
    pub observed_at: Timestamp,
    pub received_at: Timestamp,
    pub freshness: Freshness,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<&'a EvidenceRef>,
}

impl LatestRow<'_> {
    /// The row's canonical JSON length, which the budget counts, computed in one
    /// allocation-free pass over its fields (F36).
    pub fn size(&self) -> usize {
        self.canonical_size_at(self.freshness)
    }

    /// Exact RFC 8785 canonical JSON byte length of this row with `freshness`.
    pub(crate) fn canonical_size_at(&self, freshness: Freshness) -> usize {
        // 9 required fields => 8 commas + `{}` = 10; optional `evidence` adds 1 comma.
        let mut total = 2usize + 8;
        total = total.saturating_add(6 + canonical_str_len(self.key)); // "key":
        total = total.saturating_add(9 + canonical_str_len(self.source)); // "source":
        total = total.saturating_add(10 + canonical_value_len(self.current)); // "current":
        total = total.saturating_add(11 + self.previous.map_or(4, canonical_value_len)); // "previous":
        total = total.saturating_add(10 + canonical_u64_len(self.changes)); // "changes":
        total = total.saturating_add(7 + canonical_u64_len(self.runs)); // "runs":
        total = total.saturating_add(14 + serialized_len(&self.observed_at)); // "observed_at":
        total = total.saturating_add(14 + serialized_len(&self.received_at)); // "received_at":
        total = total.saturating_add(12 + freshness_json_len(freshness)); // "freshness":
        if let Some(evidence) = self.evidence {
            total = total.saturating_add(1 + 11 + evidence_ref_len(evidence)); // ,"evidence":
        }
        total
    }

    /// An unknown value: null, or an age that cannot be told.
    pub fn unknown(&self) -> bool {
        self.freshness == Freshness::Unknown || self.current.is_null()
    }
}

/// Difference in canonical JSON byte length for `freshness` relative to [`Freshness::Current`].
pub(crate) const fn freshness_len_delta(freshness: Freshness) -> isize {
    match freshness {
        Freshness::Current | Freshness::Unknown => 0,
        Freshness::Stale => -2,
    }
}

const fn freshness_json_len(freshness: Freshness) -> usize {
    match freshness {
        Freshness::Current | Freshness::Unknown => 9, // "current" / "unknown"
        Freshness::Stale => 7,                        // "stale"
    }
}

/// Counts bytes written by `serde_json::to_writer` without allocating.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_len<T: Serialize>(value: &T) -> usize {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value).map_or(usize::MAX / 2, |()| counter.0)
}

fn evidence_ref_len(ev: &EvidenceRef) -> usize {
    // {"ref":"...","operation":"...","content":"..."[,"selector":"..."]}
    let mut total = 2usize + 2; // `{}` + 2 commas for 3 required fields
    total = total.saturating_add(6 + serialized_len(&ev.reference)); // "ref":
    total = total.saturating_add(12 + serialized_len(&ev.operation)); // "operation":
    total = total.saturating_add(10 + 2 + ev.content.to_string().len()); // "content":
    if !ev.selector.is_empty() {
        total = total.saturating_add(1 + 11 + canonical_str_len(&ev.selector)); // ,"selector":
    }
    total
}

/// Exact RFC 8785 canonical JSON byte length of a JSON string literal.
fn canonical_str_len(s: &str) -> usize {
    let mut len = 2usize; // surrounding quotes
    for c in s.chars() {
        len = len.saturating_add(match c {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            c if u32::from(c) < 0x20 => 6,
            c => c.len_utf8(),
        });
    }
    len
}

const MAX_SAFE_INT_U64: u64 = (1u64 << 53) - 1;
const MAX_SAFE_INT_I64: i64 = (1i64 << 53) - 1;

fn canonical_u64_len(mut n: u64) -> usize {
    if n > MAX_SAFE_INT_U64 {
        return sw_digest::format_number(n as f64).map_or(usize::MAX / 2, |s| s.len());
    }
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

fn canonical_number_len(n: &serde_json::Number) -> usize {
    if let Some(v) = n.as_u64() {
        return canonical_u64_len(v);
    }
    if let Some(v) = n.as_i64()
        && (-MAX_SAFE_INT_I64..=MAX_SAFE_INT_I64).contains(&v)
    {
        let sign = usize::from(v < 0);
        return sign + canonical_u64_len(v.unsigned_abs());
    }
    n.as_f64()
        .and_then(|x| sw_digest::format_number(x).ok())
        .map_or(usize::MAX / 2, |s| s.len())
}

/// Computes the exact RFC 8785 canonical JSON byte length of `value` in a single pass
/// without serializing to a `String` or re-parsing (F36).
pub fn canonical_value_len(value: &Value) -> usize {
    match value {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(n) => canonical_number_len(n),
        Value::String(s) => canonical_str_len(s),
        Value::Array(items) => {
            let mut len = 2usize.saturating_add(items.len().saturating_sub(1));
            for item in items {
                len = len.saturating_add(canonical_value_len(item));
            }
            len
        }
        Value::Object(map) => {
            // Reordering object keys does not change the canonical byte length.
            let mut len = 2usize.saturating_add(map.len().saturating_sub(1));
            for (k, v) in map {
                len = len
                    .saturating_add(canonical_str_len(k))
                    .saturating_add(1)
                    .saturating_add(canonical_value_len(v));
            }
            len
        }
    }
}

/// A View page: the fold at a cursor under a budget.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ViewPage {
    pub view: String,
    #[serde(with = "wire::digest")]
    pub fold: Digest<Fold>,
    pub cursor: Cursor,
    pub budget: Budget,
    pub rows: Vec<Value>,
    pub coverage: Vec<Coverage>,
    pub omissions: Omissions,
    /// Entries the fold skipped as unreadable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<Seq>,
    /// Who the View was read for and by which authority, for a scoped View.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Value>,
    /// What holds now beside the rows, such as the `generations` View's current tuple.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current: Option<Value>,
    /// A compiled fold's disagreements between its sources, never cut to fit the budget.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contradictions: Vec<Contradiction>,
    /// The retained reads the rows' evidence references name, once each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceRef>,
    /// The View's query as resolved, for a View read with arguments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
}

/// Cached canonical JSON byte length for a folded row at [`Freshness::Current`] (F36).
/// Excluded from serialization and equality so snapshots and log-rebuild checks stay exact.
#[derive(Debug, Default)]
pub(crate) struct CachedSize(std::sync::atomic::AtomicUsize);

impl Clone for CachedSize {
    fn clone(&self) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        Self(AtomicUsize::new(self.0.load(Ordering::Relaxed)))
    }
}

impl PartialEq for CachedSize {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl CachedSize {
    pub(super) fn get(&self) -> Option<usize> {
        let v = self.0.load(std::sync::atomic::Ordering::Relaxed);
        (v != 0).then_some(v)
    }

    pub(super) fn set(&self, bytes: usize) {
        if bytes != 0 {
            self.0.store(bytes, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) fn clear(&self) {
        self.0.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Whether a folded View row matches a single `(key, expected)` query argument.
pub(super) fn row_matches_filter(row: &LatestRow<'_>, name: &str, expected: &str) -> bool {
    if name == "active_only" {
        if expected.eq_ignore_ascii_case("false") {
            return true;
        }
        if expected.eq_ignore_ascii_case("true") {
            let obj = row
                .current
                .get("row")
                .filter(|v| v.is_object())
                .unwrap_or(row.current);
            return obj.get("catalog_only").and_then(Value::as_bool) != Some(true)
                && obj.get("active").and_then(Value::as_bool) != Some(false);
        }
    }
    if name == "key" {
        return row.key == expected;
    }
    if row.key == expected
        || (matches!(name, "machine" | "name" | "id" | "subject")
            && row
                .key
                .rsplit_once('/')
                .is_some_and(|(_, bare)| bare == expected))
    {
        return true;
    }
    value_field_matches(row.current, name, expected)
}

fn value_field_matches(val: &Value, field: &str, expected: &str) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if let Some(found) = obj.get(field)
        && scalar_matches(found, expected)
    {
        return true;
    }
    if let Some(nested) = obj.get("row").and_then(Value::as_object)
        && let Some(found) = nested.get(field)
        && scalar_matches(found, expected)
    {
        return true;
    }
    false
}

fn scalar_matches(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(s) => s == expected || s.eq_ignore_ascii_case(expected),
        Value::Number(n) => n.to_string() == expected,
        Value::Bool(b) => b.to_string() == expected,
        Value::Null | Value::Array(_) | Value::Object(_) => false,
    }
}

/// Query keys that control View pagination/budget/freshness rather than row filtering.
pub(super) fn is_meta_view_arg(name: &str) -> bool {
    matches!(
        name,
        "cursor" | "rows" | "bytes" | "offset" | "cached" | "max_age" | "freshness" | "wait"
    )
}
