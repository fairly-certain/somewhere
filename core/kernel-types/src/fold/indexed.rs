//! Pre-sized, prefix-indexed View rows for O(page_size) slicing and O(1) omission
//! accounting matching [`crate::fold::cut`].

use std::ops::Range;

use serde_json::Value;

use crate::cursor::Cursor;
use crate::fold::page::{Budget, Continuation, Omissions, canonical_value_len};

/// Whether a projected JSON View row is pinned first by [`crate::fold::cut`]
/// (missing/null `current` or `"freshness": "unknown"`).
pub fn row_is_unknown(row: &Value) -> bool {
    row.get("current").is_none_or(Value::is_null)
        || row.get("freshness").and_then(Value::as_str) == Some("unknown")
}

/// Whether a projected View row is pinned ahead of budget cuts by [`crate::fold::cut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RowPin {
    /// Unknown value (`current` missing/null or `"freshness": "unknown"`): moves first and is
    /// never cut.
    Pinned,
    /// Ordinary row: cut to fit the View's budget.
    Regular,
}

impl RowPin {
    /// Converts a boolean `unknown` flag into a [`RowPin`].
    pub const fn from_unknown(unknown: bool) -> Self {
        if unknown { Self::Pinned } else { Self::Regular }
    }

    /// Whether this row is pinned ahead of budget cuts.
    pub const fn is_pinned(self) -> bool {
        match self {
            Self::Pinned => true,
            Self::Regular => false,
        }
    }
}

/// One projected JSON View row paired with its precomputed canonical JSON byte length
/// and [`RowPin`] status so merging and pagination never re-measure it.
#[derive(Debug, Clone, PartialEq)]
pub struct SizedRow {
    pub value: Value,
    pub bytes: usize,
    pub pin: RowPin,
}

impl SizedRow {
    /// Wraps `value` with precomputed `bytes` and `pin` status.
    pub fn new(value: Value, bytes: usize, pin: RowPin) -> Self {
        Self { value, bytes, pin }
    }

    /// Measures `value` once using [`canonical_value_len`] and [`row_is_unknown`].
    pub fn from_value(value: Value) -> Self {
        let bytes = canonical_value_len(&value);
        let pin = RowPin::from_unknown(row_is_unknown(&value));
        Self { value, bytes, pin }
    }

    /// Measures `value` once using [`canonical_value_len`] with an explicit [`RowPin`].
    pub fn from_value_with_pin(value: Value, pin: RowPin) -> Self {
        let bytes = canonical_value_len(&value);
        Self { value, bytes, pin }
    }

    /// Whether this row is pinned ahead of budget cuts.
    pub const fn is_pinned(&self) -> bool {
        self.pin.is_pinned()
    }
}

/// Computes the half-open page range and O(1) [`Omissions`] from `offset` over `total`
/// rows ordered with `pinned_count` pinned rows first and cumulative byte lengths in
/// `prefix_bytes` (`prefix_bytes.len() == total + 1`, `prefix_bytes[0] == 0`).
///
/// Matches [`crate::fold::cut`] identically: pinned rows are never cut, and every
/// non-empty slice holds at least one row so following continuations always advances.
pub fn cut_prefix(
    total: usize,
    pinned_count: usize,
    prefix_bytes: &[u128],
    budget: Budget,
    at: Cursor,
    offset: usize,
) -> (Range<usize>, Omissions) {
    if offset >= total {
        return (total..total, Omissions::default());
    }
    let base_bytes = prefix_bytes.get(offset).copied().unwrap_or(0);
    let mut end = offset;
    while end < total {
        let count = end.saturating_sub(offset);
        let is_pinned = end < pinned_count;
        if is_pinned || count == 0 {
            end = end.saturating_add(1);
            continue;
        }
        if budget.rows.is_some_and(|max| count >= max) {
            break;
        }
        if let Some(max_bytes) = budget.bytes {
            let next_bytes = prefix_bytes
                .get(end.saturating_add(1))
                .copied()
                .unwrap_or(u128::MAX)
                .saturating_sub(base_bytes);
            if next_bytes > max_bytes as u128 {
                break;
            }
        }
        end = end.saturating_add(1);
    }
    let omissions = if end < total {
        let total_bytes = prefix_bytes.get(total).copied().unwrap_or(0);
        let end_bytes = prefix_bytes.get(end).copied().unwrap_or(0);
        let rem_bytes = total_bytes.saturating_sub(end_bytes);
        Omissions {
            rows: total.saturating_sub(end),
            bytes: usize::try_from(rem_bytes).unwrap_or(usize::MAX),
            continuation: Some(Continuation { at, offset: end }),
            detail: None,
        }
    } else {
        Omissions::default()
    };
    (offset..end, omissions)
}

/// Pre-ordered (pinned first, then unpinned) [`SizedRow`] collection with a cumulative
/// byte-size prefix sum for O(page_size) slicing and O(1) omission accounting.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IndexedRows {
    rows: Vec<SizedRow>,
    pinned_count: usize,
    prefix_bytes: Vec<u128>,
}

impl IndexedRows {
    /// Partitions pre-sized `rows` into pinned-first order (preserving relative order within
    /// each group) and computes their prefix byte sums without re-measuring any row.
    pub fn from_sized(rows: impl IntoIterator<Item = SizedRow>) -> Self {
        let iter = rows.into_iter();
        let (lower, _) = iter.size_hint();
        let mut pinned = Vec::new();
        let mut unpinned = Vec::with_capacity(lower);
        for row in iter {
            if row.is_pinned() {
                pinned.push(row);
            } else {
                unpinned.push(row);
            }
        }
        let pinned_count = pinned.len();
        pinned.extend(unpinned);
        let rows = pinned;
        let mut prefix_bytes = Vec::with_capacity(rows.len().saturating_add(1));
        prefix_bytes.push(0);
        let mut acc = 0u128;
        for row in &rows {
            acc = acc.saturating_add(row.bytes as u128);
            prefix_bytes.push(acc);
        }
        Self {
            rows,
            pinned_count,
            prefix_bytes,
        }
    }

    /// Measures and indexes unmeasured JSON `rows` once via [`SizedRow::from_value`].
    pub fn from_values(rows: impl IntoIterator<Item = Value>) -> Self {
        Self::from_sized(rows.into_iter().map(SizedRow::from_value))
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn pinned_count(&self) -> usize {
        self.pinned_count
    }

    pub fn rows(&self) -> &[SizedRow] {
        &self.rows
    }

    pub fn prefix_bytes(&self) -> &[u128] {
        &self.prefix_bytes
    }

    /// Computes the kept index range (into [`Self::rows`]) and [`Omissions`] for one page.
    pub fn cut_range(
        &self,
        budget: Budget,
        at: Cursor,
        offset: usize,
    ) -> (Range<usize>, Omissions) {
        cut_prefix(
            self.rows.len(),
            self.pinned_count,
            &self.prefix_bytes,
            budget,
            at,
            offset,
        )
    }

    /// Slices one page of cloned JSON row values and its [`Omissions`] from `offset`.
    pub fn slice(&self, budget: Budget, at: Cursor, offset: usize) -> (Vec<Value>, Omissions) {
        let (range, omissions) = self.cut_range(budget, at, offset);
        let kept = self
            .rows
            .get(range)
            .map(|slice| slice.iter().map(|r| r.value.clone()).collect())
            .unwrap_or_default();
        (kept, omissions)
    }
}

#[cfg(test)]
pub(super) mod test_helpers {
    use jiff::Timestamp;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    use super::{IndexedRows, RowPin, SizedRow};
    use crate::cursor::{Cursor, Epoch, Seq};
    use crate::fold::{Budget, cut};
    use crate::id::DaemonId;

    pub(crate) fn cut_case_strategy()
    -> impl Strategy<Value = (Vec<(usize, bool)>, Budget, u128, u64, u64, usize)> {
        let rows = prop_oneof![
            Just(None),
            Just(Some(0usize)),
            (1usize..=16).prop_map(Some),
            Just(Some(1000usize)),
        ];
        let bytes = prop_oneof![
            Just(None),
            Just(Some(0usize)),
            (1usize..=2048).prop_map(Some),
            Just(Some(1_000_000usize)),
        ];
        (
            prop::collection::vec((0usize..=1024, any::<bool>()), 0..48),
            (rows, bytes).prop_map(|(rows, bytes)| Budget { rows, bytes }),
            1u128..1000,
            1u64..100,
            0u64..10_000,
            0usize..56,
        )
    }

    pub(crate) fn assert_cut_and_walk_parity(
        specs: &[(usize, bool)],
        budget: Budget,
        cur_id: u128,
        cur_epoch: u64,
        cur_seq: u64,
        offset: usize,
    ) {
        let at_cursor = Cursor {
            authority: DaemonId::from_parts(Timestamp::UNIX_EPOCH, cur_id),
            epoch: Epoch::new(cur_epoch),
            seq: Seq::new(cur_seq),
        };
        let sized: Vec<SizedRow> = specs
            .iter()
            .enumerate()
            .map(|(i, &(bytes, unknown))| {
                SizedRow::new(json!({"idx": i}), bytes, RowPin::from_unknown(unknown))
            })
            .collect();
        let expected = cut(
            &sized,
            |r| r.bytes,
            SizedRow::is_pinned,
            budget,
            at_cursor,
            offset,
        );
        let expected_values: Vec<Value> = expected
            .kept
            .iter()
            .map(|&idx| sized[idx].value.clone())
            .collect();
        let indexed = IndexedRows::from_sized(sized);
        let (actual_values, actual_omissions) = indexed.slice(budget, at_cursor, offset);
        assert_eq!(actual_values, expected_values);
        assert_eq!(actual_omissions, expected.omissions);

        let total = indexed.len();
        let mut visited = Vec::with_capacity(total);
        let mut cur_offset = 0usize;
        for _ in 0..=total {
            let (rows, omissions) = indexed.slice(budget, at_cursor, cur_offset);
            visited.extend(rows);
            match omissions.continuation {
                Some(cont) => {
                    assert_eq!(cont.at, at_cursor);
                    assert!(
                        cont.offset > cur_offset,
                        "continuation must strictly advance"
                    );
                    cur_offset = cont.offset;
                }
                None => break,
            }
        }
        let all_expected: Vec<Value> = indexed.rows().iter().map(|r| r.value.clone()).collect();
        assert_eq!(visited, all_expected);
    }
}
