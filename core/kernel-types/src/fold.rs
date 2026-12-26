//! The keyed-latest fold and the View budget cut (kernel.md, View; "One mechanism per
//! noun"). A fold groups reads by key and keeps the newest value, the previous distinct
//! value and a change count, with coverage per source. Empty, unavailable, stale and
//! incomplete stay four facts. A View page is the fold cut to a budget with a
//! continuation; rows with an unknown value come first and are never cut, and a page always
//! holds at least one row.
//!
//! A notification is this fold plus a predicate over (previous, current). The predicate
//! takes the previous value by reference, not as an option, and [`Latest::alerts`] calls it
//! only when there is one, so a first fold never alerts by type.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_digest::{Digest, Fold};

use crate::cursor::Seq;
use crate::evidence::{EvidenceRef, ReadEvidence};

mod index;
mod indexed;
mod page;
use index::SubjectIndexCache;
pub use indexed::{IndexedRows, RowPin, SizedRow, cut_prefix, row_is_unknown};
use page::CachedSize;
pub use page::{
    Budget, Continuation, Cut, LatestRow, Omissions, ParseContinuationError, ViewPage,
    canonical_value_len, cut,
};

/// What happened when a source was read (fixtures decision 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Checked,
    Unchecked,
    Unsupported,
    Unavailable,
}

/// How old a source's or a row's value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Current,
    Stale,
    Unknown,
}

/// One source's coverage in a View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub source: String,
    pub status: CoverageStatus,
    pub freshness: Freshness,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): with status, a CoverageStatus variant that carries completeness
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One read of one source: a checked, complete read with no rows is an empty source; a
/// read that failed carries its status and no rows.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceRead<K, V> {
    pub source: String,
    pub observed_at: Timestamp,
    pub received_at: Timestamp,
    pub status: CoverageStatus,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): with status, a CoverageStatus variant that carries completeness
    pub complete: bool,
    pub rows: Vec<(K, V)>,
    pub detail: Option<String>,
    /// The retained document the rows were read from, when the read keeps its evidence:
    /// each row's evidence is that document at the row's place in it.
    pub evidence: Option<ReadEvidence>,
}

/// One key's newest value and what came before it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Latest<V> {
    pub source: String,
    pub current: V,
    /// The previous distinct value; none on the first fold.
    pub previous: Option<V>,
    pub changes: u64,
    pub runs: u64,
    pub observed_at: Timestamp,
    pub received_at: Timestamp,
    /// When the read that first returned the current value was received.
    pub changed_at: Timestamp,
    /// Where the current value was read: the retained document of the read that last
    /// returned the row and the row's place in it. None for a row a write updated or a
    /// read that keeps no evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceRef>,
    pub(crate) seen: u64,
    /// The result entry of the write that last updated the row. A read whose effect began
    /// before that entry listed the source before the write's effect, so it leaves the row
    /// as the write left it ([`KeyedLatest::apply_since`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    written: Option<Seq>,
    /// Cached canonical JSON byte length of the serialized [`LatestRow`] at `Freshness::Current`.
    #[serde(skip)]
    pub(crate) cached_size: CachedSize,
}

impl<V> Latest<V> {
    /// Whether the current value alerts under `rule`. A first fold has no previous value,
    /// so the rule is never asked and it never alerts.
    pub fn alerts(&self, rule: impl Fn(&V, &V) -> bool) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|p| rule(p, &self.current))
    }

    /// The log sequence of the write that last updated this row, if any.
    pub fn written_seq(&self) -> Option<Seq> {
        self.written
    }
}

/// How a fold reads its sources: whether a checked, complete read is the whole source, and
/// the freshness thresholds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    /// A checked, complete read is the whole of its source: a row it does not return
    /// leaves the fold. Any other read keeps every row, so absence during a partition never
    /// means deletion.
    pub replace: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a fold configuration, set once
    pub stale: Option<SignedDuration>,
    pub unavailable: Option<SignedDuration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SourceState {
    pub(crate) source: String,
    status: CoverageStatus,
    complete: bool,
    detail: Option<String>,
    pub(crate) observed_at: Option<Timestamp>,
    pub(crate) received_at: Option<Timestamp>,
}

/// A keyed-latest fold in progress. Folding the same reads again gives the same rows. Its
/// state serialises whole, which a compaction snapshots so the reads it deletes still count
/// (crate::snapshot).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(
    serialize = "K: Serialize, V: Serialize",
    deserialize = "K: Deserialize<'de>, V: Deserialize<'de>"
))]
pub struct KeyedLatest<K: Ord, V> {
    pub(crate) spec: Spec,
    pub(crate) rows: BTreeMap<K, Latest<V>>,
    pub(crate) sources: Vec<SourceState>,
    pub(crate) next: u64,
    pub(crate) skipped: Vec<Seq>,
    /// Derived secondary index (e.g. object key -> row keys), rebuilt on snapshot restore
    /// and never serialized so persisted snapshot formats stay unchanged.
    #[serde(skip)]
    pub(crate) index: BTreeMap<String, BTreeSet<K>>,
    /// Lazy secondary index for `subject=` View filters, invalidated on every mutation and
    /// excluded from serialization and equality.
    #[serde(skip)]
    pub(crate) subject_index: SubjectIndexCache<K>,
    /// In-memory last-verified timestamps per source for zero-churn unchanged recurring reads.
    /// Excluded from serialization and log-rebuild equality so persisted folds remain exact
    /// while live coverage and row freshness stay current across unchanged cycles.
    #[serde(skip)]
    pub(crate) verified_at: BTreeMap<String, Timestamp>,
    /// Resource-level write fences `(released_at, written_seq)` recorded when a releasing
    /// capability ends claims for a resource, so an overlapping read that began before
    /// `written_seq` cannot resurrect claims whose prior rows were already pruned.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) resource_fences: BTreeMap<String, (Timestamp, Seq)>,
}

impl<K: Ord + PartialEq, V: PartialEq> PartialEq for KeyedLatest<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec
            && self.rows == other.rows
            && self.sources == other.sources
            && self.next == other.next
            && self.skipped == other.skipped
            && self.resource_fences == other.resource_fences
    }
}

// A batch visits each source once. Positions stay valid because coverage only
// appends, but earlier reads may already have taken ownership of an old key.
struct BatchSource<K> {
    position: Option<usize>,
    keys: Vec<K>,
}

impl<K: Ord + Clone, V: Clone + PartialEq> KeyedLatest<K, V> {
    pub fn new(spec: Spec) -> Self {
        Self {
            spec,
            rows: BTreeMap::new(),
            sources: Vec::new(),
            next: 0,
            skipped: Vec::new(),
            index: BTreeMap::new(),
            subject_index: SubjectIndexCache::default(),
            verified_at: BTreeMap::new(),
            resource_fences: BTreeMap::new(),
        }
    }

    /// Folds one read. A checked read updates each row it returned: the same value counts
    /// a run, a distinct one moves the current value to previous and counts a change. Any
    /// other status records the outcome and keeps every row.
    pub fn apply(&mut self, read: SourceRead<K, V>) {
        self.apply_since(read, None);
    }

    /// Whether a write's result after `began` updated the row at `key`: a read whose
    /// effect began at `began` saw the source before that write, so its value for the row
    /// is older than the row's.
    pub fn written_after(&self, key: &K, began: Seq) -> bool {
        self.rows
            .get(key)
            .and_then(|row| row.written)
            .is_some_and(|written| written > began)
    }

    /// Folds one read whose effect began at the entry `began`, when the log names one. A
    /// row a write updated after that entry keeps the write's value: the read listed the
    /// source before the write's effect, so its value for that row is stale even though its
    /// result was recorded later. The row still counts as returned, so a replacing read
    /// never drops it.
    pub fn apply_since(&mut self, read: SourceRead<K, V>, began: Option<Seq>) {
        self.apply_read(read, began, None);
    }

    fn apply_read(
        &mut self,
        read: SourceRead<K, V>,
        began: Option<Seq>,
        batch: Option<BatchSource<K>>,
    ) {
        let position = match &batch {
            Some(source) => source.position,
            None => self.sources.iter().position(|s| s.source == read.source),
        };
        let (observed_at, received_at) = if read.status == CoverageStatus::Checked {
            (Some(read.observed_at), Some(read.received_at))
        } else {
            (None, None)
        };
        if let Some(state) = position.and_then(|i| self.sources.get_mut(i)) {
            state.status = read.status;
            state.complete = read.complete;
            state.detail = read.detail;
            if read.status == CoverageStatus::Checked {
                state.observed_at = observed_at;
                state.received_at = received_at;
            }
        } else {
            self.sources.push(SourceState {
                source: read.source.clone(),
                status: read.status,
                complete: read.complete,
                detail: read.detail,
                observed_at,
                received_at,
            });
        }
        if read.status != CoverageStatus::Checked {
            self.verified_at.remove(&read.source);
            return;
        }
        let mut returned = Vec::with_capacity(read.rows.len());
        let evidence = read.evidence;
        for (index, (key, value)) in read.rows.into_iter().enumerate() {
            let at = evidence.as_ref().map(|e| e.at(index));
            if began.is_some_and(|began| self.written_after(&key, began)) {
                returned.push(key);
                continue;
            }
            match self.rows.get_mut(&key) {
                None => {
                    self.rows.insert(
                        key.clone(),
                        Latest {
                            source: read.source.clone(),
                            current: value,
                            previous: None,
                            changes: 0,
                            runs: 1,
                            observed_at: read.observed_at,
                            received_at: read.received_at,
                            changed_at: read.received_at,
                            evidence: at,
                            seen: self.next,
                            written: None,
                            cached_size: CachedSize::default(),
                        },
                    );
                    self.next += 1;
                }
                Some(row) => {
                    if row.current != value {
                        row.previous = Some(std::mem::replace(&mut row.current, value));
                        row.changes += 1;
                        row.changed_at = read.received_at;
                    }
                    row.source.clone_from(&read.source);
                    row.runs += 1;
                    row.evidence = at;
                    row.observed_at = read.observed_at;
                    row.received_at = read.received_at;
                    row.cached_size.clear();
                }
            }
            returned.push(key);
        }
        if self.spec.replace && read.complete {
            if let Some(source) = batch {
                let returned: BTreeSet<K> = returned.into_iter().collect();
                for key in source.keys {
                    if !returned.contains(&key)
                        && self
                            .rows
                            .get(&key)
                            .is_some_and(|row| row.source == read.source)
                    {
                        self.rows.remove(&key);
                    }
                }
            } else {
                self.rows
                    .retain(|key, row| row.source != read.source || returned.contains(key));
            }
        }
        self.subject_index.clear();
    }

    /// Folds the rows a write's result, the entry `written`, returned: each row it names is
    /// updated as a checked read would update it, and the source's coverage stays as its
    /// last read left it, because one row is never a read of the whole source. Each row
    /// remembers the entry, so a read that began before it cannot put back what the source
    /// held before the write.
    pub fn update(&mut self, read: SourceRead<K, V>, written: Seq) {
        let keys: Vec<K> = read.rows.iter().map(|(key, _)| key.clone()).collect();
        if let Some((index, kept)) = self
            .sources
            .iter()
            .enumerate()
            .find(|(_, s)| s.source == read.source)
            .map(|(index, s)| (index, s.clone()))
        {
            let mut rows = read;
            rows.status = CoverageStatus::Checked;
            rows.complete = false;
            self.apply(rows);
            if let Some(slot) = self.sources.get_mut(index) {
                *slot = kept;
            }
        } else {
            // No read of the source yet: the rows arrive, the coverage waits for the read.
            let mut rows = read;
            rows.complete = false;
            let before = self.sources.len();
            self.apply(rows);
            self.sources.truncate(before);
        }
        for key in keys {
            if let Some(row) = self.rows.get_mut(&key) {
                row.written = Some(written);
            }
        }
    }

    /// Folds the rows a write's result, the entry `written`, read of its whole source after
    /// the write: they replace the source's rows as a complete checked read does, so a row
    /// the write removed leaves, and each row remembers the entry, as [`Self::update`]'s do.
    /// A row another write updated after this write's effect began, at `began`, keeps that
    /// write's value, as a read's does.
    pub fn replace(&mut self, read: SourceRead<K, V>, written: Seq, began: Option<Seq>) {
        self.replace_read(read, written, began, None);
    }

    /// Equivalent to calling [`Self::replace`] in order, indexing the fold once
    /// for a group of distinct sources. Repeated sources require the live fold.
    pub fn replace_batch(
        &mut self,
        reads: Vec<SourceRead<K, V>>,
        written: Seq,
        began: Option<Seq>,
    ) {
        let mut sources: BTreeMap<_, _> = reads
            .iter()
            .map(|read| {
                (
                    read.source.clone(),
                    BatchSource {
                        position: None,
                        keys: Vec::new(),
                    },
                )
            })
            .collect();
        if reads.len() < 2 || sources.len() != reads.len() {
            for read in reads {
                self.replace(read, written, began);
            }
            return;
        }
        for (i, state) in self.sources.iter().enumerate() {
            if let Some(source) = sources.get_mut(state.source.as_str()) {
                source.position.get_or_insert(i);
            }
        }
        if self.spec.replace {
            for (key, row) in &self.rows {
                if let Some(source) = sources.get_mut(row.source.as_str()) {
                    source.keys.push(key.clone());
                }
            }
        }
        // Keep the original order, including for keys shared by two sources.
        for read in reads {
            let source = sources.remove(read.source.as_str());
            self.replace_read(read, written, began, source);
        }
    }

    fn replace_read(
        &mut self,
        read: SourceRead<K, V>,
        written: Seq,
        began: Option<Seq>,
        batch: Option<BatchSource<K>>,
    ) {
        let keys: Vec<K> = read
            .rows
            .iter()
            .map(|(key, _)| key.clone())
            .filter(|key| !began.is_some_and(|began| self.written_after(key, began)))
            .collect();
        let mut rows = read;
        rows.status = CoverageStatus::Checked;
        rows.complete = true;
        self.apply_read(rows, began, batch);
        for key in keys {
            if let Some(row) = self.rows.get_mut(&key) {
                row.written = Some(written);
            }
        }
    }

    /// Updates every matching row in place (e.g. setting `ended_at` when an owning resource
    /// ends), recording `written` and counting a change when the value moves.
    pub fn update_where(
        &mut self,
        mut predicate: impl FnMut(&K, &Latest<V>) -> bool,
        mut mutate: impl FnMut(&mut V),
        at: Timestamp,
        written: Seq,
    ) -> usize {
        let mut changed = 0usize;
        for (key, row) in &mut self.rows {
            if !predicate(key, row) {
                continue;
            }
            let mut next = row.current.clone();
            mutate(&mut next);
            if next != row.current {
                row.previous = Some(std::mem::replace(&mut row.current, next));
                row.changes += 1;
                row.changed_at = at;
                row.observed_at = at;
                row.received_at = at;
                row.written = Some(written);
                row.cached_size.clear();
                changed += 1;
            }
        }
        if changed > 0 {
            self.subject_index.clear();
        }
        changed
    }

    /// Rebuilds the secondary index from every row using `extract`.
    pub fn rebuild_index(&mut self, extract: impl Fn(&V) -> Option<String>) {
        self.index.clear();
        for (key, row) in &self.rows {
            if let Some(val) = extract(&row.current) {
                self.index.entry(val).or_default().insert(key.clone());
            }
        }
    }

    /// Looks up row keys indexed under `value` in O(log N).
    pub fn index_lookup(&self, value: &str) -> Option<&BTreeSet<K>> {
        self.index.get(value)
    }

    /// The maintained secondary index map.
    pub fn index_all(&self) -> &BTreeMap<String, BTreeSet<K>> {
        &self.index
    }

    /// Records resource-level write fences `(at, written)` for each target resource.
    /// Updates an entry whenever it is absent, `written > existing.1`, or
    /// `(written == existing.1 && at > existing.0)`. Returns whether any entry changed.
    pub fn record_resource_fences(
        &mut self,
        targets: impl IntoIterator<Item = String>,
        at: Timestamp,
        written: Seq,
    ) -> bool {
        let mut changed = false;
        for target in targets {
            match self.resource_fences.get_mut(&target) {
                Some(existing)
                    if written > existing.1 || (written == existing.1 && at > existing.0) =>
                {
                    *existing = (at, written);
                    changed = true;
                }
                Some(_) => {}
                None => {
                    self.resource_fences.insert(target, (at, written));
                    changed = true;
                }
            }
        }
        changed
    }

    /// Recorded resource-level write fences mapping target resource to `(released_at, written_seq)`.
    pub fn resource_fences(&self) -> &BTreeMap<String, (Timestamp, Seq)> {
        &self.resource_fences
    }

    /// Retains only resource-level write fences whose `released_at >= cutoff`, returning the
    /// number of fences removed.
    pub fn prune_resource_fences(&mut self, cutoff: Timestamp) -> usize {
        let before = self.resource_fences.len();
        self.resource_fences
            .retain(|_, &mut (released_at, _)| released_at >= cutoff);
        before.saturating_sub(self.resource_fences.len())
    }

    /// Records an entry this build could not read, which every View of the fold names in
    /// its coverage rather than folding silently.
    pub fn skip(&mut self, seq: Seq) {
        self.skipped.push(seq);
    }

    /// The entries skipped as unreadable.
    pub fn skipped(&self) -> &[Seq] {
        &self.skipped
    }

    /// The fold's specification.
    pub fn spec(&self) -> Spec {
        self.spec
    }

    /// One key's row.
    pub fn get(&self, key: &K) -> Option<&Latest<V>> {
        self.rows.get(key)
    }

    /// Every row by key, with no freshness read.
    pub fn values(&self) -> impl Iterator<Item = (&K, &Latest<V>)> {
        self.rows.iter()
    }

    /// Number of rows currently held in the fold.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the fold currently holds no rows.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Evicts the oldest rows by `(changed_at, seen)` until at most `max_rows` remain,
    /// returning the number of evicted rows.
    pub fn retain_newest(&mut self, max_rows: usize) -> usize {
        if self.rows.len() <= max_rows {
            return 0;
        }
        let mut order: Vec<(Timestamp, u64, K)> = self
            .rows
            .iter()
            .map(|(k, v)| (v.changed_at, v.seen, k.clone()))
            .collect();
        order.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let drop_count = self.rows.len().saturating_sub(max_rows);
        for (_, _, key) in order.into_iter().take(drop_count) {
            self.rows.remove(&key);
        }
        if drop_count > 0 {
            self.subject_index.clear();
        }
        drop_count
    }

    /// Advances the in-memory verification timestamp for `source` without mutating durable
    /// rows or sources. Keeps coverage and row freshness current across unchanged recurring
    /// reads while preserving exact log-rebuild equality.
    pub fn verify_source(&mut self, source: &str, at: Timestamp) {
        let entry = self.verified_at.entry(source.to_owned()).or_insert(at);
        if at > *entry {
            *entry = at;
        }
    }

    /// The newest in-memory verification timestamp recorded for `source`, if any.
    pub fn last_verified_at(&self, source: &str) -> Option<Timestamp> {
        self.verified_at.get(source).copied()
    }

    /// Every row first seen first, with its freshness at `now`.
    pub fn rows(&self, now: Timestamp) -> Vec<(&K, &Latest<V>, Freshness)> {
        let mut rows: Vec<_> = self
            .rows
            .iter()
            .map(|(k, row)| {
                let effective_observed = self
                    .verified_at
                    .get(&row.source)
                    .copied()
                    .map_or(row.observed_at, |ver| row.observed_at.max(ver));
                (k, row, self.freshness(Some(effective_observed), now))
            })
            .collect();
        rows.sort_by_key(|(_, row, _)| row.seen);
        rows
    }

    /// Each source in the order first seen. A checked source whose last read is older than
    /// the unavailable threshold is unavailable and incomplete, with its rows kept.
    pub fn coverage(&self, now: Timestamp) -> Vec<Coverage> {
        self.sources
            .iter()
            .map(|s| {
                let verified = (s.status == CoverageStatus::Checked)
                    .then(|| self.verified_at.get(&s.source).copied())
                    .flatten();
                let observed_at = match (s.observed_at, verified) {
                    (Some(obs), Some(ver)) => Some(obs.max(ver)),
                    (Some(obs), None) => Some(obs),
                    (None, ver) => ver,
                };
                let received_at = match (s.received_at, verified) {
                    (Some(rec), Some(ver)) => Some(rec.max(ver)),
                    (Some(rec), None) => Some(rec),
                    (None, ver) => ver,
                };
                let mut entry = Coverage {
                    source: s.source.clone(),
                    status: s.status,
                    freshness: self.freshness(observed_at, now),
                    complete: s.complete,
                    observed_at,
                    received_at,
                    detail: s.detail.clone(),
                };
                if let (CoverageStatus::Checked, Some(observed), Some(limit)) =
                    (s.status, observed_at, self.spec.unavailable)
                    && now.duration_since(observed) > limit
                {
                    let kept = if self.rows.values().any(|r| r.source == s.source) {
                        "; showing last known rows"
                    } else {
                        ""
                    };
                    entry.status = CoverageStatus::Unavailable;
                    entry.complete = false;
                    entry.detail = Some(format!(
                        "No observation for {} s{kept}.",
                        now.duration_since(observed).as_secs()
                    ));
                }
                entry
            })
            .collect()
    }

    pub(super) fn freshness(&self, observed: Option<Timestamp>, now: Timestamp) -> Freshness {
        match (observed, self.spec.stale) {
            (None, _) => Freshness::Unknown,
            (Some(at), Some(stale)) if now.duration_since(at) > stale => Freshness::Stale,
            (Some(_), _) => Freshness::Current,
        }
    }
}

/// A fold specification in data: a View whose rows are the array a recurring read
/// returns, keyed by the member at `key`, an RFC 6901 pointer. Its digest is the View's
/// projection Generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoldSpec {
    pub view: String,
    pub key: String,
    #[serde(default)]
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a fold configuration, set once
    pub replace: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_seconds: Option<u64>,
}

/// A row without the member a fold specification keys it by.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("row {index} has no string or number at {pointer}")]
pub struct NoKey {
    pub index: usize,
    pub pointer: String,
}

impl FoldSpec {
    /// The View's Generation: the digest of this specification.
    pub fn digest(&self) -> Result<Digest<Fold>, sw_digest::CanonicalError> {
        let text = serde_json::to_string(self).unwrap_or_default();
        sw_digest::digest::<Fold>(&text)
    }

    pub fn spec(&self) -> Spec {
        let secs = |s: Option<u64>| {
            s.map(|s| SignedDuration::from_secs(i64::try_from(s).unwrap_or(i64::MAX)))
        };
        Spec {
            replace: self.replace,
            stale: secs(self.stale_seconds),
            unavailable: secs(self.unavailable_seconds),
        }
    }

    /// The key of `row`: the string or number at `key`.
    pub fn key_of(&self, row: &Value) -> Option<String> {
        match row.pointer(&self.key) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        }
    }

    /// A checked, complete read of `rows` from `source`, each keyed by the member at
    /// `key`.
    pub fn read(
        &self,
        source: &str,
        observed_at: Timestamp,
        received_at: Timestamp,
        rows: &[Value],
    ) -> Result<SourceRead<String, Value>, NoKey> {
        let keyed = rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let key = self.key_of(row).ok_or_else(|| NoKey {
                    index,
                    pointer: self.key.clone(),
                })?;
                Ok((key, row.clone()))
            })
            .collect::<Result<_, _>>()?;
        Ok(SourceRead {
            source: source.to_owned(),
            observed_at,
            received_at,
            status: CoverageStatus::Checked,
            complete: true,
            rows: keyed,
            detail: None,
            evidence: None,
        })
    }
}

#[cfg(test)]
mod tests;
