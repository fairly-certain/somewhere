//! SQLite `intent_keys` index and on-demand journal/record readers (F202).

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension};
use sw_digest::{Digest, Payload};
use sw_store::{Full, Reader, Store, StoreError, Txn};

use crate::cursor::{Cursor, Seq};
use crate::entry::{Accepted, Body, Entry, EntryKind, IntentRecorded};
use crate::error::{Code, KernelError, Refusal};
use crate::id::OperationId;
use crate::intent::Scope;
use crate::kernel::{Abort, Core};
use crate::log::LogReader;
use crate::operation::{Operation, fold};
use crate::principal::IntentKey;
use crate::reason;

/// Whether a settled Operation releases its resource's Leases or keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResourceDisposition {
    Release,
    Keep,
}

impl ResourceDisposition {
    pub(crate) fn from_keep(keep: bool) -> Self {
        if keep { Self::Keep } else { Self::Release }
    }
    pub(crate) fn is_keep(self) -> bool {
        self == Self::Keep
    }
}

impl crate::pipeline::Conclusion {
    pub(crate) fn failed(
        state: crate::state::TerminalKind,
        code: Code,
        reason: reason::Reason,
        message: impl Into<String>,
    ) -> Self {
        Self {
            error: Some(crate::entry::ResultError {
                code,
                reason,
                message: message.into(),
                chain: Vec::new(),
                persistence: reason::Persistence::Transient,
            }),
            ..Self::base(state)
        }
    }
}

/// Additive auxiliary SQLite table indexing every admitted `(scope, key)` for O(log N)
/// Stage 1 `Admit` deduplication and conflict detection after eviction.
pub(crate) const INTENT_KEYS_TABLE: &str = "intent_keys";

pub(crate) const INTENT_KEYS_DDL: &str = "CREATE TABLE IF NOT EXISTS intent_keys (
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    operation TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    expires_at TEXT,
    effect_class TEXT,
    PRIMARY KEY (scope, key)
) STRICT;
CREATE INDEX IF NOT EXISTS intent_keys_operation ON intent_keys (operation);
CREATE INDEX IF NOT EXISTS intent_keys_expires_at ON intent_keys (expires_at) WHERE expires_at IS NOT NULL;";

/// One row from the SQLite `intent_keys` index.
#[derive(Debug, Clone)]
pub(crate) struct StoredIntentKey {
    pub(crate) operation: OperationId,
    pub(crate) payload_digest: Digest<Payload>,
    pub(crate) expires: Option<Timestamp>,
}

/// Encodes a [`Scope`] canonically for the SQLite `intent_keys.scope` column.
pub(crate) fn encode_scope(scope: &Scope) -> String {
    scope.storage_key()
}

/// Ensures the additive `intent_keys` table exists on `store`, backfilling any existing
/// Operations from `entries` in one atomic `Txn<Full>`.
pub(crate) fn ensure_intent_keys(store: &mut Store) -> Result<(), KernelError> {
    store.ensure_auxiliary(INTENT_KEYS_TABLE, INTENT_KEYS_DDL, backfill_intent_keys)?;
    super::prune::ensure_intent_keys_effect_class(store)?;
    Ok(())
}

/// Additive auxiliary SQLite index eliminating full table scans on `decisions(operation)`
/// without altering `DECISIONS.ddl` or the record catalogue cut digest.
pub(crate) const DECISIONS_INDEX_NAME: &str = "decisions_operation_idx";
pub(crate) const DECISIONS_INDEX_DDL: &str =
    "CREATE INDEX IF NOT EXISTS decisions_operation ON decisions (operation);";

/// Ensures the runtime `decisions (operation)` index exists on `store`.
pub(crate) fn ensure_decisions_index(store: &mut Store) -> Result<(), KernelError> {
    store.ensure_auxiliary(DECISIONS_INDEX_NAME, DECISIONS_INDEX_DDL, |_| Ok(()))?;
    Ok(())
}

/// Populates `intent_keys` from existing `accepted` + `intent` rows in `entries`.
fn backfill_intent_keys(tx: &mut Txn<'_, Full>) -> Result<(), StoreError> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = tx.prepare(
            "SELECT operation, kind, body FROM entries WHERE kind IN ('accepted', 'intent') ORDER BY seq",
        )?;
        let mapped = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(row?);
        }
        out
    };
    let mut accepted_by_op: BTreeMap<String, Accepted> = BTreeMap::new();
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO intent_keys (scope, key, operation, payload_digest, expires_at, effect_class)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for (op_str, kind, body) in rows {
        if kind == EntryKind::Accepted.as_str() {
            if let Ok(accepted) = serde_json::from_str::<Accepted>(&body) {
                accepted_by_op.insert(op_str, accepted);
            }
        } else if kind == EntryKind::Intent.as_str()
            && let Some(accepted) = accepted_by_op.remove(&op_str)
            && let Ok(intent) = serde_json::from_str::<IntentRecorded>(&body)
        {
            let scope = crate::intent::accepted_scope(&accepted, intent.parent);
            let expires = intent.expires.map(crate::entry::print_at);
            insert.execute((
                encode_scope(&scope),
                accepted.key.as_str(),
                &op_str,
                accepted.payload_digest.to_string(),
                expires,
                intent.effect.as_str(),
            ))?;
        }
    }
    Ok(())
}

/// Inserts `(scope, key, operation, payload_digest, expires_at, effect_class)` into
/// `intent_keys` for any newly formed `(Accepted, Intent)` pair in `appended` (matching an
/// `Accepted` in `appended` or `pending`). Runs in the same `Txn<Full>` as `entries`.
pub(crate) fn record_intent_keys(
    tx: &mut Txn<'_, Full>,
    pending: &[(Cursor, Entry)],
    appended: &[(Cursor, Entry)],
) -> Result<(), Abort> {
    let mut insert = tx.prepare_cached(
        "INSERT OR IGNORE INTO intent_keys (scope, key, operation, payload_digest, expires_at, effect_class)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for (_, entry) in appended {
        let Body::Intent(intent) = &entry.body else {
            continue;
        };
        let accepted = appended
            .iter()
            .chain(pending.iter())
            .find_map(|(_, candidate)| {
                if candidate.operation != entry.operation {
                    return None;
                }
                match &candidate.body {
                    Body::Accepted(a) => Some(a.as_ref()),
                    Body::Intent(_)
                    | Body::Admitted(_)
                    | Body::EffectBegun(_)
                    | Body::Receipt(_)
                    | Body::Result(_)
                    | Body::Published(_)
                    | Body::Settled(_)
                    | Body::Note(_)
                    | Body::Resnapshot(_) => None,
                }
            });
        let Some(accepted) = accepted else {
            continue;
        };
        let scope = crate::intent::accepted_scope(accepted, intent.parent);
        let expires = intent.expires.map(crate::entry::print_at);
        insert.execute((
            encode_scope(&scope),
            accepted.key.as_str(),
            entry.operation.to_string(),
            accepted.payload_digest.to_string(),
            expires,
            intent.effect.as_str(),
        ))?;
    }
    Ok(())
}

/// Looks up `(scope, key)` in the SQLite `intent_keys` table on `conn`.
pub(crate) fn lookup_intent_key(
    conn: &Connection,
    scope: &Scope,
    key: &IntentKey,
) -> Result<Option<StoredIntentKey>, StoreError> {
    let mut statement = conn.prepare_cached(
        "SELECT operation, payload_digest, expires_at FROM intent_keys WHERE scope = ?1 AND key = ?2",
    )?;
    let row: Option<(String, String, Option<String>)> = statement
        .query_row((encode_scope(scope), key.as_str()), |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?;
    let Some((op_raw, digest_raw, expires_raw)) = row else {
        return Ok(None);
    };
    let Ok(operation) = op_raw.parse::<OperationId>() else {
        return Ok(None);
    };
    let Ok(payload_digest) = digest_raw.parse::<Digest<Payload>>() else {
        return Ok(None);
    };
    let expires = expires_raw.and_then(|s| s.parse::<Timestamp>().ok());
    Ok(Some(StoredIntentKey {
        operation,
        payload_digest,
        expires,
    }))
}

pub(crate) fn operation_exists_conn(
    conn: &Connection,
    id: OperationId,
) -> Result<bool, StoreError> {
    let mut statement =
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM entries WHERE operation = ?1)")?;
    let exists: bool = statement.query_row([id.to_string()], |row| row.get(0))?;
    Ok(exists)
}

pub(crate) fn load_journal_conn(conn: &Connection, id: OperationId) -> Option<Vec<Entry>> {
    LogReader::operation_entries_conn(conn, id)
}

pub(crate) fn load_journal_through_conn(
    conn: &Connection,
    id: OperationId,
    max_seq: Seq,
) -> Option<Vec<Entry>> {
    let entries = load_journal_conn(conn, id)?;
    let filtered: Vec<Entry> = entries.into_iter().filter(|e| e.seq <= max_seq).collect();
    (!filtered.is_empty()).then_some(filtered)
}

/// One `(DecisionId, Digest<Policy>)` row read from the `decisions` table via the
/// `decisions_operation` index.
pub(crate) type DecisionPolicy = (crate::id::DecisionId, Digest<sw_digest::Policy>);

/// Reads all recorded `(DecisionId, Digest<Policy>)` pairs for `id` in `rowid` order from
/// SQLite using the `decisions_operation` index (used at boot for resident Operations and
/// when re-hydrating an evicted Operation).
pub(crate) fn load_decision_policies_for_conn(
    conn: &Connection,
    id: OperationId,
) -> Result<Vec<DecisionPolicy>, rusqlite::Error> {
    let mut statement = conn.prepare_cached(
        "SELECT id, generation FROM decisions WHERE operation = ?1 ORDER BY rowid",
    )?;
    let rows = statement.query_map([id.to_string()], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (dec_raw, gen_raw) = row?;
        if let (Ok(dec_id), Ok(generation)) = (dec_raw.parse(), gen_raw.parse()) {
            out.push((dec_id, generation));
        }
    }
    Ok(out)
}

pub(crate) fn load_operation_conn(conn: &Connection, id: OperationId) -> Option<Operation> {
    let entries = LogReader::operation_entries_conn(conn, id)?;
    fold(&entries).ok()
}

/// Folds `id` up through `max_seq` from SQLite so late-wait hydration during live execution
/// and startup replay observes only history at or before the wait's log position.
pub(crate) fn load_operation_through_conn(
    conn: &Connection,
    id: OperationId,
    max_seq: Seq,
) -> Option<Operation> {
    let entries = load_journal_through_conn(conn, id, max_seq)?;
    fold(&entries).ok()
}

/// Returns `true` when `lease` appeared in a committed `settled` entry's `leases_released`
/// list at or before `max_seq`. Only invoked on cache misses for late lease-release waits.
pub(crate) fn lease_released_through_conn(
    conn: &Connection,
    lease: crate::id::LeaseId,
    max_seq: Seq,
) -> bool {
    let lease_str = lease.to_string();
    let max_seq_i64 = i64::try_from(max_seq.get()).unwrap_or(i64::MAX);
    let Ok(mut statement) = conn.prepare_cached(
        "SELECT body FROM entries
         WHERE kind = 'settled' AND seq <= ?1 AND instr(body, ?2) > 0",
    ) else {
        return false;
    };
    let Ok(rows) = statement.query_map((max_seq_i64, lease_str), |row| row.get::<_, String>(0))
    else {
        return false;
    };
    for body in rows.flatten() {
        if serde_json::from_str::<crate::entry::Settled>(&body)
            .is_ok_and(|s| s.leases_released.contains(&lease))
        {
            return true;
        }
    }
    false
}

/// Bounded number of journal entry rows read per durable `operations` View window.
pub(crate) const DURABLE_ENTRY_WINDOW: usize = 1_024;

/// Bounded journal window returned by [`entry_window_after_seq_conn`].
pub(crate) struct EntryWindow {
    pub(crate) entries: Vec<(Seq, OperationId)>,
    pub(crate) raw_row_count: usize,
    /// The seq of the last row read, in the window's own order.
    pub(crate) last_raw_seq: Option<Seq>,
}

/// Reads up to `limit` journal `(seq, operation)` pairs strictly after `after_seq` in ascending
/// primary-key order (`SEARCH entries USING INTEGER PRIMARY KEY (rowid>?)`, zero full-table scan
/// and zero temp B-tree sort). Also returns the raw SQLite row count and highest raw `seq`
/// observed before `OperationId` parsing so an unparseable `operation` text never shortens
/// `reached_tip` or `window_end`.
pub(crate) fn entry_window_after_seq_conn(
    conn: &Connection,
    after_seq: Seq,
    limit: usize,
) -> Result<EntryWindow, StoreError> {
    let after = i64::try_from(after_seq.get()).unwrap_or(i64::MAX);
    let max_rows = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut statement = conn.prepare_cached(
        "SELECT seq, operation
         FROM entries
         WHERE seq > ?1
         ORDER BY seq ASC
         LIMIT ?2",
    )?;
    entry_window(statement.query((after, max_rows))?)
}

pub(crate) const ENTRY_WINDOW_BEFORE_SEQ: &str = "SELECT seq, operation
         FROM entries
         WHERE seq > ?1 AND seq < ?2
         ORDER BY seq DESC
         LIMIT ?3";

/// [`entry_window_after_seq_conn`] backwards: up to `limit` pairs strictly between `after_seq`
/// and `before_seq`, the highest `seq` first. `last_raw_seq` is the lowest it read.
pub(crate) fn entry_window_before_seq_conn(
    conn: &Connection,
    after_seq: Seq,
    before_seq: Seq,
    limit: usize,
) -> Result<EntryWindow, StoreError> {
    let bound = |seq: Seq| i64::try_from(seq.get()).unwrap_or(i64::MAX);
    let max_rows = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut statement = conn.prepare_cached(ENTRY_WINDOW_BEFORE_SEQ)?;
    entry_window(statement.query((bound(after_seq), bound(before_seq), max_rows))?)
}

fn entry_window(mut rows: rusqlite::Rows<'_>) -> Result<EntryWindow, StoreError> {
    let mut entries = Vec::new();
    let mut raw_row_count = 0usize;
    let mut last_raw_seq = None;
    while let Some(row) = rows.next()? {
        let (seq_raw, op_raw) = (row.get::<_, i64>(0)?, row.get::<_, String>(1)?);
        raw_row_count += 1;
        if let Ok(seq_u64) = u64::try_from(seq_raw) {
            let seq = Seq::new(seq_u64);
            last_raw_seq = Some(seq);
            if let Ok(op_id) = op_raw.parse::<OperationId>() {
                entries.push((seq, op_id));
            }
        }
    }
    Ok(EntryWindow {
        entries,
        raw_row_count,
        last_raw_seq,
    })
}

/// Reads the highest `seq` of `id` from `entries` using the covering `entries_operation` index
/// (`SEARCH entries USING COVERING INDEX entries_operation (operation=?)`, 1 B-tree leaf, zero
/// `body` read).
pub(crate) fn operation_last_seq_conn(
    conn: &Connection,
    id: OperationId,
) -> Result<Option<Seq>, StoreError> {
    let mut statement = conn
        .prepare_cached("SELECT seq FROM entries WHERE operation = ?1 ORDER BY seq DESC LIMIT 1")?;
    let seq_raw: Option<i64> = statement
        .query_row([id.to_string()], |row| row.get(0))
        .optional()?;
    Ok(seq_raw.and_then(|s| u64::try_from(s).ok()).map(Seq::new))
}

/// Checks Stage 1 `Admit` deduplication and conflict detection against in-memory `keys` first,
/// falling back to the SQLite `intent_keys` index when the key was evicted.
pub(crate) fn check_existing_intent(
    core: &Core,
    tx: &Txn<'_, Full>,
    scope: &Scope,
    key: &IntentKey,
    digest: Digest<Payload>,
    now: Timestamp,
) -> Result<Option<OperationId>, Abort> {
    let (existing, stored_digest, stored_expires) =
        if let Some(existing) = core.records.key(scope, key) {
            let Some(record) = core.records.get(&existing) else {
                return Err(Abort::Refused(Box::new(Refusal::new(
                    Code::StaleGeneration,
                    reason::SW_ENTRY_UNKNOWN,
                    format!("{existing} under key {key} cannot be read by this build"),
                ))));
            };
            (existing, record.payload_digest, record.expires)
        } else if let Some(stored) = lookup_intent_key(tx, scope, key)? {
            if core.unreadable.contains_key(&stored.operation) {
                return Err(Abort::Refused(Box::new(Refusal::new(
                    Code::StaleGeneration,
                    reason::SW_ENTRY_UNKNOWN,
                    format!(
                        "{} under key {key} cannot be read by this build",
                        stored.operation
                    ),
                ))));
            }
            (stored.operation, stored.payload_digest, stored.expires)
        } else {
            return Ok(None);
        };
    if stored_digest != digest {
        let mut refusal = Refusal::new(
            Code::IntentConflict,
            reason::SW_INTENT_PAYLOAD_MISMATCH,
            format!("key {key} already names {existing} with another payload; nothing ran"),
        );
        refusal.hint = Some(format!("existing {stored_digest}, received {digest}"));
        return Err(Abort::Refused(Box::new(refusal)));
    }
    if stored_expires.is_some_and(|at| at <= now) {
        return Err(Abort::Refused(Box::new(Refusal::new(
            Code::OutcomeUnknown,
            reason::SW_INTENT_EXPIRED,
            format!(
                "the receipt of key {key} expired; query the Operation or reconcile, never resend"
            ),
        ))));
    }
    Ok(Some(existing))
}

/// Cached read-only SQLite connection wrapper reused across F202 fallbacks and `operations`
/// View queries so `prepare_cached` stays warm without per-call open/close.
pub(crate) struct ReaderCell(RefCell<Option<Reader>>);

impl ReaderCell {
    pub(crate) fn new() -> Self {
        Self(RefCell::new(None))
    }

    pub(crate) fn with<T>(
        &self,
        store_path: &Path,
        f: impl FnOnce(&Connection) -> T,
    ) -> Result<T, StoreError> {
        let open = || -> Result<Reader, StoreError> {
            let reader = Reader::inspect(store_path)?;
            reader
                .pragma_update(None, "cache_size", -256_i64)
                .map_err(StoreError::from)?;
            Ok(reader)
        };
        if let Ok(mut slot) = self.0.try_borrow_mut() {
            if slot.is_none() {
                *slot = Some(open()?);
            }
            if let Some(reader) = slot.as_ref() {
                return Ok(f(reader));
            }
        }
        let transient = open()?;
        Ok(f(&transient))
    }

    #[cfg(test)]
    pub(crate) fn close(&mut self) {
        let _ = self.0.get_mut().take();
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.0.borrow().is_some()
    }
}

/// Maximum entries retained in a single `ReadCache` before idle maintenance clears it so
/// read-heavy stretches without settling operations never grow unboundedly.
pub(crate) const MAX_READ_CACHE_ENTRIES: usize = 256;

/// Append-only per-borrow cache for `&self` SQLite fallbacks (`Kernel::operation`,
/// `Kernel::journal`). Safe without `unsafe`, `Send + !Sync` (matching `Kernel`), cleared
/// on every committed transaction, and trimmed on idle steps once it reaches
/// [`MAX_READ_CACHE_ENTRIES`] so transient reads never grow memory unboundedly.
pub(crate) struct ReadCache<K, V> {
    head: OnceCell<Box<CacheNode<K, V>>>,
    len: std::cell::Cell<usize>,
}

struct CacheNode<K, V> {
    key: K,
    value: V,
    next: OnceCell<Box<CacheNode<K, V>>>,
}

impl<K, V> Default for ReadCache<K, V> {
    fn default() -> Self {
        Self {
            head: OnceCell::new(),
            len: std::cell::Cell::new(0),
        }
    }
}

impl<K, V> Drop for ReadCache<K, V> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<K, V> ReadCache<K, V> {
    pub(crate) fn clear(&mut self) {
        let mut cursor = self.head.take();
        while let Some(mut node) = cursor {
            cursor = node.next.take();
        }
        self.len.set(0);
    }

    pub(crate) fn clear_if_over(&mut self, max: usize) -> bool {
        if self.len.get() >= max {
            self.clear();
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.len.get()
    }
}

impl<K: Eq, V> ReadCache<K, V> {
    pub(crate) fn get_or_load(&self, key: K, load: impl FnOnce() -> Option<V>) -> Option<&V> {
        let mut slot = &self.head;
        while let Some(node) = slot.get() {
            if node.key == key {
                return Some(&node.value);
            }
            slot = &node.next;
        }
        let value = load()?;
        let node = slot.get_or_init(|| {
            self.len.set(self.len.get().saturating_add(1));
            Box::new(CacheNode {
                key,
                value,
                next: OnceCell::new(),
            })
        });
        Some(&node.value)
    }

    /// Looks up `key`, inserting into the cache only while `len < max`. Once the cache is
    /// full, returns `Cow::Owned` so bulk read traversals never grow the cache past `max`.
    pub(crate) fn get_or_load_capped(
        &self,
        key: K,
        max: usize,
        load: impl FnOnce() -> Option<V>,
    ) -> Option<std::borrow::Cow<'_, V>>
    where
        V: Clone,
    {
        let mut slot = &self.head;
        while let Some(node) = slot.get() {
            if node.key == key {
                return Some(std::borrow::Cow::Borrowed(&node.value));
            }
            slot = &node.next;
        }
        let value = load()?;
        if self.len.get() >= max {
            return Some(std::borrow::Cow::Owned(value));
        }
        let node = slot.get_or_init(|| {
            self.len.set(self.len.get().saturating_add(1));
            Box::new(CacheNode {
                key,
                value,
                next: OnceCell::new(),
            })
        });
        Some(std::borrow::Cow::Borrowed(&node.value))
    }
}

#[cfg(test)]
mod read_cache_tests {
    use super::*;

    #[test]
    fn read_cache_tracks_entries_and_clears_when_full() {
        let mut cache: ReadCache<usize, usize> = ReadCache::default();
        for i in 0..MAX_READ_CACHE_ENTRIES {
            assert_eq!(cache.get_or_load(i, || Some(i * 10)), Some(&(i * 10)));
        }
        assert_eq!(cache.len(), MAX_READ_CACHE_ENTRIES);
        // Existing hit does not increase length.
        assert_eq!(cache.get_or_load(0, || Some(999)), Some(&0));
        assert_eq!(cache.len(), MAX_READ_CACHE_ENTRIES);

        assert!(cache.clear_if_over(MAX_READ_CACHE_ENTRIES));
        assert_eq!(cache.len(), 0);
        assert!(!cache.clear_if_over(MAX_READ_CACHE_ENTRIES));

        // Re-inserting below cap works and stays below threshold.
        assert_eq!(cache.get_or_load(42, || Some(420)), Some(&420));
        assert_eq!(cache.len(), 1);
        assert!(!cache.clear_if_over(MAX_READ_CACHE_ENTRIES));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn read_cache_capped_never_exceeds_max_across_300_distinct_lookups() {
        let cache: ReadCache<usize, usize> = ReadCache::default();
        for i in 0..300 {
            let val = cache.get_or_load_capped(i, MAX_READ_CACHE_ENTRIES, || Some(i * 7));
            assert_eq!(val.as_deref(), Some(&(i * 7)));
            assert!(
                cache.len() <= MAX_READ_CACHE_ENTRIES,
                "ReadCache grew past {MAX_READ_CACHE_ENTRIES} at i={i}: {}",
                cache.len()
            );
        }
        assert_eq!(cache.len(), MAX_READ_CACHE_ENTRIES);
        // Cached hit returns Borrowed; overflow lookup returns Owned without growing.
        assert!(matches!(
            cache.get_or_load_capped(0, MAX_READ_CACHE_ENTRIES, || Some(999)),
            Some(std::borrow::Cow::Borrowed(&0))
        ));
        assert!(matches!(
            cache.get_or_load_capped(299, MAX_READ_CACHE_ENTRIES, || Some(299 * 7)),
            Some(std::borrow::Cow::Owned(v)) if v == 299 * 7
        ));
        assert_eq!(cache.len(), MAX_READ_CACHE_ENTRIES);
    }
}
