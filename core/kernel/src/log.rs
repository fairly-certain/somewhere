//! The one-writer log (kernel.md, "Where the log lives"). Only the kernel appends: the
//! writer is `pub(crate)`, not `Clone` and not `Sync`, and it appends only inside a
//! `Txn<Full>`, so an acceptance is `synchronous=FULL` by type. Every appended entry is
//! written to the publication outbox in the same transaction. Readers get a [`LogReader`]
//! over a read-only connection, or the bounded in-memory [`Tail`].

use std::cell::Cell;
use std::collections::VecDeque;
use std::marker::PhantomData;

use jiff::Timestamp;
use rusqlite::OptionalExtension;
use serde_json::{Map, Value};
use sw_store::{Full, Reader, StoreError, Txn};

use crate::cursor::{Cursor, Epoch, Seq};
use crate::entry::{ArtifactRef, Entry, NewEntry, Unreadable};
use crate::error::KernelError;
use crate::id::{DaemonId, EvidenceId, OperationId};

/// The log's one writer for an authority's epoch.
#[derive(Debug)]
pub(crate) struct LogWriter {
    authority: DaemonId,
    epoch: Epoch,
    /// Not `Sync`: one thread owns the writer.
    not_sync: PhantomData<Cell<()>>,
}

impl LogWriter {
    pub(crate) fn new(authority: DaemonId, epoch: Epoch) -> Self {
        Self {
            authority,
            epoch,
            not_sync: PhantomData,
        }
    }

    /// Appends `entries` in order and pushes each to the outbox, in the caller's
    /// transaction. It returns the entries with their positions; they are the log only once
    /// that transaction commits.
    pub(crate) fn append(
        &mut self,
        tx: &mut Txn<'_, Full>,
        entries: &[NewEntry],
    ) -> Result<Vec<(Cursor, Entry)>, StoreError> {
        let mut out = Vec::with_capacity(entries.len());
        let mut insert = tx.prepare_cached(
            "INSERT INTO entries (epoch, operation, kind, at, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        let mut publish = tx.prepare_cached("INSERT INTO outbox (seq) VALUES (?1)")?;
        for entry in entries {
            insert.execute((
                int(self.epoch.get()),
                entry.operation.to_string(),
                entry.kind().as_str(),
                crate::entry::print_at(entry.at),
                &entry.payload,
            ))?;
            let seq = tx.last_insert_rowid();
            publish.execute([seq])?;
            let seq = Seq::new(u64::try_from(seq).unwrap_or(0));
            let cursor = Cursor {
                authority: self.authority,
                epoch: self.epoch,
                seq,
            };
            out.push((cursor, entry.at_seq(seq)));
        }
        Ok(out)
    }

    /// Retains `body` as an artifact the Operation owns, and returns its reference. The
    /// same content for the same Operation is retained once.
    pub(crate) fn retain(
        &mut self,
        tx: &mut Txn<'_, Full>,
        reference: EvidenceId,
        operation: OperationId,
        at: Timestamp,
        body: &Value,
    ) -> Result<ArtifactRef, StoreError> {
        self.retain_with_lineage(tx, reference, operation, at, body, None)
    }

    /// Retains `body` as an artifact the Operation owns with optional F33 `derived_from`
    /// lineage persisted in `artifacts.derived_from`.
    pub(crate) fn retain_with_lineage(
        &mut self,
        tx: &mut Txn<'_, Full>,
        reference: EvidenceId,
        operation: OperationId,
        at: Timestamp,
        body: &Value,
        derived_from: Option<&crate::evidence::DerivedFrom>,
    ) -> Result<ArtifactRef, StoreError> {
        let text = body.to_string();
        let content = sw_digest::digest::<sw_digest::Payload>(&text).map_err(|e| {
            StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })?;
        let lineage = derived_from
            .map(|d| {
                serde_json::to_string(d).map_err(|e| {
                    StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
                })
            })
            .transpose()?;
        let bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
        tx.execute(
            "INSERT OR IGNORE INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
             VALUES (?1, ?2, ?3, 'json', ?4, ?5, ?6, ?2, ?7)",
            (
                reference.to_string(),
                operation.to_string(),
                content.to_string(),
                int(bytes),
                text.as_bytes(),
                crate::entry::print_at(at),
                lineage,
            ),
        )?;
        let stored: String = tx.query_row(
            "SELECT ref FROM artifacts WHERE operation = ?1 AND content = ?2",
            (operation.to_string(), content.to_string()),
            |row| row.get(0),
        )?;
        Ok(ArtifactRef {
            reference: stored.parse().unwrap_or(reference),
            content,
            bytes,
        })
    }
}

/// One stored entry with its cursor, or the reason this build cannot read it.
#[derive(Debug, Clone, PartialEq)]
pub struct Logged {
    pub cursor: Cursor,
    pub entry: Result<Entry, Unreadable>,
}

/// A read-only view of one authority's log.
#[derive(Debug)]
pub struct LogReader {
    reader: Reader,
    authority: DaemonId,
}

impl LogReader {
    pub fn new(reader: Reader, authority: DaemonId) -> Self {
        Self { reader, authority }
    }

    /// A consistent copy of the whole store at `dest`, as one read transaction sees it, taken
    /// beside the one writer without blocking it (sw_store::Reader::snapshot_into, F61).
    pub fn snapshot_into(&self, dest: &std::path::Path) -> Result<u64, KernelError> {
        Ok(self.reader.snapshot_into(dest)?)
    }

    fn rows(&self, sql: &str, params: impl rusqlite::Params) -> Result<Vec<Logged>, KernelError> {
        let mut statement = self.reader.prepare_cached(sql)?;
        let rows = statement.query_map(params, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, epoch, operation, kind, at, body) = row?;
            out.push(self.logged(seq, epoch, &operation, &kind, &at, &body));
        }
        Ok(out)
    }

    fn logged(
        &self,
        seq: i64,
        epoch: i64,
        operation: &str,
        kind: &str,
        at: &str,
        body: &str,
    ) -> Logged {
        let seq = Seq::new(u64::try_from(seq).unwrap_or(0));
        let cursor = Cursor {
            authority: self.authority,
            epoch: Epoch::new(u64::try_from(epoch).unwrap_or(0)),
            seq,
        };
        Logged {
            cursor,
            entry: decode(seq, operation, kind, at, body),
        }
    }

    /// Every entry of one Operation, in order.
    pub fn operation(&self, id: OperationId) -> Result<Vec<Logged>, KernelError> {
        self.rows(
            "SELECT seq, epoch, operation, kind, at, body FROM entries WHERE operation = ?1 ORDER BY seq",
            [id.to_string()],
        )
    }

    /// Reads and decodes every entry of `id` directly from an active SQLite connection (such
    /// as an in-flight `Txn<Full>`), returning `None` when absent or unreadable.
    pub(crate) fn operation_entries_conn(
        conn: &rusqlite::Connection,
        id: OperationId,
    ) -> Option<Vec<Entry>> {
        let mut statement = conn
            .prepare_cached(
                "SELECT seq, operation, kind, at, body FROM entries WHERE operation = ?1 ORDER BY seq",
            )
            .ok()?;
        let rows = statement
            .query_map([id.to_string()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .ok()?;
        let mut entries = Vec::new();
        for row in rows {
            let (seq, operation, kind, at, body) = row.ok()?;
            let seq = Seq::new(u64::try_from(seq).unwrap_or(0));
            entries.push(decode(seq, &operation, &kind, &at, &body).ok()?);
        }
        (!entries.is_empty()).then_some(entries)
    }

    /// Up to `limit` entries after `after`, in order.
    pub fn after(&self, after: Seq, limit: usize) -> Result<Vec<Logged>, KernelError> {
        self.rows(
            "SELECT seq, epoch, operation, kind, at, body FROM entries WHERE seq > ?1 ORDER BY seq LIMIT ?2",
            (int(after.get()), int(limit as u64)),
        )
    }

    /// Up to `limit` outbox positions after `position`, with the entry each publishes.
    pub fn outbox_after(
        &self,
        position: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Logged)>, KernelError> {
        let mut statement = self.reader.prepare_cached(
            "SELECT o.position, e.seq, e.epoch, e.operation, e.kind, e.at, e.body
             FROM outbox o JOIN entries e ON e.seq = o.seq
             WHERE o.position > ?1 ORDER BY o.position LIMIT ?2",
        )?;
        let rows = statement.query_map((int(position), int(limit as u64)), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (position, seq, epoch, operation, kind, at, body) = row?;
            out.push((
                u64::try_from(position).unwrap_or(0),
                self.logged(seq, epoch, &operation, &kind, &at, &body),
            ));
        }
        Ok(out)
    }

    /// The oldest entry's position the log still holds, or `None` for an empty log: the
    /// start of the retained range a replica's cursor must fall in.
    pub fn first(&self) -> Result<Option<Seq>, KernelError> {
        let seq: Option<i64> =
            self.reader
                .query_row("SELECT MIN(seq) FROM entries", [], |row| row.get(0))?;
        Ok(seq.map(|s| Seq::new(u64::try_from(s).unwrap_or(0))))
    }

    /// The newest entry's cursor, or `None` for an empty log.
    pub fn last(&self) -> Result<Option<Cursor>, KernelError> {
        let row: Option<(i64, i64)> = self
            .reader
            .query_row(
                "SELECT seq, epoch FROM entries ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(seq, epoch)| Cursor {
            authority: self.authority,
            epoch: Epoch::new(u64::try_from(epoch).unwrap_or(0)),
            seq: Seq::new(u64::try_from(seq).unwrap_or(0)),
        }))
    }

    /// A retained artifact with the Operation that retained it, its content digest and
    /// when it was retained, as the `evidence` View reads it.
    pub fn retained(
        &self,
        reference: EvidenceId,
    ) -> Result<Option<crate::evidence::Artifact>, KernelError> {
        Self::retained_conn(&self.reader, reference)
    }

    pub(crate) fn retained_conn(
        conn: &rusqlite::Connection,
        reference: EvidenceId,
    ) -> Result<Option<crate::evidence::Artifact>, KernelError> {
        struct StoredArtifactRow {
            operation: String,
            content: String,
            retained_at: String,
            body: Vec<u8>,
            raw_lineage: Option<String>,
        }
        let row: Option<StoredArtifactRow> = conn
            .query_row(
                "SELECT operation, content, retained_at, body, derived_from FROM artifacts WHERE ref = ?1",
                [reference.to_string()],
                |row| {
                    Ok(StoredArtifactRow {
                        operation: row.get(0)?,
                        content: row.get(1)?,
                        retained_at: row.get(2)?,
                        body: row.get(3)?,
                        raw_lineage: row.get(4)?,
                    })
                },
            )
            .optional()?;
        let Some(StoredArtifactRow {
            operation,
            content,
            retained_at,
            body,
            raw_lineage,
        }) = row
        else {
            return Ok(None);
        };
        let corrupt = |what: &str, e: &dyn std::fmt::Display| {
            KernelError::Corrupt(format!("artifact {reference} {what}: {e}"))
        };
        let derived_from = raw_lineage
            .map(|text| serde_json::from_str(&text).map_err(|e| corrupt("derived_from", &e)))
            .transpose()?;
        Ok(Some(crate::evidence::Artifact {
            reference,
            operation: operation.parse().map_err(|e| corrupt("operation", &e))?,
            content: content.parse().map_err(|e| corrupt("content", &e))?,
            retained_at: retained_at.parse().map_err(|e| corrupt("time", &e))?,
            body: serde_json::from_slice(&body).map_err(|e| corrupt("body", &e))?,
            derived_from,
        }))
    }

    /// Hydrates a settled Operation's output (both top-level `output_artifact`/evidence and
    /// any bulk-spilled members) when total artifact bytes fit within `max_bytes` (clamped to
    /// [`crate::MAX_HYDRATE_BYTES`]).
    pub fn hydrate_result_output_bounded(
        &self,
        result: &crate::entry::ResultRecorded,
        keeps_evidence: bool,
        native_artifact: Option<&str>,
        max_bytes: usize,
    ) -> crate::HydratedOutput {
        crate::pipeline::hydrate::hydrate_result_output_bounded(
            &self.reader,
            result,
            keeps_evidence,
            native_artifact,
            max_bytes,
        )
    }

    /// Finds every retained artifact whose F33 `derived_from` lineage names `(instance, object)`.
    pub fn artifacts_derived_from(
        &self,
        instance: &str,
        object: &str,
    ) -> Result<Vec<EvidenceId>, KernelError> {
        let mut statement = self
            .reader
            .prepare("SELECT ref, derived_from FROM artifacts WHERE derived_from IS NOT NULL")?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
        let mut matched = Vec::new();
        for (raw_ref, raw_lineage) in rows {
            let Ok(lineage) = serde_json::from_str::<crate::evidence::DerivedFrom>(&raw_lineage)
            else {
                continue;
            };
            if lineage.instance == instance && lineage.object == object {
                let id: EvidenceId = raw_ref
                    .parse()
                    .map_err(|e| KernelError::Corrupt(format!("artifact ref {raw_ref:?}: {e}")))?;
                matched.push(id);
            }
        }
        Ok(matched)
    }

    /// A retained artifact's body on an open connection, using `prepare_cached`.
    pub(crate) fn artifact_conn(
        conn: &rusqlite::Connection,
        reference: EvidenceId,
    ) -> Option<Value> {
        let mut statement = conn
            .prepare_cached("SELECT body FROM artifacts WHERE ref = ?1")
            .ok()?;
        let body: Option<Vec<u8>> = statement
            .query_row([reference.to_string()], |row| row.get(0))
            .optional()
            .ok()?;
        body.and_then(|bytes| serde_json::from_slice(&bytes).ok())
    }

    /// A retained artifact's body.
    pub fn artifact(&self, reference: EvidenceId) -> Result<Option<Value>, KernelError> {
        let body: Option<Vec<u8>> = self
            .reader
            .query_row(
                "SELECT body FROM artifacts WHERE ref = ?1",
                [reference.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        body.map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|e| KernelError::Corrupt(e.to_string()))
        })
        .transpose()
    }
}

/// A stored row as an entry, or the reason it cannot be read.
fn decode(
    seq: Seq,
    operation: &str,
    kind: &str,
    at: &str,
    body: &str,
) -> Result<Entry, Unreadable> {
    let unreadable = |detail: String| Unreadable {
        seq: Some(seq),
        operation: operation.parse().ok(),
        reason: crate::reason::SW_ENTRY_UNKNOWN,
        detail,
    };
    let operation: OperationId = operation
        .parse()
        .map_err(|e| unreadable(format!("operation: {e}")))?;
    let at: Timestamp = at.parse().map_err(|e| unreadable(format!("at: {e}")))?;
    let members: Map<String, Value> =
        serde_json::from_str(body).map_err(|e| unreadable(format!("body: {e}")))?;
    Entry::from_parts(seq, operation, kind, at, members)
}

/// What a reader at a cursor receives: the entries after it, or, when the cursor is outside
/// the retained range, a resnapshot instruction naming the cursor to read the View at.
#[derive(Debug, Clone, PartialEq)]
pub enum Resume {
    Entries(Vec<(Cursor, Entry)>),
    Resnapshot { from: Cursor },
}

/// The bounded in-memory tail of the log: the newest entries, for followers that keep up.
#[derive(Debug)]
pub struct Tail {
    capacity: usize,
    entries: VecDeque<(Cursor, Entry)>,
    /// The newest position ever pushed, so a cursor past the tail is told to resnapshot.
    newest: Option<Cursor>,
}

impl Tail {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
            newest: None,
        }
    }

    pub(crate) fn push(&mut self, cursor: Cursor, entry: Entry) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.newest = Some(cursor);
        self.entries.push_back((cursor, entry));
    }

    /// The entries after `from`, or a resnapshot when `from` is another authority's, older
    /// than the tail holds, or ahead of the log.
    pub fn resume(&self, from: &Cursor) -> Resume {
        let Some(newest) = self.newest else {
            return Resume::Entries(Vec::new());
        };
        let resnapshot = Resume::Resnapshot { from: newest };
        if from.authority != newest.authority || from.seq > newest.seq {
            return resnapshot;
        }
        let oldest = self.entries.front().map(|(c, _)| c.seq);
        match oldest {
            Some(oldest) if from.seq.next() < oldest => resnapshot,
            _ => Resume::Entries(
                self.entries
                    .iter()
                    .filter(|(c, _)| c.seq > from.seq)
                    .cloned()
                    .collect(),
            ),
        }
    }
}

/// A count or position as SQLite's integer. Nothing the kernel counts reaches 2^63.
pub(crate) fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}
