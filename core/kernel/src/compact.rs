//! Compaction as an Operation (kernel.md, Operation: "Compaction is itself an
//! Operation"). A `latest_only` recurring Operation keeps its newest run whole, the result
//! entry holding the previous distinct read and its notes; the entries of older runs are
//! deleted and a resnapshot entry carries the retained block and restart count they held,
//! so the record folds the same. The compaction is the daemon's own recurring Operation,
//! `kernel.log.compact.v1` (crate::own), which journals each run in the same transaction
//! as the deletions it makes, and snapshots every View it folds (crate::snapshot) so a View
//! rebuilt from the log still counts the reads it deleted.

use jiff::Timestamp;
use sw_store::{Full, StoreError, Txn};

use crate::cursor::{Cursor, Seq};
use crate::entry::{Admitted, Body, Entry, NewEntry, Replaced, Resnapshot, RetainedBase};
use crate::id::OperationId;
use crate::log::{LogWriter, int};
use crate::operation::Operation;
use crate::state::Retention;

/// The compaction capability.
pub const CAPABILITY: &str = "kernel.log.compact.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name, which no registry row gives

/// Maximum freelist pages reclaimed in one bounded `incremental_vacuum` pass after
/// `kernel.log.compact.v1` commits deletions (`64 MiB` at SQLite's 4 KiB page size; F206).
pub(crate) const RECLAIM_PAGES: u32 = 16_384;

/// Maximum number of newest `outbox` rows retained across compaction runs so `Retention::Full`
/// entries never grow the publication outbox without bound.
pub(crate) const OUTBOX_RETAIN_ROWS: usize = 4_096;

/// What compacting one Operation deletes and the base that replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub target: OperationId,
    pub delete: Vec<Seq>,
    pub resnapshot: Resnapshot,
}

/// The plan for one Operation, or `None` when it is not `latest_only`, has an effect in
/// flight, or holds nothing older than its newest run.
pub fn plan(record: &Operation, entries: &[Entry]) -> Option<Plan> {
    if record.retention != Retention::LatestOnly || record.effect_open {
        return None;
    }
    let newest = record.result_seq?;
    // The newest run starts at the effect_begun before its result.
    let run_start = entries
        .iter()
        .filter(|e| e.seq < newest && matches!(e.body, Body::EffectBegun(_)))
        .map(|e| e.seq)
        .next_back()
        .unwrap_or(newest);
    let mut delete: Vec<Seq> = entries
        .iter()
        .filter(|e| e.seq > record.cursor && e.seq < run_start)
        .filter(|e| Some(e.seq) != record.previous)
        // A note is never compacted, and a trigger a client sent keeps its key, so the
        // same key delivered again is still the same trigger.
        .filter(|e| {
            !matches!(
                e.body,
                Body::Note(_)
                    | Body::Admitted(
                        Admitted::Trigger { key: Some(_), .. } | Admitted::Repin { .. }
                    )
            )
        })
        .map(|e| e.seq)
        .collect();
    if delete.is_empty() {
        return None;
    }
    // The resnapshot this plan appends replaces every earlier one, wherever it sits: the
    // compaction's own resnapshot lands inside the run that wrote it, and would name a
    // previous read a later compaction deleted.
    delete.extend(
        entries
            .iter()
            .filter(|e| e.seq >= run_start && matches!(e.body, Body::Resnapshot(_)))
            .map(|e| e.seq),
    );
    delete.sort();
    let (first, last) = (delete.first().copied()?, delete.last().copied()?);
    Some(Plan {
        target: record.id,
        resnapshot: Resnapshot {
            replaced: Some(Replaced {
                from: first,
                through: last,
                entries: u64::try_from(delete.len()).unwrap_or(u64::MAX),
            }),
            retained: Some(RetainedBase {
                runs: record.runs,
                changes: record.changes,
                previous: record.previous,
            }),
            restarts: record.restarts,
        },
        delete,
    })
}

/// A compaction entry that cannot be built: a payload over the limit. Nothing is written.
#[derive(Debug, thiserror::Error)]
pub enum CompactError {
    #[error(transparent)]
    TooLarge(#[from] crate::entry::TooLarge),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What one compaction deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deleted {
    pub operations: usize,
    pub entries: usize,
    pub artifacts: usize,
}

/// Carries out `plans` in the caller's transaction: each plan's entries and their outbox
/// rows deleted, the artifacts only deleted results named deleted with them, and a
/// resnapshot appended to each compacted Operation. It returns what it deleted and every
/// entry appended. The compaction Operation that runs it journals its own run around it.
pub(crate) fn delete(
    tx: &mut Txn<'_, Full>,
    writer: &mut LogWriter,
    plans: &[Plan],
    journals: &dyn Fn(OperationId) -> Vec<Entry>,
    now: Timestamp,
) -> Result<(Deleted, Vec<(Cursor, Entry)>), CompactError> {
    let mut deleted = Deleted::default();
    let mut appended = Vec::new();
    for plan in plans {
        let journal = journals(plan.target);
        let named = |e: &Entry| -> Vec<crate::id::EvidenceId> {
            match &e.body {
                Body::Result(result) => result.artifacts.iter().map(|a| a.reference).collect(),
                Body::Accepted(_)
                | Body::Intent(_)
                | Body::Admitted(_)
                | Body::EffectBegun(_)
                | Body::Receipt(_)
                | Body::Published(_)
                | Body::Settled(_)
                | Body::Note(_)
                | Body::Resnapshot(_) => Vec::new(),
            }
        };
        let mut gone: Vec<crate::id::EvidenceId> = journal
            .iter()
            .filter(|e| plan.delete.contains(&e.seq))
            .flat_map(named)
            .collect();
        let kept: Vec<crate::id::EvidenceId> = journal
            .iter()
            .filter(|e| !plan.delete.contains(&e.seq))
            .flat_map(named)
            .collect();
        gone.retain(|r| !kept.contains(r));
        gone.sort();
        gone.dedup();
        for seq in &plan.delete {
            tx.execute("DELETE FROM outbox WHERE seq = ?1", [int(seq.get())])
                .map_err(StoreError::from)?;
            tx.execute("DELETE FROM entries WHERE seq = ?1", [int(seq.get())])
                .map_err(StoreError::from)?;
        }
        for reference in &gone {
            tx.execute(
                "DELETE FROM artifacts WHERE ref = ?1",
                [reference.to_string()],
            )
            .map_err(StoreError::from)?;
        }
        appended.extend(writer.append(
            tx,
            &[NewEntry::new(
                plan.target,
                now,
                Body::Resnapshot(plan.resnapshot.clone()),
            )?],
        )?);
        deleted.operations += 1;
        deleted.entries += plan.delete.len();
        deleted.artifacts += gone.len();
    }
    Ok((deleted, appended))
}

/// Retains only the newest `retain` rows in `outbox` ordered by `position` (keeping the
/// `entries` log untouched). Returns the number of deleted outbox rows.
pub(crate) fn prune_outbox(tx: &Txn<'_, Full>, retain: usize) -> Result<usize, StoreError> {
    if retain == 0 {
        return tx
            .execute("DELETE FROM outbox", [])
            .map_err(StoreError::from);
    }
    let offset = i64::try_from(retain).unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM outbox
         WHERE position <= (
             SELECT position FROM outbox ORDER BY position DESC LIMIT 1 OFFSET ?1
         )",
        [offset],
    )
    .map_err(StoreError::from)
}

#[cfg(test)]
mod tests;
