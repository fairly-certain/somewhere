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
/// flight or awaiting a non-scheduled wait, or holds nothing older than its newest run.
pub fn plan(record: &Operation, entries: &[Entry]) -> Option<Plan> {
    if record.retention != Retention::LatestOnly || record.effect_open || record.awaiting {
        return None;
    }
    let newest = record.result_seq?;
    // Do not compact while an effect run started after the latest Result or NextRead is
    // still unfinished (including EffectOutcome::Awaited or interaction waits where
    // effect_open is cleared while the handler is still waiting to resume).
    let last_conclusion = entries
        .iter()
        .rfind(|e| {
            matches!(
                e.body,
                Body::Result(_) | Body::Admitted(Admitted::NextRead { .. })
            )
        })
        .map(|e| e.seq);
    if let Some(done_seq) = last_conclusion
        && entries
            .iter()
            .any(|e| e.seq > done_seq && matches!(e.body, Body::EffectBegun(_)))
    {
        return None;
    }
    let mut delete = delete_candidates(
        entries,
        record.cursor,
        newest,
        record.previous,
        record.acquisition == crate::operation::Acquisition::Taken,
    );
    if delete.is_empty() {
        return None;
    }
    // The resnapshot this plan appends replaces every earlier one, wherever it sits: the
    // compaction's own resnapshot lands inside the run that wrote it, and would name a
    // previous read a later compaction deleted.
    let run_start = newest_run_start(entries, newest);
    delete.extend(
        entries
            .iter()
            .filter(|e| e.seq >= run_start && matches!(e.body, Body::Resnapshot(_)))
            .map(|e| e.seq),
    );
    delete.sort();
    delete.dedup();
    let (mut first, mut last) = (delete.first().copied()?, delete.last().copied()?);
    let mut replaced_entries = 0u64;
    for entry in entries {
        if delete.binary_search(&entry.seq).is_ok() {
            if let Body::Resnapshot(prev) = &entry.body {
                if let Some(prev_replaced) = prev.replaced {
                    first = first.min(prev_replaced.from);
                    last = last.max(prev_replaced.through);
                    replaced_entries = replaced_entries.saturating_add(prev_replaced.entries);
                }
            } else {
                replaced_entries = replaced_entries.saturating_add(1);
            }
        }
    }
    Some(Plan {
        target: record.id,
        resnapshot: Resnapshot {
            replaced: Some(Replaced {
                from: first,
                through: last,
                entries: replaced_entries,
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

fn newest_run_start(entries: &[Entry], newest: Seq) -> Seq {
    entries
        .iter()
        .filter(|e| e.seq < newest && matches!(e.body, Body::EffectBegun(_)))
        .map(|e| e.seq)
        .next_back()
        .unwrap_or(newest)
}

fn is_failure_terminal(state: crate::state::TerminalKind) -> bool {
    matches!(
        state,
        crate::state::TerminalKind::Failed
            | crate::state::TerminalKind::Faulted
            | crate::state::TerminalKind::OutcomeUnknown
    )
}

/// Shared deletion selection for [`plan`] and [`prune_replaced_range`] so authority
/// compaction and replica fallback pruning never diverge.
fn delete_candidates(
    entries: &[Entry],
    cursor: Seq,
    newest: Seq,
    previous: Option<Seq>,
    acquisition_taken: bool,
) -> Vec<Seq> {
    let run_start = newest_run_start(entries, newest);
    // Keep only the latest pin-setting entry (`Repin` or `Answer { pinned: Some(_) }`) so
    // long-lived recurring operations do not accumulate hundreds of superseded repins.
    let latest_pin = entries
        .iter()
        .filter(|e| {
            matches!(
                e.body,
                Body::Admitted(
                    Admitted::Repin { .. }
                        | Admitted::Answer {
                            pinned: Some(_),
                            ..
                        }
                )
            )
        })
        .map(|e| e.seq)
        .next_back();
    // Preserve up to `FAILING_SCHEDULE_THRESHOLD - 1` trailing failed Results before
    // `run_start` when the newest Result is itself a failure, so compaction never drops
    // `consecutive_failures` below `FAILING_SCHEDULE_THRESHOLD` while staying O(1) bounded.
    let mut kept_trailing_failures = std::collections::BTreeSet::new();
    let newest_is_failure = entries
        .iter()
        .find(|e| e.seq == newest)
        .is_some_and(|e| matches!(&e.body, Body::Result(r) if is_failure_terminal(r.state)));
    if newest_is_failure {
        let keep_prior =
            usize::try_from(crate::schedule::FAILING_SCHEDULE_THRESHOLD.saturating_sub(1))
                .unwrap_or(0);
        if keep_prior > 0 {
            for e in entries.iter().rev() {
                if e.seq >= run_start {
                    continue;
                }
                if let Body::Result(r) = &e.body {
                    if is_failure_terminal(r.state) {
                        kept_trailing_failures.insert(e.seq);
                        if kept_trailing_failures.len() == keep_prior {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
        }
    }
    let has_interaction = entries.iter().any(|e| {
        matches!(
            e.body,
            Body::Admitted(Admitted::Wait {
                interaction: Some(_),
                ..
            })
        )
    });
    // For recurring scheduled operations whose unchanged polls append
    // `(Event, EffectBegun, NextRead)` without a new `Result`, keep the active tail starting
    // at the newest `Admitted::NextRead` and compact earlier superseded cycles.
    let tail_next_read = entries
        .iter()
        .rfind(|e| e.seq > newest && matches!(e.body, Body::Admitted(Admitted::NextRead { .. })));
    let tail_start = tail_next_read.map(|e| e.seq);
    // Preserve one non-BudgetEmpty `NextRead` if the active tail is `BudgetEmpty` so
    // `WakeIndex` replay notifies `OperationRead` waiters identically to live execution.
    let kept_non_budget_next_read = tail_next_read.and_then(|tail| {
        let is_budget_empty = matches!(
            tail.body,
            Body::Admitted(Admitted::NextRead {
                cause: crate::schedule::ReadCause::BudgetEmpty,
                ..
            })
        );
        if !is_budget_empty {
            return None;
        }
        entries
            .iter()
            .filter(|e| {
                e.seq > newest
                    && e.seq < tail.seq
                    && matches!(
                        e.body,
                        Body::Admitted(Admitted::NextRead { cause, .. })
                            if cause != crate::schedule::ReadCause::BudgetEmpty
                    )
            })
            .map(|e| e.seq)
            .next_back()
    });
    entries
        .iter()
        .filter(|e| {
            if e.seq <= cursor {
                return false;
            }
            if matches!(e.body, Body::Admitted(Admitted::Repin { .. })) && Some(e.seq) != latest_pin
            {
                return true;
            }
            if e.seq < run_start {
                if Some(e.seq) == previous || kept_trailing_failures.contains(&e.seq) {
                    return false;
                }
                // A note is never compacted, a trigger a client sent keeps its key so the
                // same key delivered again is still the same trigger, an approval answer
                // keeps the pinned generations, leases, borrowed leases, and owner recorded
                // when the Operation resumed, acquire/cancel keep lease ownership and
                // cancellation state, and steer/queue keep both steered arguments and
                // IntentKey idempotency.
                return !matches!(
                    e.body,
                    Body::Note(_)
                        | Body::Admitted(
                            Admitted::Trigger { key: Some(_), .. }
                                | Admitted::Repin { .. }
                                | Admitted::Answer { .. }
                                | Admitted::Acquire { .. }
                                | Admitted::Cancel { .. }
                                | Admitted::Steer { .. }
                                | Admitted::Queue { .. }
                        )
                );
            }
            if let Some(tail_seq) = tail_start
                && e.seq > newest
                && e.seq < tail_seq
            {
                return match &e.body {
                    Body::EffectBegun(_) => true,
                    Body::Admitted(Admitted::NextRead { .. }) => {
                        Some(e.seq) != kept_non_budget_next_read
                    }
                    Body::Admitted(Admitted::Wait {
                        subjects,
                        ask: None,
                        interaction: None,
                        purpose,
                        ..
                    }) if !has_interaction => {
                        purpose.as_deref() != Some(crate::pipeline::BORROWER_WAIT_PURPOSE)
                            && !subjects.iter().any(|s| {
                                matches!(
                                    s,
                                    crate::state::WaitSubject::LeaseReleased(_)
                                        | crate::state::WaitSubject::Attempt(_, _)
                                )
                            })
                    }
                    Body::Admitted(Admitted::Event { subject, .. }) => {
                        matches!(
                            subject,
                            crate::state::WaitSubject::Time(_)
                                | crate::state::WaitSubject::OperationTrigger(_)
                        ) || (!has_interaction
                            && acquisition_taken
                            && !matches!(
                                subject,
                                crate::state::WaitSubject::LeaseReleased(_)
                                    | crate::state::WaitSubject::Attempt(_, _)
                            ))
                    }
                    Body::Admitted(Admitted::Trigger { key: None, .. }) => true,
                    Body::Accepted(_)
                    | Body::Intent(_)
                    | Body::Admitted(_)
                    | Body::Receipt(_)
                    | Body::Result(_)
                    | Body::Published(_)
                    | Body::Settled(_)
                    | Body::Note(_)
                    | Body::Resnapshot(_) => false,
                };
            }
            false
        })
        .map(|e| e.seq)
        .collect()
}

/// Prunes entries within `from..=through` from an unfoldable replica journal using the same
/// deletion selection rules as [`plan`], returning whether any entry was deleted.
pub(crate) fn prune_replaced_range(
    journal: &mut Vec<Entry>,
    from: Seq,
    through: Seq,
    previous: Option<Seq>,
) -> bool {
    let Some(cursor) = journal.get(1).map(|e| e.seq) else {
        return false;
    };
    let Some(newest) = journal
        .iter()
        .rfind(|e| matches!(e.body, Body::Result(_)))
        .map(|e| e.seq)
    else {
        return false;
    };
    let acquisition_taken = !journal.iter().any(|e| {
        matches!(
            &e.body,
            Body::Admitted(Admitted::Wait {
                purpose,
                subjects,
                ..
            }) if purpose.as_deref() == Some(crate::pipeline::BORROWER_WAIT_PURPOSE)
                || subjects
                    .iter()
                    .any(|s| matches!(s, crate::state::WaitSubject::LeaseReleased(_)))
        ) || matches!(&e.body, Body::Admitted(Admitted::Reopen { .. }))
    });
    let prune: std::collections::BTreeSet<Seq> =
        delete_candidates(journal, cursor, newest, previous, acquisition_taken)
            .into_iter()
            .filter(|s| *s >= from && *s <= through)
            .collect();
    if prune.is_empty() {
        return false;
    }
    journal.retain(|e| !prune.contains(&e.seq));
    shrink_journal(journal);
    true
}

/// Releases excess backing `Vec<Entry>` capacity after compaction retains a small tail.
pub(crate) fn shrink_journal(journal: &mut Vec<Entry>) {
    if journal.capacity() > journal.len().saturating_mul(4).max(32) {
        journal.shrink_to(journal.len().max(16));
    }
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
            .filter(|e| plan.delete.binary_search(&e.seq).is_ok())
            .flat_map(named)
            .collect();
        let kept: Vec<crate::id::EvidenceId> = journal
            .iter()
            .filter(|e| plan.delete.binary_search(&e.seq).is_err())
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
