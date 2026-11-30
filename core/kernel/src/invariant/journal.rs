//! The predicates over each journal, and compaction's over the whole log.

use std::collections::BTreeMap;

use super::{Out, Read};
use crate::attempt::RestartCount;
use crate::entry::{Body, EntryKind};
use crate::id::OperationId;
use crate::intent::Scope as IntentScope;
use crate::operation::fold_each;

/// `one_operation_per`.
pub(super) fn one_operation_per(read: &Read<'_>, out: &mut Out<'_>) {
    let mut identities: BTreeMap<(IntentScope, String, String), OperationId> = BTreeMap::new();
    for (id, _, record) in read.each() {
        let Ok(record) = record else {
            continue;
        };
        let scope = match record.parent {
            Some(parent) => IntentScope::Child(parent),
            None => IntentScope::root_in(record.context.clone(), record.principal.clone()),
        };
        let identity = (
            scope,
            record.key.as_str().to_owned(),
            record.payload_digest.to_string(),
        );
        if let Some(other) = identities.insert(identity, id) {
            out.fail(format!(
                "{other} and {id} share parent, key {} and payload digest",
                record.key
            ));
        }
    }
}

/// `intent_entry_before_effect_begun`: every entry readable, no `effect_begun` before the
/// intent entry, and every journal folds.
pub(super) fn intent_entry_before_effect_begun(read: &Read<'_>, out: &mut Out<'_>) {
    for (seq, unreadable) in &read.unreadable {
        // The kernel refuses an Operation a newer build wrote an entry for, and that refusal
        // is S10's expectation, not a broken log.
        if unreadable
            .operation
            .is_some_and(|op| read.kernel.unreadable(op).is_some())
        {
            continue;
        }
        out.fail(format!("entry {seq} cannot be read: {}", unreadable.detail));
    }
    for (id, journal, record) in read.each() {
        let mut intent = false;
        for entry in journal {
            if matches!(entry.body, Body::Intent(_)) {
                intent = true;
            }
            if matches!(entry.body, Body::EffectBegun(_)) && !intent {
                out.fail(format!(
                    "{id}: effect_begun {} before its intent entry",
                    entry.seq
                ));
            }
        }
        if let Err(unreadable) = record {
            out.fail(format!("{id}: {}", unreadable.detail));
        }
    }
}

/// `result_entry_before_published`.
pub(super) fn result_entry_before_published(read: &Read<'_>, out: &mut Out<'_>) {
    for (id, journal, _) in read.each() {
        let mut result = false;
        for entry in journal {
            if matches!(entry.body, Body::Result(_)) {
                result = true;
            }
            if matches!(entry.body, Body::Published(_)) && !result {
                out.fail(format!(
                    "{id}: published {} before its result entry",
                    entry.seq
                ));
            }
        }
    }
}

/// `no_effect_begun_after`: at most restart limit + 1 `effect_begun` entries in one run, a
/// run ending at each result. A begin is not counted when the fold, replayed up to it, shows
/// the Operation `awaiting` and the begin is at the restart count of the run's last begin: a
/// handler's wait closed the run while its effect was open, and the wake begins it again
/// without a loss (kernel.rs, "A handler's wait woke"). A begin after a loss the fold counted
/// while it awaited (a `resume`, or a resnapshot's base) is at a higher count, so it counts.
/// The restart limit counts process loss only (core-platform README.md, F198).
///
/// A receipt after a handler's wait is only a lookup's, and its answer clears `awaiting`
/// (F199): the begin after it counts, whatever its count.
pub(super) fn no_effect_begun_after(read: &Read<'_>, out: &mut Out<'_>) {
    for (id, journal, record) in read.each() {
        let (mut run, mut most) = (0u32, 0u32);
        // The restart count of the run's last begin.
        let mut last: Option<RestartCount> = None;
        // A journal the fold cannot read is `intent_entry_before_effect_begun`'s breach.
        let _ = fold_each(journal, |before, entry| match &entry.body {
            Body::EffectBegun(begun) => {
                if !(before.awaiting && last == Some(begun.restart)) {
                    run += 1;
                    most = most.max(run);
                }
                last = Some(begun.restart);
            }
            Body::Result(_) => {
                run = 0;
                last = None;
            }
            Body::Admitted(crate::entry::Admitted::NextRead { .. }) if before.effect_open => {
                run = 0;
                last = None;
            }
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::Receipt(_)
            | Body::Published(_)
            | Body::Settled(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => {}
        });
        let Ok(record) = record else {
            continue;
        };
        if most > u32::from(record.restart_limit.get()) + 1 {
            out.fail(format!(
                "{id}: {most} effect_begun entries in one run past restart limit {}",
                record.restart_limit.get()
            ));
        }
    }
}

/// `compaction_preserves_records`: each journal opens with accepted and intent, each
/// resnapshot's base agrees with the reads before it and names a result the journal keeps, and
/// every View equals the View rebuilt from the log.
pub(super) fn compaction_preserves_records(read: &Read<'_>, out: &mut Out<'_>) {
    for (id, journal, _) in read.each() {
        let opens = matches!(
            journal,
            [first, second, ..] if first.kind() == EntryKind::Accepted && second.kind() == EntryKind::Intent
        );
        if !opens {
            out.fail(format!(
                "{id}: its journal does not open with accepted and intent"
            ));
        }
        let mut reads = 0u64;
        for entry in journal {
            if matches!(entry.body, Body::Result(_)) {
                reads += 1;
            }
            let Body::Resnapshot(snapshot) = &entry.body else {
                continue;
            };
            let Some(base) = &snapshot.retained else {
                continue;
            };
            if base.runs < reads || (base.runs > 0 && base.changes >= base.runs) {
                out.fail(format!(
                    "{id}: resnapshot {} counts {} runs and {} changes with {reads} reads before it",
                    entry.seq, base.runs, base.changes
                ));
            }
            if let Some(previous) = base.previous
                && !journal
                    .iter()
                    .any(|e| e.seq == previous && e.kind() == EntryKind::Result)
            {
                out.fail(format!(
                    "{id}: resnapshot {} names previous read {previous}, which the journal does not hold",
                    entry.seq
                ));
            }
        }
    }
    match read.kernel.views_differing_from_the_log() {
        Ok(differing) => {
            for view in differing {
                out.fail(format!(
                    "the {view} View differs from the View rebuilt from the log"
                ));
            }
        }
        Err(e) => out.fail(format!("the Views cannot be rebuilt from the log: {e}")),
    }
}
