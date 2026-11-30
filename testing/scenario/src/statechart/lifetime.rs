//! CoreLifetime's rules, over each daemon's lifetimes and epochs.

use super::*;

/// The epochs a log holds, in order.
fn epochs(log: &Log) -> Vec<Epoch> {
    let mut out: Vec<Epoch> = Vec::new();
    for (epoch, _) in &log.entries {
        if !out.contains(epoch) {
            out.push(*epoch);
        }
    }
    out
}

/// A lifetime's own epoch: the one that accepted it.
fn epoch_of(j: &Journal<'_>) -> Option<Epoch> {
    j.entries.first().map(|(epoch, _)| *epoch)
}

/// Whether the lifetime ended in its own epoch: the daemon gave way and exited cleanly.
fn clean_end<'a>(j: &Journal<'a>) -> Option<&'a Entry> {
    let (epoch, entry, _) = j.result()?;
    (Some(epoch) == epoch_of(j)).then_some(entry)
}

/// `RegistryBeforeRuntime`: in every epoch, the first Operation accepted is the
/// lifetime, which pins the registry the composition built before anything ran.
pub(super) fn registry_before_runtime(input: &Input<'_>, v: &mut Out<'_>) {
    for (log, journals) in input.logs.iter().zip(all(input)) {
        for epoch in epochs(log) {
            let first = log.entries.iter().find(|(e, entry)| {
                *e == epoch
                    && entry.kind() == sw_kernel::EntryKind::Accepted
                    && !log.unreadable.contains(&entry.operation)
            });
            let Some((_, entry)) = first else { continue };
            let Some(j) = journals.get(entry.operation) else {
                continue;
            };
            v.saw();
            let registry = j.accepted().is_some_and(|a| a.pinned.registry.is_some());
            if j.capability() != sw_kernel::LIFETIME || !registry {
                v.fail(
                    &log.daemon,
                    Some(entry.operation),
                    Some(entry.seq),
                    format!(
                        "epoch {epoch} first accepted {}, which pins no registry or is not the lifetime",
                        j.capability()
                    ),
                );
            }
        }
    }
}

/// `RuntimeOwnsStore`: one process at a time writes the store: an epoch never writes
/// after a newer one began.
pub(super) fn runtime_owns_store(input: &Input<'_>, v: &mut Out<'_>) {
    for log in input.logs {
        let mut newest: Option<Epoch> = None;
        for (epoch, entry) in &log.entries {
            v.saw();
            if newest.is_some_and(|n| *epoch < n) {
                v.fail(
                    &log.daemon,
                    Some(entry.operation),
                    Some(entry.seq),
                    format!("epoch {epoch} wrote after epoch {newest:?} began"),
                );
            }
            newest = newest.max(Some(*epoch));
        }
    }
}

/// `RecoveryMetadataBeforeServing`: an epoch serves only once recovery is done: before
/// its lifetime is accepted it writes only the ending of earlier lifetimes, so no
/// Operation is admitted, resumed or woken before the daemon has rebuilt what recovery
/// needs.
pub(super) fn recovery_before_serving(input: &Input<'_>, v: &mut Out<'_>) {
    for (log, journals) in input.logs.iter().zip(all(input)) {
        for epoch in epochs(log) {
            let lifetime = log.entries.iter().position(|(e, entry)| {
                *e == epoch
                    && matches!(&entry.body, Body::Accepted(a) if a.capability.as_str() == sw_kernel::LIFETIME)
            });
            let Some(lifetime) = lifetime else { continue };
            v.saw();
            for (e, entry) in &log.entries[..lifetime] {
                if *e != epoch || log.unreadable.contains(&entry.operation) {
                    continue;
                }
                let ending = journals
                    .get(entry.operation)
                    .is_some_and(|j| j.capability() == sw_kernel::LIFETIME);
                if !ending {
                    v.fail(
                        &log.daemon,
                        Some(entry.operation),
                        Some(entry.seq),
                        format!(
                            "epoch {epoch} wrote {} before its lifetime was accepted",
                            entry.kind()
                        ),
                    );
                }
            }
        }
    }
}

/// `NewEpochAdvances`: each lifetime's epoch is the one before it plus one, and the
/// epoch its arguments name.
pub(super) fn new_epoch_advances(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        let mut before: Option<Epoch> = None;
        for j in journals.lifetimes() {
            let Some(epoch) = epoch_of(j) else { continue };
            v.saw();
            let named = j
                .intent()
                .and_then(|i| i.arguments.get("epoch"))
                .and_then(Value::as_u64);
            if named != Some(epoch.get()) {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    j.entries.first().map(|(_, e)| e.seq),
                    format!("written in epoch {epoch}, its arguments name {named:?}"),
                );
            }
            if let Some(previous) = before
                && epoch.get() != previous.get() + 1
            {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    j.entries.first().map(|(_, e)| e.seq),
                    format!("epoch {epoch} follows epoch {previous}"),
                );
            }
            before = Some(epoch);
        }
    }
}

/// `NoRootAdmissionDuringHandover`: once a lifetime admits a give-way, its epoch
/// accepts no root Operation.
pub(super) fn no_root_admission_in_handover(input: &Input<'_>, v: &mut Out<'_>) {
    for (log, journals) in input.logs.iter().zip(all(input)) {
        for j in journals.lifetimes() {
            let Some(epoch) = epoch_of(j) else { continue };
            let Some((_, give_way)) = j
                .entries
                .iter()
                .find(|(_, e)| matches!(&e.body, Body::Admitted(Admitted::GiveWay { .. })))
            else {
                continue;
            };
            v.saw();
            for (e, entry) in &log.entries {
                if *e != epoch || entry.seq <= give_way.seq {
                    continue;
                }
                let root = journals
                    .get(entry.operation)
                    .and_then(Journal::intent)
                    .is_some_and(|i| i.parent.is_none());
                if entry.kind() == sw_kernel::EntryKind::Accepted && root {
                    v.fail(
                        &log.daemon,
                        Some(entry.operation),
                        Some(entry.seq),
                        format!(
                            "a root Operation was accepted after the give-way at entry {}",
                            give_way.seq
                        ),
                    );
                }
            }
        }
    }
}

/// The Operations, other than lifetimes, whose effect was open at `seq`.
fn open_at<'a>(
    journals: &'a Journals<'a>,
    seq: Seq,
) -> Vec<(&'a Journal<'a>, sw_kernel::Operation)> {
    journals
        .iter()
        .filter(|j| j.capability() != sw_kernel::LIFETIME)
        .filter_map(|j| j.before(seq).map(|record| (j, record)))
        .filter(|(_, record)| record.effect_open && !record.settled())
        .collect()
}

/// `CleanHandoverWaitsForWrites`: a clean handover ends its lifetime only once no write
/// is running.
pub(super) fn clean_handover_waits(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.lifetimes() {
            let Some(end) = clean_end(j) else { continue };
            v.saw();
            for (open, record) in open_at(&journals, end.seq) {
                if record.effect != EffectClass::RepeatableRead {
                    v.fail(
                        journals.daemon,
                        Some(open.id),
                        Some(end.seq),
                        format!(
                            "{} was still writing when the lifetime ended clean",
                            record.capability
                        ),
                    );
                }
            }
        }
    }
}

/// `CleanHandoverInterruptsReads`: a read running at a clean handover is interrupted:
/// it finishes in no later entry of the epoch that gave way.
pub(super) fn clean_handover_interrupts(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.lifetimes() {
            let Some(end) = clean_end(j) else { continue };
            let Some(epoch) = epoch_of(j) else { continue };
            v.saw();
            for (open, record) in open_at(&journals, end.seq) {
                if record.effect != EffectClass::RepeatableRead {
                    continue;
                }
                let went_on = open.entries.iter().find(|(e, entry)| {
                    *e == epoch
                        && entry.seq > end.seq
                        && matches!(
                            entry.kind(),
                            sw_kernel::EntryKind::Receipt | sw_kernel::EntryKind::Result
                        )
                });
                if let Some((_, entry)) = went_on {
                    v.fail(
                        journals.daemon,
                        Some(open.id),
                        Some(entry.seq),
                        "a read went on after the lifetime ended clean",
                    );
                }
            }
        }
    }
}

/// `CleanLifetimeSucceeds`: a lifetime that ends in its own epoch gave way and
/// succeeded; one ended by a later epoch was lost, and failed.
pub(super) fn clean_lifetime_succeeds(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.lifetimes() {
            let Some((epoch, entry, result)) = j.result() else {
                continue;
            };
            v.saw();
            let own = Some(epoch) == epoch_of(j);
            let gave_way = j
                .entries
                .iter()
                .any(|(_, e)| matches!(&e.body, Body::Admitted(Admitted::GiveWay { .. })));
            let ok = if own {
                gave_way && result.state == TerminalKind::Succeeded
            } else {
                result.state == TerminalKind::Failed
            };
            if !ok {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    Some(entry.seq),
                    format!(
                        "ended {:?} {} (gave way: {gave_way})",
                        result.state,
                        if own {
                            "in its own epoch"
                        } else {
                            "in a later epoch"
                        }
                    ),
                );
            }
        }
    }
}

/// `ExitReleasesStore`: once a lifetime ends clean, its process writes nothing more:
/// the epoch's later entries are only that lifetime's publication and settlement.
pub(super) fn exit_releases_store(input: &Input<'_>, v: &mut Out<'_>) {
    for (log, journals) in input.logs.iter().zip(all(input)) {
        for j in journals.lifetimes() {
            let Some(end) = clean_end(j) else { continue };
            let Some(epoch) = epoch_of(j) else { continue };
            v.saw();
            for (e, entry) in &log.entries {
                if *e == epoch && entry.seq > end.seq && entry.operation != j.id {
                    v.fail(
                        &log.daemon,
                        Some(entry.operation),
                        Some(entry.seq),
                        format!(
                            "epoch {epoch} wrote after its lifetime ended at entry {}",
                            end.seq
                        ),
                    );
                }
            }
        }
    }
}

/// `ObservationIsReattached`: a recurring Operation stays attached once: each read
/// schedules its next one, and no second schedule is written before a read, a trigger
/// or an empty budget moved it.
pub(super) fn observation_is_reattached(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        for j in journals.iter() {
            if !recurring_read(j) {
                continue;
            }
            v.saw();
            let mut scheduled = false;
            let mut last_result = None;
            for (_, e) in &j.entries {
                match &e.body {
                    Body::Admitted(Admitted::NextRead { cause, .. }) => {
                        if scheduled && *cause != ReadCause::BudgetEmpty {
                            v.fail(
                                journals.daemon,
                                Some(j.id),
                                Some(e.seq),
                                "a second next read was scheduled with no read between",
                            );
                        }
                        scheduled = true;
                    }
                    Body::EffectBegun(_) | Body::Admitted(Admitted::Trigger { .. }) => {
                        scheduled = false;
                    }
                    Body::Result(_) => last_result = Some(e.seq),
                    _ => {}
                }
            }
            let settled = j.record.as_ref().is_some_and(|r| r.settled());
            let open = j
                .record
                .as_ref()
                .is_some_and(|r| r.effect_open || r.awaiting);
            let ended = j.result().is_some_and(|(_, _, r)| {
                !matches!(r.state, TerminalKind::Succeeded | TerminalKind::Failed)
            });
            if let Some(seq) = last_result
                && !settled
                && !open
                && !ended
                && !j.entries.iter().any(|(_, e)| {
                    e.seq > seq && matches!(&e.body, Body::Admitted(Admitted::NextRead { .. }))
                })
            {
                v.fail(
                    journals.daemon,
                    Some(j.id),
                    Some(seq),
                    "a recurring read stopped with no next read scheduled",
                );
            }
        }
    }
}

/// `LostWriteRemainsRecorded`: a write whose effect was open when its epoch's process
/// was lost stays recorded as lost: the first effect entry a later epoch writes for it
/// is recovery's, a resumed run, a reconcile's receipt or an end other than success,
/// never a completion as if nothing had been lost.
pub(super) fn lost_write_remains(input: &Input<'_>, v: &mut Out<'_>) {
    for (log, journals) in input.logs.iter().zip(all(input)) {
        let order = epochs(log);
        for pair in order.windows(2) {
            let (epoch, next) = (pair[0], pair[1]);
            // An epoch whose lifetime ended clean lost nothing.
            let clean = journals
                .lifetimes()
                .iter()
                .any(|l| epoch_of(l) == Some(epoch) && clean_end(l).is_some());
            if clean {
                continue;
            }
            let Some(last) = log
                .entries
                .iter()
                .filter(|(e, _)| *e == epoch)
                .map(|(_, entry)| entry.seq)
                .max()
            else {
                continue;
            };
            let after = Seq::new(last.get() + 1);
            for (j, record) in open_at(&journals, after) {
                if record.effect == EffectClass::RepeatableRead {
                    continue;
                }
                let first = j.entries.iter().find(|(e, entry)| {
                    *e >= next
                        && matches!(
                            entry.kind(),
                            sw_kernel::EntryKind::EffectBegun
                                | sw_kernel::EntryKind::Receipt
                                | sw_kernel::EntryKind::Result
                        )
                });
                let Some((_, entry)) = first else { continue };
                v.saw();
                let recovered = match &entry.body {
                    Body::EffectBegun(b) => b.restart.get() > record.restarts.get(),
                    Body::Receipt(r) => r.disposition.is_some(),
                    Body::Result(r) => r.state != TerminalKind::Succeeded,
                    _ => true,
                };
                let resumed = j.entries.iter().any(|(e, entry)| {
                    *e >= next
                        && entry.seq < entry_seq(first)
                        && matches!(&entry.body, Body::Admitted(Admitted::Resume { .. }))
                });
                if !recovered && !resumed {
                    v.fail(
                        &log.daemon,
                        Some(j.id),
                        Some(entry.seq),
                        format!(
                            "{} was writing when epoch {epoch} was lost, and epoch {next} recorded {} as if nothing was lost",
                            record.capability,
                            entry.kind()
                        ),
                    );
                }
            }
        }
    }
}

fn entry_seq(first: Option<&(Epoch, &Entry)>) -> Seq {
    first.map_or(Seq::ZERO, |(_, e)| e.seq)
}

/// `EarlierLifetimeEnds`: every lifetime but the newest ended, succeeded or failed,
/// before the next lifetime was accepted.
pub(super) fn earlier_lifetime_ends(input: &Input<'_>, v: &mut Out<'_>) {
    for journals in all(input) {
        let lifetimes = journals.lifetimes();
        for pair in lifetimes.windows(2) {
            let (earlier, next) = (pair[0], pair[1]);
            let Some((_, next_accepted)) = next.entries.first() else {
                continue;
            };
            v.saw();
            let ended = earlier.result().is_some_and(|(_, entry, result)| {
                entry.seq < next_accepted.seq
                    && matches!(result.state, TerminalKind::Succeeded | TerminalKind::Failed)
            });
            if !ended {
                v.fail(
                    journals.daemon,
                    Some(earlier.id),
                    Some(next_accepted.seq),
                    "the lifetime had not ended, succeeded or failed, when the next was accepted",
                );
            }
        }
    }
}
