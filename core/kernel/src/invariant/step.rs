//! The action properties (development-loop-plan.md, phase 6 item C): what one entry may
//! change in an Operation's record. An invariant holds in every state; an action property
//! limits one step. Each predicate is a pure function of the record before the entry, the
//! entry, and the record after it, as the fold reads them.
//!
//! Only the steps a committed transaction takes are checked: opening a store, the re-read
//! after a compaction, and any entry that leaves a record unreadable are not.
//!
//! Each holds across a daemon restart under another configuration, an older or newer build,
//! a restore onto another host and a store another build compacted, since every one of
//! these reaches a record only through entries this build folds. A subject that such a
//! restart can honestly move backwards, such as the configuration Generation, is not held.
//!
//! The fold already refuses most entries that would break one: a second `accepted`, an
//! entry out of sequence, an effect begun after settlement. These predicates guard the
//! transition function itself, so a change to `operation::apply` that lets a step break
//! one stops at the commit that takes the step.

use crate::entry::{Admitted, Body, Entry};
use crate::generation::Generations;
use crate::interaction::InteractionStatus;
use crate::operation::{Acquisition, Operation};
use crate::state::{Live, OperationState, Terminal};

use super::Out;

/// One step of one Operation: its record before an entry, the entry, and its record after.
#[derive(Debug, Clone, Copy)]
pub(super) struct Step<'s> {
    pub(super) before: &'s Operation,
    pub(super) entry: &'s Entry,
    pub(super) after: &'s Operation,
}

impl Step<'_> {
    /// The entry as a detail names it: its kind, an admitted entry's intent, and its
    /// position.
    fn at(&self) -> String {
        let kind = if let Body::Admitted(admitted) = &self.entry.body {
            admitted.intent()
        } else {
            self.entry.kind().as_str()
        };
        format!("the {kind} entry {}", self.entry.seq)
    }
}

/// `identity_never_changes`: what names the Operation and what it was asked is fixed by its
/// `accepted` and `intent` entries.
pub(super) fn identity_never_changes(step: &Step<'_>, out: &mut Out<'_>) {
    let (b, a) = (step.before, step.after);
    let fields = [
        ("id", b.id != a.id),
        ("principal", b.principal != a.principal),
        ("delegation", b.delegation != a.delegation),
        ("key", b.key != a.key),
        ("parent", b.parent != a.parent),
        ("capability", b.capability != a.capability),
        ("payload_digest", b.payload_digest != a.payload_digest),
        ("effect", b.effect != a.effect),
        ("accepted_at", b.accepted_at != a.accepted_at),
        ("cursor", b.cursor != a.cursor),
    ];
    for (field, _) in fields.iter().filter(|(_, changed)| *changed) {
        out.fail(format!(
            "Operation {} changed its {field} at {}",
            b.id,
            step.at()
        ));
    }
}

/// `settled_is_final`: a settled Operation keeps its terminal state, except that a reopen
/// returns one that ended `outcome_unknown` to `accepted`.
pub(super) fn settled_is_final(step: &Step<'_>, out: &mut Out<'_>) {
    let (b, a) = (step.before, step.after);
    if !b.settled() || a.state == b.state {
        return;
    }
    let reopen = matches!(step.entry.body, Body::Admitted(Admitted::Reopen { .. }))
        && b.state == OperationState::Settled(Terminal::OutcomeUnknown)
        && a.state == OperationState::Live(Live::Accepted);
    if !reopen {
        out.fail(format!(
            "settled Operation {} went from {} to {} at {}",
            b.id,
            b.state.as_str(),
            a.state.as_str(),
            step.at()
        ));
    }
}

/// `restarts_never_fall`: the restart count never falls, and one step raises it by one at
/// most.
pub(super) fn restarts_never_fall(step: &Step<'_>, out: &mut Out<'_>) {
    let (before, after) = (step.before.restarts.get(), step.after.restarts.get());
    if after < before || after > before.saturating_add(1) {
        out.fail(format!(
            "Operation {} went from {before} restarts to {after} at {}",
            step.before.id,
            step.at()
        ));
    }
}

/// `pinned_generations_never_fall`: the registry and daemon epoch Generations an Operation
/// pins never fall while pinned. Only these two rise across every honest restart:
///
/// - `registry` is the composition's constant, 1 in every build (forged's serve.rs), plus
///   the module moves folded from the log, which only rise (crate::bundle::Modules).
/// - `daemon_epoch` is the store's epoch, and every open of the store, restored or not,
///   begins a later one.
///
/// Left out, because an honest restart moves them back:
///
/// - `configuration` is forged's state file, which reads 0 when the file is missing, as
///   after a restore onto another host.
/// - `contract` is the build's contract version, and an older build may reopen the store
///   (crate::generations).
/// - `resource` is pinned from the caller's `resource_generation` when the fold has not
///   seen the resource, which a later observed Generation may be below.
/// - `run_registry` is a delegated run's own registry, which a new grant starts again.
pub(super) fn pinned_generations_never_fall(step: &Step<'_>, out: &mut Out<'_>) {
    let subjects = |g: &Generations| {
        [
            ("registry", g.registry),
            ("daemon_epoch", g.daemon_epoch.map(|e| e.get())),
        ]
    };
    let before = subjects(&step.before.pinned);
    let after = subjects(&step.after.pinned);
    for ((subject, was), (_, now)) in before.iter().zip(after.iter()) {
        if let (Some(was), Some(now)) = (was, now)
            && now < was
        {
            out.fail(format!(
                "Operation {} pinned {subject} {now} after {was} at {}",
                step.before.id,
                step.at()
            ));
        }
    }
}

/// `cancel_is_never_withdrawn`: once a cancel is requested it stays requested.
pub(super) fn cancel_is_never_withdrawn(step: &Step<'_>, out: &mut Out<'_>) {
    if step.before.cancel_requested && !step.after.cancel_requested {
        out.fail(format!(
            "Operation {} withdrew its cancel at {}",
            step.before.id,
            step.at()
        ));
    }
}

/// `leases_leave_only_at_settle`: a Lease the Operation holds leaves its record only at its
/// `settled` entry, and one whose outcome is unknown and that no owner holds releases none
/// there: it keeps what it holds until a person's release (F192).
pub(super) fn leases_leave_only_at_settle(step: &Step<'_>, out: &mut Out<'_>) {
    if let Body::Settled(settled) = &step.entry.body {
        let before = step.before;
        if before.owner.is_none()
            && before.outcome_unknown()
            && let Some(lease) = settled.leases_released.first()
        {
            out.fail(format!(
                "Operation {} ended unknown and released Lease {lease} at {}",
                before.id,
                step.at()
            ));
        }
        return;
    }
    for lease in step
        .before
        .leases
        .iter()
        .filter(|l| !step.after.leases.contains(l))
    {
        out.fail(format!(
            "Operation {} dropped Lease {lease} at {}",
            step.before.id,
            step.at()
        ));
    }
}

/// `receipts_only_grow`: a recorded receipt is never changed or removed, and only a
/// `receipt` entry adds one. A resnapshot stands in for the older runs a compaction deleted,
/// their receipts with them, so at one the newest receipts stay, unchanged (crate::compact).
pub(super) fn receipts_only_grow(step: &Step<'_>, out: &mut Out<'_>) {
    let (before, after) = (&step.before.receipts, &step.after.receipts);
    let kept = if matches!(step.entry.body, Body::Resnapshot(_)) {
        before.ends_with(after)
    } else {
        after.get(..before.len()) == Some(before.as_slice())
    };
    let added = after.len().saturating_sub(before.len());
    let allowed = usize::from(matches!(step.entry.body, Body::Receipt(_)));
    if !kept || added > allowed {
        out.fail(format!(
            "Operation {}'s receipts went from {} to {} at {}{}",
            step.before.id,
            before.len(),
            after.len(),
            step.at(),
            if kept { "" } else { ", changing one recorded" }
        ));
    }
}

/// `entries_fold_in_order`: the step folds its entry after the newest one before it, and
/// the record names it as the newest.
pub(super) fn entries_fold_in_order(step: &Step<'_>, out: &mut Out<'_>) {
    let (b, a, e) = (step.before, step.after, step.entry);
    if e.operation != b.id || e.seq <= b.last.seq || a.last.seq != e.seq || a.last.kind != e.kind()
    {
        out.fail(format!(
            "Operation {} folded {} after entry {}, and names {} {} the newest",
            b.id,
            step.at(),
            b.last.seq,
            a.last.kind,
            a.last.seq
        ));
    }
}

/// `result_changes_only_by_result_or_reopen`: the recorded result changes only to a
/// `result` entry's own, or is cleared by a reopen.
pub(super) fn result_changes_only_by_result_or_reopen(step: &Step<'_>, out: &mut Out<'_>) {
    let (b, a) = (step.before, step.after);
    if a.result == b.result {
        return;
    }
    let allowed = if let Body::Result(result) = &step.entry.body {
        a.result.as_ref() == Some(result)
    } else {
        matches!(step.entry.body, Body::Admitted(Admitted::Reopen { .. })) && a.result.is_none()
    };
    if !allowed {
        out.fail(format!(
            "Operation {} changed its result at {}",
            b.id,
            step.at()
        ));
    }
}

/// `owner_changes_only_at_a_reacquire`: once the Operation names the owner it acts under,
/// it is never left with none, and names another only at an `acquire` that takes its Leases
/// again after a wait on a release or a reopen. A reopened Operation whose owner a person
/// released meanwhile takes them under the resource's new owner.
pub(super) fn owner_changes_only_at_a_reacquire(step: &Step<'_>, out: &mut Out<'_>) {
    let (b, a) = (step.before, step.after);
    let reacquire = matches!(step.entry.body, Body::Admitted(Admitted::Acquire { .. }))
        && matches!(
            b.acquisition,
            Acquisition::Released(_) | Acquisition::BorrowerSettled(_) | Acquisition::Lapsed
        )
        && a.owner.is_some();
    if let Some(owner) = b.owner
        && a.owner != Some(owner)
        && !reacquire
    {
        let now = a.owner.map_or_else(|| "none".to_owned(), |o| o.to_string());
        out.fail(format!(
            "Operation {} went from owner {owner} to {now} at {}",
            b.id,
            step.at()
        ));
    }
}

/// `an_ended_attempt_never_reopens`: an interaction's attempt that was answered, expired or
/// closed never opens again, and an answered one stays answered. Only a wait that raises
/// another attempt starts one open (crate::interaction::InteractionStatus).
pub(super) fn an_ended_attempt_never_reopens(step: &Step<'_>, out: &mut Out<'_>) {
    let (Some(b), Some(a)) = (&step.before.interaction, &step.after.interaction) else {
        return;
    };
    let reopened = !b.open() && a.open();
    let withdrawn = b.status() == InteractionStatus::Answered && a.status() != b.status();
    if a.attempt == b.attempt && (reopened || withdrawn) {
        out.fail(format!(
            "Operation {}'s {} went from {:?} to {:?} at {}",
            step.before.id,
            b.attempt.key(),
            b.status(),
            a.status(),
            step.at()
        ));
    }
}

/// Each action property broken by one step. Where the fold refuses the entry first, the
/// test shows it, and the property guards the transition function a second time; where
/// `apply` has no arm that could take the step, the record after is doctored by hand.
#[cfg(test)]
mod tests {
    use super::super::{check_step, panic_on};
    use crate::attempt::AttemptNo;
    use crate::cursor::Seq;
    use crate::entry::{Admitted, Body, Entry, EntryRef, Note};
    use crate::id::{LeaseId, OperationId};
    use crate::interaction::{Interaction, InteractionStatus};
    use crate::operation::{Operation, fold};
    use crate::owner::Resolution;
    use crate::principal::{CapabilityName, IntentKey};
    use crate::state::{Live, OperationState, Terminal, WaitPolicy, WaitSubject};

    const JOURNAL: &str = include_str!(
        "../../../../docs/proposals/forge/core-platform/fixtures/journal-start-machine.jsonl"
    );

    /// The fixture: accepted 4182, intent 4183, effect_begun 4184, receipt 4185, result
    /// 4186, published 4187, settled 4188.
    fn journal() -> Vec<Entry> {
        JOURNAL
            .lines()
            .map(|line| serde_json::from_str(line).expect("a fixture entry"))
            .collect()
    }

    fn folded(entries: &[Entry]) -> Operation {
        fold(entries).expect("the journal folds")
    }

    /// An entry of the fixture's Operation at `seq`.
    fn entry(seq: u64, body: Body) -> Entry {
        let first = &journal()[0];
        Entry {
            seq: Seq::new(seq),
            operation: first.operation,
            at: first.at,
            body,
        }
    }

    fn admitted(seq: u64, admitted: Admitted) -> Entry {
        entry(seq, Body::Admitted(admitted))
    }

    fn note(seq: u64) -> Entry {
        entry(
            seq,
            Body::Note(Note {
                by: "example@mac".parse().expect("a person"),
                text: "a note".into(),
                key: None,
                revision: None,
            }),
        )
    }

    /// `entries` and `next` fold, or the fold refuses `next`.
    fn refuses(entries: &[Entry], next: &Entry) -> bool {
        let mut all = entries.to_vec();
        all.push(next.clone());
        fold(&all).is_err()
    }

    /// The record after: `before` with `next` named the newest, as the fold names it.
    fn moved(before: &Operation, next: &Entry) -> Operation {
        let mut after = before.clone();
        after.last = EntryRef {
            seq: next.seq,
            kind: next.kind(),
        };
        after
    }

    fn owner(n: u128) -> OperationId {
        OperationId::from_parts("2026-11-03T15:00:00Z".parse().expect("an instant"), n)
    }

    #[test]
    fn every_action_property_is_listed_apart_from_the_thirteen_with_scope_step() {
        use super::super::{Invariant, Scope};
        assert_eq!(Invariant::ALL.len(), 13);
        assert!(Invariant::ALL.iter().all(|i| i.scope() != Scope::Step));
        assert!(Invariant::STEPS.iter().all(|i| i.scope() == Scope::Step));
        let steps: Vec<&str> = Invariant::STEPS.iter().map(|i| i.name()).collect();
        assert_eq!(
            steps,
            [
                "identity_never_changes",
                "settled_is_final",
                "restarts_never_fall",
                "pinned_generations_never_fall",
                "cancel_is_never_withdrawn",
                "leases_leave_only_at_settle",
                "receipts_only_grow",
                "entries_fold_in_order",
                "result_changes_only_by_result_or_reopen",
                "owner_changes_only_at_a_reacquire",
                "an_ended_attempt_never_reopens",
            ]
        );
        let names: std::collections::BTreeSet<&str> = Invariant::ALL
            .iter()
            .chain(Invariant::STEPS)
            .map(|i| i.name())
            .collect();
        assert_eq!(names.len(), 13 + steps.len(), "each name once");
    }

    #[test]
    fn every_honest_step_of_the_fixture_keeps_every_action_property() {
        let entries = journal();
        for n in 3..=entries.len() {
            let before = folded(&entries[..n - 1]);
            let after = folded(&entries[..n]);
            assert_eq!(check_step(&before, &entries[n - 1], &after), []);
        }
    }

    #[test]
    fn a_reopen_of_an_unknown_outcome_keeps_every_action_property() {
        let entries = journal();
        let mut before = folded(&entries);
        before.state = OperationState::Settled(Terminal::OutcomeUnknown);
        let reopen = admitted(
            4189,
            Admitted::Reopen {
                resolution: Resolution::ObserveAgain,
                owner: owner(1),
            },
        );
        let mut after = moved(&before, &reopen);
        after.state = OperationState::Live(Live::Accepted);
        after.result = None;
        assert_eq!(check_step(&before, &reopen, &after), []);
    }

    /// An Operation that restarted, ended unknown under its owner, and is reopened keeps its
    /// restart count: the reopen leaves `restarts` alone, as every honest step does.
    #[test]
    fn a_reopen_of_a_restarted_operation_keeps_its_restarts() {
        let entries = journal();
        let begun = |seq: u64, restart: u32| {
            let mut e = entries[2].clone();
            e.seq = Seq::new(seq);
            if let Body::EffectBegun(b) = &mut e.body {
                b.restart = crate::attempt::RestartCount::new(restart);
            }
            e
        };
        let mut unknown = entries[4].clone();
        unknown.seq = Seq::new(4187);
        if let Body::Result(result) = &mut unknown.body {
            result.state = crate::state::TerminalKind::OutcomeUnknown;
        }
        let mut settled = entries[6].clone();
        settled.seq = Seq::new(4188);
        let mut journal = entries[..2].to_vec();
        journal.extend([
            admitted(
                4184,
                Admitted::Acquire {
                    leases: Vec::new(),
                    borrowed_leases: Vec::new(),
                    owner: Some(owner(1)),
                },
            ),
            begun(4185, 0),
            begun(4186, 1),
            unknown,
            settled,
        ]);
        let before = folded(&journal);
        assert_eq!(
            before.state,
            OperationState::Settled(Terminal::OutcomeUnknown)
        );
        assert_eq!(before.restarts.get(), 1);
        let reopen = admitted(
            4189,
            Admitted::Reopen {
                resolution: Resolution::ObserveAgain,
                owner: owner(1),
            },
        );
        journal.push(reopen.clone());
        let after = folded(&journal);
        panic_on(&check_step(&before, &reopen, &after));
    }

    /// The configuration, contract, resource and run registry Generations may fall at an
    /// honest restart's re-pin; only the registry and the epoch are held.
    #[test]
    fn a_repin_to_a_lower_configuration_or_contract_keeps_every_action_property() {
        let entries = journal();
        let before = folded(&entries[..2]);
        let mut pinned = before.pinned.clone();
        pinned.configuration = Some(0);
        pinned.contract = Some(6);
        pinned.resource = Some(1);
        let repin = admitted(
            4184,
            Admitted::Repin {
                epoch: crate::cursor::Epoch::new(4),
                pinned: Box::new(pinned),
            },
        );
        let after = folded(&[entries[0].clone(), entries[1].clone(), repin.clone()]);
        assert_eq!(check_step(&before, &repin, &after), []);
    }

    /// A wait that raises `attempt` of the fixture's Operation, open until `deadline`, or one
    /// that raises none when `attempt` is `None`.
    fn wait(seq: u64, attempt: Option<u32>, deadline: jiff::Timestamp) -> Entry {
        let operation = journal()[0].operation;
        let raised = attempt.map(|n| {
            let n = AttemptNo::new(std::num::NonZeroU32::new(n).expect("an attempt"));
            let block: Interaction = serde_json::from_value(serde_json::json!({
                "kind": "code_entry", "subject": "work-vpn", "purpose": "p",
                "attempt": n.key(), "place": "app", "secret_path": "none",
            }))
            .expect("a block");
            (n, block)
        });
        let subjects = match &raised {
            Some((n, _)) => vec![
                WaitSubject::Attempt(operation, *n),
                WaitSubject::Time(deadline),
            ],
            None => vec![WaitSubject::Time(deadline)],
        };
        admitted(
            seq,
            Admitted::Wait {
                subjects,
                policy: WaitPolicy::Any,
                until: None,
                ask: None,
                deadline: raised.as_ref().map(|_| deadline),
                interaction: raised.map(|(_, block)| block),
                purpose: None,
            },
        )
    }

    fn answer(seq: u64, n: u32) -> Entry {
        let n = AttemptNo::new(std::num::NonZeroU32::new(n).expect("an attempt"));
        admitted(
            seq,
            Admitted::Answer {
                key: IntentKey::new(n.key()).expect("a key"),
                subject: WaitSubject::Attempt(journal()[0].operation, n),
                reply: None,
                pinned: None,
                leases: Vec::new(),
                borrowed_leases: Vec::new(),
                owner: None,
            },
        )
    }

    fn deadline_passed(seq: u64, at: jiff::Timestamp) -> Entry {
        admitted(
            seq,
            Admitted::Event {
                subject: WaitSubject::Time(at),
                failed: false,
            },
        )
    }

    /// Every honest move of an interaction keeps every action property: an answer, a
    /// closing wait, the same attempt raised again after it ended, which keeps its variant,
    /// another attempt that starts open, and its expiry.
    #[test]
    fn an_interactions_honest_steps_keep_every_action_property() {
        let entries = journal();
        let at = |s: &str| s.parse::<jiff::Timestamp>().expect("an instant");
        let (first, second) = (at("2026-11-03T15:10:00Z"), at("2026-11-03T15:20:00Z"));
        let mut all = entries[..3].to_vec();
        let steps = [
            wait(4185, Some(1), first),
            answer(4186, 1),
            wait(4187, None, first),
            wait(4188, Some(1), second),
            wait(4189, Some(2), second),
            deadline_passed(4190, second),
        ];
        for next in steps {
            let before = folded(&all);
            all.push(next.clone());
            let after = folded(&all);
            assert_eq!(check_step(&before, &next, &after), []);
        }
        let latest = folded(&all).interaction.expect("an interaction");
        assert_eq!(latest.attempt.key(), "attempt-2");
        assert_eq!(latest.status(), InteractionStatus::Expired);
    }

    #[test]
    #[should_panic(
        expected = "invariant an_ended_attempt_never_reopens: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's attempt-1 went from Answered to Open at the note entry 4187"
    )]
    fn step_an_ended_attempt_never_reopens() {
        let entries = journal();
        let deadline = "2026-11-03T15:10:00Z".parse().expect("an instant");
        let mut asked = entries[..3].to_vec();
        asked.push(wait(4185, Some(1), deadline));
        let open = folded(&asked);
        asked.push(answer(4186, 1));
        let before = folded(&asked);
        assert_eq!(
            before.interaction.as_ref().map(|i| i.status()),
            Some(InteractionStatus::Answered)
        );
        // No arm of the transition function opens an attempt that ended: the record after
        // is doctored.
        let next = note(4187);
        let mut after = moved(&before, &next);
        after.notes += 1;
        after.interaction = open.interaction;
        panic_on(&check_step(&before, &next, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant identity_never_changes: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 changed its capability at the accepted entry 4185"
    )]
    fn step_identity_never_changes() {
        let entries = journal();
        let before = folded(&entries[..3]);
        let Body::Accepted(accepted) = &entries[0].body else {
            panic!("the fixture opens with accepted");
        };
        let mut again = accepted.clone();
        again.capability = CapabilityName::new("machine.delete.v1").expect("a capability");
        let second = entry(4185, Body::Accepted(again));
        assert!(refuses(&entries[..3], &second), "the fold refuses it first");
        let mut after = moved(&before, &second);
        after.capability = CapabilityName::new("machine.delete.v1").expect("a capability");
        panic_on(&check_step(&before, &second, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant settled_is_final: settled Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 went from succeeded to accepted at the reopen entry 4189"
    )]
    fn step_settled_is_final() {
        let entries = journal();
        let before = folded(&entries);
        let reopen = admitted(
            4189,
            Admitted::Reopen {
                resolution: Resolution::ObserveAgain,
                owner: owner(1),
            },
        );
        assert!(refuses(&entries, &reopen), "the fold refuses it first");
        let mut after = moved(&before, &reopen);
        after.state = OperationState::Live(Live::Accepted);
        after.result = None;
        panic_on(&check_step(&before, &reopen, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant restarts_never_fall: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 went from 1 restarts to 0 at the effect_begun entry 4186"
    )]
    fn step_restarts_never_fall() {
        let entries = journal();
        let begun = |seq: u64, restart: u32| {
            let mut e = entries[2].clone();
            e.seq = Seq::new(seq);
            if let Body::EffectBegun(b) = &mut e.body {
                b.restart = crate::attempt::RestartCount::new(restart);
            }
            e
        };
        let mut resumed = entries[..3].to_vec();
        resumed.push(begun(4185, 1));
        let before = folded(&resumed);
        let lower = begun(4186, 0);
        assert!(refuses(&resumed, &lower), "the fold refuses it first");
        assert!(refuses(&resumed, &begun(4186, 3)), "and a rise of two");
        let mut after = moved(&before, &lower);
        after.restarts = crate::attempt::RestartCount::ZERO;
        panic_on(&check_step(&before, &lower, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant pinned_generations_never_fall: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 pinned registry 26 after 27 at the repin entry 4184"
    )]
    fn step_pinned_generations_never_fall() {
        let entries = journal();
        let before = folded(&entries[..2]);
        let mut pinned = before.pinned.clone();
        pinned.registry = Some(26);
        let repin = admitted(
            4184,
            Admitted::Repin {
                epoch: crate::cursor::Epoch::new(4),
                pinned: Box::new(pinned),
            },
        );
        // The fold takes it: only this property refuses a repin to an older registry.
        let after = folded(&[entries[0].clone(), entries[1].clone(), repin.clone()]);
        panic_on(&check_step(&before, &repin, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant cancel_is_never_withdrawn: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 withdrew its cancel at the note entry 4185"
    )]
    fn step_cancel_is_never_withdrawn() {
        let entries = journal();
        let mut cancelled = entries[..2].to_vec();
        cancelled.push(admitted(
            4184,
            Admitted::Cancel {
                key: IntentKey::new("cancel-1").expect("a key"),
            },
        ));
        let before = folded(&cancelled);
        assert!(before.cancel_requested);
        // No arm of `apply` clears a cancel: the record after is doctored.
        let next = note(4185);
        let mut after = moved(&before, &next);
        after.notes += 1;
        after.cancel_requested = false;
        panic_on(&check_step(&before, &next, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant leases_leave_only_at_settle: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 dropped Lease ls_01JBQ8M7A9B1D3F5H7K9M1P3R5 at the receipt entry 4185"
    )]
    fn step_leases_leave_only_at_settle() {
        let entries = journal();
        let before = folded(&entries[..3]);
        let held: LeaseId = "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse().expect("a Lease");
        assert_eq!(before.leases, [held]);
        // Only the `settled` arm of `apply` clears the Leases: the record after is doctored.
        let mut after = folded(&entries[..4]);
        after.leases.clear();
        panic_on(&check_step(&before, &entries[3], &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant leases_leave_only_at_settle: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 ended unknown and released Lease ls_01JBQ8M7A9B1D3F5H7K9M1P3R5 at the settled entry 4188"
    )]
    fn step_an_unknown_releases_no_lease_at_its_settlement() {
        let entries = journal();
        // The start's result says its outcome is unknown, as a lookup that cannot say
        // records, and no owner holds it: its settlement releases the Lease all the same.
        let mut before = folded(&entries[..6]);
        let result = before.result.as_mut().expect("a result");
        result.state = crate::state::TerminalKind::OutcomeUnknown;
        assert!(before.owner.is_none() && before.outcome_unknown());
        let mut after = folded(&entries);
        after.result.clone_from(&before.result);
        panic_on(&check_step(&before, &entries[6], &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant receipts_only_grow: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's receipts went from 1 to 0 at the result entry 4186, changing one recorded"
    )]
    fn step_receipts_only_grow() {
        let entries = journal();
        let before = folded(&entries[..4]);
        // `apply` only pushes a receipt: the record after is doctored.
        let mut after = folded(&entries[..5]);
        after.receipts.clear();
        panic_on(&check_step(&before, &entries[4], &after));
    }

    /// A resnapshot of the fixture after its receipt: the compaction's base for the run it
    /// kept.
    fn resnapshot(seq: u64) -> Entry {
        entry(
            seq,
            Body::Resnapshot(crate::entry::Resnapshot {
                replaced: None,
                retained: None,
                restarts: crate::attempt::RestartCount::ZERO,
            }),
        )
    }

    /// F197: a resnapshot drops the receipts of the older runs a compaction deleted and keeps
    /// the newest, unchanged.
    #[test]
    fn a_resnapshot_that_drops_older_receipts_keeps_receipts_only_grow() {
        let entries = journal();
        let mut before = folded(&entries[..5]);
        let newest = before.receipts[0].clone();
        let mut older = newest.clone();
        older.native = serde_json::json!({"run": "older"});
        before.receipts.insert(0, older);
        let next = resnapshot(4190);
        let mut after = moved(&before, &next);
        after.receipts = vec![newest];
        assert_eq!(check_step(&before, &next, &after), []);
    }

    #[test]
    #[should_panic(
        expected = "invariant receipts_only_grow: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's receipts went from 1 to 1 at the resnapshot entry 4190, changing one recorded"
    )]
    fn step_receipts_only_grow_at_a_resnapshot() {
        let entries = journal();
        let before = folded(&entries[..5]);
        let next = resnapshot(4190);
        // A resnapshot keeps the newest receipt as it was: the record after is doctored.
        let mut after = moved(&before, &next);
        after.receipts[0].native = serde_json::json!({"changed": true});
        panic_on(&check_step(&before, &next, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant entries_fold_in_order: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 folded the effect_begun entry 4184 after entry 4185, and names effect_begun 4184 the newest"
    )]
    fn step_entries_fold_in_order() {
        let entries = journal();
        let before = folded(&entries[..4]);
        let earlier = entries[2].clone();
        assert!(
            refuses(&entries[..4], &earlier),
            "the fold refuses it first"
        );
        let after = moved(&before, &earlier);
        panic_on(&check_step(&before, &earlier, &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant result_changes_only_by_result_or_reopen: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 changed its result at the published entry 4187"
    )]
    fn step_result_changes_only_by_result_or_reopen() {
        let entries = journal();
        let before = folded(&entries[..5]);
        // Only the `result` and reopen arms of `apply` set the result: the record after is
        // doctored.
        let mut after = folded(&entries[..6]);
        if let Some(result) = &mut after.result {
            result.summary = "int-9313 is stopped.".into();
        }
        panic_on(&check_step(&before, &entries[5], &after));
    }

    #[test]
    #[should_panic(
        expected = "invariant owner_changes_only_at_a_reacquire: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0 went from owner"
    )]
    fn step_owner_changes_only_at_a_reacquire() {
        let entries = journal();
        let acquire = |seq: u64, n: u128| {
            admitted(
                seq,
                Admitted::Acquire {
                    leases: Vec::new(),
                    borrowed_leases: Vec::new(),
                    owner: Some(owner(n)),
                },
            )
        };
        let mut owned = entries[..2].to_vec();
        owned.push(acquire(4184, 1));
        let before = folded(&owned);
        let other = acquire(4185, 2);
        // The fold takes it: only this property refuses a second owner.
        owned.push(other.clone());
        let after = folded(&owned);
        panic_on(&check_step(&before, &other, &after));
    }
}
