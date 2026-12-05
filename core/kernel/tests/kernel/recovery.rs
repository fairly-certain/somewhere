//! Recovery by effect class across a crash, the restart limit, and the epochs with their
//! lifetime Operations.

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_kernel::{
    Body, Code, Disposition, DispositionKind, EffectClass, EntryKind, Kernel, KernelError, Mode,
    Opened, OperationIntent, ProviderRevision, ResourceKind, RestartCount, Submitted, reason,
};

use super::support::*;

fn start(machine: &str) -> Value {
    json!({"machine": machine, "resource_generation": 3})
}

fn restarts(kernel: &mut Kernel, op: sw_kernel::OperationId) -> Vec<u32> {
    kernel
        .journal(op)
        .iter()
        .filter_map(|e| match &e.body {
            Body::EffectBegun(b) => Some(b.restart.get()),
            _ => None,
        })
        .collect()
}

fn dispositions(kernel: &mut Kernel, op: sw_kernel::OperationId) -> Vec<Option<DispositionKind>> {
    kernel
        .journal(op)
        .iter()
        .filter_map(|e| match &e.body {
            Body::Receipt(r) => Some(r.disposition),
            _ => None,
        })
        .collect()
}

/// Submits `capability`, lets the provider run its effect, and crashes before the
/// receipt is recorded: the process died between `effect_begun` and `receipt`.
fn interrupted(w: &mut World, capability: &str) -> sw_kernel::OperationId {
    interrupted_attempt(w, capability).0
}

fn interrupted_attempt(
    w: &mut World,
    capability: &str,
) -> (sw_kernel::OperationId, sw_kernel::Attempt) {
    w.hold = vec![capability.into()];
    let op = operation_of(
        &w.submit(person(capability, "k", start("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.held.len(), 1);
    let attempt = w.held[0].attempt;
    let _lost = block_on(w.held[0].run());
    w.crash();
    w.hold.clear();
    (op, attempt)
}

#[test]
fn a_first_open_is_an_empty_store_with_a_new_identity() {
    let mut w = World::new();
    w.crash();
    let recovery = w.open();
    assert_eq!(recovery.opened, Opened::Existing);
    assert_eq!(recovery.epoch.get(), 2);
    let id = std::fs::read_to_string(w.path.with_extension("id")).unwrap();
    assert_eq!(
        id.trim(),
        recovery.daemon.to_string(),
        "the identity survives a restart"
    );

    let fresh = tempfile::tempdir().unwrap();
    let (_, recovery) = Kernel::open(
        &fresh.path().join("swd.db"),
        w.fakes.registry(),
        policy(),
        Default::default(),
        Box::new(sw_kernel::RngIds::seeded(5)),
        w.now,
    )
    .unwrap();
    assert_eq!(recovery.opened, Opened::EmptyStore);
    assert_eq!(recovery.epoch.get(), 1);
}

#[test]
fn an_unreadable_store_goes_aside_with_its_identity_and_a_new_daemon_starts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    // Another build's store, as the Go daemon's was: a SQLite file without this catalogue,
    // and the identity that build wrote beside it.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE entries (seq INTEGER PRIMARY KEY, data BLOB);")
        .unwrap();
    std::fs::write(
        path.with_extension("id"),
        "dmn_01M6FYH37WM416B4G08RYAJBBG\n",
    )
    .unwrap();
    let registry = || World::new().fakes.registry();
    assert_eq!(
        sw_kernel::inspect::check_install(&path, &registry()).unwrap(),
        sw_kernel::inspect::InstallCheck::Replaced,
        "the install check names what the first start does, and changes nothing"
    );
    assert!(path.exists());
    let (_, recovery) = Kernel::open(
        &path,
        registry(),
        policy(),
        Default::default(),
        Box::new(sw_kernel::RngIds::seeded(7)),
        jiff::Timestamp::from_second(1_800_000_000).unwrap(),
    )
    .unwrap();
    let Opened::Replaced { aside } = &recovery.opened else {
        panic!("{:?}", recovery.opened);
    };
    assert_eq!(recovery.epoch.get(), 1);
    let mut kept = aside.as_os_str().to_os_string();
    kept.push(".id");
    assert_eq!(
        std::fs::read_to_string(kept).unwrap().trim(),
        "dmn_01M6FYH37WM416B4G08RYAJBBG",
        "the old identity is kept beside the old store"
    );
    let id = std::fs::read_to_string(path.with_extension("id")).unwrap();
    assert_eq!(id.trim(), recovery.daemon.to_string());
    assert_ne!(
        id.trim(),
        "dmn_01M6FYH37WM416B4G08RYAJBBG",
        "a new incarnation"
    );
    assert!(matches!(
        sw_kernel::inspect::check_install(&path, &registry()).unwrap(),
        sw_kernel::inspect::InstallCheck::Existing(_)
    ));
    let missing = dir.path().join("none.db");
    assert_eq!(
        sw_kernel::inspect::check_install(&missing, &registry()).unwrap(),
        sw_kernel::inspect::InstallCheck::Created
    );
}

#[test]
fn a_read_runs_again_with_its_restart_counted() {
    let mut w = World::new();
    let op = interrupted(&mut w, "build.run.v1");
    let recovery = w.open();
    assert_eq!(recovery.interrupted, [(op, EffectClass::RepeatableRead)]);
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    assert_eq!(restarts(w.kernel(), op), [0, 1]);
    let runs: Vec<u32> = w
        .fakes
        .build
        .runs()
        .iter()
        .map(|a| a.restart.get())
        .collect();
    assert_eq!(runs, [0, 1]);
}

/// What the reference model does not observe of a reconcilable write looked up after a
/// crash (model.rs): the busy claim's fence, the attempt the lookup asks about, and the
/// disposition recorded. The model checks that it settles succeeded without a rerun.
#[test]
fn a_looked_up_write_keeps_its_busy_fence_and_asks_about_the_attempt_that_ran() {
    let mut w = World::new();
    let (op, attempt) = interrupted_attempt(&mut w, "machine.start.v1");
    let receipt = sw_kernel::Receipt {
        provider: "apple".into(),
        native: json!({"container": "int-9", "status": "running"}),
        output: Default::default(),
        summary: "int-9 is running.".into(),
        resource_generation: Some(4),
    };
    w.fakes.apple.answer(Disposition::Completed {
        outcome: receipt,
        observation: w.fakes.apple.observation(),
    });
    w.open();
    let presented = w_busy_fence(&mut w, op);
    assert_eq!(
        presented,
        Some(attempt.fence.get()),
        "a crash preserves the busy claim"
    );
    w.drive();
    assert_eq!(
        w.fakes.apple.reconciles(),
        w.fakes.apple.runs(),
        "asked about the attempt that ran"
    );
    assert_eq!(
        dispositions(w.kernel(), op),
        [Some(DispositionKind::Completed)]
    );
}

fn w_busy_fence(w: &mut World, op: sw_kernel::OperationId) -> Option<u64> {
    let kernel = w.kernel.as_ref()?;
    kernel
        .leases()
        .holder(ResourceKind::Busy, &op.to_string())
        .map(|l| l.fence.get())
}

#[test]
fn an_absent_answer_with_proof_reruns_under_the_same_attempt() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes.apple.answer(Disposition::Absent {
        observation: w.fakes.apple.observation(),
        proof: ProviderRevision::new("journal@41").unwrap(),
        basis: sw_kernel::AbsenceBasis::AttemptRecord,
    });
    w.open();
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    let runs = w.fakes.apple.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0], runs[1], "the same attempt identity");
    assert_eq!(
        restarts(w.kernel(), op),
        [0, 1],
        "the process loss counts a restart"
    );
    assert_eq!(
        dispositions(w.kernel(), op),
        [Some(DispositionKind::Absent), None]
    );
    let absent = &w.operation(op).receipts[0];
    assert!(absent.proves_absence(), "the journal keeps the proof");
    let observed = absent.observation.as_ref().unwrap();
    assert_eq!(observed.revision.as_deref(), Some("journal@41"));
    assert_eq!(observed.restart.get(), 0, "the attempt asked about");
}

#[test]
fn an_absence_without_a_revision_is_unknown() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes
        .apple
        .answer(Disposition::absent(w.fakes.apple.observation(), " "));
    w.open();
    w.drive();
    assert_eq!(w.state(op), "outcome_unknown");
    assert_eq!(w.fakes.apple.runs().len(), 1, "nothing ran again");
}

#[test]
fn a_lost_answer_looks_the_attempt_up_and_counts_no_restart() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({"found": true}),
            output: Default::default(),
            summary: "done".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    let op = operation_of(
        &w.submit(person("machine.start.v1", "k", start("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    assert_eq!(w.fakes.apple.runs().len(), 1, "the effect ran once");
    let reconciles = w.fakes.apple.reconciles();
    assert_eq!(
        reconciles,
        w.fakes.apple.runs(),
        "asked about the same attempt"
    );
    assert_eq!(restarts(w.kernel(), op), [0], "no process was lost");
    assert_eq!(
        dispositions(w.kernel(), op),
        [Some(DispositionKind::Completed)]
    );
}

/// A write that is not reconcilable has no hook to ask, so a lost answer fails it with the
/// code `outcome-unknown`. An idempotent write then releases its Lease, since it may run
/// again; a non-replayable write keeps it until a person resolves it (F192; the
/// non-replayable case is tests/kernel/unknown_lease.rs).
#[test]
fn a_lost_answer_of_a_write_that_is_not_reconcilable_fails_unknown_without_a_lookup() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    let op = operation_of(
        &w.submit(person("machine.tag.v1", "k", start("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    assert!(w.fakes.apple.reconciles().is_empty(), "no hook to ask");
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "failed");
    assert_eq!(
        record.result.unwrap().error.unwrap().code,
        Code::OutcomeUnknown
    );
    assert!(
        w.kernel().leases().all().all(|l| l.holder != op),
        "an idempotent write releases its Lease to run again"
    );
}

#[test]
fn a_pending_answer_counts_no_restart_and_the_loss_before_its_first_lookup_counts_one() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes.apple.answer(Disposition::Pending {
        observation: w.fakes.apple.observation(),
        retry: SignedDuration::from_secs(30),
    });
    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({}),
            output: Default::default(),
            summary: "done".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting");
    let wake = w.kernel().next_wake().unwrap();
    assert_eq!(wake, w.now + SignedDuration::from_secs(30));
    w.advance(30);
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    assert_eq!(w.fakes.apple.reconciles().len(), 2);
    assert_eq!(
        restarts(w.kernel(), op),
        [0],
        "an observation is not a restart"
    );
    assert_eq!(
        w.operation(op).restarts.get(),
        1,
        "the process loss before the first lookup counts once, and the observation none"
    );

    // The budget runs from the first pending answer, which records its end, and the last
    // observation falls at that end: still pending there, the Operation ends unknown with
    // the resource still owned, and no observation counted a restart.
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    for _ in 0..2 {
        w.fakes.apple.answer(Disposition::Pending {
            observation: w.fakes.apple.observation(),
            retry: SignedDuration::from_mins(3),
        });
    }
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting");
    let first = w.now;
    let ends = first + SignedDuration::from_mins(2);
    assert_eq!(
        w.kernel().next_wake().unwrap(),
        ends,
        "the budget's end, not the retry"
    );
    let pending = w.operation(op).receipts;
    let observed = pending[0].observation.as_ref().unwrap();
    assert_eq!(observed.budget_ends, Some(ends));
    assert_eq!(observed.revision, None);
    w.advance(120);
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "outcome_unknown");
    let message = record.result.unwrap().error.unwrap().message;
    assert!(message.contains("recovery budget ran out"), "{message}");
    assert_eq!(w.fakes.apple.reconciles().len(), 2);
    assert_eq!(restarts(w.kernel(), op), [0]);
}

#[test]
fn an_unknown_answer_ends_outcome_unknown_with_the_resource_owned() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.open();
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "outcome_unknown");
    let result = record.result.unwrap();
    assert_eq!(result.error.unwrap().code, Code::OutcomeUnknown);
    assert_eq!(result.last_entry.unwrap().kind, EntryKind::EffectBegun);
    let held: Vec<Mode> = w
        .kernel()
        .leases()
        .all()
        .filter(|l| l.holder == op)
        .map(|l| l.mode)
        .collect();
    assert_eq!(
        held,
        [Mode::ExclusiveWrite],
        "the resource stays owned; the busy claim is released"
    );
}

#[test]
fn an_authoritative_providers_unreachable_lookup_is_pending_then_answered_with_no_restart() {
    // The runtime daemon is unreachable for thirty seconds: each failed lookup is read as
    // pending within the budget, and once it answers the start settles with zero restarts
    // counted for the lookups and nothing faulted.
    let mut w = World::new();
    w.fakes.apple.authoritative();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes.apple.unreachable(true);
    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({"found": true}),
            output: Default::default(),
            summary: "done".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting");
    let first = w.operation(op).receipts;
    let observed = first[0].observation.as_ref().unwrap();
    assert_eq!(first[0].disposition, Some(DispositionKind::Pending));
    assert_eq!(
        observed.read_as_pending,
        Some(sw_kernel::ReadAsPending::LookupFailed)
    );
    for _ in 0..2 {
        w.advance(10);
        w.drive();
        assert_eq!(w.state(op), "waiting");
    }
    w.fakes.apple.unreachable(false);
    w.advance(10);
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    assert_eq!(w.fakes.apple.runs().len(), 1, "never run twice");
    assert_eq!(
        restarts(w.kernel(), op),
        [0],
        "only the process loss before the lookups counts"
    );
    assert_eq!(
        dispositions(w.kernel(), op),
        [
            Some(DispositionKind::Pending),
            Some(DispositionKind::Pending),
            Some(DispositionKind::Pending),
            Some(DispositionKind::Completed)
        ]
    );
}

/// F32: a lookup that fails on an authoritative provider, as a runtime daemon out of reach
/// fails it, is read as pending within the recovery budget, counts no restart and faults
/// nothing. At the budget's end it ends `outcome_unknown` with the resource held, because an
/// unreachable link has not lied: `SW_PROVIDER_CLASS_BROKEN` is for an authoritative
/// provider that answers unknown (O3).
#[test]
fn an_authoritative_providers_failed_lookups_are_pending_and_end_unknown_at_the_budgets_end() {
    let mut w = World::new();
    w.fakes.apple.authoritative();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes.apple.unreachable(true);
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting");
    let restarts_after_the_loss = w.operation(op).restarts.get();
    for _ in 0..70 {
        w.advance(10);
        w.drive();
        if w.state(op) != "waiting" {
            break;
        }
    }
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "outcome_unknown", "not faulted");
    let result = record.result.clone().expect("a result");
    assert!(result.outcome_unknown());
    let error = result.error.expect("an error");
    assert_eq!(error.code, Code::OutcomeUnknown);
    assert_ne!(error.reason, reason::SW_PROVIDER_CLASS_BROKEN);
    assert_eq!(
        record.restarts.get(),
        restarts_after_the_loss,
        "no failed lookup counted a restart"
    );
    let pending = dispositions(w.kernel(), op)
        .iter()
        .filter(|d| **d == Some(DispositionKind::Pending))
        .count();
    assert!(pending >= 2, "every failed lookup was read as pending");
    let held: Vec<Mode> = w
        .kernel()
        .leases()
        .all()
        .filter(|l| l.holder == op)
        .map(|l| l.mode)
        .collect();
    assert_eq!(held, [Mode::ExclusiveWrite], "the resource stays held");
    assert_eq!(w.fakes.apple.runs().len(), 1, "never run again");
}

#[test]
fn an_authoritative_providers_unknown_faults_at_the_budgets_end_with_the_resource_held() {
    let mut w = World::new();
    w.fakes.apple.authoritative();
    let op = interrupted(&mut w, "machine.start.v1");
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting", "an unknown is read as pending");
    // The test registry's budget is two minutes: the last lookup falls at its end.
    w.advance(120);
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "faulted");
    let error = record.result.unwrap().error.unwrap();
    assert_eq!(error.reason, reason::SW_PROVIDER_CLASS_BROKEN);
    assert_eq!(error.code, Code::OutcomeUnknown);
    assert_eq!(w.fakes.apple.runs().len(), 1, "nothing ran again");
    let held: Vec<Mode> = w
        .kernel()
        .leases()
        .all()
        .filter(|l| l.holder == op)
        .map(|l| l.mode)
        .collect();
    assert_eq!(held, [Mode::ExclusiveWrite], "the resource stays held");
    let receipts = w.operation(op).receipts;
    assert!(receipts.iter().any(|r| {
        r.observation
            .as_ref()
            .is_some_and(|o| o.read_as_pending == Some(sw_kernel::ReadAsPending::Unknown))
    }));

    // An evidence-only provider's unknown ends unknown at once, as before.
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes.apple.unreachable(true);
    w.open();
    w.drive();
    assert_eq!(w.state(op), "outcome_unknown");
}

/// Pends `op`'s lookup on `w`'s fake for `answers` observations, three minutes apart.
fn pending_answers(w: &mut World, answers: usize) {
    for _ in 0..answers {
        let observation = w.fakes.apple.observation();
        w.fakes.apple.answer(Disposition::Pending {
            observation,
            retry: SignedDuration::from_mins(3),
        });
    }
}

/// F50: time the host slept does not count toward a pending lookup's recovery budget. After
/// an hour's sleep the lookup keeps what was left of its two minutes, and ends unknown only
/// once two awake minutes have passed.
#[test]
fn a_sleep_does_not_count_toward_the_recovery_budget() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    pending_answers(&mut w, 3);
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting");
    let first = w.now;
    w.advance(3600);
    w.kernel()
        .clock_moved(sw_kernel::ClockGap::Slept(SignedDuration::from_hours(1)));
    w.drive();
    assert_eq!(w.state(op), "waiting", "the sleep did not spend the budget");
    let carried = w.operation(op).receipts.last().unwrap().observation.clone();
    assert_eq!(
        carried.unwrap().budget_ends,
        Some(first + SignedDuration::from_hours(1) + SignedDuration::from_mins(2)),
        "the budget's end moved by the sleep and is journalled with the answer"
    );
    w.advance(120);
    w.drive();
    assert_eq!(w.state(op), "outcome_unknown", "two awake minutes spend it");
}

/// F50: a clock set back never lengthens the budget. A sleep and a clock set back by the same
/// span leave its end where it was.
#[test]
fn a_clock_set_back_takes_back_what_a_sleep_gave() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    pending_answers(&mut w, 2);
    w.open();
    w.drive();
    w.kernel()
        .clock_moved(sw_kernel::ClockGap::Slept(SignedDuration::from_hours(1)));
    w.kernel()
        .clock_moved(sw_kernel::ClockGap::WoundBack(SignedDuration::from_hours(
            1,
        )));
    w.advance(120);
    w.drive();
    assert_eq!(w.state(op), "outcome_unknown");
}

/// F50 with F41: a restart forgets the sleep it did not journal, so it never lengthens the
/// budget, and the budget journalled with the first pending answer still bounds it.
#[test]
fn a_restart_after_a_sleep_never_resets_the_budget() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    pending_answers(&mut w, 3);
    w.open();
    w.drive();
    w.advance(3600);
    w.kernel()
        .clock_moved(sw_kernel::ClockGap::Slept(SignedDuration::from_hours(1)));
    w.crash();
    w.open();
    w.drive();
    assert_eq!(
        w.state(op),
        "outcome_unknown",
        "the budget's end is the journalled one, not a fresh one"
    );
}

/// F41: a process lost while a pending answer waits counts one restart at the lookup after
/// it, as any process loss does. The observations themselves count none.
#[test]
fn a_process_lost_after_a_pending_answer_counts_one_restart_at_its_next_lookup() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.fakes.apple.answer(Disposition::Pending {
        observation: w.fakes.apple.observation(),
        retry: SignedDuration::from_secs(30),
    });
    w.fakes.apple.answer(Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "apple".into(),
            native: json!({}),
            output: Default::default(),
            summary: "done".into(),
            resource_generation: None,
        },
        observation: w.fakes.apple.observation(),
    });
    w.open();
    w.drive();
    assert_eq!(w.state(op), "waiting");
    assert_eq!(w.operation(op).restarts.get(), 1);
    w.crash();
    w.advance(30);
    w.open();
    w.drive();
    assert_eq!(w.state(op), "succeeded");
    assert_eq!(w.fakes.apple.reconciles().len(), 2);
    assert_eq!(
        w.operation(op).restarts.get(),
        2,
        "the second loss counts once"
    );
    assert_eq!(restarts(w.kernel(), op), [0], "nothing ran again");
}

/// F41: a lookup writes no entry of its own, so the recovery that begins one after a process
/// loss counts the loss with a `resume`. A daemon lost during every lookup of a reconcilable
/// write ends it at the restart limit, unknown, with its resource still owned and nothing
/// run again.
#[test]
fn a_daemon_lost_during_every_lookup_ends_the_write_unknown_at_the_restart_limit() {
    let mut w = World::new();
    let op = interrupted(&mut w, "machine.start.v1");
    w.hold = vec!["machine.start.v1".into()];
    let mut lookups = 0;
    for _ in 0..10 {
        w.open();
        w.drive();
        if w.held.is_empty() {
            break;
        }
        assert!(
            w.held
                .iter()
                .all(|r| r.kind == sw_kernel::RequestKind::Reconcile),
            "only lookups are handed out"
        );
        lookups += 1;
        w.crash();
    }
    assert_eq!(
        lookups, 5,
        "one lookup per process loss up to the limit of five"
    );
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "faulted");
    assert_eq!(
        record.restarts.get(),
        5,
        "each lost lookup counted a restart"
    );
    let result = record.result.clone().expect("a result");
    assert!(result.outcome_unknown(), "the outcome stays unknown");
    let error = result.error.expect("an error");
    assert_eq!(error.code, Code::OutcomeUnknown);
    assert_eq!(error.reason, reason::SW_LOOKUP_RESTART_LIMIT);
    assert_eq!(
        result.last_entry.expect("its last entry").kind,
        EntryKind::EffectBegun
    );
    let held: Vec<Mode> = w
        .kernel()
        .leases()
        .all()
        .filter(|l| l.holder == op)
        .map(|l| l.mode)
        .collect();
    assert_eq!(held, [Mode::ExclusiveWrite], "the resource stays owned");
    assert_eq!(w.fakes.apple.runs().len(), 1, "never run again");
    assert_eq!(
        restarts(w.kernel(), op),
        [0],
        "no effect began after the first"
    );
}

/// A reconcilable write lost during its run at the restart limit is looked up once before
/// it ends. Here every run was lost before it reached the provider, so the lookup proves the
/// last one absent and the write faults at the limit with the proof in its journal.
#[test]
fn a_write_lost_in_its_last_run_at_the_restart_limit_is_looked_up_before_it_faults() {
    let absent = |w: &mut World| {
        let observation = w.fakes.apple.observation();
        w.fakes.apple.answer(Disposition::Absent {
            observation,
            proof: ProviderRevision::new("journal@41").unwrap(),
            basis: sw_kernel::AbsenceBasis::AttemptRecord,
        });
    };
    let mut w = World::new();
    w.hold = vec!["machine.start.v1".into()];
    let op = operation_of(
        &w.submit(person("machine.start.v1", "k", start("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(
        w.held.len(),
        1,
        "the first run is held and never reaches the provider"
    );
    w.crash();
    for _ in 0..10 {
        absent(&mut w);
        w.open();
        w.drive();
        assert_eq!(w.held.len(), 1, "a lookup is handed out");
        assert_eq!(w.held[0].kind, sw_kernel::RequestKind::Reconcile);
        w.release(0).expect("the lookup's answer");
        w.drive();
        if w.held.is_empty() {
            break;
        }
        assert_eq!(w.held[0].kind, sw_kernel::RequestKind::Run);
        w.crash();
    }
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "faulted");
    let error = record.result.clone().unwrap().error.unwrap();
    assert_eq!(error.code, Code::RestartLimit);
    assert!(
        error.message.contains("proved its last run absent"),
        "{}",
        error.message
    );
    assert_eq!(
        restarts(w.kernel(), op),
        [0, 1, 2, 3, 4, 5],
        "no run past the limit"
    );
    assert_eq!(
        w.fakes.apple.runs().len(),
        0,
        "nothing reached the provider"
    );
    assert_eq!(
        w.fakes.apple.reconciles().len(),
        6,
        "five lookups and the last one"
    );
    assert_eq!(
        dispositions(w.kernel(), op).last(),
        Some(&Some(DispositionKind::Absent))
    );
}

/// A reconcilable write whose every run loses its answer, and whose every lookup proves that
/// run absent, loses no process, so no recovery checks its restart limit. Each rerun counts a
/// restart, and the rerun itself stops at the limit: the write faults there and never runs
/// past it. A live `machine.stage.machine.v1` reached restart 882 against a limit of 2 before
/// this was checked.
#[test]
fn a_write_whose_every_answer_is_lost_and_proved_absent_faults_at_the_restart_limit() {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    for _ in 0..40 {
        let observation = w.fakes.apple.observation();
        w.fakes.apple.answer(Disposition::Absent {
            observation,
            proof: ProviderRevision::new("journal@41").unwrap(),
            basis: sw_kernel::AbsenceBasis::AttemptRecord,
        });
    }
    let op = operation_of(
        &w.submit(person("machine.start.v1", "k", start("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "faulted");
    assert_eq!(record.restarts, RestartCount::new(5));
    assert_eq!(
        restarts(w.kernel(), op),
        [0, 1, 2, 3, 4, 5],
        "the first run and five reruns, none past the limit"
    );
    assert_eq!(w.fakes.apple.runs().len(), 6, "no run past the limit");
    assert_eq!(
        w.fakes.apple.reconciles().len(),
        6,
        "each lost answer is looked up once"
    );
    let result = record.result.expect("a result");
    let error = result.error.expect("an error");
    assert_eq!(error.code, Code::RestartLimit);
    assert_eq!(error.reason, reason::SW_RESTART_LIMIT);
    assert!(
        error.message.contains("proved its last run absent"),
        "{}",
        error.message
    );
    assert_eq!(
        result.last_entry.expect("its last entry").kind,
        EntryKind::EffectBegun
    );
    assert_eq!(
        dispositions(w.kernel(), op).last(),
        Some(&Some(DispositionKind::Absent)),
        "the proof of the last run's absence is the journal's last receipt"
    );
    assert!(
        w.kernel().leases().all().all(|l| l.holder != op),
        "a write proved absent holds nothing"
    );
}

/// The live case's shape: a staged composite's child write declares a restart limit of two,
/// each of its runs loses its answer and each lookup proves that run absent. The child stops
/// at its own limit, after the first run and two reruns, its composite ends with it, and the
/// kernel goes idle with answers still queued: nothing asks or runs again.
#[test]
fn a_stage_whose_every_answer_is_lost_and_proved_absent_stops_at_its_lowered_restart_limit() {
    let mut w = World::new();
    *w.fakes.start_limit.lock().expect("limit") = std::num::NonZeroU8::new(2);
    w.crash();
    w.open();
    w.fakes.apple.lose_answers();
    for _ in 0..40 {
        let observation = w.fakes.apple.observation();
        w.fakes.apple.answer(Disposition::Absent {
            observation,
            proof: ProviderRevision::new("journal@41").unwrap(),
            basis: sw_kernel::AbsenceBasis::AttemptRecord,
        });
    }
    let parent = operation_of(
        &w.submit(person("machine.stage.v1", "k", start("apple/int-9")))
            .expect("admitted"),
    );
    w.drive();
    let composite = w.operation(parent);
    let child = composite
        .children
        .iter()
        .find(|c| c.key.as_str() == "start")
        .and_then(|c| c.id)
        .expect("the start stage was dispatched");
    let stage = w.operation(child);
    assert_eq!(stage.restart_limit.get(), 2, "the stage's lowered limit");
    assert_eq!(stage.state.as_str(), "faulted");
    assert_eq!(stage.restarts, RestartCount::new(2));
    assert_eq!(
        restarts(w.kernel(), child),
        [0, 1, 2],
        "the first run and two reruns, none past the limit of two"
    );
    assert_eq!(w.fakes.apple.runs().len(), 3, "no run past the limit");
    assert_eq!(w.fakes.apple.reconciles().len(), 3);
    let error = stage.result.expect("a result").error.expect("an error");
    assert_eq!(error.code, Code::RestartLimit);
    assert_eq!(error.reason, reason::SW_RESTART_LIMIT);
    assert_eq!(
        composite.state.as_str(),
        "failed",
        "the composite ends with its stage"
    );
    assert!(
        w.kernel().leases().all().next().is_none(),
        "neither the stage nor its composite holds anything"
    );
    // Nothing is left to run: more steps hand out no effect.
    w.advance(600);
    w.drive();
    assert_eq!(w.fakes.apple.runs().len(), 3, "idle, not looping");
    assert_eq!(restarts(w.kernel(), child), [0, 1, 2]);
}

/// What the reference model does not observe of a non-replayable effect lost to a crash
/// (model.rs): its result's reason. The model checks that it fails unknown, never run again.
#[test]
fn an_interrupted_non_replayable_effect_names_its_reason() {
    let mut w = World::new();
    let op = interrupted(&mut w, "notify.send.v1");
    w.open();
    w.drive();
    assert_eq!(
        w.operation(op).result.unwrap().error.unwrap().reason,
        reason::SW_EFFECT_INTERRUPTED
    );
}

#[test]
fn a_step_that_kills_its_worker_every_time_faults_at_the_restart_limit() {
    let mut w = World::new();
    let op = interrupted(&mut w, "build.run.v1");
    for _ in 0..5 {
        w.hold = vec!["build.run.v1".into()];
        w.open();
        w.drive();
        assert_eq!(w.held.len(), 1, "resumed");
        let _lost = block_on(w.held[0].run());
        w.crash();
    }
    w.hold.clear();
    w.open();
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "faulted");
    assert_eq!(record.restarts, RestartCount::new(5));
    assert_eq!(
        restarts(w.kernel(), op),
        [0, 1, 2, 3, 4, 5],
        "the first run and five resumes"
    );
    let result = record.result.unwrap();
    assert_eq!(result.error.unwrap().code, Code::RestartLimit);
    assert_eq!(result.last_entry.unwrap().kind, EntryKind::EffectBegun);
}

#[test]
fn each_epoch_has_its_lifetime_a_crash_fails_it_and_give_way_ends_it_cleanly() {
    let mut w = World::new();
    let first = w.kernel().lifetime();
    assert_eq!(w.state(first), "waiting");
    w.crash();
    let recovery = w.open();
    assert_eq!(recovery.lost, [first]);
    let lost = w.operation(first);
    assert_eq!(lost.state.as_str(), "failed");
    assert_eq!(
        lost.result.unwrap().error.unwrap().reason,
        reason::SW_PROCESS_LOSS
    );
    assert_eq!(
        lost.restarts,
        RestartCount::ZERO,
        "nothing reruns a lifetime"
    );

    let second = recovery.lifetime;
    let pinned = w.operation(second).pinned;
    assert_eq!(pinned.daemon_epoch, Some(recovery.epoch));
    assert_eq!(pinned.build.as_deref(), Some("dev"));

    w.hold = vec!["build.run.v1".into()];
    let busy = operation_of(
        &w.submit(person("build.run.v1", "k", start("apple/a")))
            .unwrap(),
    );
    w.drive();
    let now = w.now;
    w.kernel()
        .deliver_as_owner(
            second,
            OperationIntent::GiveWay {
                key: sw_kernel::IntentKey::new("give-way-1").unwrap(),
            },
            now,
        )
        .unwrap();
    match w.submit(person("build.run.v1", "later", start("apple/a"))) {
        Err(KernelError::Refused(r)) => assert_eq!(r.code, Code::AuthorityUnavailable),
        other => panic!("{other:?}"),
    }
    let step = w.kernel().step(now).unwrap();
    assert!(!step.exit, "a phase in flight finishes first");
    w.release(0).unwrap();
    let step = w.kernel().step(now).unwrap();
    assert!(step.exit);
    assert_eq!(w.state(second), "succeeded");
    assert_eq!(w.state(busy), "succeeded");
    assert!(
        w.kernel().leases().all().all(|l| l.mode != Mode::Busy),
        "a clean exit releases its busy claims"
    );
    w.crash();
    let recovery = w.open();
    assert!(
        recovery.lost.is_empty(),
        "a clean exit leaves nothing to end"
    );
    assert_eq!(recovery.epoch.get(), 3);
}

#[test]
fn the_kernel_is_send() {
    fn send<T: Send>() {}
    send::<Kernel>();
    let submitted: Option<Submitted> = None;
    assert!(submitted.is_none());
}

#[test]
fn a_cancel_of_an_interrupted_read_names_its_unknown_last_effect() {
    let mut w = World::new();
    let op = interrupted(&mut w, "build.run.v1");
    w.open();
    let now = w.now;
    w.kernel()
        .deliver_as_owner(op, OperationIntent::Cancel { key: key("c-1") }, now)
        .expect("the cancel is taken");
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "cancelled");
    assert_eq!(
        record.result.and_then(|r| r.last_entry).map(|e| e.kind),
        Some(EntryKind::EffectBegun)
    );
}
