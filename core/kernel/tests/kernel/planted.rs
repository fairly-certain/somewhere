//! One planted violation for each of the kernel's ten invariants (development-loop-plan.md,
//! phase 6 item B), so each checker is shown able to fail. Each case builds the smallest
//! honest store, breaks one thing behind the kernel's back while it is stopped (an entry the
//! faults feature's `write_entry` writes, or a View snapshot row) or, where no store can
//! break the invariant, between two commits through a faults seam, and names the breaches
//! that follow: the rest check's over the whole store, and for a `Commit` invariant the
//! panic of the commit that touches the broken Operation.
//!
//! [`planted`] matches every invariant: a fourteenth does not compile until it has a case
//! here or, for the scope `World`, in `forge-scenario`'s `invariants::planted`.
//!
//! Some invariants are guarded twice: the fold refuses the order the predicate looks for, so
//! a breach of the predicate is also a journal the fold cannot read, which
//! `intent_entry_before_effect_begun` reports beside it. Each case says so where it is.

use serde_json::{Map, Value, json};
use sw_kernel::faults::write_entry;
use sw_kernel::invariant::{Invariant, Read, Scope, check_all};
use sw_kernel::{
    Admitted, Body, CoverageStatus, EffectBegun, Entry, FoldSpec, KernelConfig, KeyedLatest,
    OperationId, OperationIntent, Resnapshot, RestartCount, ResultRecorded, RetainedBase, Seq,
    Settled, SourceRead, TerminalKind, ViewDecl, WaitPolicy, WaitSubject,
};

use super::support::*;

/// What a case planted: the breaches the rest check names, and for a `Commit` invariant the
/// commit that touches the broken Operation with the breaches its panic names. Each breach is
/// its invariant and the start of its detail.
struct Plant {
    world: World,
    /// The keyed-latest Views the rest check reads.
    views: Vec<String>,
    rest: Vec<(Invariant, String)>,
    commit: Option<(Touch, Vec<(Invariant, String)>)>,
}

/// A case: it plants one violation and says what follows.
type Case = fn() -> Plant;

/// A commit that touches the broken Operation.
enum Touch {
    /// A person's note on it.
    Note(OperationId),
    /// A step a minute on, which appends the wake its stored wait is due.
    Wake,
}

/// The planted case of each invariant the kernel holds a predicate for. The match names every
/// invariant, so a new one has a case before it compiles; the `World` three are planted in
/// `forge-scenario` (`invariants::planted`).
/// Each case comes with the part of the predicate it covers; [`parts!`] adds the rows that
/// cover the other parts.
fn planted(invariant: Invariant) -> Option<(&'static str, Case)> {
    match invariant {
        Invariant::OneOperationPer => Some(("two journals share an identity", one_operation_per)),
        Invariant::IntentEntryBeforeEffectBegun => Some((
            "effect_begun before intent, and a journal the fold refuses",
            intent_entry_before_effect_begun,
        )),
        Invariant::ResultEntryBeforePublished => {
            Some(("published before a result", result_entry_before_published))
        }
        Invariant::NoEffectBegunAfter => Some((
            "more effect_begun in one run than the limit allows",
            no_effect_begun_after,
        )),
        Invariant::ExclusiveLeaseSingleHolder => Some((
            "a settled Operation still holds a Lease",
            exclusive_lease_single_holder,
        )),
        Invariant::EveryWaitSubjectIndexed => Some((
            "a waiting record's subject the index's wait lacks",
            every_wait_subject_indexed,
        )),
        Invariant::ViewCoverageNeverFolds => Some((
            "an unavailable source reported complete",
            view_coverage_never_folds,
        )),
        Invariant::CompactionPreservesRecords => Some((
            "a resnapshot counting fewer runs than reads",
            compaction_preserves_records,
        )),
        Invariant::AcceptedWorkHasOneOwner => Some((
            "an Operation names a non-owner as its owner",
            accepted_work_has_one_owner,
        )),
        Invariant::UnknownRetainsOwnership => Some((
            "an unknown whose owner no longer holds the resource",
            unknown_retains_ownership,
        )),
        Invariant::ProviderEffectsEqualReceipts
        | Invariant::EffectsInFlightHoldBusyClaims
        | Invariant::NoSecondEffectWithoutAbsence => None,
        // The action properties: each is broken by one step in invariant/step.rs's tests.
        Invariant::IdentityNeverChanges
        | Invariant::SettledIsFinal
        | Invariant::RestartsNeverFall
        | Invariant::PinnedGenerationsNeverFall
        | Invariant::CancelIsNeverWithdrawn
        | Invariant::LeasesLeaveOnlyAtSettle
        | Invariant::ReceiptsOnlyGrow
        | Invariant::EntriesFoldInOrder
        | Invariant::ResultChangesOnlyByResultOrReopen
        | Invariant::OwnerChangesOnlyAtAReacquire
        | Invariant::AnEndedAttemptNeverReopens => None,
    }
}

/// Writes entries into a stopped daemon's store, at its last epoch and the world's instant.
struct Doctor {
    path: std::path::PathBuf,
    epoch: u64,
    at: jiff::Timestamp,
}

impl Doctor {
    /// Stops the world's daemon, as a crash leaves it, to write behind its back.
    fn stop(w: &mut World) -> Doctor {
        let epoch = w.kernel().daemon().1.get();
        w.crash();
        Doctor {
            path: w.path.clone(),
            epoch,
            at: w.now,
        }
    }

    fn write(&self, operation: OperationId, body: Body) {
        let entry = Entry {
            seq: Seq::new(1),
            operation,
            at: self.at,
            body,
        };
        let row = entry.to_row().expect("the entry encodes");
        let Some(Value::Object(payload)) = row.get("payload").cloned() else {
            panic!("an entry row holds its payload");
        };
        write_entry(
            &self.path,
            operation,
            self.epoch,
            entry.kind().as_str(),
            &payload,
            self.at,
        )
        .expect("the doctored entry");
    }
}

/// A finished build's journal: a read with no Lease, whose accepted and intent entries a
/// doctored journal copies.
fn finished_build(w: &mut World, k: &str) -> (OperationId, Vec<Entry>) {
    let op = operation_of(
        &w.submit(person("build.run.v1", k, json!({"machine": "apple/b"})))
            .expect("admitted"),
    );
    w.drive();
    (op, w.kernel().journal(op).to_vec())
}

/// A new Operation's ID, at the world's instant.
fn new_operation(w: &World, n: u128) -> OperationId {
    OperationId::from_parts(w.now, 0xD0C7_0000 + n)
}

/// The accepted entry `journal` opens with, under another key.
fn accepted_as(journal: &[Entry], k: &str) -> Body {
    let Body::Accepted(mut accepted) = journal[0].body.clone() else {
        panic!("a journal opens with accepted");
    };
    accepted.key = key(k);
    Body::Accepted(accepted)
}

/// A wait on the instant a minute after the world's, which a step a minute on wakes.
fn wait_a_minute(w: &World) -> Body {
    Body::Admitted(Admitted::Wait {
        subjects: vec![WaitSubject::Time(
            w.now + jiff::SignedDuration::from_mins(1),
        )],
        policy: WaitPolicy::Any,
        until: None,
        ask: None,
        interaction: None,
        deadline: None,
        purpose: None,
    })
}

fn effect_begun(restart: u32) -> Body {
    Body::EffectBegun(EffectBegun {
        provider: "builder".into(),
        worker: format!("worker-{restart}"),
        restart: RestartCount::new(restart),
    })
}

fn result(state: TerminalKind) -> Body {
    Body::Result(ResultRecorded {
        state,
        summary: "doctored".into(),
        artifacts: Vec::new(),
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: Map::new(),
    })
}

fn settled() -> Body {
    Body::Settled(Settled {
        leases_released: Vec::new(),
        resource_generation: None,
    })
}

fn breach(invariant: Invariant, detail: impl Into<String>) -> (Invariant, String) {
    (invariant, detail.into())
}

/// `one_operation_per` (Rest): a second journal with the first one's accepted and intent
/// entries, so two Operations share the parent, key and payload digest. The kernel opens it:
/// its key index keeps the later Operation and refuses nothing.
fn one_operation_per() -> Plant {
    let mut w = World::new();
    let (first, journal) = finished_build(&mut w, "build-1");
    let second = new_operation(&w, 1);
    let d = Doctor::stop(&mut w);
    d.write(second, journal[0].body.clone());
    d.write(second, journal[1].body.clone());
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::OneOperationPer,
            format!("{first} and {second} share parent, key build-1 and payload digest"),
        )],
        commit: None,
    }
}

/// `intent_entry_before_effect_begun` (Commit): an `effect_begun` between the accepted and
/// intent entries, then a wait whose wake a step appends. Guarded twice: the fold refuses a
/// journal that does not open with accepted and intent, which the predicate reports beside
/// the order, and every such journal also breaks `compaction_preserves_records`, which reads
/// the same opening at rest. No journal the fold reads breaks the order.
fn intent_entry_before_effect_begun() -> Plant {
    let mut w = World::new();
    let (_, journal) = finished_build(&mut w, "build-1");
    let op = new_operation(&w, 1);
    let wait = wait_a_minute(&w);
    let d = Doctor::stop(&mut w);
    d.write(op, accepted_as(&journal, "doctored"));
    d.write(op, effect_begun(0));
    d.write(op, journal[1].body.clone());
    d.write(op, wait);
    w.open();
    let order = format!("{op}: effect_begun ");
    let unread = format!("{op}: an Operation starts with accepted and intent");
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![
            breach(Invariant::IntentEntryBeforeEffectBegun, order.clone()),
            breach(Invariant::IntentEntryBeforeEffectBegun, unread.clone()),
            breach(
                Invariant::CompactionPreservesRecords,
                format!("{op}: its journal does not open with accepted and intent"),
            ),
        ],
        commit: Some((
            Touch::Wake,
            vec![
                breach(Invariant::IntentEntryBeforeEffectBegun, order),
                breach(Invariant::IntentEntryBeforeEffectBegun, unread),
            ],
        )),
    }
}

/// `result_entry_before_published` (Commit): a `published` with no result before it, after a
/// wait whose wake a step appends. Guarded twice: the fold refuses a publication before a
/// result, which `intent_entry_before_effect_begun` reports as a journal it cannot read.
fn result_entry_before_published() -> Plant {
    let mut w = World::new();
    let (_, journal) = finished_build(&mut w, "build-1");
    let op = new_operation(&w, 1);
    let wait = wait_a_minute(&w);
    let d = Doctor::stop(&mut w);
    d.write(op, accepted_as(&journal, "doctored"));
    d.write(op, journal[1].body.clone());
    d.write(op, wait);
    d.write(
        op,
        Body::Published(sw_kernel::Published {
            views: vec!["operation".into()],
        }),
    );
    w.open();
    let breaches = vec![
        breach(
            Invariant::IntentEntryBeforeEffectBegun,
            format!("{op}: published before a result"),
        ),
        breach(
            Invariant::ResultEntryBeforePublished,
            format!("{op}: published "),
        ),
    ];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Wake, breaches)),
    }
}

/// `no_effect_begun_after` (Commit): seven `effect_begun` entries in one run under the
/// default restart limit of five, each one restart on. The fold reads it: it holds each
/// restart count to one more than the last, not to the limit.
fn no_effect_begun_after() -> Plant {
    let mut w = World::new();
    let (_, journal) = finished_build(&mut w, "build-1");
    let op = new_operation(&w, 1);
    let d = Doctor::stop(&mut w);
    d.write(op, accepted_as(&journal, "doctored"));
    d.write(op, journal[1].body.clone());
    for restart in 0..7 {
        d.write(op, effect_begun(restart));
    }
    w.open();
    let breaches = vec![breach(
        Invariant::NoEffectBegunAfter,
        format!("{op}: 7 effect_begun entries in one run past restart limit 5"),
    )];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Note(op), breaches)),
    }
}

/// One entry of a doctored journal of `no_effect_begun_after`.
#[derive(Debug, Clone, Copy)]
enum Run {
    /// `effect_begun` at this restart count.
    Begun(u32),
    /// A handler's wait on no interaction: while the effect is open it closes the run, and
    /// the fold reads the Operation `awaiting`.
    Wait,
    /// A wait on a person: it closes the effect without `awaiting`.
    Interaction,
    /// A receipt: the effect answered, so a wait after it is no handler's wait.
    Receipt,
    /// A lookup's receipt, its disposition pending: the answer clears `awaiting` (F199), so a
    /// wait after it is no handler's wait.
    Lookup,
    /// A `resume` at this restart count: a loss recovery counted.
    Resume(u32),
}

use Run::{Begun, Interaction, Lookup, Receipt, Resume, Wait};

/// `times` repeats of `steps`.
fn times(steps: &[Run], times: usize) -> Vec<Run> {
    steps
        .iter()
        .copied()
        .cycle()
        .take(steps.len() * times)
        .collect()
}

/// A doctored Operation whose journal after its accepted and intent entries is `runs`.
fn journal_of(runs: &[Run]) -> (World, OperationId) {
    let mut w = World::new();
    let (_, journal) = finished_build(&mut w, "build-1");
    let op = new_operation(&w, 1);
    let wait = wait_a_minute(&w);
    // A wait on a person names its attempt as a subject, each a new attempt.
    let deadline = w.now + jiff::SignedDuration::from_mins(10);
    let asked = |attempt: sw_kernel::AttemptNo| {
        Body::Admitted(Admitted::Wait {
            subjects: vec![WaitSubject::Attempt(op, attempt)],
            policy: WaitPolicy::Any,
            until: None,
            ask: None,
            interaction: Some(sw_kernel::Interaction {
                kind: sw_kernel::InteractionKind::CodeEntry,
                subject: "s".into(),
                account: None,
                purpose: "p".into(),
                attempt,
                place: sw_kernel::Place::App,
                consumer: None,
                secret_path: sw_kernel::SecretPath::RequestBodyOnce,
                request: None,
            }),
            deadline: Some(deadline),
            purpose: None,
        })
    };
    let mut attempt = sw_kernel::AttemptNo::FIRST;
    let receipt = Body::Receipt(sw_kernel::ReceiptRecorded {
        provider: "builder".into(),
        native: json!({}),
        disposition: None,
        observation: None,
    });
    let lookup = Body::Receipt(sw_kernel::ReceiptRecorded {
        provider: "builder".into(),
        native: json!({}),
        disposition: Some(sw_kernel::DispositionKind::Pending),
        observation: None,
    });
    let d = Doctor::stop(&mut w);
    d.write(op, accepted_as(&journal, "doctored"));
    d.write(op, journal[1].body.clone());
    for run in runs {
        d.write(
            op,
            match run {
                Begun(restart) => effect_begun(*restart),
                Wait => wait.clone(),
                Interaction => {
                    let body = asked(attempt);
                    attempt = attempt.next();
                    body
                }
                Receipt => receipt.clone(),
                Lookup => lookup.clone(),
                Resume(restart) => Body::Admitted(Admitted::Resume {
                    restart: RestartCount::new(*restart),
                }),
            },
        );
    }
    w.open();
    (w, op)
}

/// The plant of `runs` whose breach names `count` begins past the default limit.
fn begins_past_the_limit(runs: &[Run], count: usize) -> Plant {
    let (w, op) = journal_of(runs);
    let breaches = vec![breach(
        Invariant::NoEffectBegunAfter,
        format!("{op}: {count} effect_begun entries in one run past restart limit 5"),
    )];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Note(op), breaches)),
    }
}

/// `no_effect_begun_after`, its count: six begins under one restart count, five of them after
/// a handler's wait that woke (F198), then six restarts. The wakes are not counted, so the
/// breach names the seven begins the restart limit counts, not twelve.
fn restarts_past_the_limit_after_woken_waits() -> Plant {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Wait, Begun(0)], 5));
    runs.extend((1..7).map(Begun));
    begins_past_the_limit(&runs, 7)
}

/// `no_effect_begun_after`: eight begins under one restart count with no wait between them,
/// reruns after losses nobody counted. A same count alone is no wake.
fn reruns_under_one_count() -> Plant {
    begins_past_the_limit(&[Begun(0); 8], 8)
}

/// `no_effect_begun_after`: five restarts, then two reruns at the last count with no wait.
fn reruns_at_the_limit() -> Plant {
    begins_past_the_limit(&[0, 1, 2, 3, 4, 5, 5, 5].map(Begun), 8)
}

/// `no_effect_begun_after`: a wait after the effect's receipt, as reconcile's observe-again
/// writes, is no handler's wait: the begin after it counts.
fn reruns_after_a_receipt_and_a_wait() -> Plant {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Receipt, Wait, Begun(0)], 7));
    begins_past_the_limit(&runs, 8)
}

/// `no_effect_begun_after`: a handler's wait, a lookup's pending answer and its retry wait,
/// as recovery writes for a restored wait: the answer clears `awaiting` (F199), so the retry
/// wait is no handler's wait and the begin after it counts.
fn reruns_after_a_lookups_answer_and_a_wait() -> Plant {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Wait, Lookup, Wait, Begun(0)], 7));
    begins_past_the_limit(&runs, 8)
}

/// `no_effect_begun_after`: a wait after a wait on a person, which closed the effect, is no
/// handler's wait: the begin after it counts.
fn reruns_after_an_interaction_and_a_wait() -> Plant {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Interaction, Wait, Begun(0)], 7));
    begins_past_the_limit(&runs, 8)
}

/// `no_effect_begun_after`: a loss counted while a handler's wait held the Operation
/// awaiting, as recovery's `resume` counts one, and the begin after it at the new count: each
/// is a restart, though the fold still reads `awaiting`.
fn restarts_counted_while_awaiting() -> Plant {
    let mut runs = vec![Begun(0)];
    for n in 1..8 {
        runs.extend([Wait, Resume(n), Begun(n)]);
    }
    begins_past_the_limit(&runs, 8)
}

/// Woken waits that `no_effect_begun_after` must not count: no breach at rest, and none at a
/// commit that touches the Operation (F198).
fn holds(runs: &[Run]) {
    let (mut w, op) = journal_of(runs);
    let now = w.now;
    let read = Read::at_rest(w.kernel(), now, Vec::new()).expect("the log reads");
    let breaches: Vec<_> = check_all(&read)
        .into_iter()
        .map(|b| (b.invariant, b.detail))
        .collect();
    assert!(breaches.is_empty(), "{runs:?}: {breaches:?}");
    w.kernel()
        .deliver(
            op,
            OperationIntent::Note {
                key: key("planted-note"),
                text: "a note".into(),
                revision: 0,
            },
            &"example@mac".parse().expect("person"),
            now,
        )
        .map(|_| ())
        .expect("the commit that touches it checks clean");
}

#[test]
fn no_effect_begun_after_holds_over_forty_woken_waits() {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Wait, Begun(0)], 40));
    holds(&runs);
}

#[test]
fn no_effect_begun_after_holds_over_a_wait_then_a_person() {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Wait, Interaction, Begun(0)], 10));
    holds(&runs);
}

#[test]
fn no_effect_begun_after_holds_over_woken_waits_either_side_of_a_restart() {
    let mut runs = vec![Begun(0)];
    runs.extend(times(&[Wait, Begun(0)], 10));
    runs.push(Begun(1));
    runs.extend(times(&[Wait, Begun(1)], 10));
    holds(&runs);
}

/// `exclusive_lease_single_holder` (Commit): a run held in flight, settled in the store while
/// the daemon is down, so the reopened kernel holds a settled Operation's busy claim.
fn exclusive_lease_single_holder() -> Plant {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let held = operation_of(
        &w.submit(person(
            "build.run.v1",
            "held",
            json!({"machine": "apple/h"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    let d = Doctor::stop(&mut w);
    d.write(held, result(TerminalKind::Succeeded));
    d.write(held, settled());
    w.open();
    let breaches = vec![breach(
        Invariant::ExclusiveLeaseSingleHolder,
        format!("settled Operation {held} still holds Lease "),
    )];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Note(held), breaches)),
    }
}

/// `every_wait_subject_indexed` (Commit): a write waiting for the sub-Lease another holds,
/// whose wait the wake index then loses through the faults seam `forget_wait`. No store
/// breaks it: the index and the records fold the same entries with the same transitions.
fn every_wait_subject_indexed() -> Plant {
    let mut w = World::new();
    w.hold = vec!["machine.wake.v1".into()];
    w.submit(person(
        "machine.wake.v1",
        "wake-1",
        json!({"machine": "apple/int-9"}),
    ))
    .expect("admitted");
    w.drive();
    let sleep = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "sleep-1",
            json!({"machine": "apple/int-9"}),
        ))
        .expect("accepted, waiting"),
    );
    w.drive();
    assert_eq!(w.state(sleep), "waiting", "the wake holds the sub-Lease");
    sw_kernel::faults::forget_wait(w.kernel(), sleep).expect("the index forgets");
    let breaches = vec![breach(
        Invariant::EveryWaitSubjectIndexed,
        format!("{sleep} waits on "),
    )];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Note(sleep), breaches)),
    }
}

/// The machines View over the start's results, unavailable after a minute without a read.
fn machines() -> ViewDecl {
    ViewDecl {
        fold: FoldSpec {
            view: "machines".into(),
            key: "/state".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: Some(60),
        },
        capability: name("machine.start.v1"),
        rows: "/machine".into(),
        completeness: None,
        source: None,
        updates: Vec::new(),
        resources: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    }
}

/// `view_coverage_never_folds` (Rest): a View snapshot row whose source is unavailable and
/// complete. Guarded twice: the fold makes a failed read incomplete and a stale source
/// incomplete, so no log makes it; a snapshot, which compaction writes and opening restores
/// whole, is the one state that can. The rebuild from the log restores the same snapshot, so
/// `compaction_preserves_records` holds.
fn view_coverage_never_folds() -> Plant {
    fn with_view() -> KernelConfig {
        KernelConfig {
            views: vec![machines()],
            ..KernelConfig::default()
        }
    }
    let mut w = World::with_config(with_view);
    let fold = machines().fold;
    let mut latest: KeyedLatest<String, Value> = KeyedLatest::new(fold.spec());
    latest.apply(SourceRead {
        source: "apple".into(),
        observed_at: w.now,
        received_at: w.now,
        status: CoverageStatus::Unavailable,
        complete: true,
        rows: Vec::new(),
        detail: None,
        evidence: None,
    });
    let row = json!({
        "fold": fold.digest().expect("a digest").to_string(),
        "through": 0,
        "state": latest,
    });
    w.crash();
    rusqlite::Connection::open(&w.path)
        .expect("the stopped store")
        .execute(
            "INSERT INTO views (name, body) VALUES (?1, ?2)",
            ("machines", row.to_string()),
        )
        .expect("the doctored snapshot");
    w.open();
    Plant {
        world: w,
        views: vec!["machines".into()],
        rest: vec![breach(
            Invariant::ViewCoverageNeverFolds,
            "machines View: unavailable source apple is reported complete",
        )],
        commit: None,
    }
}

/// `compaction_preserves_records` (Rest): a resnapshot after a finished read whose retained
/// base counts no runs. The fold takes a resnapshot's counts as given.
fn compaction_preserves_records() -> Plant {
    let mut w = World::new();
    let (op, _) = finished_build(&mut w, "build-1");
    let d = Doctor::stop(&mut w);
    d.write(
        op,
        Body::Resnapshot(Resnapshot {
            replaced: None,
            retained: Some(RetainedBase {
                runs: 0,
                changes: 0,
                previous: None,
            }),
            restarts: RestartCount::ZERO,
        }),
    );
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::CompactionPreservesRecords,
            format!("{op}: resnapshot "),
        )],
        commit: None,
    }
}

/// `accepted_work_has_one_owner` (Rest): a journal whose intent names a build, which is no
/// owner Operation, as its owner.
fn accepted_work_has_one_owner() -> Plant {
    let mut w = World::new();
    let (build, journal) = finished_build(&mut w, "build-1");
    let Body::Intent(mut intent) = journal[1].body.clone() else {
        panic!("a journal's second entry is its intent");
    };
    intent.owner = Some(build);
    let op = new_operation(&w, 1);
    let d = Doctor::stop(&mut w);
    d.write(op, accepted_as(&journal, "doctored"));
    d.write(op, Body::Intent(intent));
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::AcceptedWorkHasOneOwner,
            format!("{op} names {build} as its owner, which is not an owner Operation"),
        )],
        commit: None,
    }
}

/// `unknown_retains_ownership` (Rest): a removal whose answer was lost ends unknown, and its
/// owner is settled in the store, unknown itself, while nobody resolved the removal. The
/// owner's own unknown outcome keeps its Lease within `exclusive_lease_single_holder`.
fn unknown_retains_ownership() -> Plant {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    w.fakes.apple.answer(sw_kernel::Disposition::Unknown {
        observation: w.fakes.apple.observation(),
    });
    let remove = operation_of(
        &w.submit(person(
            "machine.remove.v1",
            "remove-1",
            json!({"machine": "apple/int-9"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(remove), "outcome_unknown");
    let owner = w.operation(remove).owner.expect("the removal's owner");
    let d = Doctor::stop(&mut w);
    d.write(owner, result(TerminalKind::OutcomeUnknown));
    d.write(owner, settled());
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::UnknownRetainsOwnership,
            format!(
                "{remove} (machine.remove.v1) ended unknown, and its owner {owner} no longer holds apple/int-9"
            ),
        )],
        commit: None,
    }
}

/// Each breach `named` holds as a line `invariant <name>: <detail>`, against `want`: as many
/// breaches of the same invariants, and each wanted detail starts a named one.
fn assert_names(named: &[(Invariant, String)], want: &[(Invariant, String)], at: &str) {
    assert_eq!(named.len(), want.len(), "{at}: {named:?}");
    let invariants = |b: &[(Invariant, String)]| {
        let mut names: Vec<&str> = b.iter().map(|(i, _)| i.name()).collect();
        names.sort_unstable();
        names.dedup();
        names
    };
    assert_eq!(invariants(named), invariants(want), "{at}: {named:?}");
    for (invariant, detail) in want {
        assert!(
            named
                .iter()
                .any(|(i, d)| i == invariant && d.starts_with(detail.as_str())),
            "{at}: no {} breach starts {detail:?}: {named:?}",
            invariant.name()
        );
    }
}

/// Plants `invariant`'s violation through its case in [`planted`].
fn run(invariant: Invariant) {
    let (part, case) =
        planted(invariant).unwrap_or_else(|| panic!("{} has no case", invariant.name()));
    check(invariant, part, case);
}

/// Plants the violation `case` makes of `part` of `invariant` and holds the checks to it: the
/// rest check names it, and for a `Commit` invariant the commit that touches the broken
/// Operation panics with its name in a debug build.
fn check(invariant: Invariant, part: &str, case: Case) {
    let plant = case();
    let Plant {
        world: mut w,
        views,
        rest,
        commit,
    } = plant;
    assert!(
        rest.iter().any(|(i, _)| *i == invariant),
        "the case breaks {}",
        invariant.name()
    );
    assert_eq!(
        commit.is_some(),
        invariant.scope() == Scope::Commit,
        "a Commit invariant's case touches the broken Operation"
    );
    let now = w.now;
    let read = Read::at_rest(w.kernel(), now, views).expect("the log reads");
    let named: Vec<(Invariant, String)> = check_all(&read)
        .into_iter()
        .map(|b| (b.invariant, b.detail))
        .collect();
    assert_names(&named, &rest, &format!("{part}, at rest"));
    let Some((touch, want)) = commit else {
        return;
    };
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match touch {
        Touch::Note(op) => {
            let now = w.now;
            w.kernel()
                .deliver(
                    op,
                    OperationIntent::Note {
                        key: key("planted-note"),
                        text: "a note".into(),
                        revision: 0,
                    },
                    &"example@mac".parse().expect("person"),
                    now,
                )
                .map(|_| ())
        }
        Touch::Wake => {
            w.advance(60);
            let now = w.now;
            w.kernel().step(now).map(|_| ())
        }
    }));
    if !cfg!(debug_assertions) {
        assert!(
            matches!(panicked, Ok(Ok(()))),
            "a release build checks nothing"
        );
        return;
    }
    let payload = panicked.expect_err("the commit that touches the broken Operation panics");
    let text = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|t| (*t).to_owned()))
        .unwrap_or_default();
    let named: Vec<(Invariant, String)> = text
        .lines()
        .filter_map(|line| {
            let (name, detail) = line.strip_prefix("invariant ")?.split_once(": ")?;
            let invariant = Invariant::ALL.iter().copied().find(|i| i.name() == name)?;
            Some((invariant, detail.to_owned()))
        })
        .collect();
    assert_eq!(
        named.len(),
        text.lines().count(),
        "every line names an invariant: {text}"
    );
    assert_names(&named, &want, &format!("{part}, at the commit"));
}

/// Every invariant the kernel holds a predicate for has a planted case, and no other.
#[test]
fn every_kernel_invariant_has_a_planted_case() {
    for invariant in Invariant::ALL.iter().copied() {
        assert_eq!(
            planted(invariant).is_some(),
            matches!(invariant.scope(), Scope::Commit | Scope::Rest),
            "{}",
            invariant.name()
        );
    }
}

#[test]
fn one_operation_per_fails() {
    run(Invariant::OneOperationPer);
}

#[test]
fn intent_entry_before_effect_begun_fails() {
    run(Invariant::IntentEntryBeforeEffectBegun);
}

#[test]
fn result_entry_before_published_fails() {
    run(Invariant::ResultEntryBeforePublished);
}

#[test]
fn no_effect_begun_after_fails() {
    run(Invariant::NoEffectBegunAfter);
}

#[test]
fn exclusive_lease_single_holder_fails() {
    run(Invariant::ExclusiveLeaseSingleHolder);
}

#[test]
fn every_wait_subject_indexed_fails() {
    run(Invariant::EveryWaitSubjectIndexed);
}

#[test]
fn view_coverage_never_folds_fails() {
    run(Invariant::ViewCoverageNeverFolds);
}

#[test]
fn compaction_preserves_records_fails() {
    run(Invariant::CompactionPreservesRecords);
}

#[test]
fn accepted_work_has_one_owner_fails() {
    run(Invariant::AcceptedWorkHasOneOwner);
}

#[test]
fn unknown_retains_ownership_fails() {
    run(Invariant::UnknownRetainsOwnership);
}

/// The rows that cover the parts of a predicate its first case leaves: each row's test, its
/// invariant, the part it covers and its case. Parts no state reaches are named at the end.
macro_rules! parts {
    ($($test:ident: $invariant:ident, $part:literal => $case:ident;)+) => {
        $(
            #[test]
            fn $test() {
                check(Invariant::$invariant, $part, $case);
            }
        )+
    };
}

parts! {
    no_effect_begun_after_restarts_after_wakes_fails: NoEffectBegunAfter,
        "restarts past the limit after a woken wait's begins, which are not counted" => restarts_past_the_limit_after_woken_waits;
    no_effect_begun_after_reruns_under_one_count_fails: NoEffectBegunAfter,
        "eight begins under one restart count with no wait between" => reruns_under_one_count;
    no_effect_begun_after_reruns_at_the_limit_fails: NoEffectBegunAfter,
        "two reruns at the limit's count with no wait between" => reruns_at_the_limit;
    no_effect_begun_after_reruns_after_a_receipt_fails: NoEffectBegunAfter,
        "reruns each after a receipt and a wait, which is no handler's wait" => reruns_after_a_receipt_and_a_wait;
    no_effect_begun_after_reruns_after_a_lookups_answer_fails: NoEffectBegunAfter,
        "reruns each after a handler's wait, a lookup's answer and a wait, which is no handler's wait" => reruns_after_a_lookups_answer_and_a_wait;
    no_effect_begun_after_restarts_counted_while_awaiting_fails: NoEffectBegunAfter,
        "restarts each counted by a resume while a handler's wait held it awaiting" => restarts_counted_while_awaiting;
    no_effect_begun_after_reruns_after_an_interaction_fails: NoEffectBegunAfter,
        "reruns each after a wait on a person and a wait, which is no handler's wait" => reruns_after_an_interaction_and_a_wait;
    every_wait_subject_indexed_index_row_fails: EveryWaitSubjectIndexed,
        "a waiter's subject missing from the index by subject" => wait_row_missing;
    compaction_preserves_records_view_fails: CompactionPreservesRecords,
        "a View differs from the View rebuilt from the log" => view_differs_from_the_log;
    compaction_preserves_records_changes_fails: CompactionPreservesRecords,
        "a resnapshot counting as many changes as runs" => resnapshot_changes_every_run;
    compaction_preserves_records_previous_fails: CompactionPreservesRecords,
        "a resnapshot naming a previous read the journal does not hold" => resnapshot_previous_gone;
    exclusive_lease_single_holder_busy_unknown_fails: ExclusiveLeaseSingleHolder,
        "a settled unknown still holds its busy claim; one keeping its resource does not breach" => busy_claim_kept_by_an_unknown;
    accepted_work_has_one_owner_no_owner_fails: AcceptedWorkHasOneOwner,
        "an owned Operation that took its Lease names no owner" => owned_without_owner;
    accepted_work_has_one_owner_not_holding_fails: AcceptedWorkHasOneOwner,
        "a live owner that does not hold its resource" => owner_not_holding;
    accepted_work_has_one_owner_unlisted_fails: AcceptedWorkHasOneOwner,
        "a live owner the ownership View does not list" => owner_unlisted;
    exclusive_lease_single_holder_unknown_released_fails: ExclusiveLeaseSingleHolder,
        "an unknown no owner holds released its Lease at its settlement, as F192's kernel did" => unknown_released_at_settle;
    unknown_retains_ownership_unowned_fails: UnknownRetainsOwnership,
        "an unknown no owner holds lost the Lease it kept though nobody released it" => unowned_unknown_lost_its_lease;
}

// Parts no state reaches, so no row plants them:
//
// - `exclusive_lease_single_holder`'s "two holders": the Lease table keeps one holder and one
//   sub-Lease per resource in maps keyed by the resource, and loads a second row for a
//   resource over the first, so its `all()` never yields two Leases the predicate keys alike.
// - `unknown_retains_ownership`'s ownership View halves, for an owner's unknown and for one no
//   owner holds, and `accepted_work_has_one_owner`'s
//   View checks of a listed owner (its row's owner, checkpoint and confirmed state): the View
//   is computed at each read from the same records, Lease table and checkpoints, by code that
//   selects as the predicate does, and its ages are held at zero or more. Only a change to
//   that code breaks them, which is what they are there to catch. A `Read` cannot be built by
//   hand outside the kernel, and no seam reaches the View's computation.

/// A machine wake that made the machine's owner, and that owner.
fn owned_wake(w: &mut World) -> (OperationId, OperationId) {
    let wake = operation_of(
        &w.submit(person(
            "machine.wake.v1",
            "wake-1",
            json!({"machine": "apple/int-9"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    let owner = w.operation(wake).owner.expect("the wake's owner");
    (wake, owner)
}

/// The store's Lease rows, as stored: each Lease's ID and JSON body.
fn lease_rows(path: &std::path::Path) -> Vec<(String, Value)> {
    let connection = rusqlite::Connection::open(path).expect("the store");
    let mut statement = connection
        .prepare("SELECT id, body FROM leases")
        .expect("the leases");
    statement
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .expect("the rows")
        .map(|row| {
            let (id, body) = row.expect("a row");
            (id, serde_json::from_str(&body).expect("a body"))
        })
        .collect()
}

/// The ID of the Lease `holder` holds in `mode`, as stored.
fn lease_of(path: &std::path::Path, holder: OperationId, mode: &str) -> String {
    lease_rows(path)
        .into_iter()
        .find(|(_, body)| {
            body["holder"].as_str() == Some(holder.to_string().as_str()) && body["mode"] == mode
        })
        .map(|(id, _)| id)
        .unwrap_or_else(|| panic!("{holder} holds a Lease in {mode} mode"))
}

/// `every_wait_subject_indexed`, its index part: the waiting write keeps its wait in the
/// index, which loses the wait's row by subject through the faults seam `forget_wait_row`.
/// No fold of entries makes it: the index adds and removes a wait's rows together.
fn wait_row_missing() -> Plant {
    let mut w = World::new();
    w.hold = vec!["machine.wake.v1".into()];
    owned_wake_held(&mut w);
    let sleep = operation_of(
        &w.submit(person(
            "machine.sleep.v1",
            "sleep-1",
            json!({"machine": "apple/int-9"}),
        ))
        .expect("accepted, waiting"),
    );
    w.drive();
    let subject = w
        .operation(sleep)
        .waiting
        .expect("the sleep waits")
        .subjects[0]
        .subject
        .clone();
    sw_kernel::faults::forget_wait_row(w.kernel(), sleep, &subject);
    let breaches = vec![breach(
        Invariant::EveryWaitSubjectIndexed,
        "a waiter's subject is missing from the index by subject or by instant",
    )];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Note(sleep), breaches)),
    }
}

/// A wake whose effect the world holds, so its sub-Lease stays taken.
fn owned_wake_held(w: &mut World) {
    w.submit(person(
        "machine.wake.v1",
        "wake-1",
        json!({"machine": "apple/int-9"}),
    ))
    .expect("admitted");
    w.drive();
}

/// `compaction_preserves_records`, its View part: a snapshot of the machines View with a row
/// no read returned, written into the store between two commits while the kernel runs. The
/// kernel's View is as it folded it; the View rebuilt from the store starts from the snapshot.
fn view_differs_from_the_log() -> Plant {
    fn with_view() -> KernelConfig {
        KernelConfig {
            views: vec![machines()],
            ..KernelConfig::default()
        }
    }
    let w = World::with_config(with_view);
    let fold = machines().fold;
    let mut latest: KeyedLatest<String, Value> = KeyedLatest::new(fold.spec());
    latest.apply(SourceRead {
        source: "apple".into(),
        observed_at: w.now,
        received_at: w.now,
        status: CoverageStatus::Checked,
        complete: true,
        rows: vec![("running".into(), json!({"state": "running"}))],
        detail: None,
        evidence: None,
    });
    let row = json!({
        "fold": fold.digest().expect("a digest").to_string(),
        "through": 0,
        "state": latest,
    });
    rusqlite::Connection::open(&w.path)
        .expect("the running store")
        .execute(
            "INSERT INTO views (name, body) VALUES (?1, ?2)",
            ("machines", row.to_string()),
        )
        .expect("the doctored snapshot");
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::CompactionPreservesRecords,
            "the machines View differs from the View rebuilt from the log",
        )],
        commit: None,
    }
}

/// A finished read with a resnapshot after it whose retained base is `base`, and the
/// resnapshot's position.
fn resnapshot_after_a_read(
    base: impl FnOnce(&[Entry]) -> RetainedBase,
) -> (World, OperationId, Seq) {
    let mut w = World::new();
    let (op, journal) = finished_build(&mut w, "build-1");
    let retained = base(&journal);
    let d = Doctor::stop(&mut w);
    d.write(
        op,
        Body::Resnapshot(Resnapshot {
            replaced: None,
            retained: Some(retained),
            restarts: RestartCount::ZERO,
        }),
    );
    w.open();
    let at = w.kernel().journal(op).last().expect("the resnapshot").seq;
    (w, op, at)
}

/// `compaction_preserves_records`, its changes part: a base of one run and one change, with
/// one read before it. A first read is no change.
fn resnapshot_changes_every_run() -> Plant {
    let (w, op, at) = resnapshot_after_a_read(|_| RetainedBase {
        runs: 1,
        changes: 1,
        previous: None,
    });
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::CompactionPreservesRecords,
            format!("{op}: resnapshot {at} counts 1 runs and 1 changes with 1 reads before it"),
        )],
        commit: None,
    }
}

/// `compaction_preserves_records`, its previous part: a base whose previous read is the
/// journal's accepted entry, which is no result.
fn resnapshot_previous_gone() -> Plant {
    let mut accepted = Seq::new(0);
    let (w, op, at) = resnapshot_after_a_read(|journal| {
        accepted = journal[0].seq;
        RetainedBase {
            runs: 1,
            changes: 0,
            previous: Some(journal[0].seq),
        }
    });
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::CompactionPreservesRecords,
            format!(
                "{op}: resnapshot {at} names previous read {accepted}, which the journal does not hold"
            ),
        )],
        commit: None,
    }
}

/// `exclusive_lease_single_holder`, its unknown-outcome exemption: a start whose answer was
/// lost ends unknown and keeps its machine's Lease, which the exemption allows; a held build
/// settled unknown in the store while the daemon is down still holds its busy claim, which it
/// does not.
fn busy_claim_kept_by_an_unknown() -> Plant {
    let mut w = World::new();
    w.fakes.apple.lose_answers();
    w.fakes.apple.answer(sw_kernel::Disposition::Unknown {
        observation: w.fakes.apple.observation(),
    });
    let start = operation_of(
        &w.submit(person(
            "machine.start.v1",
            "start-1",
            json!({"machine": "apple/s"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(start), "outcome_unknown");
    assert!(
        w.kernel()
            .leases()
            .all()
            .any(|l| l.holder == start && l.mode != sw_kernel::Mode::Busy),
        "the unknown start keeps its machine's Lease"
    );
    w.hold = vec!["build.run.v1".into()];
    let held = operation_of(
        &w.submit(person(
            "build.run.v1",
            "held",
            json!({"machine": "apple/h"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    let d = Doctor::stop(&mut w);
    d.write(held, result(TerminalKind::OutcomeUnknown));
    d.write(held, settled());
    w.open();
    let breaches = vec![breach(
        Invariant::ExclusiveLeaseSingleHolder,
        format!("settled Operation {held} still holds Lease "),
    )];
    Plant {
        world: w,
        views: Vec::new(),
        rest: breaches.clone(),
        commit: Some((Touch::Note(held), breaches)),
    }
}

/// `accepted_work_has_one_owner`, its unowned part: a copy of an owned wake's journal under
/// another key, its intent naming no owner though it took the wake's Leases.
fn owned_without_owner() -> Plant {
    let mut w = World::new();
    let (wake, _) = owned_wake(&mut w);
    let journal = w.kernel().journal(wake).to_vec();
    let Body::Intent(mut intent) = journal[1].body.clone() else {
        panic!("a journal's second entry is its intent");
    };
    assert!(
        !intent.leases.is_empty(),
        "the wake took its Leases with acceptance"
    );
    intent.owner = None;
    let op = new_operation(&w, 1);
    let d = Doctor::stop(&mut w);
    d.write(op, accepted_as(&journal, "doctored"));
    d.write(op, Body::Intent(intent));
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::AcceptedWorkHasOneOwner,
            format!("{op} (machine.wake.v1) took an owned Lease and names no owner"),
        )],
        commit: None,
    }
}

/// `accepted_work_has_one_owner`, its holding part: a live owner whose owner-mode Lease row
/// is deleted from the stopped store.
fn owner_not_holding() -> Plant {
    let mut w = World::new();
    let (_, owner) = owned_wake(&mut w);
    let lease = lease_of(&w.path, owner, "owner");
    w.crash();
    rusqlite::Connection::open(&w.path)
        .expect("the stopped store")
        .execute("DELETE FROM leases WHERE id = ?1", [lease])
        .expect("the owner's Lease goes");
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::AcceptedWorkHasOneOwner,
            format!("owner {owner} does not hold apple/int-9 in owner mode"),
        )],
        commit: None,
    }
}

/// `accepted_work_has_one_owner`, its ownership View part: a second owner whose intent names
/// no resource, holding an owner-mode Lease on the empty name. The View lists an owner by the
/// resource its arguments name, so it lists none for this one, and the predicate names that
/// beside the owner naming no resource: no owner the View leaves out names its resource.
fn owner_unlisted() -> Plant {
    let mut w = World::new();
    let (_, owner) = owned_wake(&mut w);
    let journal = w.kernel().journal(owner).to_vec();
    let Body::Intent(mut intent) = journal[1].body.clone() else {
        panic!("a journal's second entry is its intent");
    };
    intent.arguments = json!({});
    let nameless = new_operation(&w, 1);
    let lease = lease_of(&w.path, owner, "owner");
    let (_, mut body) = lease_rows(&w.path)
        .into_iter()
        .find(|(id, _)| *id == lease)
        .expect("the owner's Lease");
    let id = sw_kernel::LeaseId::from_parts(w.now, 0xD0C7).to_string();
    body["id"] = json!(id);
    body["holder"] = json!(nameless.to_string());
    body["resource"]["id"] = json!("");
    let d = Doctor::stop(&mut w);
    d.write(nameless, accepted_as(&journal, "owner/doctored"));
    d.write(nameless, Body::Intent(intent));
    rusqlite::Connection::open(&w.path)
        .expect("the stopped store")
        .execute(
            "INSERT INTO leases (id, body) VALUES (?1, ?2)",
            (id, body.to_string()),
        )
        .expect("the nameless owner's Lease");
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![
            breach(
                Invariant::AcceptedWorkHasOneOwner,
                format!("owner {nameless} names no resource"),
            ),
            breach(
                Invariant::AcceptedWorkHasOneOwner,
                format!("{nameless} owns , which the ownership View does not list"),
            ),
        ],
        commit: None,
    }
}

/// A non-replayable write that holds the machine's Lease itself, its effect in flight, with
/// the store it left when the daemon stopped and the ID of the Lease it took.
fn leased_write_in_flight(w: &mut World) -> (OperationId, String) {
    w.hold = vec!["notify.leased.v1".into()];
    let op = operation_of(
        &w.submit(person(
            "notify.leased.v1",
            "leased",
            json!({"machine": "apple/int-9"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    let lease = lease_of(&w.path, op, "exclusive_write");
    (op, lease)
}

/// `exclusive_lease_single_holder`, its unknown part (F192): the journal and Lease table the
/// kernel left before the fix. A non-replayable write in flight is settled in the stopped
/// store failed with the code `outcome-unknown`, its settlement releasing its Lease, whose
/// row goes. Its busy claim's row stays, which a settled Operation may not hold and which is
/// not the Lease it kept: `unknown_retains_ownership` names the loss all the same.
fn unknown_released_at_settle() -> Plant {
    let mut w = World::new();
    let (op, lease) = leased_write_in_flight(&mut w);
    let busy = lease_of(&w.path, op, "busy");
    let d = Doctor::stop(&mut w);
    d.write(
        op,
        Body::Result(ResultRecorded {
            state: TerminalKind::Failed,
            summary: "doctored".into(),
            artifacts: Vec::new(),
            error: Some(sw_kernel::ResultError {
                code: sw_kernel::Code::OutcomeUnknown,
                reason: sw_kernel::reason::SW_EFFECT_INTERRUPTED,
                message: "a process loss interrupted the effect".into(),
                chain: Vec::new(),
                persistence: sw_kernel::reason::Persistence::Transient,
            }),
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::new(),
        }),
    );
    d.write(
        op,
        Body::Settled(Settled {
            leases_released: vec![lease.parse().expect("a Lease")],
            resource_generation: None,
        }),
    );
    rusqlite::Connection::open(&w.path)
        .expect("the stopped store")
        .execute("DELETE FROM leases WHERE id = ?1", [&lease])
        .expect("the Lease goes");
    w.open();
    let released = vec![
        breach(
            Invariant::ExclusiveLeaseSingleHolder,
            format!(
                "settled Operation {op} ended unknown and released Lease {lease} at its settlement"
            ),
        ),
        breach(
            Invariant::ExclusiveLeaseSingleHolder,
            format!("settled Operation {op} still holds Lease {busy}"),
        ),
    ];
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![
            released[0].clone(),
            released[1].clone(),
            breach(
                Invariant::UnknownRetainsOwnership,
                format!(
                    "{op} (notify.leased.v1) ended unknown, and no longer holds the Lease it took"
                ),
            ),
        ],
        commit: Some((Touch::Note(op), released)),
    }
}

/// `unknown_retains_ownership`, its part for an unknown no owner holds (F192): an interrupted
/// non-replayable write ends unknown and keeps its Lease, whose row is then deleted from the
/// stopped store though no person released it, while another machine's owner holds its own.
fn unowned_unknown_lost_its_lease() -> Plant {
    let mut w = World::new();
    // Another machine's owner holds its own Lease all along.
    let wake = operation_of(
        &w.submit(person(
            "machine.wake.v1",
            "wake-8",
            json!({"machine": "apple/int-8"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.state(wake), "succeeded");
    let (op, lease) = leased_write_in_flight(&mut w);
    w.crash();
    w.hold.clear();
    w.open();
    w.drive();
    assert_eq!(w.state(op), "failed");
    assert_eq!(
        lease_of(&w.path, op, "exclusive_write"),
        lease,
        "the unknown keeps its Lease"
    );
    w.crash();
    rusqlite::Connection::open(&w.path)
        .expect("the stopped store")
        .execute("DELETE FROM leases WHERE id = ?1", [&lease])
        .expect("the kept Lease goes");
    w.open();
    Plant {
        world: w,
        views: Vec::new(),
        rest: vec![breach(
            Invariant::UnknownRetainsOwnership,
            format!("{op} (notify.leased.v1) ended unknown, and no longer holds the Lease it took"),
        )],
        commit: None,
    }
}
