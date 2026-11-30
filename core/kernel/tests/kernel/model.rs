//! A reference model of the kernel driven against the real one (development-loop-plan.md,
//! phase 6 item E): sequences of what a client, the provider and the daemon's host really
//! do, kills and restarts among them, run against both. After every act the client-visible
//! state of each must be equal, and every kernel invariant of scope `Commit` or `Rest` must
//! hold at rest over the whole store.
//!
//! In scope: submitting an Intent (a new Operation; the same key and payload name the same
//! Operation; the same key with another payload conflicts), the lifecycle to settled with
//! its result state and code for each effect class, cancel, the machine's exclusive Lease
//! (one holder; a settled Operation holds none, except one whose outcome is unknown),
//! recovery after a kill by effect class, the provider's honest lookup, a person's release
//! of the Lease an unknown kept (F192), and the provider's truth: how many times each effect
//! happened. Out of scope: composites, asks, steer, queue, undo, the resolutions that act
//! again, waiting Leases, owners, delegations, recurring reads, time, Views and
//! federation. Not observed: a result's `last_entry`, a refusal's or result's reason, the
//! restart count and the attempt identity. reference.rs says which of its rules come from
//! the documents and which restate the kernel's own. Where the kernel does not keep a
//! documented promise, divergence.rs names the case.
//!
//! The run is on plain proptest, not `proptest-state-machine`: its 0.9.0 release needs
//! proptest's default features, which turns them on for the whole workspace, and brings ten
//! crates, among them second versions of `bit-set` and `bit-vec` and a `bit-vec` less than
//! two weeks old.
//!
//! The tours (twenty-three written here, and each known divergence's minimal sequence, none
//! today) take every one of the model's 34 transitions on their own. With a fixed seed, 32 random sequences of
//! up to 32 acts follow, some of them a tour with random acts after it.
//! `SOMEWHERE_MODEL_CASES` runs more sequences and `SOMEWHERE_MODEL_SEED` another seed, on demand
//! only. A failure prints the acts, one a line, the first difference, and the sequence as a
//! tour to paste into [`TOURS`] as a regression.
//!
//! Phase 7 cut the example tests whose promise this model checks over every generated
//! sequence, or shrank them to what it does not observe:
//!
//! - tests/kernel/pipeline.rs: `the_intent_rules_hold_over_any_history` and
//!   `a_held_resource_refuses_a_second_writer_until_the_first_settles` went;
//!   `a_repeat_names_its_operation_and_another_principals_key_is_another_scope` keeps
//!   another principal's scope (the model checks which key's Operation a repeat names), and
//!   `a_cancel_of_a_settled_operation_names_its_state_as_the_reason` the refusal's reason.
//! - tests/kernel/recovery.rs: `a_cancel_of_an_interrupted_reconcilable_write_looks_it_up_first`
//!   went; `a_looked_up_write_keeps_its_busy_fence_and_asks_about_the_attempt_that_ran` keeps
//!   the busy claim's fence, the attempt asked about and the disposition, and
//!   `an_interrupted_non_replayable_effect_names_its_reason` the reason.
//!
//! Still candidates, once waiting for F192, the Lease a write of unknown outcome gave up,
//! which the model now checks over every sequence:
//! `a_lost_answer_of_a_write_that_is_not_reconcilable_fails_unknown_without_a_lookup` and
//! `an_unknown_answer_ends_outcome_unknown_with_the_resource_owned`.
//!
//! Not candidates, since they assert what the model does not observe: the restart counts of
//! `a_read_runs_again_with_its_restart_counted`, `a_lost_answer_looks_the_attempt_up_and_counts_no_restart`,
//! `a_step_that_kills_its_worker_every_time_faults_at_the_restart_limit`,
//! `a_daemon_lost_during_every_lookup_ends_the_write_unknown_at_the_restart_limit` and
//! `a_write_lost_in_its_last_run_at_the_restart_limit_is_looked_up_before_it_faults`; the
//! attempt identity of `an_absent_answer_with_proof_reruns_under_the_same_attempt`; and the
//! `last_entry` of `a_cancel_of_an_interrupted_read_names_its_unknown_last_effect`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngSeed, TestCaseError, TestError, TestRunner};
use sw_kernel::Code;

mod divergence;
mod reference;
mod system;

use reference::Model;
use system::System;

/// The Intent keys a sequence draws from: `k0` to `k2`.
const KEYS: u8 = 3;
/// The machines a payload names: `apple/m0` and `apple/m1`.
const MACHINES: u8 = 2;
/// The steps in one sequence, at most.
const STEPS: usize = 32;
/// Sequences in one run, unless `SOMEWHERE_MODEL_CASES` says otherwise.
const CASES: u32 = 32;
const SEED: u64 = 0x6d6f_6465_6c00;

/// One capability of each effect class. The two writes take the machine's exclusive Lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cap {
    Read,
    Create,
    Start,
    Notify,
}

impl Cap {
    const ALL: [Cap; 4] = [Cap::Read, Cap::Create, Cap::Start, Cap::Notify];

    fn capability(self) -> &'static str {
        match self {
            Cap::Read => "build.run.v1",
            Cap::Create => "machine.create.v1",
            Cap::Start => "machine.start.v1",
            Cap::Notify => "notify.send.v1",
        }
    }

    fn leased(self) -> bool {
        match self {
            Cap::Create | Cap::Start | Cap::Notify => true,
            Cap::Read => false,
        }
    }
}

/// What the provider does with the effect a worker brings it. For a lookup, `Succeed`
/// answers the truth and anything else cannot say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Succeed,
    Fail,
    /// The effect happens and its answer is lost.
    Lose,
}

/// One act of a client, the provider or the daemon's host.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    /// A person submits `cap` under key `k` on machine `m`.
    Submit { cap: Cap, k: u8, m: u8 },
    /// The daemon's loop runs until it is idle.
    Step,
    /// One of the workers returns with the provider's outcome: the `pick`th effect in
    /// flight, counted round in key order.
    Answer { pick: u8, outcome: Outcome },
    /// The person cancels one Operation: the `pick`th, counted round in key order.
    Cancel { pick: u8 },
    /// The daemon is killed and starts again; with `ran`, every run in flight happened.
    Kill { ran: bool },
    /// The person releases the Lease one Operation's unknown outcome kept: the `pick`th,
    /// counted round in key order.
    Resolve { pick: u8 },
}

impl fmt::Debug for Act {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Act::Submit { cap, k, m } => write!(f, "submit {cap:?} k{k} m{m}"),
            Act::Step => write!(f, "step"),
            Act::Answer { pick, outcome } => write!(f, "answer #{pick} {outcome:?}"),
            Act::Cancel { pick } => write!(f, "cancel #{pick}"),
            Act::Kill { ran } => write!(f, "kill{}", if *ran { " after the runs" } else { "" }),
            Act::Resolve { pick } => write!(f, "resolve #{pick}"),
        }
    }
}

/// How a submission was answered.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Submit {
    Accepted,
    /// The Operation a repeat names, shown by the key it was accepted under, so a repeat
    /// that names another key's Operation differs.
    Existing(Option<u8>),
    Refused(Code),
    Other(String),
}

/// A recorded result: its terminal state and its error's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ended {
    state: &'static str,
    code: Option<Code>,
}

/// One Operation as a client sees it, with the provider's count of its effect.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    state: &'static str,
    result: Option<Ended>,
    performed: u32,
}

/// What both sides are compared on after every step.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    /// Each Intent key's Operation.
    operations: BTreeMap<u8, Seen>,
    /// The holder of each machine's Lease, by machine.
    leases: BTreeMap<String, String>,
    /// The effects with a worker, by key: whether each is a lookup.
    in_flight: BTreeMap<u8, bool>,
}

impl Snapshot {
    /// The first difference from `kernel`, as lines a person reads.
    fn differences(&self, kernel: &Snapshot) -> Vec<String> {
        let mut out = Vec::new();
        for k in 0..KEYS {
            let (want, got) = (self.operations.get(&k), kernel.operations.get(&k));
            if want != got {
                out.push(format!("k{k}: model {want:?}, kernel {got:?}"));
            }
        }
        if self.leases != kernel.leases {
            out.push(format!(
                "leases: model {:?}, kernel {:?}",
                self.leases, kernel.leases
            ));
        }
        if self.in_flight != kernel.in_flight {
            out.push(format!(
                "in flight (key, lookup): model {:?}, kernel {:?}",
                self.in_flight, kernel.in_flight
            ));
        }
        out
    }
}

fn a_step() -> impl Strategy<Value = Act> {
    let cap = prop_oneof![
        1 => Just(Cap::Read),
        1 => Just(Cap::Create),
        3 => Just(Cap::Start),
        1 => Just(Cap::Notify),
    ];
    let outcome = prop::sample::select(vec![Outcome::Succeed, Outcome::Fail, Outcome::Lose]);
    prop_oneof![
        3 => (cap, 0..KEYS, 0..MACHINES).prop_map(|(cap, k, m)| Act::Submit { cap, k, m }),
        4 => Just(Act::Step),
        4 => (0..KEYS, outcome).prop_map(|(pick, outcome)| Act::Answer { pick, outcome }),
        2 => (0..KEYS).prop_map(|pick| Act::Cancel { pick }),
        3 => any::<bool>().prop_map(|ran| Act::Kill { ran }),
        1 => (0..KEYS).prop_map(|pick| Act::Resolve { pick }),
    ]
}

/// Sequences that reach the deep transitions random draws rarely find, each written as the
/// failure output prints steps. Every run plays each one alone, and draws some of its
/// sequences as one of these with random steps after it. A sequence a run shrinks to is
/// added here as a regression.
const TOURS: &[&str] = &[
    // A lookup proves the start absent, the rerun is lost too, and the last lookup the
    // restart limit allows proves it absent again: it faults.
    "submit Start k0 m0; step; kill; step; answer #0 Succeed; step; kill; step; answer #0 Succeed; step",
    // A cancel waits for the lookup, which proves the start absent; another is cancelled at
    // once on its proven absence.
    "submit Start k1 m1; step; kill; step; cancel #0; answer #0 Succeed; step",
    "submit Start k0 m0; step; kill; step; answer #0 Succeed; cancel #0",
    // Lookups lost to two kills: the start faults unknown and keeps the machine.
    "submit Start k0 m0; step; kill; step; kill; step; submit Create k1 m0",
    // A lost answer survives a kill and is looked up.
    "submit Start k0 m0; step; answer #0 Lose; kill; step; answer #0 Succeed",
    // A start that happened before a kill is looked up, found, and settles without a
    // rerun; a cancel taken before that lookup waits for it, and the found start stands.
    "submit Start k0 m0; step; kill after the runs; step; answer #0 Succeed",
    "submit Start k0 m0; step; kill after the runs; cancel #0; step; answer #0 Succeed",
    // A read cancelled while it runs ends cancelled after a kill, and one cancelled after
    // a kill at once; a third faults at the restart limit.
    "submit Read k0 m0; step; cancel #0; kill after the runs; step",
    "submit Notify k0 m0; step; kill; cancel #0",
    "submit Create k0 m0; step; kill; cancel #0",
    "submit Read k2 m1; step; kill after the runs; step; kill; step",
    // A cancel taken while a read runs does not stop it: the read's result stands, as
    // rust-workspace.md ("Operation Intents") and kernel.md ("Cancellation") say.
    // spec/OperationFlow.tla agrees: its EffectReturns keeps the result, and only
    // InterruptInFlight, for an interruptible capability, ends it cancelled.
    "submit Read k0 m0; step; cancel #0; answer #0 Succeed",
    // The Intent key rules, a cancel before the effect begins, and one after it settled.
    "submit Read k0 m0; submit Read k0 m0; submit Create k0 m1; cancel #0; step; cancel #0",
    // A run that fails; a start whose answer is lost, looked up, and whose provider cannot
    // say: it ends unknown and keeps the machine.
    "submit Read k1 m1; step; answer #0 Fail",
    "submit Start k0 m0; step; answer #0 Lose; step; answer #0 Fail; submit Start k1 m0",
    // F192: an interrupted non-replayable write, and one whose answer is lost, end unknown
    // and keep the machine; an idempotent write whose answer is lost releases it.
    "submit Notify k0 m0; step; kill; step; submit Create k1 m0",
    "submit Notify k0 m0; step; answer #0 Lose; submit Create k1 m0",
    "submit Create k0 m0; step; answer #0 Lose; submit Create k1 m0",
    // A person's resolve releases the Lease an unknown kept, and the next write is accepted;
    // one on an Operation that keeps nothing is refused.
    "submit Notify k0 m0; step; kill; step; resolve #0; resolve #0; submit Create k1 m0",
    "submit Start k0 m0; step; answer #0 Lose; step; answer #0 Fail; resolve #0; submit Start k1 m0",
    "submit Read k0 m0; resolve #0; step; answer #0 Succeed; resolve #0",
    // The review's cancels (F192): a cancel after the kill, before recovery, and one taken
    // while the effect ran, before the kill: the non-replayable write ends unknown and keeps
    // the machine, and the next write is refused until a person resolves it.
    "submit Notify k0 m0; step; kill after the runs; cancel #0; step; submit Create k1 m0; resolve #0; submit Create k2 m0",
    "submit Notify k0 m0; step; cancel #0; kill after the runs; step; submit Create k1 m0",
];

/// Every tour: [`TOURS`] and each known divergence's minimal sequence.
fn tours() -> impl Iterator<Item = &'static str> {
    TOURS
        .iter()
        .copied()
        .chain(divergence::KNOWN_DIVERGENCES.iter().map(|d| d.minimal))
}

/// One step as [`Act`]'s `Debug` prints it.
fn parse(text: &str) -> Act {
    let words: Vec<&str> = text.split_whitespace().collect();
    let number = |word: &str| -> u8 {
        word.trim_start_matches(['k', 'm', '#'])
            .parse()
            .unwrap_or_else(|_| panic!("a number in {text:?}"))
    };
    match words.as_slice() {
        ["submit", cap, k, m] => Act::Submit {
            cap: *Cap::ALL
                .iter()
                .find(|c| format!("{c:?}") == *cap)
                .unwrap_or_else(|| panic!("a capability in {text:?}")),
            k: number(k),
            m: number(m),
        },
        ["step"] => Act::Step,
        ["answer", pick, outcome] => Act::Answer {
            pick: number(pick),
            outcome: *[Outcome::Succeed, Outcome::Fail, Outcome::Lose]
                .iter()
                .find(|o| format!("{o:?}") == *outcome)
                .unwrap_or_else(|| panic!("an outcome in {text:?}")),
        },
        ["cancel", pick] => Act::Cancel { pick: number(pick) },
        ["resolve", pick] => Act::Resolve { pick: number(pick) },
        ["kill"] => Act::Kill { ran: false },
        ["kill", "after", "the", "runs"] => Act::Kill { ran: true },
        _ => panic!("no step reads {text:?}"),
    }
}

fn tour(text: &str) -> Vec<Act> {
    text.split(';').map(parse).collect()
}

/// A random sequence, or a tour with random steps after it.
fn a_sequence() -> impl Strategy<Value = Vec<Act>> {
    let tours: Vec<Vec<Act>> = tours().map(tour).collect();
    let toured = (
        prop::sample::select(tours),
        prop::collection::vec(a_step(), 0..=STEPS / 2),
    )
        .prop_map(|(mut steps, tail)| {
            steps.extend(tail);
            steps
        });
    prop_oneof![
        3 => prop::collection::vec(a_step(), 1..=STEPS),
        1 => toured,
    ]
}

/// Runs `acts` against the model and the kernel, and answers the first step at which they
/// differ or an invariant breaks. `taken` gains the model's transitions.
fn run(acts: &[Act], taken: &mut BTreeSet<&'static str>) -> Result<(), String> {
    let mut model = Model::default();
    let outcome = play(acts, &mut model, &mut System::new());
    taken.extend(&model.taken);
    outcome
}

/// The `pick`th of `keys`, counted round.
fn picked(keys: impl Iterator<Item = u8>, pick: u8) -> Option<u8> {
    let keys: Vec<u8> = keys.collect();
    keys.get(usize::from(pick) % keys.len().max(1)).copied()
}

/// Plays `acts` on both sides, comparing them after each act.
fn play(acts: &[Act], model: &mut Model, kernel: &mut System) -> Result<(), String> {
    let mut trace = Vec::new();
    for (i, act) in acts.iter().enumerate() {
        let before = model.snapshot();
        let line = match *act {
            Act::Answer { pick, outcome } => picked(before.in_flight.keys().copied(), pick)
                .map_or_else(
                    || "answer: none in flight".into(),
                    |k| format!("answer k{k} {outcome:?}"),
                ),
            Act::Cancel { pick } => picked(before.operations.keys().copied(), pick)
                .map_or_else(|| "cancel: no Operation".into(), |k| format!("cancel k{k}")),
            Act::Resolve { pick } => picked(before.operations.keys().copied(), pick).map_or_else(
                || "resolve: no Operation".into(),
                |k| format!("resolve k{k}"),
            ),
            Act::Submit { .. } | Act::Step | Act::Kill { .. } => format!("{act:?}"),
        };
        trace.push(format!("  {:>2}. {line}", i + 1));
        let at = |what: String| {
            let drawn: Vec<String> = acts.iter().take(i + 1).map(|a| format!("{a:?}")).collect();
            format!(
                "{}\nafter step {}:\n{what}\nas a tour: \"{}\"",
                trace.join("\n"),
                i + 1,
                drawn.join("; ")
            )
        };
        // A kernel that panics, as a debug build's commit check does, fails here with the
        // acts that led to it.
        let acted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            apply(*act, &before, model, kernel)
        }))
        .unwrap_or_else(|panic| {
            let text = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            Err(format!("the kernel panicked: {text}"))
        });
        acted.map_err(at)?;
        let differences = model.snapshot().differences(&kernel.snapshot());
        if !differences.is_empty() {
            return Err(at(differences.join("\n")));
        }
        let breaches = kernel.invariants();
        if !breaches.is_empty() {
            return Err(at(breaches.join("\n")));
        }
    }
    Ok(())
}

/// One act on both sides, `before` being the model's state before it.
fn apply(
    act: Act,
    before: &Snapshot,
    model: &mut Model,
    kernel: &mut System,
) -> Result<(), String> {
    match act {
        Act::Submit { cap, k, m } => {
            let (want, got) = (model.submit(cap, k, m), kernel.submit(cap, k, m));
            if want != got {
                return Err(format!("submit: model {want:?}, kernel {got:?}"));
            }
        }
        Act::Step => {
            model.step();
            kernel.step();
        }
        Act::Answer { pick, outcome } => {
            if let Some(k) = picked(before.in_flight.keys().copied(), pick) {
                model.answer(k, outcome);
                kernel.answer(k, outcome);
            }
        }
        Act::Cancel { pick } => {
            if let Some(k) = picked(before.operations.keys().copied(), pick) {
                let (want, got) = (model.cancel(k), kernel.cancel(k));
                if want != got {
                    return Err(format!("cancel: model {want:?}, kernel {got:?}"));
                }
            }
        }
        Act::Kill { ran } => {
            model.kill(ran);
            kernel.kill(ran);
        }
        Act::Resolve { pick } => {
            if let Some(k) = picked(before.operations.keys().copied(), pick) {
                let (want, got) = (model.resolve(k), kernel.resolve(k));
                if want != got {
                    return Err(format!("resolve: model {want:?}, kernel {got:?}"));
                }
            }
        }
    }
    Ok(())
}

fn env(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// Runs the generated sequences, or panics with the shrunk sequence and the first
/// difference.
fn sequences(cases: u32, seed: u64) {
    let mut runner = TestRunner::new(Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&a_sequence(), |acts| {
        run(&acts, &mut BTreeSet::new()).map_err(TestCaseError::fail)
    });
    match result {
        Ok(()) => {}
        Err(TestError::Fail(why, acts)) => panic!(
            "the model and the kernel part, seed {seed}, shrunk to {} acts:\n{why}",
            acts.len()
        ),
        Err(other) => panic!("{other}"),
    }
}

/// Every tour keeps the model and the kernel equal and every invariant whole, and the tours
/// alone take every transition of the model, whatever the seed of the random run.
#[test]
fn the_tours_take_every_transition_of_the_model() {
    let mut taken = BTreeSet::new();
    for text in tours() {
        if let Err(why) = run(&tour(text), &mut taken) {
            panic!("the model and the kernel part on a tour:\n{why}");
        }
    }
    let missed: Vec<&str> = reference::TRANSITIONS
        .iter()
        .copied()
        .filter(|t| !taken.contains(t))
        .collect();
    assert!(missed.is_empty(), "no tour takes: {missed:#?}");
}

/// Every generated sequence keeps the model and the kernel equal and every invariant whole.
#[test]
fn the_kernel_keeps_the_reference_models_promises_across_kills() {
    let cases = env("SOMEWHERE_MODEL_CASES").map_or(CASES, |n| u32::try_from(n).unwrap_or(CASES));
    let seed = env("SOMEWHERE_MODEL_SEED").unwrap_or(SEED);
    sequences(cases, seed);
}

/// A failure's sequence pastes back as a tour: every act reads back as itself.
#[test]
fn a_printed_sequence_reads_back_as_a_tour() {
    let mut runner = TestRunner::new(Config {
        rng_seed: RngSeed::Fixed(SEED),
        ..Config::default()
    });
    let acts = prop::collection::vec(a_step(), 64)
        .new_tree(&mut runner)
        .expect("a sequence")
        .current();
    let printed: Vec<String> = acts.iter().map(|a| format!("{a:?}")).collect();
    assert_eq!(tour(&printed.join("; ")), acts);
}
