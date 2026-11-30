//! Property tests over the scenario steps (rust-workspace.md, "Property tests from the
//! same steps"): `proptest` draws random sequences of the client actions, faults and clock
//! moves the scenario files use, and the world checks the thirteen invariants and the world's
//! properties after each step. A failing case is shrunk and written as YAML under
//! `testdata/property/`, and every file there replays on every run, so a regression seed
//! is a scenario file. `proptest`'s own persistence is off: there is one seed format.
//!
//! `SOMEWHERE_PROPERTY_CASES` sets how many sequences to draw; the default keeps `cargo test`
//! quick.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::{Path, PathBuf};

use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, TestCaseError, TestError, TestRunner};
use sw_kernel::{EntryKind, Reply};
use sw_scenario::property::{
    CLIENTS, DAEMONS, MACHINES, Move, MoveKind, PRINCIPALS, Sequence, WORKFLOW, play,
};

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/property")
}

fn yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// Runs a sequence and answers what failed, if anything.
fn check(sequence: &Sequence) -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    match play(sequence, dir.path()) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(failure)) => Err(format!(
            "after step {} ({}):\n{}",
            failure.step + 1,
            sequence
                .steps
                .get(failure.step)
                .map(Move::to_yaml)
                .unwrap_or_default(),
            failure.problems.join("\n")
        )),
        Err(e) => Err(format!("the world could not run: {e}")),
    }
}

fn pick(options: &'static [&'static str]) -> impl Strategy<Value = String> {
    proptest::sample::select(options).prop_map(str::to_owned)
}

const KEYS: &[&str] = &["k-1", "k-2", "k-3", "k-4", "k-5", "k-6"];
const FAULT_KEYS: &[&str] = &[
    "k-1", "k-2", "k-3", "k-4", "allocate", "build", "start", "flaky-1",
];
const SPANS: &[&str] = &["1m", "10m", "31m", "2h", "192h"];
const ATTEMPTS: &[&str] = &["attempt-1", "attempt-2"];
const WHATS: &[&str] = &[
    "apple/int-9313",
    "apple/int-9299",
    "apple/int-9255",
    WORKFLOW,
];
const AFTER: &[EntryKind] = &[
    EntryKind::Accepted,
    EntryKind::Intent,
    EntryKind::Admitted,
    EntryKind::EffectBegun,
    EntryKind::Receipt,
    EntryKind::Result,
];

fn on(kind: MoveKind) -> Move {
    Move {
        kind,
        ..Move::default()
    }
}

/// The strategy for one kind of step and its weight, or none for a kind the runner does not
/// run. The match names every kind, so a kind the runner gains is drawn from the commit
/// that adds it, never left out by omission (rust-r2.md, commit 24).
fn drawn(kind: MoveKind) -> Option<(u32, BoxedStrategy<Move>)> {
    let _ = MACHINES;
    Some(match kind {
        MoveKind::Submit => (
            20,
            (
                pick(CLIENTS),
                pick(PRINCIPALS),
                pick(KEYS),
                pick(WHATS),
                proptest::bool::weighted(0.15),
                proptest::bool::weighted(0.15),
            )
                .prop_map(move |(client, principal, key, what, drop, stale)| Move {
                    client: Some(client),
                    principal: Some(principal),
                    key: Some(key),
                    what: Some(what),
                    drop,
                    stale,
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::SubmitSame | MoveKind::SubmitOther => (
            if kind == MoveKind::SubmitSame { 10 } else { 5 },
            (pick(CLIENTS), pick(KEYS))
                .prop_map(move |(client, key)| Move {
                    client: Some(client),
                    key: Some(key),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::SubmitChild => (
            4,
            (pick(KEYS), pick(&["flaky-1", "flaky-2"]))
                .prop_map(move |(key, what)| Move {
                    key: Some(key),
                    what: Some(what),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::Cancel => (
            4,
            (
                pick(CLIENTS),
                pick(PRINCIPALS),
                pick(KEYS),
                pick(&["cancel-1", "cancel-2"]),
            )
                .prop_map(move |(client, principal, key, what)| Move {
                    client: Some(client),
                    principal: Some(principal),
                    key: Some(key),
                    what: Some(what),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::Answer => (
            8,
            (
                pick(CLIENTS),
                pick(PRINCIPALS),
                pick(KEYS),
                pick(ATTEMPTS),
                proptest::sample::select(&[Reply::Once, Reply::Always, Reply::Reject][..]),
            )
                .prop_map(move |(client, principal, key, what, reply)| Move {
                    client: Some(client),
                    principal: Some(principal),
                    key: Some(key),
                    what: Some(what),
                    reply: Some(reply),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::Clock => (
            12,
            pick(SPANS)
                .prop_map(move |span| Move {
                    for_: Some(span),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::KillClient | MoveKind::RestartClient => (
            if kind == MoveKind::KillClient { 2 } else { 3 },
            pick(CLIENTS)
                .prop_map(move |client| Move {
                    client: Some(client),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::Partition | MoveKind::Heal => (
            if kind == MoveKind::Partition { 2 } else { 3 },
            (pick(CLIENTS), pick(DAEMONS))
                .prop_map(move |(client, daemon)| Move {
                    client: Some(client),
                    daemon: Some(daemon),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::RestartDaemon | MoveKind::Compact => (
            5,
            pick(DAEMONS)
                .prop_map(move |daemon| Move {
                    daemon: Some(daemon),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::KillDaemon => (
            5,
            (
                pick(DAEMONS),
                proptest::sample::select(AFTER),
                proptest::option::of(pick(FAULT_KEYS)),
            )
                .prop_map(move |(daemon, after, key)| Move {
                    daemon: Some(daemon),
                    after: Some(after),
                    key,
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::KillWorkerBeforeNextEntry => (
            4,
            (pick(FAULT_KEYS), any::<bool>())
                .prop_map(move |(key, every)| Move {
                    key: Some(key),
                    every,
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::DelayRead => (
            3,
            (pick(FAULT_KEYS), pick(SPANS))
                .prop_map(move |(key, span)| Move {
                    key: Some(key),
                    for_: Some(span),
                    ..on(kind)
                })
                .boxed(),
        ),
        MoveKind::LoseReceipt => (
            3,
            pick(FAULT_KEYS)
                .prop_map(move |key| Move {
                    key: Some(key),
                    ..on(kind)
                })
                .boxed(),
        ),
    })
}

/// One step, drawn from every kind the runner runs.
fn a_move() -> impl Strategy<Value = Move> {
    proptest::strategy::Union::new_weighted(MoveKind::ALL.into_iter().filter_map(drawn).collect())
}

fn sequences() -> impl Strategy<Value = Sequence> {
    (0u64..10_000, proptest::collection::vec(a_move(), 1..24))
        .prop_map(move |(seed, steps)| Sequence { seed, steps })
}

#[test]
fn random_sequences_of_the_scenario_steps_keep_every_invariant() {
    let cases = std::env::var("SOMEWHERE_PROPERTY_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(48);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&sequences(), |sequence| {
        check(&sequence).map_err(TestCaseError::fail)
    });
    if let Err(TestError::Fail(why, sequence)) = result {
        let name = format!("shrunk-seed-{}.yaml", sequence.seed);
        let path = testdata().join(&name);
        let comment = format!("Shrunk by the property test; describe the bug here.\n{why}");
        std::fs::write(&path, sequence.to_yaml(&comment)).expect("write the regression file");
        panic!("{why}\nwritten to {}", path.display());
    } else if let Err(other) = result {
        panic!("{other}");
    }
}

/// The strategies draw every kind of step the runner runs, and only those, each with every
/// optional member set and unset somewhere in a sample.
#[test]
fn the_strategies_draw_every_move_the_runner_runs() {
    for kind in MoveKind::ALL {
        assert_eq!(
            drawn(kind).is_some(),
            kind.runs(),
            "{} is drawn exactly when the runner runs it",
            kind.name()
        );
    }
    let mut runner = TestRunner::deterministic();
    let strategy = a_move();
    let mut seen = std::collections::BTreeSet::new();
    let mut flags = [false; 6];
    for _ in 0..4_000 {
        let m = strategy.new_tree(&mut runner).expect("a move").current();
        seen.insert(m.kind.name());
        flags[0] |= m.stale;
        flags[1] |= m.drop;
        flags[2] |= m.every;
        flags[3] |= m.reply == Some(Reply::Always);
        flags[4] |= m.kind == MoveKind::KillDaemon && m.key.is_none();
        flags[5] |= m.kind == MoveKind::KillDaemon && m.key.is_some();
    }
    let runs: std::collections::BTreeSet<&str> = MoveKind::ALL
        .into_iter()
        .filter(|k| k.runs())
        .map(MoveKind::name)
        .collect();
    assert_eq!(seen, runs, "the kinds a sample of moves draws");
    assert_eq!(
        flags, [true; 6],
        "stale, drop, every, an always reply, and a kill with and without a key"
    );
}

#[test]
fn every_regression_file_replays_clean() {
    let files = yaml_files(&testdata());
    assert!(!files.is_empty());
    for file in files {
        let sequence = Sequence::load(&file).unwrap_or_else(|e| panic!("{e}"));
        if let Err(why) = check(&sequence) {
            panic!("{}: {why}", file.display());
        }
    }
}

#[test]
fn a_regression_file_round_trips_through_its_yaml() {
    let file = testdata().join("cancel-while-the-receipt-lookup-waits.yaml");
    let sequence = Sequence::load(&file).expect("load");
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("again.yaml");
    std::fs::write(&path, sequence.to_yaml("again")).expect("write");
    assert_eq!(Sequence::load(&path).expect("reload"), sequence);
    std::fs::write(&path, "seed: 1\nsteps:\n  - {kind: submit, colour: red}\n").expect("write");
    assert!(
        Sequence::load(&path).is_err(),
        "an unknown member fails to load"
    );
}
