//! The crash sweep over every scenario file (quality-loop.md, Q2; rust-r2.md, commit 24): a
//! kill at every distinct journal boundary of each file the Rust runner executes, S1 to S4
//! and S6 to S23, and between each reconcilable write's answer and its receipt (O1), the
//! daemon restarted at its next epoch, and every invariant after every step. The fake
//! providers forget attempts, so one effect per Operation is the kernel's doing. S16 runs
//! since O4, over an authoritative and an evidence-only daemon. The sweep reaches at least the
//! ratcheted floor of distinct boundaries, past Go's 551, with no failure; a planted rerun
//! without its lookup fails it. Each ownership bug O4 plants fails S16's run without a kill,
//! and one fails the whole S16 sweep. A planted lost worker left unfenced is caught by the
//! planted cases of `effects_in_flight_hold_busy_claims` (`src/invariants/planted.rs`).
//!
//! Each file is a test of its own, `sweep_file_s4` for S4, so a runner spreads the files over
//! the cores (development-loop-plan.md, phase 3). Each holds its file to no failure and, when
//! `SOMEWHERE_SWEEP_REPORTS` names a folder, writes its counts there. The ignored `sweep_total`
//! reads those reports after every file ran, holds the whole sweep to the files swept and the
//! floor, and writes the counts to the scorecard as lines the Go scorecard tools read
//! (`quality.sweep.boundaries` and `quality.sweep.failures` under the run kind `rust`) when
//! `SOMEWHERE_SCORECARD` names a file. `make rust-sweep` runs both; a run of some files'
//! tests alone, as `make targeted` makes, is held to no failure and writes nothing to the
//! scorecard.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]
#![cfg(feature = "faults")]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use sw_kernel::faults::Planted;
use sw_provider_fake::Attempts;
use sw_scenario::Scenario;
use sw_scenario::sweep::{CaptureSync, Commits, Plant, SweepReport};
use sw_scenario::world::After;

/// The distinct boundaries over S1 to S4 and S6 to S23: 682 when every file but S16 ran or
/// was blocked (R2 commit 24), 689 once each reconcilable write's answer became a boundary
/// of its own (O1), 827 once the machine writes acted under owners and S16 ran (O4), 903
/// once S17 swept the checkpoint boundary (M6, Checkpoint), 935 once S18 swept a restore
/// whose establishment owes a lookup (F59), and 988 once S19 swept a daemon lost during every
/// lookup and each lookup after a loss wrote the resume that counts it (F41), and 1039 once
/// S20 swept a write lost during its last run at the restart limit, and 1054 once S21 swept a
/// host that sleeps through a pending lookup (F50), and 1114 once S22 swept a checkpoint
/// during a refresh (F60), and 1186 once S23 swept checkpoint export and import (F156). It
/// may only grow; Go's sweep reaches 551 over S1 to S15.
const FLOOR: usize = 1186;

/// What every sweep runs against: kernels without planted bugs, over fake providers that do
/// not key their writes by attempt, so the truth ledger's count of effects rests on the
/// kernel's lookups alone (O1).
const SWEPT_AGAINST: Plant = Plant {
    kernel: Planted {
        lost_worker_unfenced: false,
        rerun_without_lookup: false,
        release_owner_on_unknown: false,
        retry_after_pending: false,
        restart_on_pending: false,
        second_owner: false,
    },
    attempts: Attempts::Forgotten,
    commits: Commits::Synced,
    capture: CaptureSync::Synced,
};

/// The files blocked as a whole, so not swept: none since O4 ran S16.
const BLOCKED: [&str; 0] = [];

/// One test for each scenario file, named for it, and the list of the files swept, by
/// scenario name in the fixtures' name order. `every_fixture_file_has_its_sweep_test` holds
/// the list to the folder, so a new file cannot be left unswept.
macro_rules! swept {
    ($($test:ident => $name:literal),* $(,)?) => {
        /// The files swept: S17 since the checkpoint package, S18 since F59, S19 since F41,
        /// S20 since the last run at the restart limit, S21 since F50, S22 since F60 and S23
        /// since F156.
        const SWEPT: &[&str] = &[$($name),*];
        $(
            #[test]
            fn $test() {
                sweep_file($name);
            }
        )*
    };
}

swept! {
    sweep_file_s1 => "S1",
    sweep_file_s10 => "S10",
    sweep_file_s11 => "S11",
    sweep_file_s12 => "S12",
    sweep_file_s13 => "S13",
    sweep_file_s14 => "S14",
    sweep_file_s15 => "S15",
    sweep_file_s16 => "S16",
    sweep_file_s17 => "S17",
    sweep_file_s18 => "S18",
    sweep_file_s19 => "S19",
    sweep_file_s2 => "S2",
    sweep_file_s20 => "S20",
    sweep_file_s21 => "S21",
    sweep_file_s22 => "S22",
    sweep_file_s23 => "S23",
    sweep_file_s24 => "S24",
    sweep_file_s3 => "S3",
    sweep_file_s4 => "S4",
    sweep_file_s6 => "S6",
    sweep_file_s7 => "S7",
    sweep_file_s8 => "S8",
    sweep_file_s9 => "S9",
}

/// The scenario name a fixture's file is named for: `scenario-s3.yaml` holds S3.
fn named(file: &Path) -> String {
    file.file_stem()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("scenario-"))
        .unwrap_or_default()
        .to_uppercase()
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/proposals/forge/core-platform/fixtures")
}

fn sweep(file: &Path, plant: Plant) -> SweepReport {
    let scenario = Scenario::load(file).unwrap_or_else(|e| panic!("{e}"));
    let dir = tempfile::tempdir().expect("a temporary directory");
    scenario
        .sweep(dir.path(), plant)
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Whether any of `problems` names the invariant `name`.
fn names(problems: &[String], name: &str) -> bool {
    problems.iter().any(|p| p.contains(name))
}

/// The folder `SOMEWHERE_SWEEP_REPORTS` names, where each file's test writes its counts: a
/// relative path is read from the repository root, as `make targeted` names it.
fn reports() -> Option<PathBuf> {
    std::env::var_os("SOMEWHERE_SWEEP_REPORTS")
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(d))
}

/// The line each file's counts print, in the run and again in the total.
fn counted(file: &serde_json::Value) -> String {
    format!(
        "quality | crash sweep | {}: {} distinct boundaries in {} kill points of {} passed, {} failures, {} diverged steps, {} live or blocked steps",
        file["scenario"].as_str().unwrap_or_default(),
        file["boundaries"],
        file["kill_points"],
        file["passed"],
        file["failures"],
        file["diverged"],
        file["unrun"]
    )
}

/// Sweeps the file that holds `name`, writes its counts to the reports folder, and holds it
/// to no failure. The report is written before the checks, so `sweep_total` sees a failed
/// file's failures too.
fn sweep_file(name: &str) {
    let file = fixtures().join(format!("scenario-{}.yaml", name.to_lowercase()));
    let report = sweep(&file, SWEPT_AGAINST);
    assert_eq!(report.scenario, name, "the scenario {file:?} holds");
    let counts = serde_json::json!({
        "scenario": report.scenario,
        "boundaries": report.boundaries,
        "kill_points": report.kill_points,
        "passed": report.passed,
        "failures": report.failures.len(),
        "diverged": report.diverged,
        "unrun": report.unrun.len(),
        "blocked": report.blocked,
        "baseline": report.baseline,
    });
    if let Some(dir) = reports() {
        std::fs::create_dir_all(&dir).expect("the reports folder");
        std::fs::write(dir.join(format!("{name}.json")), counts.to_string())
            .expect("the file's sweep report");
    }
    if report.blocked {
        eprintln!(
            "quality | crash sweep | {name}: blocked, not swept: {} steps wait on unbuilt kernel work",
            report.unrun.len()
        );
        for step in &report.unrun {
            eprintln!("  {step}");
        }
        assert!(BLOCKED.contains(&name), "{name} is blocked as a whole");
        return;
    }
    assert!(!BLOCKED.contains(&name), "{name} is listed blocked but ran");
    assert!(
        report.baseline.is_empty(),
        "{name} without a kill: {:?}",
        report.baseline
    );
    for failure in &report.failures {
        eprintln!(
            "{name}: kill {} at {:?}:\n  {}",
            failure.index,
            failure.signature,
            failure.problems.join("\n  ")
        );
    }
    eprintln!("{}", counted(&counts));
    for step in &report.unrun {
        eprintln!("  {step}");
    }
    assert_eq!(
        report.failures.len(),
        0,
        "every kill leaves every invariant holding"
    );
}

/// Every scenario file in the fixtures folder has its test in `swept!`, or is blocked.
#[test]
fn every_fixture_file_has_its_sweep_test() {
    let on_disk: Vec<String> = Scenario::files(&fixtures())
        .expect("the fixtures folder")
        .iter()
        .map(|f| named(f))
        .collect();
    let listed: Vec<&str> = SWEPT.iter().chain(BLOCKED.iter()).copied().collect();
    assert_eq!(
        on_disk, listed,
        "the scenario files and the files swept! lists, in name order"
    );
}

/// One scorecard line in the shape `cli/internal/scorecard` reads.
fn line(metric: &str, value: usize, files: usize) -> String {
    let commit = std::env::var("SOMEWHERE_SCORECARD_COMMIT").unwrap_or_default();
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the record's wall-clock stamp
    let at = jiff::Timestamp::now();
    serde_json::json!({
        "metric": metric,
        "value": value,
        "unit": "count",
        "stat": "value",
        "n": files,
        "run": "rust",
        "commit": commit,
        "at": at.to_string(),
    })
    .to_string()
}

/// The whole sweep, from the reports every file's test wrote: every file reported, the files
/// swept and blocked as listed, no failure, the floor reached, and the scorecard lines. Run
/// after the file tests, with `--ignored`; `make rust-sweep` does.
#[test]
#[ignore = "reads the reports of the file tests: make rust-sweep runs it after them"]
fn sweep_total() {
    let dir = reports().expect(
        "SOMEWHERE_SWEEP_REPORTS names the folder of the file tests' reports: run make rust-sweep",
    );
    let (mut boundaries, mut kill_points, mut failures) = (0, 0, 0);
    let (mut swept, mut blocked, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    let mut without_a_kill = Vec::new();
    for name in SWEPT.iter().chain(BLOCKED.iter()) {
        let Ok(text) = std::fs::read_to_string(dir.join(format!("{name}.json"))) else {
            missing.push(*name);
            continue;
        };
        let file: serde_json::Value = serde_json::from_str(&text).expect("a file's report");
        let count = |key: &str| {
            usize::try_from(file[key].as_u64().expect("a count")).expect("a count fits")
        };
        if file["blocked"].as_bool().expect("blocked") {
            blocked.push(file["scenario"].as_str().expect("its scenario").to_owned());
            continue;
        }
        if file["baseline"].as_array().is_none_or(|b| !b.is_empty()) {
            without_a_kill.push((name, file["baseline"].clone()));
        }
        eprintln!("{}", counted(&file));
        boundaries += count("boundaries");
        kill_points += count("kill_points");
        failures += count("failures");
        swept.push(file["scenario"].as_str().expect("its scenario").to_owned());
    }
    assert!(
        missing.is_empty(),
        "no report from the tests of {missing:?}: each file's test must run, and pass its load, before the total"
    );
    assert!(
        without_a_kill.is_empty(),
        "the files that fail without a kill: {without_a_kill:?}"
    );
    eprintln!(
        "quality | crash sweep | {} files: {boundaries} distinct boundaries in {kill_points} kill points, {failures} failures; blocked: {blocked:?}",
        swept.len()
    );
    assert_eq!(swept, SWEPT, "the files swept");
    assert_eq!(blocked, BLOCKED, "the files blocked as a whole");
    if let Ok(path) = std::env::var("SOMEWHERE_SCORECARD")
        && !path.is_empty()
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("the scorecard file");
        writeln!(
            file,
            "{}",
            line("quality.sweep.boundaries", boundaries, swept.len())
        )
        .expect("write");
        writeln!(
            file,
            "{}",
            line("quality.sweep.failures", failures, swept.len())
        )
        .expect("write");
    }
    assert_eq!(failures, 0, "every kill leaves every invariant holding");
    assert!(
        boundaries >= FLOOR,
        "{boundaries} distinct boundaries over {swept:?}, below the floor {FLOOR}"
    );
}

#[test]
fn sweep_fails_on_a_rerun_without_its_lookup() {
    // S1's start is a reconcilable write: the sweep kills between the provider's answer and
    // its receipt, and a kernel that reruns without asking performs the start twice.
    let report = sweep(
        &fixtures().join("scenario-s1.yaml"),
        Plant {
            kernel: Planted {
                rerun_without_lookup: true,
                ..Planted::default()
            },
            ..SWEPT_AGAINST
        },
    );
    let failing: Vec<_> = report
        .failures
        .iter()
        .filter(|f| names(&f.problems, "no_second_effect_without_absence"))
        .collect();
    assert!(
        failing.iter().any(|f| f.signature.after == After::Answer),
        "the planted rerun fails the sweep at an answer: {:?}",
        report.failures
    );
    eprintln!(
        "quality | crash sweep | planted rerun without its lookup: no_second_effect_without_absence fails at {} of {} kill points",
        failing.len(),
        report.kill_points
    );
}

/// The ownership design's planted bugs (O4), each with the invariant it breaks over S16. A
/// restart counted on a pending observation breaks no invariant within S16's thirty seconds,
/// three observations below the restart limit, so its own test below reads S16's step instead.
fn ownership_bugs() -> [(&'static str, Planted, &'static str); 3] {
    [
        (
            "an owner released on an unknown outcome",
            Planted {
                release_owner_on_unknown: true,
                ..Planted::default()
            },
            "unknown_retains_ownership",
        ),
        (
            "a retry after a pending answer",
            Planted {
                retry_after_pending: true,
                ..Planted::default()
            },
            "no_second_effect_without_absence",
        ),
        (
            "a second owner for one resource",
            Planted {
                second_owner: true,
                ..Planted::default()
            },
            "accepted_work_has_one_owner",
        ),
    ]
}

/// The problems of `file`'s run without a kill, with `kernel` planted, against the fake
/// providers the sweep runs against: what the sweep reports as its baseline, without the kills.
fn unkilled(file: &Path, kernel: Planted) -> Vec<String> {
    let scenario = Scenario::load(file).unwrap_or_else(|e| panic!("{e}"));
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world =
        sw_scenario::World::with_planted(&scenario, dir.path(), kernel).expect("the world");
    for node in &world.nodes {
        node.fake.key_attempts(SWEPT_AGAINST.attempts);
    }
    let mut problems = Vec::new();
    for step in &scenario.steps {
        if let Err(e) = world.step(step) {
            problems.push(format!("step {:?}: {e}", step.name));
            return problems;
        }
        problems.extend(world.invariants().iter().map(ToString::to_string));
    }
    if let Err(e) = world.run() {
        problems.push(format!("at rest: {e}"));
    }
    problems.extend(world.invariants().iter().map(ToString::to_string));
    problems
}

/// Each planted ownership bug fails S16's run without a kill, the sweep's baseline, naming the
/// invariant it breaks. Its name holds `sweep`, so `make rust-sweep` runs it.
/// One of them is swept in full below; the planted cases prove each checker can fail.
#[test]
fn sweep_baseline_fails_on_each_ownership_bug() {
    let s16 = fixtures().join("scenario-s16.yaml");
    for (bug, kernel, breaks) in ownership_bugs() {
        let problems = unkilled(&s16, kernel);
        assert!(
            names(&problems, breaks),
            "{bug} passes S16 without a kill: {problems:?}"
        );
    }
}

/// The sweep over S16 reports a planted ownership bug, an owner released on an unknown
/// outcome, both in its run without a kill and at its kills, naming the invariant it breaks.
#[test]
fn sweep_fails_on_an_ownership_bug() {
    let [(bug, kernel, breaks), ..] = ownership_bugs();
    let report = sweep(
        &fixtures().join("scenario-s16.yaml"),
        Plant {
            kernel,
            ..SWEPT_AGAINST
        },
    );
    let failing = report
        .failures
        .iter()
        .filter(|f| names(&f.problems, breaks))
        .count();
    assert!(
        names(&report.baseline, breaks),
        "{bug}: the run without a kill names {breaks}: {:?}",
        report.baseline
    );
    assert!(
        failing > 0,
        "{bug} fails the sweep at a kill: {:?}",
        report.failures
    );
    eprintln!(
        "quality | crash sweep | planted {bug}: {breaks} fails in the run without a kill and at {failing} of {} kill points",
        report.kill_points
    );
}

/// Counting a restart on a pending observation (O4) is caught by S16's own expectation that
/// the start after the runtime's thirty-second outage restarted zero times, not by an
/// invariant: three observations stay below the restart limit, so no_effect_begun_after holds.
#[test]
fn sweep_baseline_fails_on_a_restart_counted_on_a_pending_observation() {
    let scenario = Scenario::load(&fixtures().join("scenario-s16.yaml")).expect("S16");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut world = sw_scenario::World::with_planted(
        &scenario,
        dir.path(),
        Planted {
            restart_on_pending: true,
            ..Planted::default()
        },
    )
    .expect("the world");
    let mut failed = Vec::new();
    for step in &scenario.steps {
        failed.extend(world.step(step).expect("the step runs"));
    }
    assert!(
        failed
            .iter()
            .any(|f| f.contains("restarted") && f.contains("want 0")),
        "{failed:?}"
    );
    eprintln!(
        "quality | crash sweep | planted a restart counted on a pending observation: S16 fails {failed:?}"
    );
}
