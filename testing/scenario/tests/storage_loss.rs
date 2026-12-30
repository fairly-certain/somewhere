//! The power-loss sweep (finding F80; durability/storage-loss.md): the crash sweep's kill
//! points over S1 to S4 and S6 to S23, each kill also a power loss under the killed daemon's
//! host, so its store keeps only what SQLite synced and its exports folder only what the
//! exports synced. Every invariant, `acknowledged_record_survives` and
//! `export_reported_done_verifies` are checked after every step and at rest. The counts go to
//! the scorecard as `quality.power_loss.boundaries` and `quality.power_loss.failures` under
//! the run kind `rust` when `SOMEWHERE_SCORECARD` names a file.
//!
//! The planted bug: the store's Full commits run under `synchronous=NORMAL`. The power-loss
//! sweep must fail on it, naming `acknowledged_record_survives`, and the process-kill sweep
//! must not, since a killed process loses no write the operating system holds. A second
//! planted bug skips a checkpoint export's sync of its capture (F161): both power-loss sweeps
//! and the export cuts must fail on it over S23, naming `export_reported_done_verifies`, and
//! the process-kill sweep must not.
//!
//! This is its own test binary because the power-loss VFS becomes the process's default
//! SQLite VFS once installed.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]
#![cfg(feature = "faults")]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use sw_kernel::faults::Planted;
use sw_power_loss::Loss;
use sw_provider_fake::Attempts;
use sw_scenario::Scenario;
use sw_scenario::sweep::{
    ACKNOWLEDGED, Call, CallKind, CaptureSync, Commits, CutReport, EXPORTS, Fault, Plant,
    SweepReport, cut_points,
};

/// What the crash sweep runs against: no planted kernel bug, providers that forget attempts,
/// and the store as it is.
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

/// The planted missing sync.
const UNSYNCED: Plant = Plant {
    commits: Commits::Unsynced,
    ..SWEPT_AGAINST
};

/// The planted missing sync of an export's capture (F161).
const UNSYNCED_CAPTURE: Plant = Plant {
    capture: CaptureSync::Skipped,
    ..SWEPT_AGAINST
};

/// The export cut points over S23: one before every sync and rename its exports report, 18 on
/// 11 November 2026. It may only grow.
const EXPORT_CUT_FLOOR: usize = 18;

const POWER_LOSS: Fault = Fault::PowerLoss(Loss::Unsynced);

/// The distinct boundaries the power-loss sweep reaches over S1 to S4 and S6 to S23: the
/// crash sweep's, since both count the same run without a kill. 1,186 on 11 November 2026
/// (1,114 up to S22). It may only grow.
const FLOOR: usize = 1186;

/// The cut points inside commits and checkpoints over S1 to S4 and S6 to S23: 1,371 on 11
/// November 2026 (1,303 up to S22, 890 over the 16 files up to S17). It may only grow.
const CUT_FLOOR: usize = 1371;

/// The seeds of the reordered loss.
const REORDER_SEEDS: [u64; 3] = [1, 2, 3];

/// The files swept, by scenario name.
const SWEPT: [&str; 23] = [
    "S1", "S10", "S11", "S12", "S13", "S14", "S15", "S16", "S17", "S18", "S19", "S2", "S20", "S21",
    "S22", "S23", "S24", "S3", "S4", "S6", "S7", "S8", "S9",
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/proposals/forge/core-platform/fixtures")
}

fn sweep(file: &Path, plant: Plant, fault: Fault) -> SweepReport {
    let scenario = Scenario::load(file).unwrap_or_else(|e| panic!("{e}"));
    let dir = tempfile::tempdir().expect("a temporary directory");
    scenario
        .sweep_under(dir.path(), plant, fault)
        .unwrap_or_else(|e| panic!("{e}"))
}

/// The kill points whose problems name `check`.
fn failing(report: &SweepReport, check: &str) -> usize {
    report
        .failures
        .iter()
        .filter(|f| f.problems.iter().any(|p| p.contains(check)))
        .count()
}

/// One scorecard line in the shape `cli/internal/scorecard` reads.
fn line(metric: &str, value: usize, files: usize) -> String {
    let commit = std::env::var("SOMEWHERE_SCORECARD_COMMIT").unwrap_or_default();
    serde_json::json!({
        "metric": metric,
        "value": value,
        "unit": "count",
        "stat": "value",
        "n": files,
        "run": "rust",
        "commit": commit,
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the record's wall-clock stamp
        "at": jiff::Timestamp::now().to_string(),
    })
    .to_string()
}

#[test]
fn power_loss_sweep_every_file_at_every_distinct_boundary() {
    let files = Scenario::files(&fixtures()).expect("the fixtures folder");
    let reports: Vec<SweepReport> = std::thread::scope(|scope| {
        let runs: Vec<_> = files
            .iter()
            .map(|file| scope.spawn(move || sweep(file, SWEPT_AGAINST, POWER_LOSS)))
            .collect();
        runs.into_iter()
            .map(|run| run.join().expect("the power-loss sweep thread"))
            .collect()
    });
    let (mut boundaries, mut kill_points, mut failures, mut lost, mut hot) = (0, 0, 0, 0, 0);
    let mut swept = Vec::new();
    for report in reports {
        assert!(!report.blocked, "{} is blocked", report.scenario);
        let name = &report.scenario;
        assert!(
            report.baseline.is_empty(),
            "{name} without a power loss: {:?}",
            report.baseline
        );
        for failure in &report.failures {
            eprintln!(
                "{name}: power loss {} at {:?}:\n  {}",
                failure.index,
                failure.signature,
                failure.problems.join("\n  ")
            );
        }
        eprintln!(
            "quality | power-loss sweep | {name}: {} distinct boundaries in {} kill points, {} failures, {} unsynced writes lost, {} recoveries from a WAL, {} diverged steps",
            report.boundaries,
            report.kill_points,
            report.failures.len(),
            report.lost_writes,
            report.hot_wals,
            report.diverged
        );
        boundaries += report.boundaries;
        kill_points += report.kill_points;
        failures += report.failures.len();
        lost += report.lost_writes;
        hot += report.hot_wals;
        swept.push(report.scenario);
    }
    eprintln!(
        "quality | power-loss sweep | {} files: {boundaries} distinct boundaries in {kill_points} kill points, {failures} failures, {lost} unsynced writes lost, {hot} recoveries from a WAL",
        swept.len()
    );
    assert_eq!(swept, SWEPT, "the files swept");
    if let Ok(path) = std::env::var("SOMEWHERE_SCORECARD")
        && !path.is_empty()
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("the scorecard file");
        for (metric, value) in [
            ("quality.power_loss.boundaries", boundaries),
            ("quality.power_loss.failures", failures),
        ] {
            writeln!(file, "{}", line(metric, value, swept.len())).expect("write");
        }
    }
    assert_eq!(
        failures, 0,
        "every power loss leaves every invariant holding"
    );
    assert!(
        hot > 0,
        "no power loss left a WAL to recover from, so the VFS did not cut before the close"
    );
    assert!(
        boundaries >= FLOOR,
        "{boundaries} distinct boundaries over {swept:?}, below the floor {FLOOR}"
    );
}

/// The planted-bug proof. With the store's Full commits unsynced, the power-loss sweep over
/// S1 loses an Intent its client was answered for, and `acknowledged_record_survives` fails.
/// The same plant passes the process-kill sweep, and the power-loss sweep passes without it.
#[test]
fn power_loss_sweep_fails_on_unsynced_full_commits() {
    let s1 = fixtures().join("scenario-s1.yaml");

    let planted = sweep(&s1, UNSYNCED, POWER_LOSS);
    let acknowledged = failing(&planted, ACKNOWLEDGED);
    if let Some(first) = planted
        .failures
        .iter()
        .find(|f| f.problems.iter().any(|p| p.contains(ACKNOWLEDGED)))
    {
        eprintln!(
            "quality | power-loss sweep | planted unsynced Full commits: first failure at power loss {} {:?}:\n  {}",
            first.index,
            first.signature,
            first.problems.join("\n  ")
        );
    }
    eprintln!(
        "quality | power-loss sweep | planted unsynced Full commits: {} of {} kill points fail, {acknowledged} naming {ACKNOWLEDGED}, {} unsynced writes lost",
        planted.failures.len(),
        planted.kill_points,
        planted.lost_writes
    );
    assert!(
        planted.baseline.is_empty(),
        "the plant alone breaks nothing without a power loss: {:?}",
        planted.baseline
    );
    assert!(
        acknowledged > 0,
        "the power-loss sweep catches the missing sync: {:?}",
        planted.failures
    );

    let killed = sweep(&s1, UNSYNCED, Fault::ProcessKill);
    eprintln!(
        "quality | crash sweep | planted unsynced Full commits: {} of {} kill points fail",
        killed.failures.len(),
        killed.kill_points
    );
    assert!(
        killed.failures.is_empty() && killed.baseline.is_empty(),
        "a process kill keeps unsynced commits, so the crash sweep cannot see the plant: {:?}",
        killed.failures
    );

    let clean = sweep(&s1, SWEPT_AGAINST, POWER_LOSS);
    eprintln!(
        "quality | power-loss sweep | S1 without the plant: {} of {} kill points fail",
        clean.failures.len(),
        clean.kill_points
    );
    assert!(clean.failures.is_empty(), "{:?}", clean.failures);
}

/// The cut-point sweep over every file, each file on its own thread.
fn sweep_cuts_everywhere(
    files: &[PathBuf],
    loss: Loss,
    choose: &(dyn Fn(&[Call]) -> Vec<usize> + Sync),
) -> Vec<CutReport> {
    std::thread::scope(|scope| {
        let runs: Vec<_> = files
            .iter()
            .map(|file| {
                scope.spawn(move || {
                    let scenario = Scenario::load(file).unwrap_or_else(|e| panic!("{e}"));
                    let dir = tempfile::tempdir().expect("a temporary directory");
                    scenario
                        .sweep_cuts(dir.path(), SWEPT_AGAINST, loss, choose)
                        .unwrap_or_else(|e| panic!("{e}"))
                })
            })
            .collect();
        runs.into_iter()
            .map(|run| run.join().expect("the sweep thread"))
            .collect()
    })
}

fn print_cuts(kind: &str, reports: &[CutReport]) {
    for report in reports {
        for failure in &report.failures {
            eprintln!(
                "{}: cut before call {} {:?}:\n  {}",
                report.scenario,
                failure.index,
                failure.call,
                failure.problems.join("\n  ")
            );
        }
        eprintln!(
            "quality | power-loss cuts | {kind} | {}: {} cut points of {} store calls ({} syncs), {} failures, {} unsynced writes lost, {} recoveries from a WAL, {} unreached, {} diverged steps",
            report.scenario,
            report.cut_points,
            report.calls,
            report.syncs,
            report.failures.len(),
            report.lost_writes,
            report.hot_wals,
            report.unreached,
            report.diverged
        );
    }
}

/// Cuts inside commits and checkpoints (F80, second part): before every sync, every journal
/// call, every truncate and the first write of each checkpoint phase, over every file. The
/// power-loss sweep at journal boundaries never loses a write on a correct store, because
/// every boundary follows a synced commit. These cuts do, and every invariant,
/// `acknowledged_record_survives` and `a_key_is_answered_with_one_operation` must still hold.
#[test]
fn power_loss_cut_inside_commits_and_checkpoints() {
    let files = Scenario::files(&fixtures()).expect("the fixtures folder");
    let reports = sweep_cuts_everywhere(&files, Loss::Unsynced, &cut_points);
    print_cuts("unsynced lost", &reports);
    let sum = |f: fn(&CutReport) -> usize| reports.iter().map(f).sum::<usize>();
    let (cuts, calls, failures, lost, unreached) = (
        sum(|r| r.cut_points),
        sum(|r| r.calls),
        sum(|r| r.failures.len()),
        sum(|r| r.lost_writes),
        sum(|r| r.unreached),
    );
    eprintln!(
        "quality | power-loss cuts | {} files: {cuts} cut points of {calls} store calls, {failures} failures, {lost} unsynced writes lost, {unreached} unreached",
        reports.len()
    );
    for report in &reports {
        assert!(
            report.baseline.is_empty(),
            "{} without a cut: {:?}",
            report.scenario,
            report.baseline
        );
    }
    if let Ok(path) = std::env::var("SOMEWHERE_SCORECARD")
        && !path.is_empty()
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("the scorecard file");
        for (metric, value) in [
            ("quality.power_loss.cut_points", cuts),
            ("quality.power_loss.cut_failures", failures),
        ] {
            writeln!(file, "{}", line(metric, value, reports.len())).expect("write");
        }
    }
    assert_eq!(failures, 0, "every cut leaves every invariant holding");
    assert_eq!(
        unreached, 0,
        "a run is the same as its counting run up to its cut"
    );
    assert!(
        lost > 0,
        "the cuts lost unsynced writes on the correct store"
    );
    assert!(
        cuts >= CUT_FLOOR,
        "{cuts} cut points, below the floor {CUT_FLOOR}"
    );
}

/// The power cut between a checkpoint export's file writes (F156): before every sync and
/// rename S23's exports report, each run restarting the export's daemon over what the loss
/// left and running its export again. Every invariant, `acknowledged_record_survives` and
/// `export_reported_done_verifies` must hold: the exports folder holds whole exports or none
/// under a checkpoint's name, and the earlier export stays whole.
#[test]
fn power_loss_cut_between_an_exports_file_writes() {
    let scenario = Scenario::load(&fixtures().join("scenario-s23.yaml")).expect("S23 loads");
    let dir = tempfile::tempdir().expect("a temporary directory");
    let report = scenario
        .sweep_export_cuts(dir.path(), SWEPT_AGAINST)
        .unwrap_or_else(|e| panic!("{e}"));
    for failure in &report.failures {
        eprintln!(
            "S23: export cut before event {} {:?}:\n  {}",
            failure.index,
            failure.event,
            failure.problems.join("\n  ")
        );
    }
    eprintln!(
        "quality | power-loss export cuts | S23: {} cut points of {} export events, {} failures, {} entries put back, {} unreached, {} diverged steps",
        report.cut_points,
        report.events,
        report.failures.len(),
        report.lost_entries,
        report.unreached,
        report.diverged
    );
    assert!(
        report.baseline.is_empty(),
        "S23 without a cut: {:?}",
        report.baseline
    );
    if let Ok(path) = std::env::var("SOMEWHERE_SCORECARD")
        && !path.is_empty()
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("the scorecard file");
        for (metric, value) in [
            ("quality.power_loss.export_cut_points", report.cut_points),
            (
                "quality.power_loss.export_cut_failures",
                report.failures.len(),
            ),
        ] {
            writeln!(file, "{}", line(metric, value, 1)).expect("write");
        }
    }
    assert!(
        report.failures.is_empty(),
        "every export cut leaves every check holding"
    );
    assert_eq!(
        report.unreached, 0,
        "a run is the same as its counting run up to its cut"
    );
    assert_eq!(report.cut_points, report.events, "a cut before every event");
    assert!(
        report.lost_entries > 0,
        "the cuts put back names and contents the exports never synced"
    );
    assert!(
        report.cut_points >= EXPORT_CUT_FLOOR,
        "{} export cut points, below the floor {EXPORT_CUT_FLOOR}",
        report.cut_points
    );
}

/// The planted-bug proof for F161: with the export's sync of the capture skipped, a power loss
/// after an export was reported written leaves its capture empty, and
/// `export_reported_done_verifies` fails under both the power-loss sweep at journal boundaries
/// and the cuts inside commits over S23. The same plant passes the crash sweep, and without it
/// both power-loss sweeps pass.
#[test]
fn power_loss_sweeps_fail_on_an_unsynced_capture() {
    let s23 = fixtures().join("scenario-s23.yaml");
    let scenario = Scenario::load(&s23).expect("S23 loads");
    let cuts = |plant: Plant| {
        let dir = tempfile::tempdir().expect("a temporary directory");
        scenario
            .sweep_cuts(dir.path(), plant, Loss::Unsynced, &cut_points)
            .unwrap_or_else(|e| panic!("{e}"))
    };
    let first = |problems: &[Vec<String>]| {
        problems
            .iter()
            .flatten()
            .find(|p| p.contains(EXPORTS))
            .cloned()
            .unwrap_or_default()
    };

    let planted = sweep(&s23, UNSYNCED_CAPTURE, POWER_LOSS);
    let boundaries = planted
        .failures
        .iter()
        .filter(|f| names(&f.problems, EXPORTS))
        .count();
    eprintln!(
        "quality | power-loss sweep | planted unsynced capture: {} of {} kill points fail, {boundaries} naming {EXPORTS}; first: {}",
        planted.failures.len(),
        planted.kill_points,
        first(
            &planted
                .failures
                .iter()
                .map(|f| f.problems.clone())
                .collect::<Vec<_>>()
        )
    );
    assert!(
        planted.baseline.is_empty(),
        "the plant alone breaks nothing without a power loss: {:?}",
        planted.baseline
    );
    assert!(
        boundaries > 0,
        "the power-loss sweep catches the missing sync"
    );

    let planted_cuts = cuts(UNSYNCED_CAPTURE);
    let cut_failures = planted_cuts
        .failures
        .iter()
        .filter(|f| names(&f.problems, EXPORTS))
        .count();
    eprintln!(
        "quality | power-loss cuts | planted unsynced capture: {} of {} cut points fail, {cut_failures} naming {EXPORTS}; first: {}",
        planted_cuts.failures.len(),
        planted_cuts.cut_points,
        first(
            &planted_cuts
                .failures
                .iter()
                .map(|f| f.problems.clone())
                .collect::<Vec<_>>()
        )
    );
    assert!(
        cut_failures > 0,
        "the cuts inside commits catch the missing sync"
    );

    let dir = tempfile::tempdir().expect("a temporary directory");
    let planted_exports = scenario
        .sweep_export_cuts(dir.path(), UNSYNCED_CAPTURE)
        .unwrap_or_else(|e| panic!("{e}"));
    let export_failures = planted_exports
        .failures
        .iter()
        .filter(|f| names(&f.problems, EXPORTS))
        .count();
    eprintln!(
        "quality | power-loss export cuts | planted unsynced capture: {} of {} cut points fail, {export_failures} naming {EXPORTS}; first: {}",
        planted_exports.failures.len(),
        planted_exports.cut_points,
        first(
            &planted_exports
                .failures
                .iter()
                .map(|f| f.problems.clone())
                .collect::<Vec<_>>()
        )
    );
    assert!(
        export_failures > 0,
        "the cuts between a later export's file writes catch the earlier export's missing sync"
    );

    let killed = sweep(&s23, UNSYNCED_CAPTURE, Fault::ProcessKill);
    eprintln!(
        "quality | crash sweep | planted unsynced capture: {} of {} kill points fail",
        killed.failures.len(),
        killed.kill_points
    );
    assert!(
        killed.failures.is_empty() && killed.baseline.is_empty(),
        "a process kill keeps the unsynced capture, so the crash sweep cannot see the plant: {:?}",
        killed.failures
    );

    let clean = sweep(&s23, SWEPT_AGAINST, POWER_LOSS);
    let clean_cuts = cuts(SWEPT_AGAINST);
    eprintln!(
        "quality | power-loss sweep and cuts | S23 without the plant: {} of {} kill points and {} of {} cut points fail",
        clean.failures.len(),
        clean.kill_points,
        clean_cuts.failures.len(),
        clean_cuts.cut_points
    );
    assert!(clean.failures.is_empty(), "{:?}", clean.failures);
    assert!(clean_cuts.failures.is_empty(), "{:?}", clean_cuts.failures);
}

fn names(problems: &[String], check: &str) -> bool {
    problems.iter().any(|p| p.contains(check))
}

/// The cut points with a seeded subset of the unsynced writes kept ([`Loss::Reordered`]),
/// over the files with more than one daemon or the most checkpoints, at their syncs only:
/// a sync is where unsynced writes wait. SQLite's WAL frames carry cumulative checksums and
/// the header's salt, so a frame kept after a lost one ends the WAL's valid prefix there.
#[test]
fn power_loss_cuts_with_reordered_writes() {
    let files: Vec<PathBuf> = ["scenario-s1.yaml", "scenario-s2.yaml", "scenario-s16.yaml"]
        .iter()
        .map(|f| fixtures().join(f))
        .collect();
    let syncs = |calls: &[Call]| -> Vec<usize> {
        calls
            .iter()
            .enumerate()
            .filter(|(_, c)| c.kind == CallKind::Sync)
            .map(|(i, _)| i)
            .collect()
    };
    let (mut cuts, mut failures, mut lost) = (0, 0, 0);
    for seed in REORDER_SEEDS {
        let reports = sweep_cuts_everywhere(&files, Loss::Reordered { seed }, &syncs);
        print_cuts(&format!("reordered seed {seed}"), &reports);
        cuts += reports.iter().map(|r| r.cut_points).sum::<usize>();
        failures += reports.iter().map(|r| r.failures.len()).sum::<usize>();
        lost += reports.iter().map(|r| r.lost_writes).sum::<usize>();
    }
    eprintln!(
        "quality | power-loss cuts | reordered, seeds {REORDER_SEEDS:?}: {cuts} cut points, {failures} failures, {lost} unsynced writes lost"
    );
    assert_eq!(failures, 0);
    assert!(cuts > 0 && lost > 0);
}
