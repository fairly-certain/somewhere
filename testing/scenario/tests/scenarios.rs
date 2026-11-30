//! Every scenario file loads strictly and is either run by the Rust runner or blocked as a
//! whole (rust-r2.md, commit 24): S1 to S4 and S6 to S23 run and pass, none is blocked since
//! O4, and every step of every file is reported as passed, not executed (live) or blocked
//! with its reason, never silently skipped.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::{Path, PathBuf};

use sw_scenario::{RunError, Runnable, Scenario, StepStatus};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/proposals/forge/core-platform/fixtures")
}

fn load(name: &str) -> Scenario {
    Scenario::load(&fixtures().join(name)).expect("the file loads")
}

/// The files the runner executes, by scenario name, and none blocked as a whole since O4.
const RUNS: [&str; 23] = [
    "S1", "S10", "S11", "S12", "S13", "S14", "S15", "S16", "S17", "S18", "S19", "S2", "S20", "S21",
    "S22", "S23", "S24", "S3", "S4", "S6", "S7", "S8", "S9",
];
const BLOCKED: [&str; 0] = [];

/// Runs one file and answers what is wrong with its run or its step report.
fn run(scenario: &Scenario) -> Vec<String> {
    let name = &scenario.scenario;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let report = match scenario.run(dir.path()) {
        Ok(report) => report,
        Err(RunError::Step {
            step,
            error,
            failures,
        }) => {
            return vec![format!(
                "{name}: step {step:?}: {error}\n{}",
                failures.join("\n")
            )];
        }
        Err(other) => return vec![format!("{name}: {other}")],
    };
    let mut problems: Vec<String> = report
        .failures
        .iter()
        .map(|f| format!("{name}: {f}"))
        .collect();
    if report.checks != scenario.steps.len() {
        problems.push(format!(
            "{name}: the invariants were checked {} times over {} steps",
            report.checks,
            scenario.steps.len()
        ));
    }
    let reported: Vec<&str> = report.steps.iter().map(|s| s.step.as_str()).collect();
    let steps: Vec<&str> = scenario.steps.iter().map(|s| s.name.as_str()).collect();
    if reported != steps {
        problems.push(format!(
            "{name}: reported {reported:?}, the file's steps are {steps:?}"
        ));
    }
    for (step, reported) in scenario.steps.iter().zip(&report.steps) {
        let want = step.unrun().unwrap_or(StepStatus::Passed);
        if reported.status != want {
            problems.push(format!("{name}: {reported}, want {want:?}"));
        }
    }
    let passed = report.count(|s| *s == StepStatus::Passed);
    let live = report.count(|s| matches!(s, StepStatus::NotExecuted { .. }));
    let blocked = report.count(|s| matches!(s, StepStatus::Blocked { .. }));
    eprintln!("{name}: {passed} passed, {live} not executed, {blocked} blocked");
    for step in report
        .steps
        .iter()
        .filter(|s| s.status != StepStatus::Passed)
    {
        eprintln!("  {step}");
    }
    problems
}

#[test]
fn every_file_runs_and_passes_or_is_blocked_and_every_step_is_reported() {
    let files = Scenario::files(&fixtures()).expect("the fixtures folder");
    let (mut runs, mut blocked, mut problems) = (Vec::new(), Vec::new(), Vec::new());
    for file in &files {
        let scenario = Scenario::load(file).unwrap_or_else(|e| panic!("{e}"));
        match scenario.runnable() {
            Runnable::Runs => {
                runs.push(scenario.scenario.clone());
                problems.extend(run(&scenario));
            }
            Runnable::Blocked => blocked.push(scenario.scenario.clone()),
            Runnable::Lacks(lack) => problems.push(format!(
                "{}: not runnable: it needs {lack}",
                scenario.scenario
            )),
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert_eq!(runs, RUNS, "the files the Rust runner executes");
    assert_eq!(blocked, BLOCKED, "the files blocked as a whole");
}

/// S16 runs since O4: its ownership vocabulary is typed, so a resolution the owner does not
/// support, such as forcing success, and a provider class no provider declares leave the file
/// lacking that member rather than running it; a provider class in another file runs.
#[test]
fn the_ownership_vocabulary_is_typed() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let write = |name: &str, text: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).expect("write");
        Scenario::load(&path).expect("the edited file loads")
    };
    assert_eq!(load("scenario-s16.yaml").runnable(), Runnable::Runs);
    let s16 = std::fs::read_to_string(fixtures().join("scenario-s16.yaml")).expect("S16");
    for (from, to, member) in [
        (
            "      action: release_with_absence\n",
            "      action: force_success\n",
            "resolve",
        ),
        (
            "      provider_class: evidence_only\n",
            "      provider_class: trusted\n",
            "daemons[].provider_class",
        ),
    ] {
        assert!(s16.contains(from), "{from}");
        let edited = write("scenario-s16.yaml", s16.replacen(from, to, 1));
        match edited.runnable() {
            Runnable::Lacks(lack) => assert_eq!(lack.member, member),
            other => panic!("{to}: {other:?}"),
        }
    }
    let s9 = std::fs::read_to_string(fixtures().join("scenario-s9.yaml")).expect("S9");
    let from = "      provider: fake-apple\n";
    assert!(s9.contains(from));
    let edited = write(
        "scenario-s9.yaml",
        s9.replacen(
            from,
            "      provider: fake-apple\n      provider_class: authoritative\n",
            1,
        ),
    );
    assert_eq!(edited.runnable(), Runnable::Runs);
}

/// A step's mark names its reason, and a blocked step its work; a step is live or blocked,
/// never both.
#[test]
fn a_step_mark_without_its_reason_fails_to_load() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let s14 = std::fs::read_to_string(fixtures().join("scenario-s14.yaml")).expect("S14");
    let work = "      work: [a prompt Generation a capability declares]\n";
    for (from, to) in [
        (work, "      work: []\n"),
        (
            "    requires:\n      work: [a prompt Generation",
            "    live: { needs: person, reason: a person reads it }\n    requires:\n      work: [a prompt Generation",
        ),
    ] {
        assert!(s14.contains(from), "{from}");
        let path = dir.path().join("scenario-marks.yaml");
        let edited = s14.replacen(from, to, 1);
        std::fs::write(&path, &edited).expect("write");
        assert!(Scenario::load(&path).is_err(), "{to} loaded");
    }
}

#[test]
fn an_unknown_member_fails_to_load() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let text = std::fs::read_to_string(fixtures().join("scenario-s1.yaml")).expect("S1");
    for (from, to) in [
        (
            "client_state: unknown_acceptance",
            "client_stat: unknown_acceptance",
        ),
        ("fault: kill_client", "fault: kill_clients"),
        (
            "- exclusive_lease_single_holder",
            "- exclusive_lease_single_holders",
        ),
        (
            "provider.effects.start.count == 1",
            "provider.effect.start.count == 1",
        ),
        ("advance: 8d", "advance: 8 days"),
        ("scenario: S1", "scenario: S1\nscenario: S1b"),
    ] {
        assert!(text.contains(from), "{from}");
        let path = dir.path().join("scenario-typo.yaml");
        std::fs::write(&path, text.replacen(from, to, 1)).expect("write");
        assert!(Scenario::load(&path).is_err(), "{to} loaded");
    }
}
