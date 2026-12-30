//! Deterministic Docker kill-gate judge, planner, sampling, breach, and event-log tests.
//! Ported from `docker_kill_plan_test.go`, `docker_kill_plan_judge_test.go`, and
//! `docker_kill_run_judge_test.go`.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use regex::Regex;
use serde_json::json;
use sw_contract::{Operation, OperationState};
use sw_gates::live::docker_plan::{
    BreachTracker, DockerPlan, INSTANCE_LABEL, KILL_INSTANCE, KillScenario, SAMPLE_EVERY,
    choose_scenarios, close_cut, docker_kill_gate, docker_kill_plan, drop_pass, ended_at,
    invariant_breaches, kill_scenarios, next_remainder, open_cut, run_rows, start_scenario,
};
use sw_gates::live::docker_run::{
    DockerEvent, DockerEventActor, DockerTruth, EventLog, KILL_PARALLEL_MOST, kill_config,
    kill_config_for, kill_family, kill_parallel, owned, scenario_instance, serves_kill_family,
};
use sw_gates::live::run::{
    KillPass, KillPassKey, KillPlan, KillPlanned, KillResult, forget_pass, pass_path, read_pass,
    resume_from, write_pass,
};
use sw_gates::live::timings::KillRow;
use sw_tools_core::atomic::write_atomic;

fn make_op(state: OperationState) -> Operation {
    serde_json::from_value(json!({
        "accepted_at": "2026-11-15T21:00:00Z",
        "authority": {
            "daemon": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
            "epoch": 1
        },
        "cancel_requested": false,
        "capability": "machine.create.v1",
        "contract_version": 9,
        "cursor": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:1:1",
        "effect": "reconcilable_write",
        "id": "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
        "intent": { "key": "test" },
        "restart_limit": 3,
        "restarts": 0,
        "state": state
    }))
    .expect("construct Operation")
}

fn kill_event(action: &str, id: &str, at_ns: i64) -> DockerEvent {
    let mut attributes = BTreeMap::new();
    attributes.insert(INSTANCE_LABEL.to_owned(), "kill-test".to_owned());
    DockerEvent {
        kind: "container".to_owned(),
        action: action.to_owned(),
        time_nano: at_ns,
        actor: DockerEventActor {
            id: id.to_owned(),
            attributes,
        },
    }
}

fn instant_ns(s: i64) -> i64 {
    (1_000_000 + s) * 1_000_000_000
}

fn live_log(
    start_ns: i64,
    history: impl Fn(i64, i64) -> Result<Vec<DockerEvent>, String> + Send + Sync + 'static,
) -> EventLog {
    let mut log = EventLog::new("kill-test", start_ns, Box::new(history));
    log.set_settle(Duration::ZERO);
    log.resumed(start_ns - 1_000_000_000);
    log
}

fn docker_planned(
    only: &str,
    dir: &Path,
    fresh: bool,
) -> (DockerPlan, BTreeMap<String, KillPlanned<KillScenario>>) {
    let tested = KillPassKey {
        harness: "h".to_owned(),
        gate: "g".to_owned(),
        ..KillPassKey::default()
    };
    let plan = docker_kill_plan(only, Some(dir), fresh, &tested).expect("docker_kill_plan");
    let named = plan
        .scenarios
        .iter()
        .map(|p| (p.name.clone(), p.clone()))
        .collect();
    (plan, named)
}

#[test]
fn test_the_docker_kill_gates_plan() {
    let tested = KillPassKey {
        harness: "not read by the plan".to_owned(),
        ..KillPassKey::default()
    };
    if std::env::var("SOMEWHERE_DOCKER_KILL_PLAN").as_deref() == Ok("1") {
        let only = std::env::var("SOMEWHERE_DOCKER_KILL_ONLY").unwrap_or_default();
        let passes_env = std::env::var("SOMEWHERE_DOCKER_KILL_PASSES").unwrap_or_default();
        let passes = (!passes_env.is_empty()).then(|| Path::new(passes_env.as_str()));
        let fresh = std::env::var("SOMEWHERE_DOCKER_KILL_FRESH").as_deref() == Ok("1");
        let plan = docker_kill_plan(&only, passes, fresh, &tested).expect("docker_kill_plan");
        let mut out = Vec::new();
        plan.announce_to(&mut out);
        eprintln!("{}", String::from_utf8_lossy(&out));
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let plan = docker_kill_plan("", Some(dir.path()), false, &tested).expect("plan");
    let mut out = Vec::new();
    plan.announce_to(&mut out);
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("the live kill gate on the Docker kind"));
    assert!(text.contains("13 scenarios"));
    assert!(text.contains("SAMPLED, not a cut: fork and pool-fill"));
    assert_eq!(std::fs::read_dir(dir.path()).expect("readdir").count(), 0);
}

#[test]
fn test_go_null_slices_and_fresh_stale_cut_marker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let go_cut = br#"{
        "key": {"scenario": "cut", "harness_sha256": "", "gate_sha256": ""},
        "run": "20261118T110000Z",
        "commit": "deadbeef",
        "at": "2026-11-18T11:00:00Z",
        "parallel": 1,
        "rows": null
    }"#;
    write_atomic(&pass_path(dir.path(), "cut"), go_cut, 0o600, 0o750).expect("write cut.json");
    let cut = read_pass(dir.path(), "cut")
        .expect("read cut.json")
        .expect("cut present");
    assert!(cut.rows.is_empty());

    let tested = KillPassKey {
        harness: "h".to_owned(),
        gate: "g".to_owned(),
        ..KillPassKey::default()
    };
    let plan = docker_kill_plan("", Some(dir.path()), false, &tested)
        .expect("docker_kill_plan with Go null rows cut");
    assert!(plan.partial.is_empty());
    assert!(plan.why.contains("the cut of run 20261118T110000Z"));

    let go_scenario: sw_gates::live::run::KillRecordScenario = serde_json::from_str(
        r#"{"scenario":"stop","ran":"now","kills":0,"failed":0,"rows":null,"not_run":null}"#,
    )
    .expect("decode KillRecordScenario with null vecs");
    assert!(go_scenario.rows.is_empty());
    assert!(go_scenario.not_run.is_empty());

    write_atomic(&pass_path(dir.path(), "cut"), b"{not json", 0o600, 0o750).expect("write bad cut");
    assert!(docker_kill_plan("", Some(dir.path()), false, &tested).is_err());
    let fresh_plan = docker_kill_plan("", Some(dir.path()), true, &tested)
        .expect("fresh cut ignores stale unparseable cut marker");
    assert!(fresh_plan.why.contains("SOMEWHERE_DOCKER_KILL_FRESH=1"));
}

#[test]
fn test_the_kill_gate_runs_its_cheapest_scenarios_first() {
    let want = [
        "checkpoint",
        "delete",
        "start",
        "stop",
        "delete-running",
        "retire",
        "create",
        "restore",
        "revert",
        "revert-running",
        "pool-reset",
        "fork",
        "pool-fill",
    ];
    let kills = [11, 11, 11, 11, 14, 33, 40, 40, 51, 66, 88, 169, 178];
    let chosen = choose_scenarios("").expect("choose_scenarios");
    let mut names = Vec::new();
    let mut total = 0;
    for (i, s) in chosen.iter().enumerate() {
        names.push(s.name);
        assert_eq!(
            s.whole(),
            kills[i],
            "{} makes {} kills, not {}",
            s.name,
            s.whole(),
            kills[i]
        );
        total += s.whole();
    }
    assert_eq!(names, want);
    assert_eq!(total, 723);
}

#[test]
fn test_a_kill_scenario_ends_at_its_first_failed_row() {
    let deaths = [
        "boundary 1 of 3",
        "boundary 2 of 3",
        "boundary 3 of 3",
        "after the answer, before the receipt",
    ];
    let mut ran = Vec::new();
    let failed = std::cell::Cell::new(false);
    let (stopped, not_run) = run_rows(
        &deaths,
        |death| {
            ran.push(death.to_owned());
            failed.set(failed.get() || death == "boundary 2 of 3");
        },
        || failed.get(),
    );
    assert_eq!(stopped, "boundary 2 of 3");
    assert_eq!(ran, ["boundary 1 of 3", "boundary 2 of 3"]);
    assert_eq!(
        not_run,
        ["boundary 3 of 3", "after the answer, before the receipt"]
    );

    let mut ran_pass = Vec::new();
    let (stopped_pass, not_run_pass) = run_rows(
        &deaths[..1],
        |death| ran_pass.push(death.to_owned()),
        || false,
    );
    assert!(stopped_pass.is_empty());
    assert!(not_run_pass.is_empty());
    assert_eq!(ran_pass.len(), 1);

    let rows = vec![
        KillRow {
            scenario: "stop".to_owned(),
            death: "boundary 1 of 3".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        },
        KillRow {
            scenario: "stop".to_owned(),
            death: "boundary 2 of 3".to_owned(),
            verdict: "FAIL: invariant owner_changes_only_at_a_reacquire: x".to_owned(),
            ..KillRow::default()
        },
    ];
    let dir = tempfile::tempdir().expect("tempdir");
    let record_path = dir.path().join("record.md");
    let scorecard_path = dir.path().join("scorecard.jsonl");
    let stop_s = choose_scenarios("stop").expect("stop").remove(0);
    let plan = DockerPlan {
        gate: docker_kill_gate(),
        run: "r1".to_owned(),
        commit: String::new(),
        parallel: 1,
        why: "one at a time".to_owned(),
        passes: None,
        scenarios: vec![KillPlanned {
            name: "stop".to_owned(),
            scenario: stop_s,
            key: KillPassKey::default(),
            resumed: None,
            why: String::new(),
        }],
        beside: None,
        partial: String::new(),
    };
    let text = plan
        .record_to(
            &[KillResult {
                started: true,
                rows: rows.clone(),
                stopped,
                not_run,
                ..KillResult::default()
            }],
            None,
            Some(&record_path),
            Some(&scorecard_path),
        )
        .expect("record");
    assert!(text.contains(
        "| stop | 2 | 1 | now, and it ended at its first failed row, boundary 2 of 3: 2 later kills not run |"
    ));
    assert!(text.contains("Not run: boundary 3 of 3; after the answer, before the receipt."));
    assert!(!sw_gates::live::run::all_passed(false, &rows));
}

#[test]
fn test_eight_sampled_passes_cover_every_boundary_once() {
    for total in [0usize, 1, 7, 8, 9, 156, 164, 169, 178] {
        let mut seen = BTreeMap::new();
        for r in 0..SAMPLE_EVERY {
            let run = sw_gates::live::docker_plan::KillSample {
                every: SAMPLE_EVERY,
                remainder: r,
            }
            .boundaries(total);
            assert!(
                run.len() <= total.div_ceil(SAMPLE_EVERY),
                "{total} boundaries, remainder {r}: {} run",
                run.len()
            );
            for n in run {
                *seen.entry(n).or_insert(0usize) += 1;
            }
        }
        for n in 1..=total {
            assert_eq!(seen.get(&n).copied().unwrap_or(0), 1);
        }
        assert_eq!(seen.len(), total);
        assert_eq!(
            sw_gates::live::docker_plan::KillSample::default()
                .boundaries(total)
                .len(),
            total
        );
    }
}

#[test]
fn test_the_sample_rotates_and_never_stands_for_a_whole_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (fresh_plan, _) = docker_planned("", dir.path(), true);
    assert!(fresh_plan.partial.is_empty());
    assert!(fresh_plan.why.starts_with(
        "723 of 723 kills planned, 0% fewer; every boundary: SOMEWHERE_DOCKER_KILL_FRESH=1"
    ));

    for pass in 0..=SAMPLE_EVERY {
        let (mut plan, named) = docker_planned("", dir.path(), false);
        plan.parallel = 4;
        let fork = &named["fork"];
        assert!(fork.resumed.is_none());
        assert_eq!(fork.scenario.sample.remainder, pass % SAMPLE_EVERY);
        assert!(
            plan.why
                .contains("kills planned, 38% fewer; SAMPLED, not a cut: fork and pool-fill")
        );
        if pass == 0 {
            assert!(plan.why.starts_with("444 of 723"));
        }
        assert!(plan.gate.weights["fork"] <= 33);
        assert_eq!(plan.gate.weights["pool-reset"], 88);
        let first_idx = plan.start_order()[0];
        assert_eq!(plan.scenarios[first_idx].name, "pool-reset");
        plan.keep_pass(
            fork,
            false,
            &[KillRow {
                verdict: "pass".to_owned(),
                ..KillRow::default()
            }],
            "",
        )
        .expect("keep_pass");
    }

    forget_pass(dir.path(), "fork").expect("forget fork");
    let (_, named) = docker_planned("", dir.path(), false);
    assert_eq!(named["fork"].scenario.sample.remainder, 0);

    write_pass(
        dir.path(),
        &KillPass {
            key: KillPassKey {
                scenario: "fork".to_owned(),
                harness: "h".to_owned(),
                gate: "g".to_owned(),
                ..KillPassKey::default()
            },
            run: "r1".to_owned(),
            rows: vec![KillRow {
                verdict: "pass".to_owned(),
                ..KillRow::default()
            }],
            ..KillPass::default()
        },
    )
    .expect("write whole fork pass");

    let (mut plan, named) = docker_planned("", dir.path(), false);
    assert!(named["fork"].resumed.is_some());
    assert_eq!(named["fork"].scenario.sample.every, 0);
    assert_eq!(
        plan.partial,
        "SAMPLED, not a cut: pool-fill run one boundary in eight"
    );

    let (only, _) = docker_planned("stop,fork", dir.path(), false);
    assert!(only.partial.is_empty());
    assert!(!only.why.contains("SAMPLED"));

    let out_dir = tempfile::tempdir().expect("out_dir");
    let record_path = out_dir.path().join("record.md");
    let scorecard_path = out_dir.path().join("scorecard.jsonl");
    plan.parallel = 1;
    plan.scenarios.truncate(1);
    let data = plan
        .record_to(
            &[KillResult {
                started: true,
                complete: true,
                rows: vec![KillRow {
                    scenario: "checkpoint".to_owned(),
                    verdict: "pass".to_owned(),
                    settled_ms: 900,
                    ..KillRow::default()
                }],
                ..KillResult::default()
            }],
            None,
            Some(&record_path),
            Some(&scorecard_path),
        )
        .expect("record");
    assert!(data.contains("; SAMPLED, not a cut: pool-fill"));
    assert!(data.contains("The scorecard gets none of these timings: SAMPLED"));
    assert!(!scorecard_path.exists());
}

#[test]
fn test_a_cut_closes_only_on_whole_passes_of_its_own_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let write_all = |run: &str, mode: &str| {
        for s in kill_scenarios() {
            let mut key = KillPassKey {
                scenario: s.name.to_owned(),
                harness: "h".to_owned(),
                gate: "g".to_owned(),
                ..KillPassKey::default()
            };
            if s.name == "fork" {
                key.mode = mode.to_owned();
            }
            write_pass(
                dir.path(),
                &KillPass {
                    key,
                    run: run.to_owned(),
                    rows: vec![KillRow {
                        verdict: "pass".to_owned(),
                        ..KillRow::default()
                    }],
                    ..KillPass::default()
                },
            )
            .expect("write_pass");
        }
    };
    write_all("20261118T100000Z", "");
    let cut_plan = DockerPlan {
        gate: docker_kill_gate(),
        run: "20261118T110000Z".to_owned(),
        commit: String::new(),
        parallel: 1,
        why: String::new(),
        passes: None,
        scenarios: Vec::new(),
        beside: None,
        partial: String::new(),
    };
    open_cut(dir.path(), &cut_plan).expect("open_cut");
    let (plan, named) = docker_planned("", dir.path(), false);
    assert!(plan.partial.is_empty());
    assert!(named["stop"].resumed.is_none());
    assert!(
        named["stop"]
            .why
            .contains("older than the cut of run 20261118T110000Z")
    );

    let tested = KillPassKey {
        harness: "h".to_owned(),
        gate: "g".to_owned(),
        ..KillPassKey::default()
    };
    let sample_mode = sw_gates::live::docker_plan::KillSample {
        every: SAMPLE_EVERY,
        remainder: 0,
    }
    .mode();
    for (run, mode, want_closed) in [
        ("20261118T100000Z", "", false),
        ("20261118T120000Z", sample_mode.as_str(), false),
        ("20261118T120000Z", "", true),
    ] {
        write_all(run, mode);
        assert_eq!(
            close_cut(Some(dir.path()), &tested).expect("close_cut"),
            want_closed,
            "run {run}, mode {mode:?}"
        );
    }
    assert!(read_pass(dir.path(), "cut").expect("read cut").is_none());
}

#[test]
fn test_a_breach_fails_the_row_whose_daemon_printed_it_and_keeps_the_pass_away() {
    let breach = |name: &str| {
        format!(
            "2026-11-18T10:00:00Z INFO a check of invariant identity_never_changes ran\n\nthread 'forge-driver' (3657464) panicked at core/kernel/src/invariant.rs:430:9:\ninvariant {name}: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's attempt-1 went from Answered to Open at the note entry 4187\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
        )
    };
    let got = invariant_breaches(&format!(
        "{}no invariant here\n",
        breach("an_ended_attempt_never_reopens")
    ));
    assert_eq!(got.len(), 1);
    assert!(got[0].starts_with(
        "invariant an_ended_attempt_never_reopens: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's"
    ));

    let fork = kill_scenarios()
        .into_iter()
        .find(|s| s.name == "fork")
        .expect("fork scenario");
    let mut d = BreachTracker::default();
    d.daemon = "the dry run".to_owned();
    d.read_stderr(&breach("a_dry"));
    d.started("boundary 1 of 2");
    d.rows.push(KillRow {
        death: "boundary 1 of 2".to_owned(),
        verdict: "pass".to_owned(),
        ..KillRow::default()
    });
    d.read_stderr(&breach("b_recovering"));
    d.started("boundary 2 of 2");
    d.rows.push(KillRow {
        death: "boundary 2 of 2".to_owned(),
        verdict: "pass".to_owned(),
        ..KillRow::default()
    });
    let _ = d.judge_breaches(&fork);
    assert!(
        d.rows[0]
            .verdict
            .starts_with("FAIL: invariant b_recovering")
    );
    assert_eq!(d.rows[1].verdict, "pass");
    assert_eq!(d.rows[2].death, "the dry run");
    assert!(d.rows[2].verdict.starts_with("FAIL: invariant a_dry"));
    assert_eq!(ended_at(&d.rows, "boundary 2 of 2"), "boundary 1 of 2");
    assert_eq!(ended_at(&d.rows, ""), "");

    d.rows = vec![
        KillRow {
            death: "boundary 1 of 2".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        },
        KillRow {
            death: "boundary 2 of 2".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        },
    ];
    let exit_breach = breach("c_at_exit");
    d.read_stderr(&exit_breach);
    d.read_stderr(&exit_breach);
    let dir = tempfile::tempdir().expect("tempdir");
    open_cut(
        dir.path(),
        &DockerPlan {
            gate: docker_kill_gate(),
            run: "r0".to_owned(),
            commit: String::new(),
            parallel: 1,
            why: String::new(),
            passes: None,
            scenarios: Vec::new(),
            beside: None,
            partial: String::new(),
        },
    )
    .expect("open_cut");
    let p = KillPlanned {
        name: "fork".to_owned(),
        scenario: fork.clone(),
        key: KillPassKey {
            scenario: "fork".to_owned(),
            harness: "h".to_owned(),
            gate: "g".to_owned(),
            mode: sw_gates::live::docker_plan::KillSample {
                every: SAMPLE_EVERY,
                remainder: 0,
            }
            .mode(),
            ..KillPassKey::default()
        },
        resumed: None,
        why: String::new(),
    };
    let _ = d.judge_breaches(&fork);
    assert_eq!(
        d.rows[1].verdict,
        "FAIL: invariant c_at_exit: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's attempt-1 went from Answered to Open at the note entry 4187; pass"
    );
    let plan_r1 = DockerPlan {
        gate: docker_kill_gate(),
        run: "r1".to_owned(),
        commit: String::new(),
        parallel: 1,
        why: String::new(),
        passes: Some(dir.path().to_path_buf()),
        scenarios: Vec::new(),
        beside: None,
        partial: String::new(),
    };
    plan_r1
        .keep_pass(&p, false, &d.rows, "")
        .expect("keep_pass");
    assert!(read_pass(dir.path(), "fork").expect("read").is_none());
    assert_eq!(next_remainder(dir.path(), "fork"), 0);
    assert!(
        !close_cut(
            Some(dir.path()),
            &KillPassKey {
                harness: "h".to_owned(),
                gate: "g".to_owned(),
                ..KillPassKey::default()
            }
        )
        .expect("close_cut")
    );

    let plan_r2 = DockerPlan {
        run: "r2".to_owned(),
        ..plan_r1
    };
    plan_r2
        .keep_pass(
            &p,
            false,
            &[KillRow {
                verdict: "pass".to_owned(),
                ..KillRow::default()
            }],
            "",
        )
        .expect("keep_pass r2");
    drop_pass(Some(dir.path()), "fork", "r3").expect("drop r3");
    assert_eq!(next_remainder(dir.path(), "fork"), 1);
    drop_pass(Some(dir.path()), "fork", "r2").expect("drop r2");
    assert_eq!(next_remainder(dir.path(), "fork"), 0);
}

#[test]
fn test_a_failed_sampled_run_repeats_its_remainder() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut got = Vec::new();
    for run in 0..10 {
        let (plan, named) = docker_planned("fork", dir.path(), false);
        let fork = &named["fork"];
        got.push(fork.scenario.sample.remainder);
        start_scenario(Some(dir.path()), &fork.scenario).expect("start_scenario");
        if run != 5 && run != 6 {
            plan.keep_pass(
                fork,
                false,
                &[KillRow {
                    verdict: "pass".to_owned(),
                    ..KillRow::default()
                }],
                "",
            )
            .expect("keep_pass");
        }
    }
    assert_eq!(got, [0, 1, 2, 3, 4, 5, 5, 5, 6, 7]);
    let whole_fork = KillScenario {
        name: "fork",
        ..kill_scenarios().remove(0)
    };
    start_scenario(Some(dir.path()), &whole_fork).expect("start whole");
    assert_eq!(next_remainder(dir.path(), "fork"), 0);
}

#[test]
fn test_each_kill_scenario_owns_an_instance_no_other_shares() {
    let instance_id = Regex::new(r"^[a-z0-9_.-]{1,64}$").expect("instance_id regex");
    let prefix_re = Regex::new(r"^[a-z0-9][a-z0-9-]*-$").expect("prefix regex");
    let mut seen: BTreeMap<String, &'static str> = BTreeMap::new();
    let all = kill_scenarios();
    for s in &all {
        let instance = scenario_instance(s.name);
        let p = format!("{instance}-");
        assert!(instance_id.is_match(&instance));
        assert!(p.len() <= 64);
        assert!(prefix_re.is_match(&p));
        assert!(!p.contains("--"));
        assert!(!seen.contains_key(&instance));
        seen.insert(instance.clone(), s.name);
        assert!(kill_family(&instance));
        assert!(serves_kill_family(&kill_config_for(&instance)));
        for other in &all {
            if other.name == s.name {
                continue;
            }
            let theirs = scenario_instance(other.name);
            let name = format!("/{theirs}-{}-1", other.name);
            assert!(!owned(|i| i == instance, &theirs, &[&name]));
        }
    }
    let cfg = kill_config();
    assert!(serves_kill_family(&cfg));
    assert!(!serves_kill_family(
        &cfg.replace(KILL_INSTANCE, "forge-docker-test-killer")
    ));
    assert!(!serves_kill_family("instances:\n  - id: local\n"));
    assert!(!kill_family("forge-docker-test-killer"));
    assert!(!kill_family("local"));
    assert!(kill_family(KILL_INSTANCE));

    let ours = |i: &str| i == "forge-docker-test-kill-stop";
    for (instance, names, want) in [
        (
            "forge-docker-test-kill-stop",
            vec!["/forge-docker-test-kill-stop-stop-1"],
            true,
        ),
        (
            "forge-docker-test-kill-stop",
            vec!["forge-docker-test-kill-stop-stop-1.owner.dmn_x.0123456789ab"],
            true,
        ),
        (
            "forge-docker-test-kill-stop",
            vec!["/withcontext-postgres"],
            false,
        ),
        (
            "forge-docker-test-kill-start",
            vec!["/forge-docker-test-kill-stop-stop-1"],
            false,
        ),
        ("", vec!["/forge-docker-test-kill-stop-stop-1"], false),
    ] {
        assert_eq!(owned(ours, instance, &names), want);
    }
}

#[test]
fn test_a_kill_scenario_resumes_only_from_a_pass_of_what_this_run_tests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = KillPassKey {
        scenario: "stop".to_owned(),
        harness: "h1".to_owned(),
        bundle: "b1".to_owned(),
        gate: "g1".to_owned(),
        engine: "Docker Engine 28.5.1 (API 1.51)".to_owned(),
        ..KillPassKey::default()
    };
    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", false);
    assert!(pass.is_none());
    assert_eq!(why, "runs now: no pass record");

    let rows = vec![
        KillRow {
            scenario: "stop".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        },
        KillRow {
            scenario: "stop".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        },
    ];
    let at: jiff::Timestamp = "2026-11-15T21:00:00Z".parse().expect("ts");
    write_pass(
        dir.path(),
        &KillPass {
            key: key.clone(),
            run: "20261115T210000Z".to_owned(),
            commit: "abc123".to_owned(),
            at,
            parallel: 4,
            rows,
            notes: String::new(),
        },
    )
    .expect("write_pass");

    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", false);
    let pass = pass.expect("matching record");
    assert_eq!(pass.run, "20261115T210000Z");
    assert_eq!(pass.rows.len(), 2);
    assert!(why.starts_with(
        "carried over from run 20261115T210000Z (commit abc123): the same forged-harness, sw-kind-docker bundle, gate test binary and Docker engine passed all 2 kills"
    ));

    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", true);
    assert!(pass.is_none());
    assert!(why.contains("SOMEWHERE_DOCKER_KILL_FRESH=1"));

    for (part, changed) in [
        (
            "forged-harness",
            KillPassKey {
                harness: "h2".to_owned(),
                ..key.clone()
            },
        ),
        (
            "sw-kind-docker bundle",
            KillPassKey {
                bundle: "b2".to_owned(),
                ..key.clone()
            },
        ),
        (
            "gate test binary",
            KillPassKey {
                gate: "g2".to_owned(),
                ..key.clone()
            },
        ),
        (
            "Docker engine",
            KillPassKey {
                engine: "Docker Engine 29.0.0 (API 1.52)".to_owned(),
                ..key.clone()
            },
        ),
    ] {
        let (pass, why) = resume_from(dir.path(), &changed, "SOMEWHERE_DOCKER_KILL_FRESH", false);
        assert!(pass.is_none());
        assert_eq!(
            why,
            format!("runs now: its pass record from run 20261115T210000Z tested another {part}")
        );
    }

    write_pass(
        dir.path(),
        &KillPass {
            key: key.clone(),
            run: "r2".to_owned(),
            rows: vec![
                KillRow {
                    verdict: "pass".to_owned(),
                    ..KillRow::default()
                },
                KillRow {
                    verdict: "FAIL: two starts".to_owned(),
                    ..KillRow::default()
                },
            ],
            ..KillPass::default()
        },
    )
    .expect("write failed row");
    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", false);
    assert!(pass.is_none());
    assert!(why.contains("a failed row"));

    write_pass(
        dir.path(),
        &KillPass {
            key: key.clone(),
            run: "r3".to_owned(),
            ..KillPass::default()
        },
    )
    .expect("write empty rows");
    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", false);
    assert!(pass.is_none());
    assert!(why.contains("no rows"));

    write_atomic(&pass_path(dir.path(), "stop"), b"{", 0o600, 0o750).expect("write corrupt");
    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", false);
    assert!(pass.is_none());
    assert!(why.contains("does not decode"));

    forget_pass(dir.path(), "stop").expect("forget 1");
    forget_pass(dir.path(), "stop").expect("forget 2");
    let (pass, _) = resume_from(dir.path(), &key, "SOMEWHERE_DOCKER_KILL_FRESH", false);
    assert!(pass.is_none());
}

#[test]
fn test_the_kill_gates_width_comes_from_the_host_or_the_setting() {
    for (env, cpus, available, want) in [
        ("1", 16, 64u64 << 30, 1),
        ("6", 2, 0, 6),
        ("", 16, 0, KILL_PARALLEL_MOST),
        ("", 8, 0, 2),
        ("", 2, 0, 1),
        ("", 16, 1 << 30, 2),
        ("", 16, 100 << 20, 1),
        ("", 64, 1 << 40, KILL_PARALLEL_MOST),
    ] {
        let (got, why) = kill_parallel(env, cpus, available).expect("kill_parallel");
        assert_eq!(got, want);
        assert!(!why.is_empty());
    }
    for env in ["0", "-2", "four"] {
        assert!(kill_parallel(env, 16, 0).is_err());
    }
    let names: Vec<&str> = kill_scenarios().into_iter().map(|s| s.name).collect();
    assert_eq!(
        names,
        [
            "create",
            "restore",
            "start",
            "stop",
            "checkpoint",
            "delete",
            "delete-running",
            "revert",
            "revert-running",
            "fork",
            "retire",
            "pool-reset",
            "pool-fill",
        ]
    );
    let chosen = choose_scenarios("create, stop").expect("choose");
    assert_eq!(chosen.len(), 2);
    assert_eq!(chosen[0].name, "stop");
    assert_eq!(chosen[1].name, "create");
    let err = choose_scenarios("stop,halt").expect_err("unknown scenario");
    assert!(err.contains("halt"));
}

#[test]
fn test_the_event_log_keeps_each_event_once() {
    let l = live_log(0, |_, _| Err("should not read history".to_owned()));
    for e in [
        kill_event("create", "c1", 10),
        kill_event("start", "c1", 20),
        kill_event("start", "c1", 20),
        kill_event("stop", "c1", 20),
        kill_event("create", "c1", 10),
    ] {
        l.add(e);
    }
    assert_eq!(l.events().len(), 3);
    assert_eq!(l.newest(), 20);
    let (got, unjudged) = l.since(15);
    assert!(unjudged.is_empty());
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].action, "start");
    assert_eq!(got[1].action, "stop");
}

#[test]
fn test_event_log_tail_catch_up_uses_clock_and_merges() {
    let create = kill_event("create", "c1", instant_ns(11));
    let start = kill_event("start", "c1", instant_ns(21));
    let mut l = live_log(instant_ns(0), |_, _| {
        Err("should not read history".to_owned())
    });
    l.set_now(Box::new(|| instant_ns(20)));
    l.set_settle(Duration::from_secs(1));
    l.add(create.clone());
    let got_from = Arc::new(AtomicI64::new(0));
    let got_until = Arc::new(AtomicI64::new(0));
    let gf = Arc::clone(&got_from);
    let gu = Arc::clone(&got_until);
    let c2 = create.clone();
    let s2 = start.clone();
    l.set_tail(Box::new(move |from, until| {
        gf.store(from, Ordering::SeqCst);
        gu.store(until, Ordering::SeqCst);
        Ok(vec![c2.clone(), s2.clone()])
    }));
    let (got, unjudged) = l.since(instant_ns(10));
    assert!(unjudged.is_empty());
    assert_eq!(got_from.load(Ordering::SeqCst), instant_ns(10));
    assert_eq!(got_until.load(Ordering::SeqCst), instant_ns(21));
    assert_eq!(got.len(), 2);

    let read = Arc::new(AtomicUsize::new(0));
    let r2 = Arc::clone(&read);
    let c3 = create;
    let s3 = start;
    let mut fb = live_log(instant_ns(0), move |_, _| {
        r2.fetch_add(1, Ordering::SeqCst);
        Ok(vec![
            kill_event("create", "setup", instant_ns(5)),
            c3.clone(),
            s3.clone(),
        ])
    });
    fb.set_now(Box::new(|| instant_ns(20)));
    fb.set_settle(Duration::from_secs(1));
    fb.set_tail(Box::new(|_, _| Err("eof".to_owned())));
    let (got, unjudged) = fb.since(instant_ns(10));
    assert!(unjudged.is_empty());
    assert_eq!(read.load(Ordering::SeqCst), 1);
    assert_eq!(got.len(), 2);
}

#[test]
fn test_a_break_in_a_row_is_judged_from_a_full_history() {
    let setup = kill_event("create", "setup", instant_ns(5));
    let create = kill_event("create", "c1", instant_ns(11));
    let start = kill_event("start", "c1", instant_ns(12));
    let mut other = kill_event("create", "elsewhere", instant_ns(13));
    other
        .actor
        .attributes
        .insert(INSTANCE_LABEL.to_owned(), "someone-else".to_owned());

    let read = Arc::new(AtomicUsize::new(0));
    let r2 = Arc::clone(&read);
    let s2 = setup.clone();
    let c2 = create.clone();
    let st2 = start.clone();
    let l = live_log(instant_ns(0), move |from, _| {
        r2.fetch_add(1, Ordering::SeqCst);
        assert!(from <= instant_ns(10));
        Ok(vec![s2.clone(), c2.clone(), other.clone(), st2.clone()])
    });
    l.add(setup);
    l.add(create);
    l.broke("the stream ended: unexpected EOF");
    l.resumed(instant_ns(13));
    let (got, unjudged) = l.since(instant_ns(10));
    assert!(unjudged.is_empty());
    assert_eq!(read.load(Ordering::SeqCst), 1);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].action, "create");
    assert_eq!(got[1].action, "start");
    let mut tr = DockerTruth::default();
    for e in got {
        *tr.actions.entry(e.action).or_insert(0) += 1;
    }
    assert_eq!(tr.actions.get("start").copied().unwrap_or(0), 1);
}

#[test]
fn test_a_break_in_a_row_with_truncated_history_is_not_judged() {
    let l = live_log(instant_ns(0), |_, _| {
        Ok(vec![kill_event("start", "c1", instant_ns(12))])
    });
    l.add(kill_event("create", "c1", instant_ns(11)));
    l.broke("the stream ended: EOF");
    l.resumed(instant_ns(14));
    let (_, unjudged) = l.since(instant_ns(10));
    assert!(unjudged.contains("does not reach back"));
    let s = kill_scenarios().remove(0);
    let v = sw_gates::live::docker_run::judge_docker(
        &s,
        &s.expected(),
        &make_op(OperationState::Succeeded),
        &DockerTruth {
            unjudged,
            ..DockerTruth::default()
        },
        "confirmed x",
    );
    assert!(v.starts_with("not judged: "));

    let down = live_log(instant_ns(0), |_, _| {
        Ok(vec![kill_event("start", "c1", instant_ns(12))])
    });
    down.add(kill_event("create", "c1", instant_ns(11)));
    down.broke("the stream ended: EOF");
    let (_, unjudged) = down.since(instant_ns(10));
    assert!(!unjudged.is_empty());

    let broken = live_log(instant_ns(0), |_, _| Err("refused".to_owned()));
    broken.broke("the stream ended: EOF");
    let (_, unjudged) = broken.since(instant_ns(10));
    assert!(unjudged.contains("could not be read"));
}

#[test]
fn test_a_break_outside_a_row_changes_nothing() {
    let l = live_log(instant_ns(0), |_, _| {
        Err("should not read history".to_owned())
    });
    l.add(kill_event("create", "setup", instant_ns(2)));
    l.broke("the stream ended: EOF");
    l.resumed(instant_ns(3));
    l.add(kill_event("create", "c1", instant_ns(11)));
    let (got, unjudged) = l.since(instant_ns(10));
    assert!(unjudged.is_empty());
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].actor.id, "c1");
}

#[test]
fn test_the_streams_start_is_a_gap() {
    let read = Arc::new(AtomicUsize::new(0));
    let r2 = Arc::clone(&read);
    let mut l = EventLog::new(
        "kill-test",
        instant_ns(0),
        Box::new(move |_, _| {
            r2.fetch_add(1, Ordering::SeqCst);
            Ok(vec![kill_event("create", "setup", instant_ns(0))])
        }),
    );
    l.set_settle(Duration::ZERO);
    l.resumed(instant_ns(5));
    let (_, unjudged) = l.since(instant_ns(5));
    assert!(unjudged.is_empty());
    assert_eq!(read.load(Ordering::SeqCst), 1);
    let _ = l.since(instant_ns(7));
    assert_eq!(read.load(Ordering::SeqCst), 1);
}

#[test]
fn test_a_decode_error_is_a_break() {
    let l = EventLog::new("kill-test", instant_ns(0), Box::new(|_, _| Ok(Vec::new())));
    let first = serde_json::to_string(&kill_event("create", "c1", instant_ns(1))).expect("json");
    let body = format!("{first}\n{{\"Type\": ");
    let err = l
        .read_stream(BufReader::new(body.as_bytes()))
        .expect_err("broken body");
    l.broke(err);
    assert_eq!(l.events().len(), 1);
    let gaps = l.gaps();
    assert_eq!(gaps.len(), 2);
    assert!(gaps[1].to_ns.is_none());
    assert_eq!(gaps[1].from_ns, instant_ns(1));
    assert!(l.is_reading());
}

#[test]
fn test_the_kill_record_lists_each_scenario_in_the_gates_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let record_path = dir.path().join("record.md");
    let scorecard_path = dir.path().join("scorecard.jsonl");
    let all = kill_scenarios();
    let pick = |n: &str| all.iter().find(|s| s.name == n).expect("scenario").clone();
    let mut plan = KillPlan {
        gate: docker_kill_gate(),
        run: "20261115T220000Z".to_owned(),
        commit: "abc123".to_owned(),
        parallel: 4,
        why: "4 at once".to_owned(),
        passes: None,
        scenarios: ["create", "stop", "fork"]
            .into_iter()
            .map(|n| KillPlanned {
                name: n.to_owned(),
                scenario: pick(n),
                key: KillPassKey::default(),
                resumed: None,
                why: String::new(),
            })
            .collect(),
        beside: None,
        partial: String::new(),
    };
    let earlier = KillPass {
        key: KillPassKey {
            scenario: "stop".to_owned(),
            harness: "a".repeat(64),
            gate: "g1".to_owned(),
            ..KillPassKey::default()
        },
        run: "20261115T200000Z".to_owned(),
        commit: "def456".to_owned(),
        rows: vec![KillRow {
            scenario: "stop".to_owned(),
            death: "boundary 1 of 1".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        }],
        ..KillPass::default()
    };
    let mut results = vec![
        KillResult {
            started: true,
            complete: true,
            rows: vec![
                KillRow {
                    scenario: "create".to_owned(),
                    verdict: "pass".to_owned(),
                    settled_ms: 900,
                    ..KillRow::default()
                },
                KillRow {
                    scenario: "create".to_owned(),
                    verdict: "FAIL: two creates".to_owned(),
                    settled_ms: 800,
                    ..KillRow::default()
                },
            ],
            ..KillResult::default()
        },
        KillResult {
            rows: earlier.rows.clone(),
            resumed: Some(earlier),
            ..KillResult::default()
        },
        KillResult::default(),
    ];
    let text = plan
        .record_to(&results, None, Some(&record_path), Some(&scorecard_path))
        .expect("record");
    let order = [
        "| create | 2 | 1 | now |",
        "| stop | 1 | 0 | carried over from run 20261115T200000Z (commit def456",
        "| fork | 0 | 0 | not run",
        "The kills run now:",
        "The kills carried over from earlier runs, not run now:",
        "stop, carried over from run 20261115T200000Z (commit def456, 0001-01-01T00:00:00Z), keyed by forged-harness aaaaaaaaaaaa; gate test binary g1:",
        "| stop | boundary 1 of 1 |",
    ];
    let mut last = 0usize;
    for line in order {
        let at = text[last..]
            .find(line)
            .map(|p| last + p)
            .unwrap_or_else(|| {
                panic!("missing {line:?} after offset {last} in:\n{text}");
            });
        last = at + 1;
    }
    assert!(text.contains(
        "3 kills, 1 failed: 2 run now, 1 carried over from earlier runs and not run now."
    ));
    assert!(text.contains("did not finish every scenario"));
    assert!(record_path.with_extension("json").exists());

    results[2] = KillResult {
        started: true,
        complete: true,
        rows: vec![KillRow {
            scenario: "fork".to_owned(),
            verdict: "pass".to_owned(),
            settled_ms: 700,
            ..KillRow::default()
        }],
        ..KillResult::default()
    };
    let text = plan
        .record_to(&results, None, Some(&record_path), Some(&scorecard_path))
        .expect("record parallel");
    assert!(text.contains("up to 4 scenarios at once"));
    assert!(!scorecard_path.exists());

    plan.parallel = 1;
    let _ = plan
        .record_to(&results, None, Some(&record_path), Some(&scorecard_path))
        .expect("record serial");
    assert!(scorecard_path.exists());
}
