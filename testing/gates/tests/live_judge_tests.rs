//! Deterministic shared live-run, timing, and stop-signal tests.
//! Ported from `live_run_judge_test.go`, `live_timings_judge_test.go`, and `live_stop_signal_test.go`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use sw_gates::live::firecracker_run::{
    O6_MACHINE, RuntimeKillCase, RuntimeKillRecord, ask, run_runtime_kills,
};
use sw_gates::live::run::{
    KillPass, KillPassKey, KillPlan, KillPlanned, KillResult, LiveGate, WidthRule, all_passed,
    resume_from,
};
use sw_gates::live::stop::{GateDouble, GateT, LiveStop, LockedBuffer, SKIP_MARKER, StopSignal};
use sw_gates::live::timings::{
    KillRow, RECOVERY_BUDGET, RecoveryTiming, format_go_duration, timed, timing_summary,
};
use sw_tools_core::atomic::{ensure_dir, write_atomic};

fn fake_gate() -> LiveGate {
    let mut weights = BTreeMap::new();
    weights.insert("a".to_owned(), 1);
    weights.insert("b".to_owned(), 40);
    weights.insert("c".to_owned(), 20);
    weights.insert("d".to_owned(), 30);
    LiveGate {
        title: "a fake gate".to_owned(),
        record_env: "SOMEWHERE_FAKE_RECORD".to_owned(),
        column: "Truth".to_owned(),
        metric: String::new(),
        parallel_env: "SOMEWHERE_FAKE_PARALLEL".to_owned(),
        fresh_env: "SOMEWHERE_FAKE_FRESH".to_owned(),
        passes_env: "SOMEWHERE_FAKE_PASSES".to_owned(),
        weights,
    }
}

#[test]
fn test_the_workers_run_each_scenario_once_within_the_width() {
    for width in [1usize, 2, 4] {
        let earlier = KillPass {
            run: "r0".to_owned(),
            rows: vec![KillRow {
                scenario: "c".to_owned(),
                verdict: "pass".to_owned(),
                ..KillRow::default()
            }],
            notes: "c's notes".to_owned(),
            ..KillPass::default()
        };
        let scenarios = ["a", "b", "c", "d"]
            .into_iter()
            .map(|name| KillPlanned {
                name: name.to_owned(),
                scenario: name.to_owned(),
                key: KillPassKey::default(),
                resumed: (name == "c").then(|| earlier.clone()),
                why: String::new(),
            })
            .collect();
        let plan = KillPlan {
            gate: fake_gate(),
            run: String::new(),
            commit: String::new(),
            parallel: width,
            why: String::new(),
            passes: None,
            scenarios,
            beside: None,
            partial: String::new(),
        };
        let expected_concurrent = width.min(3);
        let barrier = Barrier::new(expected_concurrent);
        let started = Mutex::new(Vec::<String>::new());
        let running = AtomicUsize::new(0);
        let max_running = AtomicUsize::new(0);
        let mut results = vec![KillResult::default(); 4];
        plan.each(&mut results, |p| {
            let order = {
                let mut g = started
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                g.push(p.name.clone());
                g.len()
            };
            let cur = running.fetch_add(1, Ordering::SeqCst) + 1;
            max_running.fetch_max(cur, Ordering::SeqCst);
            if order <= expected_concurrent {
                barrier.wait();
            }
            running.fetch_sub(1, Ordering::SeqCst);
            KillResult {
                started: true,
                complete: true,
                rows: vec![KillRow {
                    scenario: p.name.clone(),
                    verdict: "pass".to_owned(),
                    ..KillRow::default()
                }],
                ..KillResult::default()
            }
        });

        let started = started
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!started.iter().any(|s| s == "c"));
        assert_eq!(started.len(), 3);
        assert_eq!(max_running.load(Ordering::SeqCst), expected_concurrent);

        if width == 1 {
            assert_eq!(started, ["a", "b", "d"]);
        } else {
            let mut first: Vec<&str> = started[..expected_concurrent]
                .iter()
                .map(String::as_str)
                .collect();
            first.sort();
            let mut head = vec!["b", "d", "a"][..expected_concurrent].to_vec();
            head.sort();
            assert_eq!(first, head);
        }

        assert_eq!(results[2].resumed.as_ref(), Some(&earlier));
        assert_eq!(results[2].rows.len(), 1);
        assert_eq!(results[2].notes, "c's notes");
        for i in [0, 1, 3] {
            assert!(results[i].complete);
            assert!(results[i].resumed.is_none());
        }
    }
}

#[test]
fn test_a_pass_is_kept_only_for_a_scenario_that_passed_whole() {
    let dir = tempfile::tempdir().expect("tempdir");
    let plan = KillPlan::<String> {
        gate: fake_gate(),
        run: "r1".to_owned(),
        commit: String::new(),
        parallel: 1,
        why: String::new(),
        passes: Some(dir.path().to_path_buf()),
        scenarios: Vec::new(),
        beside: None,
        partial: String::new(),
    };
    let key = KillPassKey {
        scenario: "a".to_owned(),
        harness: "1".repeat(64),
        gate: "2".repeat(64),
        cli: "3".repeat(64),
        runtime: format!(
            "binary sha256 {}, protocol 1, registry schema 72, registry r",
            "4".repeat(64)
        ),
        ..KillPassKey::default()
    };
    let p = KillPlanned {
        name: "a".to_owned(),
        scenario: "a".to_owned(),
        key: key.clone(),
        resumed: None,
        why: String::new(),
    };
    plan.keep_pass(
        &p,
        false,
        &[
            KillRow {
                verdict: "pass".to_owned(),
                ..KillRow::default()
            },
            KillRow {
                verdict: "FAIL: two launches".to_owned(),
                ..KillRow::default()
            },
        ],
        "",
    )
    .expect("keep failed");
    assert!(
        resume_from(dir.path(), &key, "SOMEWHERE_FAKE_FRESH", false)
            .0
            .is_none()
    );

    plan.keep_pass(&p, false, &[], "").expect("keep empty");
    assert!(
        resume_from(dir.path(), &key, "SOMEWHERE_FAKE_FRESH", false)
            .0
            .is_none()
    );

    plan.keep_pass(
        &p,
        false,
        &[KillRow {
            verdict: "pass".to_owned(),
            ..KillRow::default()
        }],
        "no other machine's launch changed",
    )
    .expect("keep pass");
    let (pass, why) = resume_from(dir.path(), &key, "SOMEWHERE_FAKE_FRESH", false);
    let pass = pass.expect("whole pass");
    assert_eq!(pass.notes, "no other machine's launch changed");
    assert!(why.contains(
        "the same forged-harness, gate test binary, forge CLI and Firecracker runtime passed all 1 kills"
    ));
    assert_eq!(
        key.to_string(),
        "forged-harness 111111111111; gate test binary 222222222222; forge CLI 333333333333; Firecracker runtime binary sha256 444444444444, protocol 1, registry schema 72, registry r"
    );
    assert!(all_passed(false, &[]));
    assert!(!all_passed(
        true,
        &[KillRow {
            verdict: "pass".to_owned(),
            ..KillRow::default()
        }]
    ));
}

#[test]
fn test_the_width_rule_takes_the_least_the_host_carries() {
    let rule = WidthRule {
        env: "SOMEWHERE_FAKE_PARALLEL".to_owned(),
        memory: 4 << 30,
        disk: 32 << 30,
        headroom: 64 << 30,
        most: 4,
    };
    for (env, cpus, available, free, want, why_part) in [
        (
            "1",
            16,
            59u64 << 30,
            516u64 << 30,
            1,
            "as SOMEWHERE_FAKE_PARALLEL sets",
        ),
        ("", 16, 59 << 30, 516 << 30, 4, "CPUs"),
        ("", 64, 1 << 40, 1 << 40, 4, "ceiling"),
        ("", 16, 10 << 30, 516 << 30, 2, "available memory"),
        ("", 16, 59 << 30, 130 << 30, 2, "GiB free"),
        ("", 16, 59 << 30, 60 << 30, 1, "GiB free"),
        ("", 8, 0, 0, 2, "CPUs"),
    ] {
        let (got, why) = rule.width(env, cpus, available, free).expect("width");
        assert_eq!(got, want);
        assert!(why.contains(why_part), "got {why:?}, want {why_part:?}");
    }
    let err = rule.width("0", 16, 0, 0).expect_err("zero width");
    assert!(err.contains("SOMEWHERE_FAKE_PARALLEL"));
}

#[test]
fn test_the_recovery_timings_hold_rows_to_the_budget_and_summarise() {
    let mut within = KillRow {
        scenario: "stop".to_owned(),
        verdict: "pass".to_owned(),
        ..KillRow::default()
    };
    timed(
        &mut within,
        RecoveryTiming {
            settled: Duration::from_secs(2),
            confirmed: Duration::from_secs(3),
            observed: true,
        },
    );
    assert_eq!(within.verdict, "pass");
    assert_eq!(within.settled_ms, 2000);
    assert_eq!(within.confirmed_ms, 3000);

    let mut past = KillRow {
        scenario: "stop".to_owned(),
        verdict: "pass".to_owned(),
        ..KillRow::default()
    };
    timed(
        &mut past,
        RecoveryTiming {
            settled: RECOVERY_BUDGET + Duration::from_secs(1),
            confirmed: Duration::ZERO,
            observed: false,
        },
    );
    assert!(past.verdict.starts_with("FAIL: settled"));
    assert_eq!(past.confirmed_ms, -1);

    let mut failed = KillRow {
        scenario: "start".to_owned(),
        verdict: "FAIL: two launches".to_owned(),
        ..KillRow::default()
    };
    timed(
        &mut failed,
        RecoveryTiming {
            settled: RECOVERY_BUDGET + Duration::from_secs(1),
            confirmed: Duration::ZERO,
            observed: false,
        },
    );
    assert!(failed.verdict.contains("two launches; settled"));

    let untimed = KillRow {
        scenario: "setup".to_owned(),
        verdict: "FAIL: unknown".to_owned(),
        ..KillRow::default()
    };
    let (summary, lines) = timing_summary(&[within, past, failed, untimed], "durability.test_kill");
    assert!(summary.contains("| stop | 2 |"));
    assert!(summary.contains("| start | 1 |"));
    assert!(!summary.contains("setup"));
    assert!(summary.contains(&format_go_duration(RECOVERY_BUDGET)));
    let metrics: Vec<String> = lines
        .iter()
        .map(|l| format!("{}@{}", l.metric, l.run))
        .collect();
    assert_eq!(
        metrics,
        [
            "durability.test_kill.start.restart_to_settled@live",
            "durability.test_kill.stop.restart_to_settled@live",
            "durability.test_kill.stop.restart_to_standing@live",
        ]
    );
}

struct RuntimeKillRig {
    _dir: tempfile::TempDir,
    g: Arc<GateDouble>,
    out: LockedBuffer,
    marker: PathBuf,
    record: PathBuf,
    removed: Arc<AtomicUsize>,
    setups: Arc<Mutex<Vec<String>>>,
    asked: Arc<Mutex<Vec<String>>>,
    afters: Arc<Mutex<Vec<String>>>,
}

type OnRemoveHook = Arc<dyn Fn(&sw_gates::live::stop::StopSender) + Send + Sync>;

impl RuntimeKillRig {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("markers");
        ensure_dir(&marker, 0o700).expect("mkdir markers");
        let record = dir.path().join("record.md");
        Self {
            _dir: dir,
            g: Arc::new(GateDouble::new()),
            out: LockedBuffer::new(),
            marker,
            record,
            removed: Arc::new(AtomicUsize::new(0)),
            setups: Arc::new(Mutex::new(Vec::new())),
            asked: Arc::new(Mutex::new(Vec::new())),
            afters: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn run_body(
        &self,
        dry: bool,
        wait: Duration,
        on_remove: Option<OnRemoveHook>,
        mut act: impl FnMut(&RuntimeKillCase, &LiveStop, &sw_gates::live::stop::StopSender),
    ) {
        let (stop, sender) = LiveStop::listen(self.g.clone(), Box::new(self.out.clone()));
        let rec = RuntimeKillRecord::new(
            self.g.clone(),
            dry,
            vec![
                "runtime-kill".to_owned(),
                "runtime-pause".to_owned(),
                "vm-kill".to_owned(),
            ],
        );
        let g_ref = self.g.clone();
        let stop_ref = stop.clone();
        let sender_rm = sender.clone();
        let removed_ref = Arc::clone(&self.removed);
        let record_path = self.record.clone();
        let rec_ref = rec.clone();
        self.g.run(std::panic::AssertUnwindSafe(|| {
            stop_ref.own(
                format!("{O6_MACHINE} on the Firecracker runtime"),
                move || {
                    if let Some(cb) = &on_remove {
                        cb(&sender_rm);
                    }
                    removed_ref.fetch_add(1, Ordering::SeqCst);
                    true
                },
            );
            let stop_c = stop_ref.clone();
            g_ref.cleanup(Box::new(move || {
                rec_ref.write(Some(&record_path), &stop_c.reason());
            }));
            let mut cases = Vec::new();
            for name in ["runtime-kill", "runtime-pause", "vm-kill"] {
                let setups = Arc::clone(&self.setups);
                let afters = Arc::clone(&self.afters);
                let n1 = name.to_owned();
                let n2 = name.to_owned();
                cases.push(RuntimeKillCase {
                    name: name.to_owned(),
                    marker: format!("{name}.done"),
                    when: "now".to_owned(),
                    unit: None,
                    setup: Box::new(move || {
                        setups
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(n1.clone());
                    }),
                    signalled: Box::new(|| {
                        ("judged from recorded snapshots".to_owned(), Vec::new())
                    }),
                    after: Some(Box::new(move || {
                        afters
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(n2.clone());
                    })),
                });
            }
            let mut out_buf = self.out.clone();
            let asked = Arc::clone(&self.asked);
            let marker = self.marker.clone();
            run_runtime_kills(&stop_ref, &rec, &mut cases, &marker, wait, |c| {
                asked
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(c.name.clone());
                ask(&mut out_buf, "o6-runtime-kills.sh", &marker, c);
                act(c, &stop_ref, &sender);
            });
        }));
    }

    fn recorded(&self) -> String {
        std::fs::read_to_string(&self.record).expect("record written")
    }
}

#[test]
fn test_a_signal_during_the_runtime_kill_wait_cleans_up_and_writes_the_record() {
    for at in [0usize, 1] {
        let rig = RuntimeKillRig::new();
        let began = sw_tools_core::time::monotonic_elapsed();
        rig.run_body(false, Duration::from_secs(60), None, |_, stop, sender| {
            let s = sender.clone();
            stop.set_waiting(move |polls| {
                if polls == at {
                    s.send(StopSignal::Interrupt);
                }
            });
        });
        let waited = sw_tools_core::time::monotonic_elapsed().saturating_sub(began);
        assert!(waited < Duration::from_secs(10), "waited {waited:?}");
        assert!(rig.g.fatal().contains("stopped by interrupt"));
        assert_eq!(rig.removed.load(Ordering::SeqCst), 1);
        assert_eq!(
            rig.setups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1
        );
        assert!(
            rig.afters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        let record = rig.recorded();
        for c in ["runtime-kill", "runtime-pause", "vm-kill"] {
            assert!(record.contains(&format!(
                "| {c} | not run: stopped by interrupt | not run |"
            )));
        }
        let out = rig.out.contents();
        assert!(out.contains("stopped by interrupt: the gate stops at its next check"));
        assert!(out.contains(&format!("{O6_MACHINE} on the Firecracker runtime")));
        assert!(out.contains(&format!("touch {}/{SKIP_MARKER}", rig.marker.display())));
    }
}

#[test]
fn test_a_second_signal_during_the_cleanup_says_what_is_left() {
    let rig = RuntimeKillRig::new();
    rig.run_body(
        false,
        Duration::from_secs(60),
        Some(Arc::new(|sender| {
            sender.send(StopSignal::Terminated);
        })),
        |_, _, sender| {
            sender.send(StopSignal::Interrupt);
        },
    );
    let out = rig.out.contents();
    assert!(out.contains(&format!(
        "terminated again: the cleanup goes on and is not skipped. Still to remove: {O6_MACHINE} on the Firecracker runtime"
    )));
    assert_eq!(rig.removed.load(Ordering::SeqCst), 1);
    assert!(rig.recorded().contains("not run: stopped by interrupt"));
}

#[test]
fn test_the_skip_marker_records_the_remaining_cases_as_not_signalled() {
    let rig = RuntimeKillRig::new();
    let marker = rig.marker.clone();
    rig.run_body(false, Duration::from_secs(60), None, |c, _, _| {
        let name = if c.name == "runtime-kill" {
            c.marker.as_str()
        } else {
            SKIP_MARKER
        };
        write_atomic(&marker.join(name), b"", 0o600, 0o700).expect("write marker");
    });
    assert!(rig.g.fatal().is_empty());
    assert_eq!(rig.removed.load(Ordering::SeqCst), 1);
    assert_eq!(
        *rig.setups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        ["runtime-kill", "runtime-pause"]
    );
    assert_eq!(
        *rig.afters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        ["runtime-kill", "runtime-pause"]
    );
    let record = rig.recorded();
    for want in [
        "| runtime-kill | judged from recorded snapshots | pass |",
        "| runtime-pause | not signalled: the skip marker was written while the gate waited | FAIL: the owner's script never wrote its marker |",
        "| vm-kill | not signalled: the skip marker was written before this case | FAIL: the owner's script never wrote its marker |",
    ] {
        assert!(record.contains(want), "missing {want:?} in:\n{record}");
    }
    assert_eq!(rig.g.errors().len(), 2);
}

#[test]
fn test_a_real_signal_reaches_the_gates_stop() {
    let g = Arc::new(GateDouble::new());
    let out = LockedBuffer::new();
    let exited = Arc::new(AtomicI32::new(-1));
    let exited_cb = Arc::clone(&exited);
    let (stop, guard) = LiveStop::start_real(
        g,
        "gate",
        Box::new(out),
        Arc::new(move |code| {
            exited_cb.store(code, Ordering::SeqCst);
        }),
    )
    .expect("start_real");

    #[cfg(unix)]
    {
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
            .expect("send SIGTERM to self");
        assert!(stop.wait_stopped(Duration::from_secs(5)));
        let reason = stop.reason();
        guard.finish();
        assert_eq!(reason, "stopped by terminated");
        assert_eq!(exited.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn test_a_dry_run_times_out_each_case_and_cleans_up() {
    let rig = RuntimeKillRig::new();
    rig.run_body(true, Duration::from_millis(300), None, |_, _, _| {});
    assert!(rig.g.fatal().is_empty());
    assert!(rig.g.errors().is_empty());
    assert_eq!(rig.removed.load(Ordering::SeqCst), 1);
    let record = rig.recorded();
    assert_eq!(record.matches("as a dry run expects | dry |").count(), 3);
}

#[test]
fn test_own_breaks_arc_cycle_and_propagates_cleanup_failure() {
    let g = Arc::new(GateDouble::new());
    let weak = Arc::downgrade(&g);
    let out = LockedBuffer::new();
    let (stop, sender) = LiveStop::listen(g.clone(), Box::new(out));
    let ran = Arc::new(AtomicUsize::new(0));
    let ran_cb = Arc::clone(&ran);
    stop.own("fake-fc-machine", move || {
        ran_cb.fetch_add(1, Ordering::SeqCst);
        false
    });
    assert!(stop.left_text().contains("fake-fc-machine"));
    drop(sender);
    drop(stop);
    assert_eq!(
        Arc::strong_count(&g),
        1,
        "own() must not hold a strong Arc cycle back to GateT"
    );

    g.run(std::panic::AssertUnwindSafe(|| {}));
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    assert!(
        g.errors()
            .iter()
            .any(|e| e.contains("left: fake-fc-machine")),
        "expected cleanup failure on gate, got {:?}",
        g.errors()
    );
    drop(g);
    assert!(weak.upgrade().is_none(), "GateDouble leaked after drop");
}

#[test]
fn test_each_catches_worker_panic_and_keeps_other_results() {
    let scenarios = ["a", "b", "c"]
        .into_iter()
        .map(|name| KillPlanned {
            name: name.to_owned(),
            scenario: name.to_owned(),
            key: KillPassKey::default(),
            resumed: None,
            why: String::new(),
        })
        .collect();
    let plan = KillPlan {
        gate: fake_gate(),
        run: "r-panic".to_owned(),
        commit: String::new(),
        parallel: 2,
        why: String::new(),
        passes: None,
        scenarios,
        beside: None,
        partial: String::new(),
    };
    let mut results = vec![KillResult::default(); 3];
    plan.each(&mut results, |p| {
        if p.name == "b" {
            panic!("worker boom");
        }
        KillResult {
            started: true,
            complete: true,
            rows: vec![KillRow {
                scenario: p.name.clone(),
                verdict: "pass".to_owned(),
                ..KillRow::default()
            }],
            ..KillResult::default()
        }
    });
    assert!(results[0].complete && results[0].rows[0].verdict == "pass");
    assert!(results[2].complete && results[2].rows[0].verdict == "pass");
    assert!(results[1].started);
    assert!(!results[1].complete);
    assert_eq!(results[1].stopped, "panic");
    assert!(results[1].rows[0].verdict.contains("worker boom"));
}
