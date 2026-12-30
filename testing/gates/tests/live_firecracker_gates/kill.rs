//! Live Firecracker kill gate (`firecracker_kill_test.go`).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;
use sw_gates::harness::Options;
use sw_gates::live::firecracker_reads::FcRuntime;
use sw_gates::live::firecracker_run::{O6_SOCKET, fc_kill_machine, fc_scenarios, fc_width};
use sw_gates::live::run::{KillResult, LiveGate, all_passed};
use sw_gates::live::stop::GateT;

use crate::common::{DrainOnDrop, TestGate, WORLD_FILE, firecracker_live_enabled, start_live_stop};
use crate::runtime::{
    lock_firecracker_gate, remove_machine, start_firecracker_scenario, with_plan_firecracker_run,
};

const IN_FLIGHT_MS: u64 = 1500;

fn fc_kill_gate() -> LiveGate {
    let mut weights = BTreeMap::new();
    weights.insert("start".to_owned(), 316);
    weights.insert("stop".to_owned(), 288);
    LiveGate {
        title: "the live kill gate on the Firecracker kind".to_owned(),
        record_env: "SOMEWHERE_FIRECRACKER_KILL_RECORD".to_owned(),
        column: "Runtime".to_owned(),
        metric: "durability.firecracker_kill".to_owned(),
        parallel_env: fc_width().env,
        fresh_env: "SOMEWHERE_FIRECRACKER_KILL_FRESH".to_owned(),
        passes_env: "SOMEWHERE_FIRECRACKER_KILL_PASSES".to_owned(),
        weights,
    }
}

#[test]
fn test_the_firecracker_kind_survives_a_real_kill_at_every_boundary() {
    if !firecracker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_FIRECRACKER_LIVE=1 runs the live kill gate against this host's Firecracker runtime"
        );
        return;
    }
    let gate = TestGate::new("test_the_firecracker_kind_survives_a_real_kill_at_every_boundary");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_the_firecracker_kind_survives_a_real_kill_at_every_boundary",
    );
    let _gate_lock = lock_firecracker_gate();
    let r = FcRuntime::new(O6_SOCKET);
    let all = fc_scenarios();
    with_plan_firecracker_run(
        &r,
        fc_kill_gate(),
        &all,
        |s| s.name,
        fc_kill_machine,
        |_| String::new(),
        |plan| {
            let mut results = vec![KillResult::default(); plan.scenarios.len()];

            plan.each(&mut results, |p| {
                let s = p.scenario;
                let sub_gate = TestGate::child(format!("fc-kill-{}", s.name));
                let _drain_sub = DrainOnDrop::new(&sub_gate);
                let sub_stop = stop.for_test(sub_gate.clone() as Arc<dyn GateT>);
                let mut result = KillResult {
                    started: true,
                    ..KillResult::default()
                };
                let machine = fc_kill_machine(s.name);
                let rm_gate = Arc::downgrade(&sub_gate);
                let rm_r = r.clone();
                let rm_machine = machine.clone();
                sub_stop.own(
                    format!("{machine} on the Firecracker runtime"),
                    move || match rm_gate.upgrade() {
                        Some(g) => remove_machine(&g, &rm_r, &rm_machine),
                        None => false,
                    },
                );
                let mut files = BTreeMap::new();
                files.insert(WORLD_FILE.to_owned(), "{}".to_owned());
                let opts = Options {
                    config: crate::runtime::o6_config(),
                    files,
                    ..Options::default()
                };
                let (mut d, _m_lock) = start_firecracker_scenario(
                    Arc::clone(&sub_gate),
                    sub_stop.clone(),
                    &r,
                    &plan,
                    p,
                    &machine,
                    opts,
                );

                let total = d.dry_fc(&s);
                sub_gate.logf(format!("{}: {total} boundaries", s.name));
                for n in 1..=total {
                    sub_stop.check();
                    if !d.once_fc(
                        &s,
                        n,
                        &format!("boundary {n} of {total}"),
                        json!({"at": "boundary", "capabilities": [s.capability], "nth": n}),
                    ) {
                        sub_gate.errorf(format!(
                            "{}: boundary {n} of the dry run's {total} was never reached",
                            s.name
                        ));
                        break;
                    }
                }
                d.once_fc(
                    &s,
                    total + 1,
                    "after the answer, before the receipt",
                    json!({"at": "answer", "capability": s.capability}),
                );
                let what = format!("{} {}", s.method, s.path);
                if !d.once_fc(
                    &s,
                    total + 2,
                    &format!("after the runtime answered {what}"),
                    json!({"at": "engine_answer", "method": s.method, "path": s.path}),
                ) {
                    sub_gate.errorf(format!("{}: the runtime never answered {what}", s.name));
                }
                if !d.once_fc(
                    &s,
                    total + 3,
                    &format!("{what} in flight for {IN_FLIGHT_MS} ms"),
                    json!({"at": "in_flight", "method": s.method, "path": s.path, "after_ms": IN_FLIGHT_MS}),
                ) {
                    sub_gate.errorf(format!("{}: the runtime was never asked {what}", s.name));
                }
                d.lost_fc(&s);
                d.finish_scenario(&mut result);

                let passed_before_cleanup =
                    result.complete && all_passed(!sub_gate.errors().is_empty(), &result.rows);
                if !passed_before_cleanup {
                    d.h.keep();
                }
                drop(d);
                sub_gate.drain_cleanups();
                if result.complete && all_passed(!sub_gate.errors().is_empty(), &result.rows)
                    && let Err(err) = plan.keep_pass(p, false, &result.rows, &result.notes)
                {
                    sub_gate.errorf(format!("keep pass {}: {err}", p.name));
                }
                let sub_errors = sub_gate.errors();
                for err in sub_errors {
                    gate.errorf(err);
                }
                result
            });

            if let Err(err) = plan.record(&results, Some(&stop)) {
                gate.errorf(format!("write record: {err}"));
            }
        },
    );
    gate.finish();
}
