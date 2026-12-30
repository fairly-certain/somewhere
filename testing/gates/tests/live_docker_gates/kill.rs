//! Live Docker kill gate (`docker_kill_test.go`).

use std::sync::Arc;

use sw_gates::live::docker_plan::close_cut;
use sw_gates::live::run::KillResult;
use sw_gates::live::stop::GateT;

use crate::common::{TestGate, docker_live_enabled, lock_docker_live, start_live_stop};
use crate::driver::{plan_kill_run, run_kill_scenario};
use crate::engine::{Engine, own_engine};

#[test]
fn test_the_docker_kind_survives_a_real_kill_at_every_boundary() {
    if !docker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_DOCKER_LIVE=1 runs the live kill gate against this host's Docker engine"
        );
        return;
    }
    let gate = TestGate::new("test_the_docker_kind_survives_a_real_kill_at_every_boundary");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_the_docker_kind_survives_a_real_kill_at_every_boundary",
    );
    let _lock = lock_docker_live();
    let e = Engine::new();
    own_engine(Arc::clone(&gate), &stop, e.clone());
    let (plan, tested) = plan_kill_run(&e);
    let mut results = vec![KillResult::default(); plan.scenarios.len()];

    let finish_gate = Arc::clone(&gate);
    plan.each(&mut results, |p| {
        run_kill_scenario(&finish_gate, &stop, &e, &plan, p)
    });

    if let Err(err) = plan.record(&results, Some(&stop)) {
        gate.errorf(format!("write record: {err}"));
    }
    match close_cut(plan.passes.as_deref(), &tested) {
        Ok(true) => gate.logf(
            "every scenario has passed whole with these binaries: the cut is closed, and the next run samples"
                .to_owned(),
        ),
        Ok(false) => {}
        Err(err) => gate.errorf(format!("the cut marker: {err}")),
    }
    gate.finish();
}
