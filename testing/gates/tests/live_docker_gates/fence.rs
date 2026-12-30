//! Live Docker owner-fencing and three-way fork gates (`docker_fence_test.go`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use serde_json::json;
use sw_contract::OperationState;
use sw_gates::harness::{Harness, Options};
use sw_gates::live::docker_plan::WORLD_FILE;
use sw_gates::live::docker_run::kill_config;
use sw_gates::live::stop::{GateT, unfinished};
use sw_names::{
    MACHINE_ADOPT_V1, MACHINE_CHECKPOINT_EXPORT_V1, MACHINE_FORK_V1, MACHINE_REVERT_V1,
    MACHINE_START_V1, MACHINE_STOP_V1,
};

use crate::common::{
    TestGate, docker_live_enabled, lock_docker_live, machine_arg, start_live_stop,
    write_record_file,
};
use crate::driver::KillDriver;
use crate::engine::{DockerVolume, Engine, docker_exec_ok, own_engine};

fn volumes_of(vs: &[DockerVolume]) -> String {
    let names: Vec<&str> = vs.iter().map(|v| v.name.as_str()).collect();
    format!("volumes {}", names.join(", "))
}

#[test]
fn test_the_docker_kind_fences_by_owner_across_daemons_live() {
    if !docker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_DOCKER_LIVE=1 runs the live fence rows against this host's Docker engine"
        );
        return;
    }
    let gate = TestGate::new("test_the_docker_kind_fences_by_owner_across_daemons_live");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_the_docker_kind_fences_by_owner_across_daemons_live",
    );
    let _lock = lock_docker_live();
    let e = Engine::new();
    own_engine(Arc::clone(&gate), &stop, e.clone());

    let rec_gate = Arc::clone(&gate);
    let rec_stop = stop.clone();
    let rows_slot = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let finished_slot = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rows_c = Arc::clone(&rows_slot);
    let fin_c = Arc::clone(&finished_slot);
    gate.cleanup(Box::new(move || {
        let collected = rows_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let done = fin_c.load(std::sync::atomic::Ordering::Acquire);
        let mut table = format!(
            "| Step | Forge | Engine | Verdict |\n| --- | --- | --- | --- |\n{}\n",
            collected.join("\n")
        );
        let ended = unfinished(Some(&rec_stop), done);
        if !ended.is_empty() {
            table.push_str(&format!(
                "\nNot run: the gate {ended} after the rows above; every step after them was not run.\n"
            ));
        }
        rec_gate.logf(format!("the fence by owner across daemons:\n{table}"));
        if let Ok(path) = std::env::var("SOMEWHERE_DOCKER_FENCE_RECORD")
            && !path.is_empty()
            && let Err(err) = write_record_file(Path::new(&path), table.as_bytes())
        {
            rec_gate.errorf(format!("write the record: {err}"));
        }
    }));

    let push_row = |step: &str, forge: &str, eng: &str, ok: bool| {
        let verdict = if ok { "pass" } else { "FAIL" };
        if !ok {
            gate.errorf(format!("{step}: {forge} (engine {eng})"));
        }
        let line = format!("| {step} | {forge} | {eng} | {verdict} |");
        rows_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(line);
    };

    let base_opts = || {
        let mut files = BTreeMap::new();
        files.insert(WORLD_FILE.to_owned(), "{}".to_owned());
        Options {
            config: kill_config(),
            docker_bundle: true,
            files,
            ..Options::default()
        }
    };

    let h1 = Harness::start("fence-h1", base_opts());
    let mut d1 = KillDriver::new(Arc::clone(&gate), h1, e.clone(), Some(stop.clone()));
    d1.stopped("held");

    let h2 = Harness::start("fence-h2", base_opts());
    let mut d2 = KillDriver::new(Arc::clone(&gate), h2, e.clone(), Some(stop.clone()));
    let mut before = e.container_state("held");
    let op = d2.run("second-start-held", MACHINE_START_V1, &machine_arg("held"));
    let mut after = e.container_state("held");
    push_row(
        "a second daemon starts the first one's machine",
        &op.state.to_string(),
        &after,
        d2.refused_with(&op, "SW_PROVIDER_OWNER_CONFLICT") && after == before,
    );

    let op = d2.run("second-adopt-held", MACHINE_ADOPT_V1, &machine_arg("held"));
    push_row(
        "the second daemon adopts it",
        &op.state.to_string(),
        &volumes_of(&e.volumes()),
        op.state == OperationState::Succeeded,
    );

    let op = d2.run(
        "second-start-held-adopted",
        MACHINE_START_V1,
        &machine_arg("held"),
    );
    push_row(
        "the second daemon starts it once adopted",
        &op.state.to_string(),
        &e.container_state("held"),
        op.state == OperationState::Succeeded,
    );

    before = e.container_state("held");
    let op = d1.run("first-stop-held", MACHINE_STOP_V1, &machine_arg("held"));
    after = e.container_state("held");
    push_row(
        "the first daemon stops it after the adoption",
        &op.state.to_string(),
        &after,
        d1.refused_with(&op, "SW_PROVIDER_OWNER_CONFLICT") && after == before,
    );

    // Track D: a revert puts the first daemon's machine on a new container, and the fence moves with it.
    d1.stopped("rev");
    d1.sealed_checkpoint("checkpoint-rev", "rev");
    let op = d1.run("first-revert-rev", MACHINE_REVERT_V1, &machine_arg("rev"));
    push_row(
        "the first daemon reverts its machine",
        &op.state.to_string(),
        &e.container_state("rev"),
        op.state == OperationState::Succeeded,
    );

    before = e.container_state("rev");
    let op = d2.run("second-start-rev", MACHINE_START_V1, &machine_arg("rev"));
    after = e.container_state("rev");
    push_row(
        "a second daemon starts the reverted machine",
        &op.state.to_string(),
        &after,
        d2.refused_with(&op, "SW_PROVIDER_OWNER_CONFLICT") && after == before,
    );
    d2.h.kill();

    // A daemon restored from the first one's export.
    d1.stopped("orig");
    let cp = d1.sealed_checkpoint("checkpoint-orig", "orig");
    let exports = tempfile::tempdir().expect("exports tempdir");
    let exp_op = d1.run(
        "export-orig",
        MACHINE_CHECKPOINT_EXPORT_V1,
        &json!({"checkpoint": cp, "directory": exports.path()}),
    );
    assert_eq!(
        exp_op.state,
        OperationState::Succeeded,
        "export: {}",
        exp_op.state
    );
    let mut h3_opts = base_opts();
    h3_opts.restore_from_export = Some(exports.path().join(&cp));
    let h3 = Harness::start("fence-h3", h3_opts);
    let mut d3 = KillDriver::new(Arc::clone(&gate), h3, e.clone(), Some(stop.clone()));
    d3.establish();

    let op = d1.run(
        "first-start-orig-in-window",
        MACHINE_START_V1,
        &machine_arg("orig"),
    );
    push_row(
        "the original writes between the establishment and the restored daemon's first write",
        &op.state.to_string(),
        &e.container_state("orig"),
        op.state == OperationState::Succeeded,
    );

    let op = d3.run("restored-stop-orig", MACHINE_STOP_V1, &machine_arg("orig"));
    push_row(
        "the restored daemon's first write",
        &op.state.to_string(),
        &volumes_of(&e.volumes()),
        op.state == OperationState::Succeeded,
    );

    before = e.container_state("orig");
    let op = d1.run(
        "first-start-orig-revoked",
        MACHINE_START_V1,
        &machine_arg("orig"),
    );
    after = e.container_state("orig");
    let revocation_prefix = format!("{}revoked.", e.prefix());
    let revocation = e
        .volumes()
        .iter()
        .any(|v| v.name.starts_with(&revocation_prefix));
    push_row(
        "the original's next write",
        &op.state.to_string(),
        &format!("{after}, revocation volume present: {revocation}"),
        d1.refused_with(&op, "SW_PROVIDER_OWNER_REVOKED") && after == before && revocation,
    );
    finished_slot.store(true, std::sync::atomic::Ordering::Release);
    gate.finish();
}

#[test]
fn test_a_docker_fork_three_ways_runs_in_each_copy_live() {
    if !docker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_DOCKER_LIVE=1 runs the live fork rows against this host's Docker engine"
        );
        return;
    }
    let gate = TestGate::new("test_a_docker_fork_three_ways_runs_in_each_copy_live");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_a_docker_fork_three_ways_runs_in_each_copy_live",
    );
    let _lock = lock_docker_live();
    let e = Engine::new();
    own_engine(Arc::clone(&gate), &stop, e.clone());

    let rows_slot = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let rows_c = Arc::clone(&rows_slot);
    let rec_gate = Arc::clone(&gate);
    gate.cleanup(Box::new(move || {
        let collected = rows_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let table = format!(
            "| Copy | Source's file | Own file | Hostname | Address | Machine ID |\n| --- | --- | --- | --- | --- | --- |\n{}\n",
            collected.join("\n")
        );
        rec_gate.logf(format!("a fork three ways:\n{table}"));
        if let Ok(path) = std::env::var("SOMEWHERE_DOCKER_FORK_RECORD")
            && !path.is_empty()
            && let Err(err) = write_record_file(Path::new(&path), table.as_bytes())
        {
            rec_gate.errorf(format!("write the record: {err}"));
        }
    }));

    let mut files = BTreeMap::new();
    files.insert(WORLD_FILE.to_owned(), "{}".to_owned());
    let h = Harness::start(
        "fork-three-ways",
        Options {
            config: kill_config(),
            docker_bundle: true,
            files,
            ..Options::default()
        },
    );
    let mut d = KillDriver::new(Arc::clone(&gate), h, e.clone(), Some(stop));
    d.made("source");
    let src_name = format!("{}source", e.prefix());
    docker_exec_ok(&src_name, &["sh", "-c", "echo from-source > /source.txt"]);
    let stop_op = d.run("stop-source", MACHINE_STOP_V1, &machine_arg("source"));
    assert_eq!(
        stop_op.state,
        OperationState::Succeeded,
        "stop: {}",
        stop_op.state
    );

    let copies = ["source-1", "source-2", "source-3"];
    let fork_op = d.run(
        "fork-source",
        MACHINE_FORK_V1,
        &json!({"machine": "docker/source", "copies": copies}),
    );
    assert_eq!(
        fork_op.state,
        OperationState::Succeeded,
        "the fork ended {}",
        fork_op.state
    );

    let mut seen: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for field in ["hostname", "address", "machine-id"] {
        seen.insert(field, BTreeSet::new());
    }
    for machine in copies {
        let name = format!("{}{machine}", e.prefix());
        let read = docker_exec_ok(&name, &["cat", "/source.txt"]);
        let own_cmd = format!("echo {machine} > /own.txt");
        docker_exec_ok(&name, &["sh", "-c", &own_cmd]);
        let own = docker_exec_ok(&name, &["cat", "/own.txt"]);
        let host = docker_exec_ok(&name, &["hostname"]);
        let address = docker_exec_ok(&name, &["sh", "-c", "hostname -i"]);
        let id = docker_exec_ok(&name, &["cat", "/etc/machine-id"]);
        for (field, value) in [
            ("hostname", &host),
            ("address", &address),
            ("machine-id", &id),
        ] {
            let set = seen.get_mut(field).expect("seen field map");
            if value.is_empty() || !set.insert(value.clone()) {
                gate.errorf(format!("{machine}: the {field} {value:?} is not its own"));
            }
        }
        if read != "from-source" || own != machine {
            gate.errorf(format!(
                "{machine}: read {read:?} from the source's file and {own:?} from its own"
            ));
        }
        rows_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!(
                "| {machine} | {read} | {own} | {host} | {address} | {id} |"
            ));
    }
    gate.finish();
}
