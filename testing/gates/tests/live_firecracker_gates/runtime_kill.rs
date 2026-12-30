//! Live Firecracker runtime-kill gate (`firecracker_runtime_kill_test.go`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use sw_gates::harness::{Harness, Options};
use sw_gates::live::firecracker_reads::FcRuntime;
use sw_gates::live::firecracker_run::{
    O6_MACHINE, O6_SOCKET, RuntimeKillCase, RuntimeKillRecord, RuntimeSnapshot, ask,
    judge_runtime_kill, judge_runtime_pause, judge_vm_kill, run_runtime_kills,
};
use sw_gates::live::stop::GateT;
use sw_gates::wait::wait_for_every;
use sw_names::MACHINE_START_V1;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};

use crate::common::{TestGate, WORLD_FILE, firecracker_live_enabled, start_live_stop};
use crate::runtime::{
    FcDriver, lock_firecracker_machine, lock_firecracker_runtime, make_machine, o6_config,
    observed_by_name, remove_machine, start_request_id, systemd_value,
};

fn runtime_kill_wait(dry: bool) -> Duration {
    if dry {
        return Duration::from_secs(10);
    }
    if let Ok(raw) = std::env::var("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_WAIT")
        && let Ok(secs) = raw
            .trim()
            .strip_suffix('s')
            .unwrap_or(raw.trim())
            .parse::<u64>()
    {
        return Duration::from_secs(secs);
    }
    Duration::from_secs(15 * 60)
}

fn take_snapshot(d: &FcDriver) -> RuntimeSnapshot {
    let mut s = RuntimeSnapshot {
        runtime_pid: systemd_value("sw-machined.service", "MainPID"),
        ..RuntimeSnapshot::default()
    };
    if let Some(now) = d.observed() {
        s.state = now.state;
        s.desired = now.desired;
        s.attempt = now.attempt_id;
        if !s.attempt.is_empty() {
            let unit = format!("forge-vm-{}-{}.service", d.id, s.attempt);
            s.invocation = systemd_value(&unit, "InvocationID");
        }
    }
    for a in d.runtime.mine(&d.id).expect("mine") {
        s.launches.insert(a.id, a.request_id);
    }
    let spec = CommandSpec::new("systemctl")
        .args(["list-units", "--no-legend", "--state=active", "forge-vm-*"])
        .timeout(Duration::from_secs(30));
    let outcome = run_captured_outcome(&spec, None).expect("systemctl list-units");
    assert!(
        outcome.output.success,
        "systemctl list-units failed: {}",
        outcome.output.stderr_trimmed()
    );
    let text = String::from_utf8_lossy(&outcome.output.stdout);
    for line in text.lines() {
        if let Some(unit) = line.split_whitespace().next()
            && !unit.contains(&d.id)
        {
            s.other_units
                .insert(unit.to_owned(), systemd_value(unit, "InvocationID"));
        }
    }
    s
}

fn await_runtime(within: Duration) -> bool {
    wait_for_every(within, Duration::from_secs(2), || {
        let spec = CommandSpec::new("curl")
            .args([
                "-fsS",
                "--max-time",
                "5",
                "--unix-socket",
                O6_SOCKET,
                "-H",
                "X-Sw-Runtime-Protocol: 1",
                "http://sw-machined/v1/status",
            ])
            .timeout(Duration::from_secs(10));
        match run_captured_outcome(&spec, None) {
            Ok(outcome) => {
                outcome.output.success
                    && String::from_utf8_lossy(&outcome.output.stdout).contains(r#""protocol":1"#)
            }
            Err(_) => false,
        }
    })
}

#[test]
fn test_the_firecracker_runtime_survives_its_owners_kills() {
    if !firecracker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_FIRECRACKER_LIVE=1 runs the runtime kill gate against this host's Firecracker runtime"
        );
        return;
    }
    let dry = std::env::var("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_DRY").as_deref() == Ok("1");
    let signal_within = runtime_kill_wait(dry);
    let gate = TestGate::new("test_the_firecracker_runtime_survives_its_owners_kills");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_the_firecracker_runtime_survives_its_owners_kills",
    );
    let _rt_lock = lock_firecracker_runtime();
    let _m_lock = lock_firecracker_machine(O6_MACHINE);

    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/o6-runtime-kills.sh")
        .display()
        .to_string();
    let marker_dir = tempfile::Builder::new()
        .prefix("o6-runtime-kills-")
        .tempdir()
        .expect("marker tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(marker_dir.path(), std::fs::Permissions::from_mode(0o755));
    }

    let only = std::env::var("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_ONLY").unwrap_or_default();
    let padded = format!(",{only},");
    let wanted: Vec<String> = ["runtime-kill", "runtime-pause", "vm-kill"]
        .into_iter()
        .filter(|c| only.is_empty() || padded.contains(&format!(",{c},")))
        .map(str::to_owned)
        .collect();
    let rec = RuntimeKillRecord::new(gate.clone() as Arc<dyn GateT>, dry, wanted.clone());

    let r = FcRuntime::new(O6_SOCKET);
    make_machine(&gate, &r, O6_MACHINE);
    let made = observed_by_name(&r, O6_MACHINE)
        .unwrap_or_else(|| panic!("the runtime lists no {O6_MACHINE}"));
    let rm_gate = Arc::clone(&gate);
    let rm_r = r.clone();
    stop.own(
        format!("{O6_MACHINE} on the Firecracker runtime"),
        move || remove_machine(&rm_gate, &rm_r, O6_MACHINE),
    );

    let mut files = BTreeMap::new();
    files.insert(WORLD_FILE.to_owned(), "{}".to_owned());
    let h = Harness::start(
        "fc-runtime-kill",
        Options {
            config: o6_config(),
            files,
            ..Options::default()
        },
    );
    let d = Arc::new(Mutex::new(FcDriver {
        gate: Arc::clone(&gate),
        h,
        runtime: r,
        machine: O6_MACHINE.to_owned(),
        id: made.machine.id,
        schemas: BTreeMap::new(),
        rows: Vec::new(),
        sent: Vec::new(),
        others: String::new(),
        stop: stop.clone(),
        before: BTreeMap::new(),
        kept: sw_gates::live::firecracker_reads::KeptObservation::new(),
    }));
    d.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .adopt();

    let rec_cleanup = rec.clone();
    let rec_stop = stop.clone();
    let record_path = std::env::var("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_RECORD")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let rec_gate = Arc::clone(&gate);
    gate.cleanup(Box::new(move || {
        rec_cleanup.write(record_path.as_deref(), &rec_stop.reason());
        let _ = &rec_gate;
    }));

    let mut cases: Vec<RuntimeKillCase> = Vec::new();
    for name in &wanted {
        match name.as_str() {
            "runtime-kill" => {
                let d_setup = Arc::clone(&d);
                let d_sig = Arc::clone(&d);
                let d_after = Arc::clone(&d);
                let shared_id = Arc::new(Mutex::new(String::new()));
                let shared_before = Arc::new(Mutex::new(RuntimeSnapshot::default()));
                let id_setup = Arc::clone(&shared_id);
                let id_sig = Arc::clone(&shared_id);
                let id_after = Arc::clone(&shared_id);
                let before_setup = Arc::clone(&shared_before);
                let before_sig = Arc::clone(&shared_before);
                cases.push(RuntimeKillCase {
                    name: name.clone(),
                    marker: "runtime-kill.done".to_owned(),
                    when: format!("while {O6_MACHINE} runs"),
                    unit: None,
                    setup: Box::new(move || {
                        let mut drv = d_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        drv.bring("stopped", "setup-runtime-kill");
                        drv.restart(&json!({
                            "die": {"at": "answer", "capability": MACHINE_START_V1}
                        }));
                        let args = drv.argument();
                        let (id, _) = drv
                            .send("runtime-kill-start", MACHINE_START_V1, &args)
                            .map_or((String::new(), ()), |id| (id, ()));
                        *id_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = id;
                        drv.h.wait(Duration::from_secs(180)).expect(
                            "the test daemon did not die after the runtime answered the start",
                        );
                        *before_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            take_snapshot(&drv);
                    }),
                    signalled: Box::new(move || {
                        if !await_runtime(Duration::from_secs(120)) {
                            return (
                                "the runtime did not answer within two minutes of its kill"
                                    .to_owned(),
                                vec!["the runtime is down".to_owned()],
                            );
                        }
                        let mut drv = d_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        drv.restart(&json!({}));
                        let args = drv.argument();
                        let req_id = drv.must_send("runtime-kill-start", MACHINE_START_V1, &args);
                        let op = drv.settle(&req_id);
                        let after = take_snapshot(&drv);
                        let before = before_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        let saved_id = id_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        let outcome = format!(
                            "start {}, journal {}, runtime pid {} to {}, unit invocation {} to {}",
                            op.state,
                            drv.journal_of(&op),
                            before.runtime_pid,
                            after.runtime_pid,
                            before.invocation,
                            after.invocation
                        );
                        (
                            outcome,
                            judge_runtime_kill(&before, &after, &op, &start_request_id(&saved_id)),
                        )
                    }),
                    after: Some(Box::new(move || {
                        let mut drv = d_after
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        drv.restart(&json!({}));
                        let saved_id = id_after
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if !saved_id.is_empty() {
                            let _ = drv.settle(&saved_id);
                        }
                    })),
                });
            }
            "runtime-pause" => {
                let d_setup = Arc::clone(&d);
                let d_sig = Arc::clone(&d);
                let stop_sig = stop.clone();
                let marker_sig = marker_dir.path().to_path_buf();
                let shared_before = Arc::new(Mutex::new(RuntimeSnapshot::default()));
                let before_setup = Arc::clone(&shared_before);
                let before_sig = Arc::clone(&shared_before);
                cases.push(RuntimeKillCase {
                    name: name.clone(),
                    marker: "runtime-pause.stopped".to_owned(),
                    when: "now; the gate sends a start as soon as the runtime is stopped"
                        .to_owned(),
                    unit: None,
                    setup: Box::new(move || {
                        let mut drv = d_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        drv.bring("stopped", "setup-runtime-pause");
                        *before_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            take_snapshot(&drv);
                    }),
                    signalled: Box::new(move || {
                        let mut drv = d_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let args = drv.argument();
                        let id = drv
                            .send("runtime-pause-start", MACHINE_START_V1, &args)
                            .expect("the start");
                        let _ = stop_sig.wait_marker(
                            &marker_sig,
                            "runtime-pause.done",
                            Duration::from_secs(60),
                        );
                        let _ = await_runtime(Duration::from_secs(120));
                        let op = drv.settle(&id);
                        let after = take_snapshot(&drv);
                        let before = before_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        let outcome = format!(
                            "start {} with {} restarts, journal {}",
                            op.state,
                            op.restarts,
                            drv.journal_of(&op)
                        );
                        (
                            outcome,
                            judge_runtime_pause(&before, &after, &op, &start_request_id(&id)),
                        )
                    }),
                    after: None,
                });
            }
            "vm-kill" => {
                let d_setup = Arc::clone(&d);
                let d_unit = Arc::clone(&d);
                let d_sig = Arc::clone(&d);
                let shared_before = Arc::new(Mutex::new(RuntimeSnapshot::default()));
                let before_setup = Arc::clone(&shared_before);
                let before_unit = Arc::clone(&shared_before);
                let before_sig = Arc::clone(&shared_before);
                cases.push(RuntimeKillCase {
                    name: name.clone(),
                    marker: "vm-kill.done".to_owned(),
                    when: "now".to_owned(),
                    unit: Some(Box::new(move || {
                        let drv = d_unit
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let attempt = before_unit
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .attempt
                            .clone();
                        format!("forge-vm-{}-{attempt}.service", drv.id)
                    })),
                    setup: Box::new(move || {
                        let mut drv = d_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        drv.bring("running", "setup-vm-kill");
                        *before_setup
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            take_snapshot(&drv);
                    }),
                    signalled: Box::new(move || {
                        let mut drv = d_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let mut killed = RuntimeSnapshot::default();
                        let _ =
                            wait_for_every(Duration::from_secs(60), Duration::from_secs(2), || {
                                killed = take_snapshot(&drv);
                                killed.state != "running"
                            });
                        let args = drv.argument();
                        let id = drv
                            .send("vm-kill-start", MACHINE_START_V1, &args)
                            .expect("the start");
                        let op = drv.settle(&id);
                        let after = take_snapshot(&drv);
                        let before = before_sig
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        let outcome = format!(
                            "observed {}/{} after the kill, start {}",
                            killed.state, killed.desired, op.state
                        );
                        (
                            outcome,
                            judge_vm_kill(&before, &killed, &after, &op, &start_request_id(&id)),
                        )
                    }),
                    after: None,
                });
            }
            _ => {}
        }
    }

    let marker_path = marker_dir.path().to_path_buf();
    run_runtime_kills(&stop, &rec, &mut cases, &marker_path, signal_within, |c| {
        let mut stderr = std::io::stderr();
        ask(&mut stderr, &script, &marker_path, c);
    });
    d.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .bring("stopped", "teardown");
    gate.finish();
}
