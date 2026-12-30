//! Live Docker checkpoint export & isolated restore gate (`docker_export_test.go`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use sw_contract::OperationState;
use sw_gates::harness::{
    ENV_SWD_HARNESS, Harness, Options, install_docker_bundle, require_binary, short_dir,
};
use sw_gates::live::docker_plan::{KillScenario, WORLD_FILE, kill_scenarios};
use sw_gates::live::docker_run::kill_config;
use sw_gates::live::stop::{GateT, unfinished};
use sw_gates::live::timings::CheckpointTimings;
use sw_gates::scorecard;
use sw_names::{
    MACHINE_CHECKPOINT_V1, MACHINE_CREATE_V1, MACHINE_STAGE_MACHINE_V1, MACHINE_START_V1,
    MACHINE_STOP_V1,
};
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::process::{CommandSpec, run_captured_outcome};
use sw_tools_core::time::{monotonic_elapsed, now_utc};

use crate::common::{
    EXPORT_CAPABILITY, IMPORT_CAPABILITY, TestGate, boundaries_path, docker_live_enabled,
    file_sha256, lock_docker_live, machine_arg, operation_by_id, recorded_boundaries,
    start_live_stop, write_record_file,
};
use crate::driver::KillDriver;
use crate::engine::{Engine, own_engine};

#[derive(Debug, Clone, Deserialize)]
struct ExportManifest {
    #[serde(default)]
    files: Vec<ExportManifestFile>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExportManifestFile {
    name: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone)]
struct ExportRow {
    part: String,
    death: String,
    outcome: String,
    truth: String,
    verdict: String,
}

fn verify_export(dir: &Path) -> Result<ExportManifest, String> {
    let manifest_path = dir.join("manifest.json");
    let seal_path = dir.join("manifest.sha256");
    let text = std::fs::read(&manifest_path).map_err(|e| format!("read manifest.json: {e}"))?;
    let seal =
        std::fs::read_to_string(&seal_path).map_err(|e| format!("read manifest.sha256: {e}"))?;
    let sum = sw_tools_core::hash::sha256_hex(&text);
    if seal.trim() != sum {
        return Err("the manifest does not match its seal".to_owned());
    }
    let manifest: ExportManifest =
        serde_json::from_slice(&text).map_err(|e| format!("decode manifest.json: {e}"))?;
    for file in &manifest.files {
        let (digest, size) = file_sha256(&dir.join(&file.name))?;
        if size != file.bytes || digest != file.sha256 {
            return Err(format!("{} differs from the manifest", file.name));
        }
    }
    Ok(manifest)
}

fn copy_dir(from: &Path, to: &Path) {
    ensure_dir(to, 0o700).expect("mkdir copy destination");
    for entry in std::fs::read_dir(from).expect("read export dir") {
        let entry = entry.expect("dir entry");
        let data = std::fs::read(entry.path()).expect("read export file");
        write_atomic(&to.join(entry.file_name()), &data, 0o600, 0o700).expect("write copied file");
    }
}

fn dir_bytes(dir: &Path) -> i64 {
    fn walk(p: &Path, total: &mut u64) {
        let Ok(entries) = std::fs::read_dir(p) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, total);
            } else if let Ok(meta) = entry.metadata() {
                *total = total.saturating_add(meta.len());
            }
        }
    }
    let mut total = 0u64;
    walk(dir, &mut total);
    i64::try_from(total).unwrap_or(i64::MAX)
}

fn refused_restore(export: &Path) -> (i32, String, bool) {
    let dir = short_dir("fx").expect("short_dir for refused restore");
    let home = dir.path();
    let config = home.join(".config").join("somewhere").join("forge.yaml");
    write_atomic(&config, kill_config().as_bytes(), 0o600, 0o700).expect("write forge.yaml");
    install_docker_bundle(home).expect("install docker bundle");
    let store = home
        .join(".local")
        .join("state")
        .join("somewhere")
        .join("swd.db");
    let binary = require_binary(ENV_SWD_HARNESS).expect("SOMEWHERE_SWD_HARNESS");
    let spec = CommandSpec::new(binary.display().to_string())
        .args(["--foreground", "--socket"])
        .arg(home.join("api.sock"))
        .arg("--store")
        .arg(&store)
        .arg("--config")
        .arg(&config)
        .arg("--restore-from")
        .arg(export)
        .env("HOME", home)
        .timeout(Duration::from_secs(60));
    let outcome = run_captured_outcome(&spec, None).expect("run refused restore");
    let stderr = String::from_utf8_lossy(&outcome.output.stderr).into_owned();
    (outcome.output.code, stderr, store.exists())
}

fn write_export_record(
    gate: &TestGate,
    rows: &[ExportRow],
    timings: &CheckpointTimings,
    stopped: &str,
) {
    let mut table = String::from(
        "| Part | Death | Outcome | Truth | Verdict |\n| --- | --- | --- | --- | --- |\n",
    );
    let mut failed = 0usize;
    for r in rows {
        if r.verdict != "pass" {
            failed += 1;
        }
        let _ = writeln!(
            table,
            "| {} | {} | {} | {} | {} |",
            r.part,
            r.death,
            r.outcome,
            r.truth.replace('|', "/"),
            r.verdict,
        );
    }
    let _ = writeln!(table, "\n{} runs, {failed} failed.", rows.len());
    if !stopped.is_empty() {
        let _ = writeln!(
            table,
            "\nNot run: the gate {stopped} after the rows above; every part after them was not run."
        );
    } else {
        let (section, lines) = timings.table();
        table.push_str(&section);
        if let Err(err) = scorecard::record(&lines) {
            gate.errorf(format!("the scorecard: {err}"));
        }
    }
    gate.logf(format!("the live export gate on the Docker kind:\n{table}"));
    if let Ok(path) = std::env::var("SOMEWHERE_DOCKER_EXPORT_RECORD")
        && !path.is_empty()
        && let Err(err) = write_record_file(Path::new(&path), table.as_bytes())
    {
        gate.errorf(format!("write the record: {err}"));
    }
}

#[test]
fn test_the_checkpoint_export_restores_in_isolation_and_survives_kills() {
    if !docker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_DOCKER_LIVE=1 runs the live export gate against this host's Docker engine"
        );
        return;
    }
    let gate = TestGate::new("test_the_checkpoint_export_restores_in_isolation_and_survives_kills");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_the_checkpoint_export_restores_in_isolation_and_survives_kills",
    );
    let _lock = lock_docker_live();
    let e = Engine::new();
    own_engine(Arc::clone(&gate), &stop, e.clone());

    let rows_slot = Arc::new(Mutex::new(Vec::<ExportRow>::new()));
    let timings_slot = Arc::new(Mutex::new(CheckpointTimings::default()));
    let finished_slot = Arc::new(AtomicBool::new(false));
    let rows_c = Arc::clone(&rows_slot);
    let timings_c = Arc::clone(&timings_slot);
    let fin_c = Arc::clone(&finished_slot);
    let rec_gate = Arc::clone(&gate);
    let rec_stop = stop.clone();
    gate.cleanup(Box::new(move || {
        let rows = rows_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let timings = timings_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let done = fin_c.load(Ordering::Acquire);
        write_export_record(
            &rec_gate,
            &rows,
            &timings,
            &unfinished(Some(&rec_stop), done),
        );
    }));

    let record = |part: &str, death: &str, outcome: &str, truth: &str, failure: Option<String>| {
        let verdict = match failure {
            None => "pass".to_owned(),
            Some(msg) => {
                gate.errorf(format!("{part} {death}: {msg}"));
                format!("FAIL: {msg}")
            }
        };
        rows_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ExportRow {
                part: part.to_owned(),
                death: death.to_owned(),
                outcome: outcome.to_owned(),
                truth: truth.to_owned(),
                verdict,
            });
    };

    let exports = tempfile::tempdir().expect("exports tempdir");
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

    let h1 = Harness::start("export-h1", base_opts());
    let mut d1 = KillDriver::new(Arc::clone(&gate), h1, e.clone(), Some(stop.clone()));
    d1.made("exp");
    e.exec_in("exp", &["sh", "-c", "echo forge-export > /forge-marker"]);
    let stop_op = d1.run("stop-exp", MACHINE_STOP_V1, &machine_arg("exp"));
    assert_eq!(
        stop_op.state,
        OperationState::Succeeded,
        "stop: {}",
        stop_op.state
    );

    let cp1 = d1.sealed_checkpoint("checkpoint-exp-1", "exp");
    let sealed = d1.op_timing(&cp1);
    {
        let mut t = timings_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.checkpoint = sealed.duration;
        t.pause = sealed.held;
    }
    let exp_op = d1.run(
        "export-cp1",
        EXPORT_CAPABILITY,
        &json!({"checkpoint": cp1, "directory": exports.path()}),
    );
    let first = exports.path().join(&cp1);
    {
        let mut t = timings_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.export = d1.op_timing(exp_op.id.as_str()).duration;
        t.export_bytes = dir_bytes(&first);
        if let Ok(manifest) = std::fs::read_to_string(first.join("manifest.json")) {
            t.manifest = manifest;
        }
    }
    let verify_err = verify_export(&first).err();
    record(
        "export",
        "none",
        &exp_op.state.to_string(),
        &format!("the export at {}", first.display()),
        verify_err,
    );
    let location = d1.ownership_location("exp");
    let first_str = first.display().to_string();
    let loc_err = (location != first_str).then(|| {
        format!("the ownership View's checkpoint location is {location:?}, not {first_str:?}")
    });
    record(
        "ledger",
        "none",
        &exp_op.state.to_string(),
        &format!("location {location}"),
        loc_err,
    );
    let again = d1.run(
        "export-cp1",
        EXPORT_CAPABILITY,
        &json!({"checkpoint": cp1, "directory": exports.path()}),
    );
    record(
        "export again under its key",
        "none",
        &again.state.to_string(),
        &format!("the same Operation {}", again.id.as_str()),
        None,
    );

    // Die at every boundary of a second checkpoint's export.
    let cp2 = d1.sealed_checkpoint("checkpoint-exp-2", "exp");
    let now_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
    let captures = e.truth_of("exp", now_ns).captures;
    let dry = exports.path().join("dry");
    ensure_dir(&dry, 0o700).expect("mkdir dry");
    let _ = std::fs::remove_file(boundaries_path(&d1.h));
    d1.restart(&json!({"record_boundaries": true}));
    d1.run(
        "export-cp2-dry",
        EXPORT_CAPABILITY,
        &json!({"checkpoint": cp2, "directory": dry}),
    );
    let total = recorded_boundaries(&d1.h)
        .into_iter()
        .filter(|b| b.capability == EXPORT_CAPABILITY)
        .count();
    gate.logf(format!("an export reaches {total} boundaries"));
    for n in 1..=total {
        let dir = exports.path().join(format!("kill-{n}"));
        ensure_dir(&dir, 0o700).expect("mkdir kill dir");
        let key = format!("export-cp2-kill-{n}");
        let args = json!({"checkpoint": cp2, "directory": dir});
        d1.restart(&json!({
            "die": {"at": "boundary", "capabilities": [EXPORT_CAPABILITY], "nth": n}
        }));
        let _ = d1.send(&key, EXPORT_CAPABILITY, &args);
        d1.h.wait(Duration::from_secs(120))
            .unwrap_or_else(|_| panic!("export boundary {n} of {total} was never reached"));
        d1.restart(&json!({}));
        let id = d1.must_send(&key, EXPORT_CAPABILITY, &args);
        let op = d1.settle(&id);
        let check_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
        let failure = if let Err(err) = verify_export(&first) {
            Some(format!("the earlier export no longer verifies: {err}"))
        } else if op.state != OperationState::Succeeded {
            Some(format!("the export ended {}", op.state))
        } else if let Err(err) = verify_export(&dir.join(&cp2)) {
            Some(format!("the export does not verify: {err}"))
        } else {
            let now_caps = e.truth_of("exp", check_ns).captures;
            (now_caps != captures).then(|| format!("{now_caps} capture images, not {captures}"))
        };
        record(
            "export",
            &format!("boundary {n} of {total}"),
            &op.state.to_string(),
            "the earlier export verifies, this one verifies, captures unchanged",
            failure,
        );
    }

    // Damaged exports must be refused before activation.
    for (name, file) in [
        ("a flipped byte in the store snapshot", "store.db"),
        ("a flipped byte in the capture", "capture.bin"),
        ("a flipped byte in the manifest", "manifest.json"),
        ("the capture missing", "capture.bin"),
    ] {
        let dmg_root = tempfile::tempdir().expect("damage tempdir");
        let copied = dmg_root.path().join(&cp1);
        copy_dir(&first, &copied);
        let target = copied.join(file);
        if name.starts_with("the capture missing") {
            std::fs::remove_file(&target).expect("remove capture");
        } else {
            let mut data = std::fs::read(&target).expect("read target file");
            let mid = data.len() / 2;
            data[mid] ^= 0x01;
            write_atomic(&target, &data, 0o600, 0o700).expect("write damaged file");
        }
        let (code, stderr, made) = refused_restore(&copied);
        let failure = if code == 0 {
            Some("the restore started".to_owned())
        } else if made {
            Some("a store was placed".to_owned())
        } else if !stderr.contains("SW_CHECKPOINT_EXPORT_DAMAGED")
            && !stderr.contains("does not verify")
        {
            Some(format!("the refusal names no damage: {stderr}"))
        } else if !stderr.contains(file) && !stderr.contains("manifest") {
            Some(format!("the refusal does not name {file}: {stderr}"))
        } else {
            None
        };
        let last_line = stderr.trim().lines().last().unwrap_or("").to_owned();
        record(
            "damaged export",
            name,
            &format!("exit {code}"),
            &last_line,
            failure,
        );
    }

    // An older export restored after a later write.
    d1.made("late");
    e.exec_in(
        "late",
        &["dd", "if=/dev/zero", "of=/big", "bs=1M", "count=400"],
    );
    let stop_late = d1.run("stop-late", MACHINE_STOP_V1, &machine_arg("late"));
    assert_eq!(
        stop_late.state,
        OperationState::Succeeded,
        "stop late: {}",
        stop_late.state
    );
    let late_dir = exports.path().join("late");
    ensure_dir(&late_dir, 0o700).expect("mkdir late");
    let late_id = d1
        .send(
            "checkpoint-late",
            MACHINE_CHECKPOINT_V1,
            &machine_arg("late"),
        )
        .expect("send checkpoint-late");
    d1.run(
        "export-cp1-late",
        EXPORT_CAPABILITY,
        &json!({"checkpoint": cp1, "directory": late_dir}),
    );
    let late_orig = d1.settle(&late_id);
    assert_eq!(
        late_orig.state,
        OperationState::Succeeded,
        "the later checkpoint ended {}",
        late_orig.state
    );
    d1.h.kill();

    let mut h3_opts = base_opts();
    h3_opts.restore_from_export = Some(late_dir.join(&cp1));
    let h3 = Harness::start("export-h3", h3_opts);
    let mut d3 = KillDriver::new(Arc::clone(&gate), h3, e.clone(), Some(stop.clone()));
    match d3
        .h
        .do_request("GET", &format!("/v1/operations/{late_id}"), None)
    {
        Ok((status, data)) if status != 404 => {
            let before = operation_by_id(&d3.h, &late_id).state;
            d3.establish();
            let late = d3.settle(&late_id);
            let journal = d3.journal_of(&late);
            let check_ns = i64::try_from(now_utc().as_nanosecond()).unwrap_or(i64::MAX);
            let late_caps = e.truth_of("late", check_ns).captures;
            let failure = if before == OperationState::Succeeded {
                Some("the copy already held the checkpoint's result, so nothing was open to reconcile".to_owned())
            } else if late.state != OperationState::Succeeded {
                Some(format!(
                    "the restored copy's checkpoint ended {}",
                    late.state
                ))
            } else if !journal.contains("receipt(completed)") {
                Some(format!(
                    "the restored daemon did not look the capture up: {journal}"
                ))
            } else if late_caps != 1 {
                Some(format!("{late_caps} capture images of late, not 1"))
            } else {
                None
            };
            let _ = data;
            record(
                "older export after a later write",
                "none",
                &format!("{before} in the copy, then {}", late.state),
                &format!("journal {journal}, {late_caps} capture image"),
                failure,
            );
        }
        Ok((status, data)) => {
            record(
                "older export after a later write",
                "none",
                "absent from the copy",
                &format!("{status} {}", String::from_utf8_lossy(&data)),
                Some("the later checkpoint was not accepted when the export snapshotted the store, so nothing was open to reconcile".to_owned()),
            );
        }
        Err(err) => {
            record(
                "older export after a later write",
                "none",
                "absent from the copy",
                &err,
                Some("the later checkpoint was not accepted when the export snapshotted the store, so nothing was open to reconcile".to_owned()),
            );
        }
    }
    d3.h.kill();

    // Independent destination: remove original home and sweep engine objects.
    let h1_home = d1.h.home.clone();
    d1.h.discard();
    let _ = std::fs::remove_dir_all(&h1_home);
    e.sweep(&gate);
    let left = e.left();
    assert!(left.is_empty(), "the original's objects remain: {left:?}");

    let restoring_wall = now_utc();
    let restoring_mono = monotonic_elapsed();
    let recovery_point_age = sealed
        .result
        .map(|res| Duration::try_from(res.duration_until(restoring_wall)).unwrap_or(Duration::ZERO))
        .unwrap_or(Duration::ZERO);
    let mut h2_opts = base_opts();
    h2_opts.restore_from_export = Some(first.clone());
    let h2 = Harness::start("export-h2", h2_opts);
    let start_to_answer = monotonic_elapsed().saturating_sub(restoring_mono);
    let mut d2 = KillDriver::new(Arc::clone(&gate), h2, e.clone(), Some(stop));
    d2.establish();
    let imported = d2.run(
        "import-cp1",
        IMPORT_CAPABILITY,
        &json!({"export": first, "instance": e.instance}),
    );
    let imported_dur = d2.op_timing(imported.id.as_str()).duration;
    let from = d2.imported_from(&imported);
    let created = d2.run(
        "create-restored",
        MACHINE_CREATE_V1,
        &json!({"machine": "docker/restored", "from": from}),
    );
    let marker = if created.state == OperationState::Succeeded {
        e.exec_in("restored", &["cat", "/forge-marker"])
    } else {
        String::new()
    };
    let restore_dur = monotonic_elapsed().saturating_sub(restoring_mono);
    {
        let mut t = timings_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.recovery_point_age = recovery_point_age;
        t.start_to_answer = start_to_answer;
        t.imported = imported_dur;
        t.restore = restore_dur;
    }
    let restore_err = (created.state != OperationState::Succeeded || marker != "forge-export\n")
        .then(|| {
            format!(
                "the restored machine ended {} and reads {marker:?}",
                created.state
            )
        });
    record(
        "restore in a second home",
        "none",
        &created.state.to_string(),
        &format!(
            "import {}, create from {from}, marker {marker:?}",
            imported.state
        ),
        restore_err,
    );

    // Die at every boundary of the restore-side create.
    let mut restore_sc: KillScenario = kill_scenarios()
        .into_iter()
        .find(|s| s.name == "create")
        .expect("create scenario");
    restore_sc.name = "restored";
    let restore_args =
        |machine: &str| json!({"machine": format!("docker/{machine}"), "from": from});
    let total_create = d2.dry_with_args(&restore_sc, "restored-dry", &restore_args("restored-dry"));
    for n in 1..=total_create {
        let machine = format!("restored-{n}");
        let args = restore_args(&machine);
        d2.once_with_args(
            &restore_sc,
            &restore_sc.expected(),
            &machine,
            &format!("boundary {n} of {total_create}"),
            &args,
            json!({
                "at": "boundary",
                "capabilities": [MACHINE_CREATE_V1, MACHINE_STAGE_MACHINE_V1, MACHINE_START_V1],
                "nth": n,
            }),
        );
    }
    for row in &d2.rows {
        let fail = (row.verdict != "pass").then(|| row.verdict.clone());
        record(
            "restore-side create",
            &row.death,
            &row.outcome,
            &row.engine,
            fail,
        );
    }
    d2.h.kill();
    finished_slot.store(true, Ordering::Release);
    gate.finish();
}
