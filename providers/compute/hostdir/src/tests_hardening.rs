use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::workspace_fs::{EditOp, PatchEdit, PatchRequest, WorkspaceFsReply};
use sw_compute::{
    Clock, Deps, InstanceConfig, InstanceId, ManualClock, OperationContext, ProviderError,
    ProviderKind, RunDir,
};

use crate::fs_patch::apply_patch_failing_on;
use crate::{HostdirRegistry, KIND, factory_with_registry};

fn test_clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH))
}

pub(super) fn test_op() -> OperationContext {
    crate::tests::test_op()
}

pub(super) fn build_instance(
    registry: HostdirRegistry,
    config: serde_json::Value,
) -> sw_compute::Instance {
    let fac = factory_with_registry(registry).expect("factory");
    let cfg = InstanceConfig {
        id: InstanceId::new("local-dirs").expect("id"),
        kind: ProviderKind::new(KIND).expect("kind"),
        configuration: config,
    };
    (fac.build)(&fac, &cfg, &Deps::clock(test_clock())).expect("instance")
}

#[cfg(target_os = "linux")]
fn read_proc_start_time(pid: u32) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("proc stat");
    let (_, rest) = stat.rsplit_once(") ").expect("stat paren");
    rest.split_whitespace()
        .nth(19)
        .expect("starttime")
        .to_owned()
}

#[cfg(target_os = "macos")]
fn read_proc_start_time(pid: u32) -> String {
    crate::managed_services::read_proc_state_and_start_macos(pid)
        .expect("macOS ps start time")
        .1
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_boot_id() -> String {
    crate::managed_services::read_boot_id().expect("boot_id")
}

fn spawn_setsid_sleeper() -> std::process::Child {
    std::process::Command::new("sh")
        .args(["-c", "exec sleep 60"])
        .process_group(0)
        .spawn()
        .expect("spawn sleeper")
}

fn write_service_handle(
    svc_dir: &std::path::Path,
    slot_key: &str,
    pid: u32,
    start_time: &str,
    boot_id: &str,
) {
    let slot_dir = svc_dir.join(slot_key);
    std::fs::create_dir_all(&slot_dir).expect("slot dir");
    let body = json!({
        "invocation_id": format!("inv-{slot_key}"),
        "launch_key": "lk-1",
        "request_id": "req-1",
        "fence": 1,
        "pid": pid,
        "pgid": pid,
        "group_owned": true,
        "start_time": start_time,
        "boot_id": boot_id,
        "supervision_backend": "setsid",
        "unit_name": "",
        "state": "running"
    });
    std::fs::write(
        slot_dir.join("state.json"),
        serde_json::to_vec_pretty(&body).expect("json"),
    )
    .expect("write handle");
}

#[tokio::test(start_paused = true)]
async fn patch_rejects_file_parent_conflicts_and_duplicates_without_mutating() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::write(repo.join("a"), b"original-a").expect("write a");
    std::fs::write(repo.join("existing"), b"original-existing").expect("write existing");

    let reg =
        HostdirRegistry::open_with_service_state_dir(state, tmp.path().join("svc")).expect("reg");
    reg.enroll("p", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg, json!({}));
    let fs = inst.workspace_fs.as_ref().expect("fs");
    let op = test_op();

    // Creating `b` and `b/c` in the same batch must refuse before modifying `a`.
    let WorkspaceFsReply::Ok(conflict) = fs
        .patch(
            &op,
            PatchRequest {
                machine: "p".into(),
                root: RunDir::Home,
                edits: vec![
                    PatchEdit {
                        path: "a".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"mutated-a".to_vec(),
                            create_parents: false,
                            overwrite: true,
                        },
                    },
                    PatchEdit {
                        path: "b".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"file-b".to_vec(),
                            create_parents: false,
                            overwrite: false,
                        },
                    },
                    PatchEdit {
                        path: "b/c".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"file-c".to_vec(),
                            create_parents: true,
                            overwrite: false,
                        },
                    },
                ],
                return_before_bytes_limit: None,
                fsync: false,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("patch")
    else {
        panic!("expected Ok");
    };
    assert!(!conflict.applied);
    assert_eq!(conflict.error.expect("err").code, "invalid_edit");
    assert_eq!(std::fs::read(repo.join("a")).unwrap(), b"original-a");
    assert!(!repo.join("b").exists());

    // Deleting `existing` and creating `existing/c` must also refuse.
    let WorkspaceFsReply::Ok(del_conflict) = fs
        .patch(
            &op,
            PatchRequest {
                machine: "p".into(),
                root: RunDir::Home,
                edits: vec![
                    PatchEdit {
                        path: "a".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"mutated".to_vec(),
                            create_parents: false,
                            overwrite: true,
                        },
                    },
                    PatchEdit {
                        path: "existing".into(),
                        expected_sha256: None,
                        op: EditOp::DeleteFile,
                    },
                    PatchEdit {
                        path: "existing/c".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"child".to_vec(),
                            create_parents: true,
                            overwrite: false,
                        },
                    },
                ],
                return_before_bytes_limit: None,
                fsync: false,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("del conflict")
    else {
        panic!("expected Ok");
    };
    assert!(!del_conflict.applied);
    assert_eq!(std::fs::read(repo.join("a")).unwrap(), b"original-a");
    assert_eq!(
        std::fs::read(repo.join("existing")).unwrap(),
        b"original-existing"
    );

    // Duplicate target must refuse.
    let WorkspaceFsReply::Ok(dup) = fs
        .patch(
            &op,
            PatchRequest {
                machine: "p".into(),
                root: RunDir::Home,
                edits: vec![
                    PatchEdit {
                        path: "a".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"first".to_vec(),
                            create_parents: false,
                            overwrite: true,
                        },
                    },
                    PatchEdit {
                        path: "a".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"second".to_vec(),
                            create_parents: false,
                            overwrite: true,
                        },
                    },
                ],
                return_before_bytes_limit: None,
                fsync: false,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("dup")
    else {
        panic!("expected Ok");
    };
    assert!(!dup.applied);
    assert_eq!(dup.error.expect("err").code, "invalid_edit");
    assert_eq!(std::fs::read(repo.join("a")).unwrap(), b"original-a");
}

#[test]
fn patch_rolls_back_files_deletes_and_created_dirs_on_mid_batch_failure() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = std::fs::canonicalize(tmp.path()).expect("canon");
    std::fs::write(repo.join("a.txt"), b"before-a").expect("a");
    std::fs::write(repo.join("d.txt"), b"before-d").expect("d");

    let req = PatchRequest {
        machine: "p".into(),
        root: RunDir::Home,
        edits: vec![
            PatchEdit {
                path: "a.txt".into(),
                expected_sha256: None,
                op: EditOp::WriteFile {
                    content: b"after-a".to_vec(),
                    create_parents: false,
                    overwrite: true,
                },
            },
            PatchEdit {
                path: "d.txt".into(),
                expected_sha256: None,
                op: EditOp::DeleteFile,
            },
            PatchEdit {
                path: "newdir/sub/created.txt".into(),
                expected_sha256: None,
                op: EditOp::WriteFile {
                    content: b"created".to_vec(),
                    create_parents: true,
                    overwrite: false,
                },
            },
            PatchEdit {
                path: "z_fail.txt".into(),
                expected_sha256: None,
                op: EditOp::WriteFile {
                    content: b"never".to_vec(),
                    create_parents: false,
                    overwrite: false,
                },
            },
        ],
        return_before_bytes_limit: None,
        fsync: false,
        timeout: SignedDuration::from_secs(5),
    };

    let reply = apply_patch_failing_on(&repo, &repo, &req, &repo.join("z_fail.txt"));
    assert!(!reply.applied);
    assert!(reply.touched.is_empty());
    assert!(reply.error.is_some());
    assert_eq!(std::fs::read(repo.join("a.txt")).unwrap(), b"before-a");
    assert_eq!(std::fs::read(repo.join("d.txt")).unwrap(), b"before-d");
    assert!(!repo.join("newdir").exists());
    assert!(!repo.join("z_fail.txt").exists());
}

#[test]
fn managed_services_stop_on_detach_and_reconcile_orphans_on_open() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let svc_dir = tmp.path().join("svc");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::create_dir_all(&svc_dir).expect("svc_dir");
    let boot = read_boot_id();

    let mut owned = spawn_setsid_sleeper();
    let owned_start = read_proc_start_time(owned.id());
    write_service_handle(&svc_dir, "host:app:web", owned.id(), &owned_start, &boot);

    let mut foreign = spawn_setsid_sleeper();
    write_service_handle(
        &svc_dir,
        "host:app:foreign",
        foreign.id(),
        "9999999999999",
        &boot,
    );

    let reg =
        HostdirRegistry::open_with_service_state_dir(state.clone(), svc_dir.clone()).expect("open");
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    reg.detach("app").expect("detach");

    let owned_status = owned.wait().expect("owned killed");
    assert!(!owned_status.success());
    let owned_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(svc_dir.join("host:app:web/state.json")).unwrap())
            .expect("json");
    assert_eq!(owned_json["state"], "stopped");
    assert_eq!(owned_json["pid"], 0);

    assert!(
        foreign.try_wait().expect("try_wait foreign").is_none(),
        "foreign process with mismatched start_time must not be killed"
    );
    let _ = foreign.kill();
    let _ = foreign.wait();

    // Restart reconciliation kills orphan services whose machine is not enrolled.
    let mut orphan = spawn_setsid_sleeper();
    let orphan_start = read_proc_start_time(orphan.id());
    write_service_handle(
        &svc_dir,
        "ctx:dev:host:gone:api",
        orphan.id(),
        &orphan_start,
        &boot,
    );
    let _reopened =
        HostdirRegistry::open_with_service_state_dir(state, svc_dir.clone()).expect("reopen");
    let orphan_status = orphan.wait().expect("orphan killed");
    assert!(!orphan_status.success());
    let orphan_json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(svc_dir.join("ctx:dev:host:gone:api/state.json")).unwrap(),
    )
    .expect("json");
    assert_eq!(orphan_json["state"], "stopped");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn managed_services_escalates_sigterm_to_sigkill_and_respects_boot_id() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let svc_dir = tmp.path().join("svc");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::create_dir_all(&svc_dir).expect("svc_dir");
    let boot = read_boot_id();

    // Process ignoring SIGTERM must be escalated to SIGKILL.
    let mut stubborn = std::process::Command::new("sh")
        .args(["-c", "trap '' TERM; while :; do sleep 1; done"])
        .process_group(0)
        .spawn()
        .expect("spawn stubborn");
    let stubborn_start = read_proc_start_time(stubborn.id());
    write_service_handle(
        &svc_dir,
        "host:app:stubborn",
        stubborn.id(),
        &stubborn_start,
        &boot,
    );

    // Process whose handle records a stale boot_id must NOT be killed.
    let mut wrong_boot = spawn_setsid_sleeper();
    let wrong_boot_start = read_proc_start_time(wrong_boot.id());
    write_service_handle(
        &svc_dir,
        "host:app:wrongboot",
        wrong_boot.id(),
        &wrong_boot_start,
        "stale-boot-id",
    );

    let reg = HostdirRegistry::open_with_service_state_dir(state, svc_dir.clone()).expect("open");
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    reg.detach("app").expect("detach");

    let status = stubborn.wait().expect("stubborn killed");
    assert!(!status.success());
    let stubborn_json: serde_json::Value = serde_json::from_slice(
        &std::fs::read(svc_dir.join("host:app:stubborn/state.json")).unwrap(),
    )
    .expect("json");
    assert_eq!(stubborn_json["state"], "stopped");
    assert_eq!(stubborn_json["pid"], 0);

    assert!(
        wrong_boot
            .try_wait()
            .expect("try_wait wrong_boot")
            .is_none(),
        "process with mismatched boot_id must not be killed"
    );
    let _ = wrong_boot.kill();
    let _ = wrong_boot.wait();
}

#[cfg(target_os = "macos")]
#[test]
fn actuator_macos_handle_matches_hostdir_and_stops_on_detach() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let svc_dir = tmp.path().join("svc");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::create_dir_all(&svc_dir).expect("svc_dir");

    let actuator = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../families/machines/src/service_verbs/actuator.sh.inc");
    let out = std::process::Command::new("sh")
        .arg(&actuator)
        .args(["sleep", "60"])
        .env("SOMEWHERE_SVC_ACTION", "ensure")
        .env("SOMEWHERE_SVC_SLOT", "host:app:act")
        .env("SOMEWHERE_SVC_STATE_DIR", &svc_dir)
        .env("SOMEWHERE_SVC_FORCE_BACKEND", "setsid")
        .env("SOMEWHERE_SVC_REQUEST_ID", "req-act-1")
        .env("SOMEWHERE_SVC_LAUNCH_KEY", "lk-act-1")
        .env("SOMEWHERE_SVC_FENCE", "1")
        .env("SOMEWHERE_SVC_NEW_INVOCATION_ID", "inv-act-1")
        .env("SOMEWHERE_SVC_ENV_KEYS", "PATH")
        .output()
        .expect("run actuator.sh.inc");
    assert!(
        out.status.success(),
        "actuator failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let handle_path = svc_dir.join("host:app:act/state.json");
    let handle: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&handle_path).expect("read state.json"))
            .expect("parse state.json");
    let pid = u32::try_from(handle["pid"].as_u64().expect("pid")).expect("u32 pid");
    let raw_pid = rustix::process::Pid::from_raw(pid as i32).expect("Pid");
    assert!(pid > 1);
    assert_eq!(handle["boot_id"].as_str(), Some(read_boot_id().as_str()));
    assert_eq!(
        handle["start_time"].as_str(),
        Some(read_proc_start_time(pid).as_str())
    );
    assert!(
        rustix::process::test_kill_process(raw_pid).is_ok(),
        "launched process must be alive before detach"
    );

    let reg = HostdirRegistry::open_with_service_state_dir(state, svc_dir).expect("open");
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    reg.detach("app").expect("detach");

    assert!(
        rustix::process::test_kill_process(raw_pid).is_err(),
        "detach must actually terminate the process launched by actuator.sh.inc"
    );
    let stopped: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&handle_path).expect("read stopped"))
            .expect("parse stopped");
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(stopped["pid"], 0);
}

#[test]
fn detach_retains_tracking_when_persistence_fails_and_blocks_stale_gen() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let svc_dir = tmp.path().join("svc");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");

    let reg = HostdirRegistry::open_with_service_state_dir(state.clone(), svc_dir).expect("open");
    let entry = reg.enroll("race", &repo, None, &[]).expect("enroll");
    let gen1 = entry.generation;
    assert!(reg.register_pgid("race", gen1, 4_000_000));
    assert!(!reg.register_pgid("race", gen1 + 1, 4_000_001));
    assert_eq!(reg.active_pgid_count("race"), 1);

    // Re-enroll bumps generation; stale generation registration is refused.
    let entry2 = reg
        .enroll("race", &repo, Some("v2".into()), &[])
        .expect("re-enroll");
    assert!(entry2.generation > gen1);
    assert!(!reg.register_pgid("race", gen1, 4_000_002));

    // Persistence failure test (skip if running as root, since root bypasses mode 0555).
    if rustix::process::getuid().as_raw() != 0 {
        let orig_mode = std::fs::metadata(&state)
            .expect("meta")
            .permissions()
            .mode();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let err = reg
            .detach("race")
            .expect_err("detach must fail on read-only state");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(orig_mode))
            .expect("restore chmod");
        assert!(matches!(err, ProviderError::Failed { .. }));
        assert!(reg.get("race").is_some());
        assert!(!reg.is_closing("race"));
        assert_eq!(reg.active_pgid_count("race"), 1);
    }
}
