//! Wave 1 R6 regression tests for `machine.service.*`:
//! - Item 7: `machine.service.ready.v1` fails closed on unhydrated `_arguments_artifact`.
//! - Item 8: failing `systemctl --user is-enabled` makes `inspect` return `state: "unknown"` and
//!   `stop` fail closed (`SW_SERVICE_STOP_FAILED`), while `LoadState=not-found` stays `absent`.

#![allow(
    clippy::disallowed_methods,
    reason = "integration test exercises real local POSIX sh service actuator and sqlite store"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::{Value, json};
use sw_compute::{
    Allocation, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory, Instance,
    InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, LifecycleAction,
    LookupContext, MachineState, ManualClock, OperationContext, PageCoverage, Persistence,
    Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply,
    RunRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_family_machines::{Settings, register, service_verbs};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, Disposition, DynamicFeed, EffectFuture, FoldSpec,
    Intent, IntentKey, KernelConfig, Observation, OperationState, Principal, ProviderClass, RngIds,
    SchemaDoc, TerminalKind, ViewDecl,
};

#[derive(Debug)]
struct CountingShellGuest {
    path_override: Option<String>,
    run_count: Arc<AtomicUsize>,
    isolated_home: tempfile::TempDir,
    /// When true, the next `SOMEWHERE_SVC_ACTION=stop` returns `OutcomeUnknown` so the kernel exercises
    /// `ServiceStop::reconcile` against the real actuator `inspect` output.
    fail_next_stop_unknown: AtomicBool,
}

impl CountingShellGuest {
    fn new(path_override: Option<String>, run_count: Arc<AtomicUsize>) -> Self {
        Self {
            path_override,
            run_count,
            isolated_home: tempfile::tempdir().expect("isolated home tempdir"),
            fail_next_stop_unknown: AtomicBool::new(false),
        }
    }
}

impl Inventory for CountingShellGuest {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId("res_svc1".into()),
                    name: "svc-1".into(),
                    external_id: None,
                    state: MachineState::Running,
                    generation: ResourceGeneration(1),
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(4096),
                    actions: LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: BTreeMap::new(),
                }],
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Executor for CountingShellGuest {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        self.run_count.fetch_add(1, Ordering::SeqCst);
        let trigger_unknown = request.env.get("SOMEWHERE_SVC_ACTION").map(String::as_str)
            == Some("stop")
            && self.fail_next_stop_unknown.swap(false, Ordering::SeqCst);
        let operation = op.attempt.operation;
        Box::pin(async move {
            if trigger_unknown {
                return Err(ProviderError::OutcomeUnknown {
                    action: sw_compute::Action::new("machine.service.stop.v1"),
                    operation,
                    cause: "injected stop transport drop to exercise reconcile".into(),
                });
            }
            let (program, args) =
                request
                    .argv
                    .split_first()
                    .ok_or_else(|| ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: "empty argv".into(),
                    })?;
            let mut cmd = Command::new(program);
            cmd.args(args);
            cmd.env("HOME", self.isolated_home.path());
            cmd.env("XDG_CONFIG_HOME", self.isolated_home.path().join(".config"));
            cmd.env("XDG_RUNTIME_DIR", self.isolated_home.path().join("run"));
            if let Some(ref path) = self.path_override {
                cmd.env("PATH", path);
            }
            for (k, v) in &request.env {
                cmd.env(k, v);
            }
            let out = cmd.output().map_err(|e| ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: e.to_string(),
            })?;
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(out.stdout),
                ExecChunk::Stderr(out.stderr),
                ExecChunk::Exit(out.status.code().unwrap_or(1)),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "local".into(),
                    native: json!({}),
                },
            })
        })
    }
}

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"svc-r6"}"#).expect("digest"),
    }
}

fn register_claims_view(composer: &mut Composer) {
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(service_verbs::ENSURE).expect("cap"),
        rows: "/claims".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        partition: Default::default(),
    });
}

fn open_test_daemon(
    db_path: &std::path::Path,
    guest: Arc<CountingShellGuest>,
    seed: u64,
) -> sw_core::Started {
    let mut inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Container,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: Vec::new(),
                channel: false,
            },
            build: Arc::new(|_, _, _| unreachable!()),
        },
    );
    inst.inventory = Some(guest.clone());
    inst.executor = Some(guest);
    let mut composer = Composer::new();
    composer.instance(inst);
    register(
        &mut composer,
        &Settings {
            host: "local".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");
    register_claims_view(&mut composer);
    let comp = composer.compose(1).expect("compose");
    driver::open(
        &comp,
        Open {
            path: db_path,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T10:00:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open")
}

async fn run_intent(
    daemon: &Daemon,
    me: &Principal,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
) -> sw_kernel::ResultRecorded {
    let op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context,
        })
        .await
        .expect("submit")
        .operation();
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record.result.expect("result");
        }
        tokio::task::yield_now().await;
    }
    panic!("op {key} did not settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ready_fails_closed_on_unhydrated_arguments_artifact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-unhydrated");
    let db_path = dir.path().join("forged-unhydrated.db");
    let runs = Arc::new(AtomicUsize::new(0));
    let guest = Arc::new(CountingShellGuest::new(None, runs.clone()));
    let started = open_test_daemon(&db_path, guest, 71);
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // Ensure a service with > 3 KiB env payload so kernel spills arguments to `_arguments_artifact`.
    let big_val = "x".repeat(4096);
    let ens = run_intent(
        &daemon,
        &me,
        "ens-big-args",
        service_verbs::ENSURE,
        json!({
            "machine": "local/svc-1",
            "slot": "web",
            "argv": ["sleep", "30"],
            "ready_argv": ["sh", "-c", "test -n \"$BIG_SECRET\""],
            "env": { "BIG_SECRET": big_val },
            "state_dir": state_dir.display().to_string(),
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ens.state, TerminalKind::Succeeded, "err={:?}", ens.error);
    let pid = ens.output["pid"].as_u64();

    // Corrupt/remove the spilled artifact row in SQLite so `daemon.operation(ensure_op)` leaves
    // `_arguments_artifact` unhydrated!
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        let deleted = conn
            .execute("DELETE FROM artifacts", [])
            .expect("delete artifacts");
        assert!(deleted > 0, "expected spilled arguments artifact in SQLite");
    }

    let runs_before = runs.load(Ordering::SeqCst);
    let ready = run_intent(
        &daemon,
        &me,
        "ready-unhydrated",
        service_verbs::READY,
        json!({
            "machine": "local/svc-1",
            "slot": "web"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        ready.state,
        TerminalKind::Failed,
        "ready.v1 MUST fail closed when _arguments_artifact cannot be hydrated"
    );
    let err = ready.error.expect("error");
    assert_eq!(err.reason.as_str(), "SW_SERVICE_SPEC_INVALID");
    assert!(
        err.message.contains("could not be hydrated"),
        "unexpected message: {}",
        err.message
    );
    assert_eq!(
        runs.load(Ordering::SeqCst),
        runs_before,
        "ready.v1 MUST NOT invoke guest command when arguments artifact failed to hydrate"
    );

    if let Some(p) = pid {
        let _ = Command::new("kill").args(["-9", &p.to_string()]).status();
    }
    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn systemd_is_enabled_failure_returns_unknown_and_stop_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-sd-err");
    let fake_bin = dir.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).expect("mkdir fake-bin");

    // 1. Loaded inactive unit where `systemctl --user is-enabled` fails (exits 1, prints nothing).
    let systemctl_path = fake_bin.join("systemctl");
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) printf 'LoadState=loaded\nActiveState=inactive\nMainPID=0\n' ;;
  *"show -p ActiveState"*) echo "inactive" ;;
  *"show -p MainPID"*) echo "0" ;;
  *"is-enabled"*) exit 1 ;;
  *"is-active"*) exit 3 ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("write fake systemctl");
    std::fs::set_permissions(&systemctl_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake systemctl");

    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let guest = Arc::new(CountingShellGuest::new(
        Some(format!("{}:{host_path}", fake_bin.display())),
        Arc::new(AtomicUsize::new(0)),
    ));
    let started = open_test_daemon(&dir.path().join("forged-sd-err.db"), guest, 81);
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    let ins = run_intent(
        &daemon,
        &me,
        "ins-is-enabled-err",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "ghost",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins.state, TerminalKind::Succeeded, "err={:?}", ins.error);
    assert_eq!(
        ins.output["state"],
        json!("unknown"),
        "failing is-enabled on loaded unit MUST report state=unknown, not absent: {:?}",
        ins.output
    );

    let stop = run_intent(
        &daemon,
        &me,
        "stop-is-enabled-err",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "ghost",
            "grace_seconds": 1,
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        stop.state,
        TerminalKind::Failed,
        "stop MUST fail closed when is-enabled returns empty/error on loaded unit: {:?}",
        stop.output
    );
    assert_eq!(
        stop.error.expect("err").reason.as_str(),
        "SW_SERVICE_STOP_FAILED"
    );

    // 2. When LoadState=not-found, inspect reports `absent` and stop succeeds even if is-enabled fails.
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) printf 'LoadState=not-found\nActiveState=inactive\nMainPID=0\n' ;;
  *"show -p ActiveState"*) echo "inactive" ;;
  *"show -p MainPID"*) echo "0" ;;
  *"is-enabled"*) exit 1 ;;
  *"is-active"*) exit 3 ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("rewrite fake systemctl");

    let ins_nf = run_intent(
        &daemon,
        &me,
        "ins-not-found",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "ghost",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins_nf.state, TerminalKind::Succeeded);
    assert_eq!(ins_nf.output["state"], json!("absent"));

    let stop_nf = run_intent(
        &daemon,
        &me,
        "stop-not-found",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "ghost",
            "grace_seconds": 1,
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        stop_nf.state,
        TerminalKind::Succeeded,
        "LoadState=not-found unit must stop cleanly: {:?}",
        stop_nf.error
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_force_backend_refused_and_valid_handle_systemd_reconcile_stays_unknown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("svc-r7-valid-handle");
    let fake_bin = dir.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).expect("mkdir fake-bin");

    // Fake systemctl: loaded inactive unit whose `is-enabled` fails (exit 1, empty output).
    let systemctl_path = fake_bin.join("systemctl");
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) printf 'LoadState=loaded\nActiveState=inactive\nMainPID=0\n' ;;
  *"show -p ActiveState"*) echo "inactive" ;;
  *"show -p MainPID"*) echo "0" ;;
  *"show -p ExecMainStatus"*) echo "0" ;;
  *"is-enabled"*) exit 1 ;;
  *"is-active"*) exit 3 ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("write fake systemctl");
    std::fs::set_permissions(&systemctl_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake systemctl");

    // 1. Direct actuator check: invalid AND explicitly empty SOMEWHERE_SVC_FORCE_BACKEND exit 43 with
    //    invalid_backend JSON.
    for bad_be in ["posix", ""] {
        let raw = Command::new("sh")
            .args(["-c", service_verbs::SERVICE_ACTUATOR_SCRIPT])
            .env("SOMEWHERE_SVC_ACTION", "inspect")
            .env("SOMEWHERE_SVC_SLOT", "web")
            .env("SOMEWHERE_SVC_STATE_DIR", state_dir.display().to_string())
            .env("SOMEWHERE_SVC_FORCE_BACKEND", bad_be)
            .env("HOME", dir.path())
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .output()
            .expect("run actuator");
        assert_eq!(
            raw.status.code(),
            Some(43),
            "SOMEWHERE_SVC_FORCE_BACKEND={bad_be:?} must exit 43"
        );
        let raw_json: Value = serde_json::from_slice(&raw.stdout).expect("invalid_backend json");
        assert_eq!(raw_json["error"], json!("invalid_backend"));
    }

    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let runs = Arc::new(AtomicUsize::new(0));
    let guest = Arc::new(CountingShellGuest::new(
        Some(format!("{}:{host_path}", fake_bin.display())),
        runs.clone(),
    ));
    let started = open_test_daemon(&dir.path().join("forged-r7-svc.db"), guest.clone(), 88);
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 2. Rust verbs refuse invalid `force_backend` with SW_SERVICE_SPEC_INVALID without exec!
    let runs_before = runs.load(Ordering::SeqCst);
    for (k, cap, extra) in [
        (
            "bad-be-ens",
            service_verbs::ENSURE,
            json!({"argv": ["sleep", "5"]}),
        ),
        ("bad-be-ins", service_verbs::INSPECT, json!({})),
        ("bad-be-stp", service_verbs::STOP, json!({})),
    ] {
        let mut args = json!({
            "machine": "local/svc-1",
            "slot": "web",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "posix"
        });
        if let (Some(dst), Some(src)) = (args.as_object_mut(), extra.as_object()) {
            for (ek, ev) in src {
                dst.insert(ek.clone(), ev.clone());
            }
        }
        let res = run_intent(&daemon, &me, k, cap, args, ContextId::default()).await;
        assert_eq!(
            res.state,
            TerminalKind::Failed,
            "{cap} must refuse invalid force_backend"
        );
        assert_eq!(
            res.error.expect("err").reason.as_str(),
            "SW_SERVICE_SPEC_INVALID"
        );
    }
    assert_eq!(
        runs.load(Ordering::SeqCst),
        runs_before,
        "invalid force_backend must be refused in Rust before spawning guest shell"
    );

    // 3. Valid systemd handle where `is-enabled` fails -> inspect reports `state: "unknown"` AND
    //    `ServiceStop::reconcile` returns `Disposition::Unknown` (OutcomeUnknown, not Completed!).
    let slot_dir = state_dir.join("sdslot");
    std::fs::create_dir_all(&slot_dir).expect("mkdir slot_dir");
    std::fs::write(
        slot_dir.join("state.json"),
        serde_json::to_vec(&json!({
            "invocation_id": "inv_valid_1",
            "launch_key": "lkey_1",
            "request_id": "req_1",
            "fence": 1,
            "pid": 0,
            "pgid": 0,
            "group_owned": false,
            "start_time": "0",
            "boot_id": "boot-1",
            "supervision_backend": "systemd",
            "unit_name": "sw-svc-sdslot.service",
            "state": "stopped"
        }))
        .unwrap(),
    )
    .expect("write valid state.json");

    let ins = run_intent(
        &daemon,
        &me,
        "ins-valid-handle-sd-err",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "sdslot",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins.state, TerminalKind::Succeeded);
    assert_eq!(
        ins.output["state"],
        json!("unknown"),
        "valid systemd handle with failing is-enabled must inspect as unknown: {:?}",
        ins.output
    );

    // Inject OutcomeUnknown on stop run so kernel invokes ServiceStop::reconcile:
    // reconcile MUST NOT complete as stopped while is-enabled fails!
    guest.fail_next_stop_unknown.store(true, Ordering::SeqCst);
    let rec_stop = run_intent(
        &daemon,
        &me,
        "stop-reconcile-sd-err",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "sdslot",
            "grace_seconds": 1,
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        rec_stop.state,
        TerminalKind::OutcomeUnknown,
        "stop reconcile must stay Unknown when valid-handle is-enabled fails: {:?}",
        rec_stop
    );

    // 3b. Valid systemd handle where `show -p LoadState` exits 1 while `is-enabled` prints
    //     `disabled` -> inspect MUST return `state: "unknown"` AND `ServiceStop::reconcile` MUST
    //     return `OutcomeUnknown` (NOT `Completed`!). Use a separate slot `sdslot2` since `sdslot`
    //     keeps its Lease from the unresolved `OutcomeUnknown` above (F192).
    let slot2_dir = state_dir.join("sdslot2");
    std::fs::create_dir_all(&slot2_dir).expect("mkdir slot2_dir");
    std::fs::write(
        slot2_dir.join("state.json"),
        serde_json::to_vec(&json!({
            "invocation_id": "inv_valid_2",
            "launch_key": "lkey_2",
            "request_id": "req_2",
            "fence": 1,
            "pid": 0,
            "pgid": 0,
            "group_owned": false,
            "start_time": "0",
            "boot_id": "boot-1",
            "supervision_backend": "systemd",
            "unit_name": "sw-svc-sdslot2.service",
            "state": "stopped"
        }))
        .unwrap(),
    )
    .expect("write valid state.json for sdslot2");
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) exit 1 ;;
  *"show -p ActiveState"*) echo "inactive" ;;
  *"show -p MainPID"*) echo "0" ;;
  *"show -p ExecMainStatus"*) echo "0" ;;
  *"is-enabled"*) echo "disabled" ;;
  *"is-active"*) exit 3 ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("rewrite fake systemctl for LoadState failure");
    let ins_load_err = run_intent(
        &daemon,
        &me,
        "ins-valid-handle-loadstate-err",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "sdslot2",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins_load_err.state, TerminalKind::Succeeded);
    assert_eq!(
        ins_load_err.output["state"],
        json!("unknown"),
        "valid systemd handle with failing show -p LoadState must inspect as unknown even when is-enabled prints disabled: {:?}",
        ins_load_err.output
    );
    guest.fail_next_stop_unknown.store(true, Ordering::SeqCst);
    let rec_stop_load_err = run_intent(
        &daemon,
        &me,
        "stop-reconcile-loadstate-err",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "sdslot2",
            "grace_seconds": 1,
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        rec_stop_load_err.state,
        TerminalKind::OutcomeUnknown,
        "stop reconcile must stay Unknown when show -p LoadState fails: {:?}",
        rec_stop_load_err
    );

    // 3c. Missing-handle systemd `inspect` with missing `LoadState=` line:
    //     - ActiveState=active + MainPID=1234 -> `state == "running"`, `alive == true` (no boot_enabled).
    //     - ActiveState=inactive + MainPID=0  -> `state == "unknown"`, `alive == false`.
    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) printf 'ActiveState=active\nMainPID=1234\n' ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("rewrite fake systemctl for missing LoadState active");
    let ins_mh_active = run_intent(
        &daemon,
        &me,
        "ins-mh-active-no-loadstate",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "mh-active",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins_mh_active.state, TerminalKind::Succeeded);
    assert_eq!(
        ins_mh_active.output["state"],
        json!("running"),
        "missing-handle active unit without LoadState must report running: {:?}",
        ins_mh_active.output
    );
    assert_eq!(ins_mh_active.output["alive"], json!(true));
    assert_eq!(ins_mh_active.output["pid"], json!(1234));
    assert!(
        ins_mh_active.output.get("boot_enabled").is_none(),
        "running missing-handle response must omit boot_enabled: {:?}",
        ins_mh_active.output
    );

    std::fs::write(
        &systemctl_path,
        r#"#!/bin/sh
case "$*" in
  *"show -p LoadState"*) printf 'ActiveState=inactive\nMainPID=0\n' ;;
  *"is-enabled"*) echo "disabled" ;;
  *) exit 0 ;;
esac
"#,
    )
    .expect("rewrite fake systemctl for missing LoadState inactive");
    let ins_mh_inactive = run_intent(
        &daemon,
        &me,
        "ins-mh-inactive-no-loadstate",
        service_verbs::INSPECT,
        json!({
            "machine": "local/svc-1",
            "slot": "mh-inactive",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "systemd"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(ins_mh_inactive.state, TerminalKind::Succeeded);
    assert_eq!(
        ins_mh_inactive.output["state"],
        json!("unknown"),
        "missing-handle inactive unit without LoadState must report unknown: {:?}",
        ins_mh_inactive.output
    );
    assert_eq!(ins_mh_inactive.output["alive"], json!(false));

    // 4. Entry-zombie PID in setsid state.json settles cleanly via wait_reap_if_zombie on stop!
    let mut child = Command::new("sh")
        .args(["-c", "exit 0"])
        .spawn()
        .expect("spawn short child");
    let zpid = child.id();
    // Wait briefly until child enters zombie state Z (before we reap it!).
    let mut start_time = String::new();
    for _ in 0..100_000 {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{zpid}/stat"))
            && let Some((_, rest)) = stat.rsplit_once(") ")
        {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.first().copied() == Some("Z") && parts.len() >= 20 {
                start_time = parts[19].to_owned();
                break;
            }
        }
        std::thread::yield_now();
    }
    assert!(!start_time.is_empty(), "child must reach zombie state Z");
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown-boot".into());
    let zslot_dir = state_dir.join("zslot");
    std::fs::create_dir_all(&zslot_dir).expect("mkdir zslot");
    std::fs::write(
        zslot_dir.join("state.json"),
        serde_json::to_vec_pretty(&json!({
            "invocation_id": "inv_z_1",
            "launch_key": "lkey_z",
            "request_id": "req_z",
            "fence": 1,
            "pid": zpid,
            "pgid": zpid,
            "group_owned": true,
            "start_time": start_time,
            "boot_id": boot_id,
            "supervision_backend": "setsid",
            "unit_name": "",
            "state": "running"
        }))
        .unwrap(),
    )
    .expect("write zslot state.json");
    // Reap the zombie from a background thread shortly after stop starts while stop_owned's entry
    // wait_reap_if_zombie is polling, proving stop waits for reap before returning!
    let reaper = std::thread::spawn(move || {
        let _ = Command::new("sh").args(["-c", "sleep 0.04"]).status();
        let _ = child.wait();
    });
    let zstop = run_intent(
        &daemon,
        &me,
        "stop-entry-zombie",
        service_verbs::STOP,
        json!({
            "machine": "local/svc-1",
            "slot": "zslot",
            "state_dir": state_dir.display().to_string(),
            "force_backend": "setsid"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        zstop.state,
        TerminalKind::Succeeded,
        "err={:?}",
        zstop.error
    );
    assert_eq!(
        zstop.output["outcome"],
        json!("already_stopped"),
        "entry-zombie handle must parse cleanly and run stop_owned: {:?}",
        zstop.output
    );
    let kill_alive = Command::new("kill")
        .args(["-0", &zpid.to_string()])
        .status()
        .is_ok_and(|s| s.success());
    assert!(
        !kill_alive,
        "entry-zombie PID must be reaped before stop returns"
    );
    let _ = reaper.join();

    daemon.stop();
    let _ = started.thread.join();
}
