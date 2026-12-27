#![allow(
    clippy::disallowed_methods,
    reason = "integration test exercises real local POSIX sh service actuator across process-isolated machines"
)]
//! Phase 1 Commit 2 tests: per-machine host service slot scoping for `Isolation::Process`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;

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
struct SharedHostGuest {
    path_override: Option<String>,
    current_dir: Option<std::path::PathBuf>,
    shared_home: tempfile::TempDir,
}

impl Default for SharedHostGuest {
    fn default() -> Self {
        Self {
            path_override: None,
            current_dir: None,
            shared_home: tempfile::tempdir().expect("shared home tempdir"),
        }
    }
}

impl Inventory for SharedHostGuest {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            let make_res = |id: &str, name: &str| Resource {
                id: ResourceId(id.into()),
                name: name.into(),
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
            };
            Ok(InventoryPage {
                resources: vec![make_res("res_fea", "fe-a"), make_res("res_feb", "fe-b")],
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

impl Executor for SharedHostGuest {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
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
            cmd.env("HOME", self.shared_home.path());
            cmd.env("XDG_CONFIG_HOME", self.shared_home.path().join(".config"));
            cmd.env("XDG_RUNTIME_DIR", self.shared_home.path().join("run"));
            for (k, v) in &request.env {
                cmd.env(k, v);
            }
            if let Some(ref path) = self.path_override {
                cmd.env("PATH", path);
            }
            if let Some(ref cwd) = self.current_dir {
                cmd.current_dir(cwd);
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
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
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

fn open_daemon(
    dir: &std::path::Path,
    db_name: &str,
    seed: u64,
    guest: Arc<SharedHostGuest>,
) -> (sw_core::Started, Daemon, Principal) {
    let mut inst = Instance::new(
        InstanceId::new("local").expect("id"),
        &Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::new(),
            class: ProviderClass::EvidenceOnly,
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Process,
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
    let started = driver::open(
        &comp,
        Open {
            path: &dir.join(db_name),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: Arc::new(ManualClock::new(
                "2026-12-26T23:00:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    (started, daemon, me)
}

async fn run_intent(
    daemon: &Daemon,
    me: &Principal,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
) -> sw_kernel::ResultRecorded {
    let mut changes = daemon.feed().changes();
    let submitted = daemon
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
        .expect("submit");
    loop {
        if let Some(read) = daemon.operation(submitted.operation()).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record.result.expect("result");
        }
        if changes.changed().await.is_err() {
            panic!("operation {key} did not settle");
        }
    }
}

fn pid_alive(pid: u64) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn scoped_slot_key_is_injective_across_context_machine_slot_and_isolation() {
    let default = ContextId::default();
    let acme = ContextId::new("acme").expect("acme");
    let personal = ContextId::new("personal").expect("personal");

    // Non-Process isolations preserve slot_key() identically.
    assert_eq!(
        service_verbs::scoped_slot_key(&default, "fe-a", "web", Isolation::Container).expect("key"),
        "web"
    );
    assert_eq!(
        service_verbs::scoped_slot_key(&default, "fe-a", "web", Isolation::Vm).expect("key"),
        service_verbs::slot_key(&default, "web")
    );
    assert_eq!(
        service_verbs::scoped_slot_key(&acme, "fe-a", "web", Isolation::Container).expect("key"),
        "ctx:acme:web"
    );
    assert_eq!(
        service_verbs::scoped_slot_key(&acme, "fe-a", "web", Isolation::Vm).expect("key"),
        service_verbs::slot_key(&acme, "web")
    );

    // Process isolation scopes by machine in both default and non-default contexts.
    assert_eq!(
        service_verbs::scoped_slot_key(&default, "fe-a", "web", Isolation::Process).expect("key"),
        "host:fe-a:web"
    );
    assert_eq!(
        service_verbs::scoped_slot_key(&default, "fe-b", "web", Isolation::Process).expect("key"),
        "host:fe-b:web"
    );
    assert_eq!(
        service_verbs::scoped_slot_key(&acme, "fe-a", "web", Isolation::Process).expect("key"),
        "ctx:acme:host:fe-a:web"
    );

    // Exhaustive injectivity across (context, machine, slot, Process-vs-non-Process).
    let mut seen = BTreeSet::new();
    for ctx in [&default, &acme, &personal] {
        for slot in ["web", "api", "host", "ctx"] {
            let non_proc = service_verbs::scoped_slot_key(ctx, "fe-a", slot, Isolation::Container)
                .expect("non-proc key");
            assert!(
                seen.insert(non_proc),
                "collision for non-Process {ctx}/{slot}"
            );
            for machine in ["fe-a", "fe-b", "host", "ctx"] {
                let proc_key =
                    service_verbs::scoped_slot_key(ctx, machine, slot, Isolation::Process)
                        .expect("proc key");
                assert!(
                    seen.insert(proc_key),
                    "collision for Process {ctx}/{machine}/{slot}"
                );
            }
        }
    }
}

#[test]
fn scoped_slot_key_refuses_invalid_machine_and_slot_without_panicking() {
    let default = ContextId::default();
    for bad in ["local/fe-a", "a:b", ".", "..", ""] {
        let err = service_verbs::scoped_slot_key(&default, bad, "web", Isolation::Process)
            .expect_err("invalid machine name must return Err");
        assert_eq!(
            err.reason,
            sw_family_machines::reason::SW_MACHINE_NAME_INVALID
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_verbs_refuse_dot_and_dotdot_machine_names_without_panicking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let guest = Arc::new(SharedHostGuest::default());
    let (started, daemon, me) = open_daemon(dir.path(), "dot-refuse.db", 202, guest);
    let default = ContextId::default();

    for bad_machine in ["local/.", "local/.."] {
        let ins = run_intent(
            &daemon,
            &me,
            &format!("ins-{bad_machine}"),
            service_verbs::INSPECT,
            json!({"machine": bad_machine, "slot": "web"}),
            default.clone(),
        )
        .await;
        assert_eq!(ins.state, TerminalKind::Failed);
        assert_eq!(
            ins.error.as_ref().map(|e| e.reason.as_str()),
            Some(sw_family_machines::reason::SW_MACHINE_NAME_INVALID.as_str()),
            "inspect {bad_machine}: {:?}",
            ins.error
        );

        let ens = run_intent(
            &daemon,
            &me,
            &format!("ens-{bad_machine}"),
            service_verbs::ENSURE,
            json!({"machine": bad_machine, "slot": "web", "argv": ["true"]}),
            default.clone(),
        )
        .await;
        assert_eq!(ens.state, TerminalKind::Failed);
        assert_eq!(
            ens.error.as_ref().map(|e| e.reason.as_str()),
            Some(sw_family_machines::reason::SW_MACHINE_NAME_INVALID.as_str()),
            "ensure {bad_machine}: {:?}",
            ens.error
        );

        let stp = run_intent(
            &daemon,
            &me,
            &format!("stp-{bad_machine}"),
            service_verbs::STOP,
            json!({"machine": bad_machine, "slot": "web"}),
            default.clone(),
        )
        .await;
        assert_eq!(stp.state, TerminalKind::Failed);
        assert_eq!(
            stp.error.as_ref().map(|e| e.reason.as_str()),
            Some(sw_family_machines::reason::SW_MACHINE_NAME_INVALID.as_str()),
            "stop {bad_machine}: {:?}",
            stp.error
        );
    }

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relative_cwd_is_resolved_once_without_doubling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let enrolled_root = dir.path().join("enrolled");
    let subdir = enrolled_root.join("subdir");
    std::fs::create_dir_all(&subdir).expect("create subdir");
    let expected_pwd = std::fs::canonicalize(&subdir).expect("canon subdir");
    let pwd_fifo = dir.path().join("service.pwd.fifo");
    let mkfifo_status = std::process::Command::new("mkfifo")
        .arg(&pwd_fifo)
        .status()
        .expect("run mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed: {mkfifo_status}");
    let state_dir = dir.path().join("rel-cwd-state");
    let state_str = state_dir.display().to_string();

    let guest = Arc::new(SharedHostGuest {
        current_dir: Some(enrolled_root),
        ..SharedHostGuest::default()
    });
    let (started, daemon, me) = open_daemon(dir.path(), "rel-cwd.db", 203, guest);
    let default = ContextId::default();

    let ens = run_intent(
        &daemon,
        &me,
        "rel-cwd-ens",
        service_verbs::ENSURE,
        json!({
            "machine": "local/fe-a",
            "slot": "web",
            "cwd": "subdir",
            "argv": ["sh", "-c", format!("pwd -P > '{}' && exec sleep 30", pwd_fifo.display())],
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        default.clone(),
    )
    .await;
    assert_eq!(ens.state, TerminalKind::Succeeded, "err={:?}", ens.error);

    let read_fifo = pwd_fifo.clone();
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): bounded wait for setsid service pwd over FIFO
    let recorded = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(move || std::fs::read_to_string(&read_fifo)),
    )
    .await
    .expect("timed out waiting for service pwd over fifo")
    .expect("join fifo read")
    .expect("read service pwd fifo")
    .trim()
    .to_owned();
    assert_eq!(
        recorded,
        expected_pwd.display().to_string(),
        "service cwd must be <root>/subdir, not doubled"
    );

    let run_sh = std::fs::read_to_string(state_dir.join("host:fe-a:web/run.sh")).expect("run.sh");
    assert!(
        run_sh.contains(&format!("cd '{}'", expected_pwd.display())),
        "run.sh should cd to absolute resolved cwd: {run_sh}"
    );

    let _ = run_intent(
        &daemon,
        &me,
        "rel-cwd-stop",
        service_verbs::STOP,
        json!({"machine": "local/fe-a", "slot": "web", "state_dir": state_str, "force_backend": "setsid"}),
        default,
    )
    .await;

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_machines_sharing_home_and_state_dir_isolate_service_slots_and_claims() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("shared-svc-state");
    let state_str = state_dir.display().to_string();
    let guest = Arc::new(SharedHostGuest::default());
    let (started, daemon, me) = open_daemon(dir.path(), "proc-iso.db", 101, guest);
    let default = ContextId::default();
    let acme = ContextId::new("acme").expect("acme");

    let ens_a = run_intent(
        &daemon,
        &me,
        "proc-ens-a",
        service_verbs::ENSURE,
        json!({
            "machine": "local/fe-a",
            "slot": "web",
            "argv": ["sh", "-c", "echo fe-a-log; exec sleep 60"],
            "ready_argv": ["sh", "-c", "printf '{\"ok\":true,\"machine\":\"fe-a\"}'"],
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        default.clone(),
    )
    .await;
    assert_eq!(
        ens_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_a.error
    );
    let pid_a = ens_a.output["pid"].as_u64().expect("pid_a");
    let inv_a = ens_a.output["invocation_id"]
        .as_str()
        .expect("inv_a")
        .to_owned();
    assert_eq!(ens_a.output["slot"], json!("web"));
    assert_eq!(
        ens_a.output["claims"][0]["subject"],
        json!("local/fe-a/slot/host:fe-a:web")
    );

    let ens_b = run_intent(
        &daemon,
        &me,
        "proc-ens-b",
        service_verbs::ENSURE,
        json!({
            "machine": "local/fe-b",
            "slot": "web",
            "argv": ["sh", "-c", "echo fe-b-log; exec sleep 60"],
            "ready_argv": ["sh", "-c", "printf '{\"ok\":true,\"machine\":\"fe-b\"}'"],
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        default.clone(),
    )
    .await;
    assert_eq!(
        ens_b.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_b.error
    );
    let pid_b = ens_b.output["pid"].as_u64().expect("pid_b");
    let inv_b = ens_b.output["invocation_id"]
        .as_str()
        .expect("inv_b")
        .to_owned();
    assert_eq!(ens_b.output["slot"], json!("web"));
    assert_eq!(
        ens_b.output["claims"][0]["subject"],
        json!("local/fe-b/slot/host:fe-b:web")
    );

    assert_ne!(pid_a, pid_b);
    assert_ne!(inv_a, inv_b);
    assert!(state_dir.join("host:fe-a:web/state.json").exists());
    assert!(state_dir.join("host:fe-b:web/state.json").exists());
    assert!(state_dir.join("host:fe-a:web/host:fe-a:web.log").exists());
    assert!(state_dir.join("host:fe-b:web/host:fe-b:web.log").exists());

    // Non-default context on fe-a gets ctx:acme:host:fe-a:web without colliding.
    let ens_acme_a = run_intent(
        &daemon,
        &me,
        "proc-ens-acme-a",
        service_verbs::ENSURE,
        json!({
            "machine": "local/fe-a",
            "slot": "web",
            "argv": ["sh", "-c", "echo acme-fe-a-log; exec sleep 60"],
            "state_dir": state_str,
            "force_backend": "setsid"
        }),
        acme.clone(),
    )
    .await;
    assert_eq!(
        ens_acme_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_acme_a.error
    );
    let pid_acme_a = ens_acme_a.output["pid"].as_u64().expect("pid_acme_a");
    assert_ne!(pid_acme_a, pid_a);
    assert_ne!(pid_acme_a, pid_b);
    assert_eq!(
        ens_acme_a.output["claims"][0]["subject"],
        json!("local/fe-a/slot/ctx:acme:host:fe-a:web")
    );
    assert!(state_dir.join("ctx:acme:host:fe-a:web/state.json").exists());

    // inspect and ready resolve each machine's own scoped slot and serves claim.
    let ins_a = run_intent(
        &daemon,
        &me,
        "proc-ins-a",
        service_verbs::INSPECT,
        json!({"machine": "local/fe-a", "slot": "web", "state_dir": state_str, "force_backend": "setsid"}),
        default.clone(),
    )
    .await;
    assert_eq!(ins_a.state, TerminalKind::Succeeded);
    assert_eq!(ins_a.output["alive"], json!(true));
    assert_eq!(ins_a.output["invocation_id"], json!(inv_a));

    let ready_a = run_intent(
        &daemon,
        &me,
        "proc-ready-a",
        service_verbs::READY,
        json!({"machine": "local/fe-a", "slot": "web", "timeout_seconds": 1}),
        default.clone(),
    )
    .await;
    assert_eq!(
        ready_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ready_a.error
    );
    assert_eq!(ready_a.output["holds"], json!(true));
    assert_eq!(ready_a.output["parsed"]["machine"], json!("fe-a"));

    let ready_b = run_intent(
        &daemon,
        &me,
        "proc-ready-b",
        service_verbs::READY,
        json!({"machine": "local/fe-b", "slot": "web", "timeout_seconds": 1}),
        default.clone(),
    )
    .await;
    assert_eq!(
        ready_b.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ready_b.error
    );
    assert_eq!(ready_b.output["holds"], json!(true));
    assert_eq!(ready_b.output["parsed"]["machine"], json!("fe-b"));

    // Stopping fe-a's web leaves fe-b's web (default) and fe-a's web (acme) untouched.
    let stop_a = run_intent(
        &daemon,
        &me,
        "proc-stop-a",
        service_verbs::STOP,
        json!({"machine": "local/fe-a", "slot": "web", "state_dir": state_str, "force_backend": "setsid"}),
        default.clone(),
    )
    .await;
    assert_eq!(
        stop_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        stop_a.error
    );
    assert_eq!(stop_a.output["stopped"], json!(true));
    assert_eq!(
        stop_a.output["claims"][0]["subject"],
        json!("local/fe-a/slot/host:fe-a:web")
    );
    assert!(!pid_alive(pid_a));
    assert!(pid_alive(pid_b), "fe-b must stay alive when fe-a stops");
    assert!(
        pid_alive(pid_acme_a),
        "acme fe-a must stay alive when default fe-a stops"
    );

    let ready_a_after = run_intent(
        &daemon,
        &me,
        "proc-ready-a-after",
        service_verbs::READY,
        json!({"machine": "local/fe-a", "slot": "web", "timeout_seconds": 1}),
        default.clone(),
    )
    .await;
    assert_eq!(ready_a_after.state, TerminalKind::Failed);

    let ready_b_after = run_intent(
        &daemon,
        &me,
        "proc-ready-b-after",
        service_verbs::READY,
        json!({"machine": "local/fe-b", "slot": "web", "timeout_seconds": 1}),
        default.clone(),
    )
    .await;
    assert_eq!(ready_b_after.state, TerminalKind::Succeeded);
    assert_eq!(ready_b_after.output["holds"], json!(true));

    // Clean up remaining background processes.
    let stop_b = run_intent(
        &daemon,
        &me,
        "proc-stop-b",
        service_verbs::STOP,
        json!({"machine": "local/fe-b", "slot": "web", "state_dir": state_str, "force_backend": "setsid"}),
        default,
    )
    .await;
    assert_eq!(stop_b.state, TerminalKind::Succeeded);
    assert!(!pid_alive(pid_b));

    let stop_acme_a = run_intent(
        &daemon,
        &me,
        "proc-stop-acme-a",
        service_verbs::STOP,
        json!({"machine": "local/fe-a", "slot": "web", "state_dir": state_str, "force_backend": "setsid"}),
        acme,
    )
    .await;
    assert_eq!(stop_acme_a.state, TerminalKind::Succeeded);
    assert!(!pid_alive(pid_acme_a));

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_machines_systemd_unit_names_are_disjoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fake_bin = dir.path().join("bin");
    std::fs::create_dir_all(&fake_bin).expect("mkdir bin");
    let state_dir = dir.path().join("sd-svc-state");
    let state_str = state_dir.display().to_string();
    let calls_log = dir.path().join("systemctl.log");

    // Fake systemctl that tracks enabled/active state per unit name in $XDG_CONFIG_HOME/fake-sd.
    let systemctl_path = fake_bin.join("systemctl");
    std::fs::write(
        &systemctl_path,
        format!(
            r#"#!/bin/sh
echo "$*" >> "{calls}"
sd_state="${{XDG_CONFIG_HOME:-/tmp}}/fake-sd"
mkdir -p "$sd_state"
case "$*" in
  *"enable "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    : > "$sd_state/$u.enabled"
    exit 0
    ;;
  *"restart "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    : > "$sd_state/$u.active"
    exit 0
    ;;
  *"disable --now "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    rm -f "$sd_state/$u.enabled" "$sd_state/$u.active"
    exit 0
    ;;
  *"show -p LoadState -p ActiveState -p MainPID "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    echo "LoadState=loaded"
    if [ -f "$sd_state/$u.active" ]; then
      echo "ActiveState=active"
      case "$u" in *fe-a*) echo "MainPID=20001" ;; *fe-b*) echo "MainPID=20002" ;; *) echo "MainPID=20003" ;; esac
    else
      echo "ActiveState=inactive"
      echo "MainPID=0"
    fi
    exit 0
    ;;
  *"show -p LoadState -p ActiveState "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    echo "LoadState=loaded"
    if [ -f "$sd_state/$u.active" ]; then echo "ActiveState=active"; else echo "ActiveState=inactive"; fi
    exit 0
    ;;
  *"show -p LoadState "*)
    echo "LoadState=loaded"
    exit 0
    ;;
  *"show -p ActiveState --value "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    if [ -f "$sd_state/$u.active" ]; then echo "active"; else echo "inactive"; fi
    exit 0
    ;;
  *"show -p MainPID --value "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    if [ -f "$sd_state/$u.active" ]; then
      case "$u" in *fe-a*) echo "20001" ;; *fe-b*) echo "20002" ;; *) echo "20003" ;; esac
    else
      echo "0"
    fi
    exit 0
    ;;
  *"is-active --quiet "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    [ -f "$sd_state/$u.active" ]
    ;;
  *"is-enabled "*)
    u=$(echo "$*" | awk '{{print $NF}}')
    if [ -f "$sd_state/$u.enabled" ]; then echo "enabled"; else echo "disabled"; fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
            calls = calls_log.display()
        ),
    )
    .expect("write fake systemctl");
    std::fs::set_permissions(&systemctl_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod fake systemctl");

    let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    let guest = Arc::new(SharedHostGuest {
        path_override: Some(format!("{}:{host_path}", fake_bin.display())),
        ..SharedHostGuest::default()
    });
    let unit_dir = guest.shared_home.path().join(".config/systemd/user");
    let (started, daemon, me) = open_daemon(dir.path(), "proc-sd.db", 102, guest);
    let default = ContextId::default();

    let ens_a = run_intent(
        &daemon,
        &me,
        "sd-ens-a",
        service_verbs::ENSURE,
        json!({
            "machine": "local/fe-a",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 60"],
            "state_dir": state_str,
            "force_backend": "systemd"
        }),
        default.clone(),
    )
    .await;
    assert_eq!(
        ens_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_a.error
    );

    let ens_b = run_intent(
        &daemon,
        &me,
        "sd-ens-b",
        service_verbs::ENSURE,
        json!({
            "machine": "local/fe-b",
            "slot": "web",
            "argv": ["sh", "-c", "sleep 60"],
            "state_dir": state_str,
            "force_backend": "systemd"
        }),
        default.clone(),
    )
    .await;
    assert_eq!(
        ens_b.state,
        TerminalKind::Succeeded,
        "err={:?}",
        ens_b.error
    );

    let state_a: Value = serde_json::from_str(
        &std::fs::read_to_string(state_dir.join("host:fe-a:web/state.json")).expect("state a"),
    )
    .expect("json a");
    let state_b: Value = serde_json::from_str(
        &std::fs::read_to_string(state_dir.join("host:fe-b:web/state.json")).expect("state b"),
    )
    .expect("json b");
    assert_eq!(state_a["unit_name"], json!("sw-svc-host:fe-a:web.service"));
    assert_eq!(state_b["unit_name"], json!("sw-svc-host:fe-b:web.service"));
    assert!(unit_dir.join("sw-svc-host:fe-a:web.service").exists());
    assert!(unit_dir.join("sw-svc-host:fe-b:web.service").exists());
    let unit_a = std::fs::read_to_string(unit_dir.join("sw-svc-host:fe-a:web.service"))
        .expect("read unit a");
    assert!(
        unit_a.contains("WorkingDirectory=/"),
        "systemd unit must specify absolute WorkingDirectory: {unit_a}"
    );

    let calls = std::fs::read_to_string(&calls_log).expect("systemctl log");
    assert!(calls.contains("sw-svc-host:fe-a:web.service"));
    assert!(calls.contains("sw-svc-host:fe-b:web.service"));

    let stop_a = run_intent(
        &daemon,
        &me,
        "sd-stop-a",
        service_verbs::STOP,
        json!({"machine": "local/fe-a", "slot": "web", "state_dir": state_str, "force_backend": "systemd"}),
        default.clone(),
    )
    .await;
    assert_eq!(
        stop_a.state,
        TerminalKind::Succeeded,
        "err={:?}",
        stop_a.error
    );
    assert_eq!(stop_a.output["stopped"], json!(true));

    let ins_b = run_intent(
        &daemon,
        &me,
        "sd-ins-b",
        service_verbs::INSPECT,
        json!({"machine": "local/fe-b", "slot": "web", "state_dir": state_str, "force_backend": "systemd"}),
        default,
    )
    .await;
    assert_eq!(ins_b.state, TerminalKind::Succeeded);
    assert_eq!(ins_b.output["alive"], json!(true));

    daemon.stop();
    let _ = started.thread.join();
}
