//! End-to-end integration test verifying that a compiled `<repo>/somewhere.toml` plan
//! (`compile_project_manifest_to_plan`) executes cleanly through `plan.apply.v1` against the REAL
//! `sw_family_machines` service verbs (`machine.service.ensure.v1` -> `machine.service.ready.v1`):
//!
//! - `[workspace]` carries non-empty `env` and `workdir`
//! - `[services.api]` carries `ports = [8080]` and `ready = { cmd = ["true"], timeout_seconds = 5 }`
//! - `compile.rs` pre-registers `ready_argv` on `ensure` and omits `cwd`/`env` on `ready`
//! - `ServiceReadyInput` (`#[serde(deny_unknown_fields)]`) deserializes cleanly
//! - `ready.rs` verifies `ready_argv` against the preceding `ensure` operation, inherits `cwd`/`env`
//!   from `ensure`, and runs the approved `["true"]` readiness probe to `TerminalKind::Succeeded`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_compute::{
    Allocation, Clock, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory,
    Instance, Inventory, InventoryPage, InventoryQuery, Isolation, LifecycleAction, LookupContext,
    MachineState, ManualClock, OperationContext, PageCoverage, Persistence, Platform,
    ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RunReply, RunRequest,
    Verb,
};
use sw_config::parse_project_manifest;
use sw_core::DriverConfig;
use sw_core::driver::{self, Open};
use sw_family_work::PLAN_APPLY;
use sw_family_work::plan_apply::compile_project_manifest_to_plan;
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, Disposition, EffectFuture, Intent, IntentKey,
    KernelConfig, Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind,
};
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"w2-manifest-e2e"}"#).expect("digest"),
    }
}

type EnsuredSlots = BTreeMap<String, (String, Option<Value>)>;
type ReadyProbes = Vec<(Vec<String>, BTreeMap<String, String>)>;

#[derive(Debug, Default)]
struct ServiceTestCompute {
    ensured_slots: Arc<Mutex<EnsuredSlots>>,
    ensure_envs: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    stopped_slots: Arc<Mutex<Vec<String>>>,
    ready_probes: Arc<Mutex<ReadyProbes>>,
    fail_ready_remaining: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl Inventory for ServiceTestCompute {
    fn observe<'a>(
        &'a self,
        _query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            Ok(InventoryPage {
                resources: vec![Resource {
                    id: ResourceId("res_dev-1".into()),
                    name: "dev-1".into(),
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

impl Executor for ServiceTestCompute {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let action = request
            .env
            .get("SOMEWHERE_SVC_ACTION")
            .cloned()
            .unwrap_or_default();
        let slot = request
            .env
            .get("SOMEWHERE_SVC_SLOT")
            .cloned()
            .unwrap_or_default();
        let req_id = request
            .env
            .get("SOMEWHERE_SVC_REQUEST_ID")
            .cloned()
            .unwrap_or_else(|| "req-1".into());
        let lkey = request
            .env
            .get("SOMEWHERE_SVC_LAUNCH_KEY")
            .cloned()
            .unwrap_or_else(|| "lk-1".into());
        let fence: u64 = request
            .env
            .get("SOMEWHERE_SVC_FENCE")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let new_inv = request
            .env
            .get("SOMEWHERE_SVC_NEW_INVOCATION_ID")
            .cloned()
            .unwrap_or_else(|| "inv-1".into());
        let ready_argv_val = request
            .env
            .get("SOMEWHERE_SVC_READY_ARGV_JSON")
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
        let env = request.env.clone();
        let argv = request.argv.clone();
        let ensured_slots = self.ensured_slots.clone();
        let ensure_envs = self.ensure_envs.clone();
        let stopped_slots = self.stopped_slots.clone();
        let ready_probes = self.ready_probes.clone();
        let fail_ready_remaining = self.fail_ready_remaining.clone();

        Box::pin(async move {
            let mut exit_code = 0;
            let mut stderr = String::new();
            let stdout = match action.as_str() {
                // An inventory read probes for emulator state before any service is started.
                "" if op.capability.as_str() == sw_names::INVENTORY_OBSERVE_V1 => String::new(),
                "inspect" => {
                    let existing = ensured_slots
                        .lock()
                        .expect("ensured_slots")
                        .get(&slot)
                        .cloned();
                    if let Some((inv, ready_argv)) = existing {
                        let mut payload = json!({
                            "ok": true,
                            "state": "running",
                            "alive": true,
                            "invocation_id": inv,
                            "boot_id": "boot-w2",
                            "supervision_backend": "setsid",
                            "capabilities": {
                                "offline_boot": false,
                                "memory_ceiling": false,
                                "auto_restart": false
                            }
                        });
                        if let Some(ra) = ready_argv {
                            payload["ready_argv"] = ra;
                        }
                        payload.to_string()
                    } else {
                        json!({
                            "ok": true,
                            "state": "absent",
                            "alive": false,
                            "boot_id": "boot-w2",
                            "supervision_backend": "setsid",
                            "capabilities": {
                                "offline_boot": false,
                                "memory_ceiling": false,
                                "auto_restart": false
                            }
                        })
                        .to_string()
                    }
                }
                "ensure" => {
                    ensure_envs.lock().expect("ensure_envs").push(env);
                    ensured_slots
                        .lock()
                        .expect("ensured_slots")
                        .insert(slot.clone(), (new_inv.clone(), ready_argv_val));
                    json!({
                        "ok": true,
                        "action": "started",
                        "alive": true,
                        "invocation_id": new_inv,
                        "launch_key": lkey,
                        "request_id": req_id,
                        "boot_id": "boot-w2",
                        "fence": fence,
                        "pid": 20_808,
                        "pgid": 20_808,
                        "start_time": "1000",
                        "supervision_backend": "setsid",
                        "capabilities": {
                            "offline_boot": false,
                            "memory_ceiling": false,
                            "auto_restart": false
                        },
                        "slot": slot,
                    })
                    .to_string()
                }
                "stop" => {
                    stopped_slots
                        .lock()
                        .expect("stopped_slots")
                        .push(slot.clone());
                    ensured_slots.lock().expect("ensured_slots").remove(&slot);
                    json!({
                        "ok": true,
                        "action": "stopped",
                        "alive": false,
                        "boot_id": "boot-w2",
                        "fence": fence,
                        "supervision_backend": "setsid",
                        "capabilities": {
                            "offline_boot": false,
                            "memory_ceiling": false,
                            "auto_restart": false
                        },
                        "slot": slot,
                    })
                    .to_string()
                }
                _ => {
                    // Direct readiness probe execution (`machine.service.ready.v1`).
                    ready_probes
                        .lock()
                        .expect("ready_probes")
                        .push((argv.clone(), env));
                    let mut should_fail = false;
                    {
                        let mut map = fail_ready_remaining.lock().expect("fail_ready_remaining");
                        for (needle, remaining) in map.iter_mut() {
                            if argv.iter().any(|arg| arg == needle) && *remaining > 0 {
                                should_fail = true;
                                if *remaining != usize::MAX {
                                    *remaining -= 1;
                                }
                                break;
                            }
                        }
                    }
                    if should_fail {
                        exit_code = 1;
                        stderr = "not ready yet\n".to_owned();
                        String::new()
                    } else {
                        "ready-ok\n".to_owned()
                    }
                }
            };
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(stdout.into_bytes()),
                ExecChunk::Stderr(stderr.into_bytes()),
                ExecChunk::Exit(exit_code),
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

struct TestExtras {
    compute: Arc<ServiceTestCompute>,
}

impl Extras for TestExtras {
    fn command(&self) -> &'static str {
        "forged-w2-manifest-test"
    }

    fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
        let compute = self.compute.clone();
        Ok(vec![Factory {
            kind: ProviderKind::new("local").expect("kind"),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: BTreeSet::from([Verb::Inventory, Verb::Run]),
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
            build: Arc::new(move |factory, config, _deps| {
                let mut inst = Instance::new(config.id.clone(), factory);
                inst.inventory = Some(compute.clone());
                inst.executor = Some(compute.clone());
                Ok(inst)
            }),
        }])
    }

    fn observe_accounts_at_start(&self) -> bool {
        crate::support::offline().observe_accounts_at_start()
    }
    fn follow_aws_session(&self, configured: bool) -> bool {
        crate::support::offline().follow_aws_session(configured)
    }
    fn follow_vpn(&self, configured: bool) -> bool {
        crate::support::offline().follow_vpn(configured)
    }
    fn follow_mirrors(&self) -> bool {
        crate::support::offline().follow_mirrors()
    }
    fn serve_web_proxy(&self) -> bool {
        crate::support::offline().serve_web_proxy()
    }
    fn vpn_family(&self) -> bool {
        crate::support::offline().vpn_family()
    }
}

async fn wait_settled(
    daemon: &sw_core::Daemon,
    op: sw_kernel::OperationId,
) -> sw_kernel::Operation {
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record;
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {op} did not settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compiled_manifest_executes_real_service_ensure_and_ready_verbs_end_to_end() {
    let dir = tempfile::Builder::new()
        .prefix("fgw2-")
        .tempdir_in("/tmp")
        .expect("short /tmp dir");
    let home = dir.path().join("h");
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    let config_path = config_dir.join("forge.yaml");
    sw_store::durable::replace(
        &config_path,
        b"fleet:\n  local_name: w2-test\ninstances:\n  - id: local\n    kind: local\n",
    )
    .expect("write forge.yaml");

    let compute = Arc::new(ServiceTestCompute::default());
    let extras = TestExtras {
        compute: compute.clone(),
    };
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-11-28T05:00:00Z".parse().expect("ts"),
    ));
    let cfg = swd::config::load(&config_path).expect("load config");
    let paths = Paths {
        home: home.clone(),
        socket: state_dir.join("sw-api.sock"),
        store: state_dir.join("swd.db"),
        state: state_dir.clone(),
        config: config_path,
        control: None,
    };
    let composed = compose_offline(
        &extras,
        &clock,
        &cfg,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose_offline");
    let started = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(505)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let principal: Principal = "alice@laptop".parse().expect("principal");
    let ctx = ContextId::default();

    // Observe inventory first so `local/dev-1` is known to the machines family.
    let inv_op = daemon
        .submit(Intent {
            principal: principal.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("inv-w2").expect("key"),
            capability: CapabilityName::new(sw_names::INVENTORY_OBSERVE_V1).expect("cap"),
            arguments: json!({"instance": "local"}),
            expires: None,
            preconditions: Vec::new(),
            context: ctx.clone(),
        })
        .await
        .expect("submit inv")
        .operation();
    assert_eq!(
        wait_settled(&daemon, inv_op)
            .await
            .result
            .expect("inv result")
            .state,
        TerminalKind::Succeeded
    );

    // Compile a `somewhere.toml` with non-empty `[workspace]` (`env` + `workdir`) and
    // `[services.api]` (`ports = [8080]`, `ready = { cmd = ["true"], timeout_seconds = 5 }`).
    let manifest = parse_project_manifest(
        Path::new("/repo/w2-service/somewhere.toml"),
        r#"
[workspace]
name = "w2-service-demo"
workdir = "app"

[workspace.env]
NODE_ENV = "development"

[services.api]
cmd = ["node", "server.js"]
ports = [8080]

[services.api.ready]
cmd = ["true"]
timeout_seconds = 5
"#,
    )
    .expect("parse manifest");
    let plan =
        compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx).expect("compile plan");

    let apply_op = daemon
        .submit(Intent {
            principal,
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-w2-service").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit plan.apply.v1")
        .operation();
    let settled = wait_settled(&daemon, apply_op).await;
    let res = settled.result.expect("apply result");
    assert_eq!(
        res.state,
        TerminalKind::Succeeded,
        "plan.apply.v1 must succeed end-to-end through real machine.service.ensure.v1 + ready.v1: {:?}",
        res.error
    );

    // Verify `ensure` received the pre-registered `ready_argv` and workspace env,
    // AND `ready.rs` approved and executed `["true"]` inheriting `NODE_ENV=development`!
    let ensure_envs = compute.ensure_envs.lock().expect("ensure_envs");
    assert_eq!(ensure_envs.len(), 1);
    assert_eq!(
        ensure_envs[0]
            .get("SOMEWHERE_SVC_READY_ARGV_JSON")
            .map(String::as_str),
        Some(r#"["true"]"#),
        "machine.service.ensure.v1 must pass pre-registered ready_argv to actuator"
    );
    let probes = compute.ready_probes.lock().expect("ready_probes");
    assert_eq!(
        probes.len(),
        1,
        "machine.service.ready.v1 must execute approved ready probe exactly once"
    );
    assert_eq!(
        probes[0].0,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            r#"cd "$1" && shift && exec "$@""#.to_owned(),
            "sw-ready".to_owned(),
            "app".to_owned(),
            "true".to_owned(),
        ],
        "ready.rs must inherit approved cwd ('app') from ensure and run approved ready_argv ['true']"
    );
    assert_eq!(
        probes[0].1.get("NODE_ENV").map(String::as_str),
        Some("development"),
        "ready.rs must inherit approved env from ensure without requiring env on ServiceReadyInput"
    );

    daemon.stop();
    let _ = started.thread.join();
}

async fn spawn_observed_daemon(
    compute: Arc<ServiceTestCompute>,
    seed: u64,
) -> (tempfile::TempDir, sw_core::Started) {
    let dir = tempfile::Builder::new()
        .prefix("fgw2-")
        .tempdir_in("/tmp")
        .expect("short /tmp dir");
    let home = dir.path().join("h");
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    let config_path = config_dir.join("forge.yaml");
    sw_store::durable::replace(
        &config_path,
        b"fleet:\n  local_name: w2-test\ninstances:\n  - id: local\n    kind: local\n",
    )
    .expect("write forge.yaml");
    let extras = TestExtras { compute };
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-11-28T05:00:00Z".parse().expect("ts"),
    ));
    let cfg = swd::config::load(&config_path).expect("load config");
    let paths = Paths {
        home,
        socket: state_dir.join("sw-api.sock"),
        store: state_dir.join("swd.db"),
        state: state_dir,
        config: config_path,
        control: None,
    };
    let composed = compose_offline(
        &extras,
        &clock,
        &cfg,
        &paths,
        Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose_offline");
    let started = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let inv_op = started
        .daemon
        .submit(Intent {
            principal: "alice@laptop".parse().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("inv-w2").expect("key"),
            capability: CapabilityName::new(sw_names::INVENTORY_OBSERVE_V1).expect("cap"),
            arguments: json!({"instance": "local"}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit inv")
        .operation();
    assert_eq!(
        wait_settled(&started.daemon, inv_op)
            .await
            .result
            .expect("inv result")
            .state,
        TerminalKind::Succeeded
    );
    (dir, started)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_ready_retries_and_unblocks_dependent_api() {
    let compute = Arc::new(ServiceTestCompute::default());
    compute
        .fail_ready_remaining
        .lock()
        .expect("fail map")
        .insert("probe-db".into(), 1);
    let (_dir, started) = spawn_observed_daemon(compute.clone(), 506).await;
    let ctx = ContextId::default();

    let manifest = parse_project_manifest(
        Path::new("/repo/w2-retry/somewhere.toml"),
        r#"
[workspace]
name = "w2-retry"

[services.db]
cmd = ["postgres"]
port = 5432

[services.db.ready]
cmd = ["probe-db"]
timeout_seconds = 5

[services.api]
cmd = ["node", "server.js"]
port = 8080
needs = ["db"]

[services.api.ready]
cmd = ["probe-api"]
timeout_seconds = 5
"#,
    )
    .expect("parse manifest");
    let plan = compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx).expect("compile");
    let op = started
        .daemon
        .submit(Intent {
            principal: "alice@laptop".parse().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-retry").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit")
        .operation();
    let res = wait_settled(&started.daemon, op).await.result.expect("res");
    assert_eq!(
        res.state,
        TerminalKind::Succeeded,
        "db retry attempt 2 should succeed and unblock api: {:?}",
        res.error
    );

    let probes = compute.ready_probes.lock().expect("probes");
    let db_probes = probes
        .iter()
        .filter(|(argv, _)| argv.iter().any(|a| a == "probe-db"))
        .count();
    let api_probes = probes
        .iter()
        .filter(|(argv, _)| argv.iter().any(|a| a == "probe-api"))
        .count();
    assert_eq!(db_probes, 2, "db probe must retry after attempt 1 fails");
    assert_eq!(api_probes, 1, "api must run after db becomes ready");
    assert!(
        compute.stopped_slots.lock().expect("stopped").is_empty(),
        "no rollback stop expected on success"
    );

    started.daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unready_db_fails_plan_skips_api_and_rolls_back_db() {
    let compute = Arc::new(ServiceTestCompute::default());
    compute
        .fail_ready_remaining
        .lock()
        .expect("fail map")
        .insert("false".into(), usize::MAX);
    let (_dir, started) = spawn_observed_daemon(compute.clone(), 507).await;
    let ctx = ContextId::default();

    let manifest = parse_project_manifest(
        Path::new("/repo/w2-unready/somewhere.toml"),
        r#"
[workspace]
name = "w2-unready"

[services.db]
cmd = ["postgres"]
port = 5432

[services.db.ready]
cmd = ["false"]
timeout_seconds = 1

[services.api]
cmd = ["node", "server.js"]
port = 8080
needs = ["db"]
"#,
    )
    .expect("parse manifest");
    let plan = compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx).expect("compile");
    let op = started
        .daemon
        .submit(Intent {
            principal: "alice@laptop".parse().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-unready").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit")
        .operation();
    let res = wait_settled(&started.daemon, op).await.result.expect("res");
    assert_eq!(
        res.state,
        TerminalKind::Failed,
        "plan.apply.v1 MUST settle Failed when db readiness reports holds=false"
    );
    let err_msg = res
        .error
        .as_ref()
        .map(|e| e.message.as_str())
        .unwrap_or_default();
    assert!(
        err_msg.contains("holds=false") && err_msg.contains("db"),
        "failure message must name unready slot and holds=false, got: {err_msg:?}"
    );

    // `svc-api-ensure` MUST NEVER be dispatched when `svc-db-ready` failed!
    let ensured_slot_names: Vec<String> = compute
        .ensure_envs
        .lock()
        .expect("ensure_envs")
        .iter()
        .filter_map(|e| e.get("SOMEWHERE_SVC_SLOT").cloned())
        .collect();
    assert_eq!(
        ensured_slot_names,
        vec!["db".to_owned()],
        "dependent api service must never be ensured when db readiness holds=false"
    );

    // Reverse-topological cleanup MUST run `machine.service.stop.v1` for `db`!
    let stopped = compute.stopped_slots.lock().expect("stopped");
    assert_eq!(
        *stopped,
        vec!["db".to_owned()],
        "rollback must stop db after svc-db-ready fails"
    );

    started.daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_ready_retries_with_default_omitted_timeout_and_unblocks_api() {
    let compute = Arc::new(ServiceTestCompute::default());
    compute
        .fail_ready_remaining
        .lock()
        .expect("fail map")
        .insert("probe-db".into(), 1);
    let (_dir, started) = spawn_observed_daemon(compute.clone(), 508).await;
    let ctx = ContextId::default();

    let manifest = parse_project_manifest(
        Path::new("/repo/w2-default-timeout/somewhere.toml"),
        r#"
[workspace]
name = "w2-default-timeout"

[services.db]
cmd = ["postgres"]
port = 5432

[services.db.ready]
cmd = ["probe-db"]

[services.api]
cmd = ["node", "server.js"]
port = 8080
needs = ["db"]

[services.api.ready]
cmd = ["probe-api"]
"#,
    )
    .expect("parse manifest");
    let plan = compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx).expect("compile");
    let op = started
        .daemon
        .submit(Intent {
            principal: "alice@laptop".parse().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-default-timeout").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit")
        .operation();
    let res = wait_settled(&started.daemon, op).await.result.expect("res");
    assert_eq!(
        res.state,
        TerminalKind::Succeeded,
        "omitted timeout_seconds must still retry and unblock api: {:?}",
        res.error
    );
    let probes = compute.ready_probes.lock().expect("probes");
    let db_probes = probes
        .iter()
        .filter(|(argv, _)| argv.iter().any(|a| a == "probe-db"))
        .count();
    let api_probes = probes
        .iter()
        .filter(|(argv, _)| argv.iter().any(|a| a == "probe-api"))
        .count();
    assert_eq!(
        db_probes, 2,
        "db probe must retry under default 30s timeout"
    );
    assert_eq!(api_probes, 1, "api must run after db becomes ready");

    started.daemon.stop();
    let _ = started.thread.join();
}
