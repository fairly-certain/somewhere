//! Wave 1 R6 closure tests for `families/machines`:
//! - Item 2: deleted adopted machine context is NOT resurrected on restart from historical ADOPT ops.
//! - Item 4: `placements_daily_spend` paginates ALL pages of the `placements` View (> 256 rows)
//!   and enforces `max_usd_per_day` across pages.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    BillingModel, Constraints, Cost, CoverageScope, Economics, EconomicsSource, Factory, Instance,
    InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction,
    LookupContext, MachineState, ManualClock, OperationContext, PageCoverage, Persistence,
    Platform, ProviderEconomics, ProviderError, ProviderKind, Resource, ResourceGeneration,
    ResourceId, TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_family_machines::{ContextOptions, DurabilityOptions, Settings, register_with_durability};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, Disposition, EffectFuture, Intent, IntentKey,
    KernelConfig, Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind, ViewRequest,
};

pub(super) fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"r6"}"#).expect("digest"),
    }
}

pub(super) async fn run_op(
    daemon: &Daemon,
    me: &Principal,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
) -> sw_kernel::Operation {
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
            return read.record;
        }
        tokio::task::yield_now().await;
    }
    panic!("op {key} did not settle");
}

type DeleteHook = Box<dyn FnOnce() + Send>;

#[derive(Clone, Default)]
pub(super) struct R6Provider {
    resources: Arc<Mutex<BTreeMap<String, Resource>>>,
    on_delete: Arc<Mutex<Option<DeleteHook>>>,
}

impl R6Provider {
    fn make_res(name: &str, state: MachineState, metadata: BTreeMap<String, String>) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(1),
            state,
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
            metadata,
        }
    }

    fn insert(&self, res: Resource) {
        self.resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(res.name.clone(), res);
    }

    fn set_on_delete(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .on_delete
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }
}

impl Inventory for R6Provider {
    fn observe<'a>(
        &'a self,
        query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        let resources: Vec<Resource> = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|r| query.names.is_empty() || query.names.contains(&r.name))
            .cloned()
            .collect();
        Box::pin(async move {
            Ok(InventoryPage {
                resources,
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

impl Lifecycle for R6Provider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        req: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut map = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let res = map
            .get_mut(&req.resource)
            .expect("resource exists for transition");
        res.state = match req.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        res.generation = ResourceGeneration(res.generation.0 + 1);
        let out = res.clone();
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: req.action,
                resource: out,
                changed: true,
                repeated: false,
                native: json!({}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "r6".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for R6Provider {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            request,
            detail: json!({}),
        })
    }

    fn apply<'a>(
        &'a self,
        _: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let mut map = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let receipt = match plan.request {
            AllocationRequest::Create { name, metadata, .. } => {
                let n = name.unwrap_or_else(|| "vm".into());
                let res = Self::make_res(&n, MachineState::Stopped, metadata);
                map.insert(n, res.clone());
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource: res,
                    repeated: false,
                    native: json!({}),
                })
            }
            AllocationRequest::Delete { id, generation } => {
                let name = id.0.strip_prefix("res_").unwrap_or(&id.0).to_owned();
                map.remove(&name);
                if let Some(hook) = self
                    .on_delete
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    hook();
                }
                let mut res = Self::make_res(&name, MachineState::Stopped, BTreeMap::new());
                res.generation = ResourceGeneration(generation.0 + 1);
                Ok(AllocationReceipt {
                    action: Action::DELETE,
                    resource: res,
                    repeated: false,
                    native: json!({}),
                })
            }
        };
        Box::pin(async move { receipt })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "r6".into(),
                    native: json!({}),
                },
            })
        })
    }
}

#[derive(Debug)]
struct PaygEcon(f64);

impl Economics for PaygEcon {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let rate = self.0;
        Box::pin(async move {
            Ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::Payg,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: None,
                tiers: vec![sw_compute::PriceTier {
                    size: "default".into(),
                    vcpu: 2,
                    memory_mib: 4096,
                    running_usd_per_hour: rate,
                    stopped_usd_per_day: Some(0.0),
                    available: Some(true),
                    unavailable_reason: None,
                }],
                allowance: None,
                quotas: None,
                account_scope: None,
                server_ttl_exempt: false,
                data_locality: None,
                notes: None,
            })
        })
    }
}

pub(super) fn make_instance(
    name: &str,
    provider: Arc<R6Provider>,
    payg_rate: Option<f64>,
) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("r6").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!()),
    };
    let mut inst = Instance::new(InstanceId::new(name).expect("id"), &factory);
    inst.inventory = Some(provider.clone());
    inst.lifecycle = Some(provider.clone());
    inst.allocator = Some(provider);
    if let Some(rate) = payg_rate {
        inst.placement.cost = Some(Cost {
            per_hour: rate,
            currency: "USD".into(),
        });
        inst.economics = Some(Arc::new(PaygEcon(rate)));
    }
    inst
}

pub(super) fn default_settings(host: &str) -> Settings {
    Settings {
        host: host.into(),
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
    }
}

fn open_r6_daemon(
    db_path: &std::path::Path,
    provider: Arc<R6Provider>,
    contexts_path: PathBuf,
    seed: u64,
    ts: &str,
) -> sw_core::Started {
    let mut composer = Composer::new();
    composer.instance(make_instance("local", provider, None));
    register_with_durability(
        &mut composer,
        &default_settings("local"),
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(contexts_path),
            designated_reaper: true,
            provider_reap_qualifications: [(
                InstanceId::new("local").expect("id"),
                sw_family_machines::reap::ProviderReapQualification::qualified(),
            )]
            .into(),
            owner_liveness: Some(Arc::new(|_, _| {
                sw_family_machines::reap::OwnerLiveness::Dead {
                    last_heartbeat: Some(jiff::Timestamp::UNIX_EPOCH),
                }
            })),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    driver::open(
        &comp,
        Open {
            path: db_path,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: Arc::new(ManualClock::new(ts.parse().expect("ts"))),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleted_adopted_machine_context_is_not_resurrected_on_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("swd.db");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    let provider = Arc::new(R6Provider::default());
    provider.insert(R6Provider::make_res(
        "shared-box",
        MachineState::Stopped,
        BTreeMap::new(),
    ));

    let acme: ContextId = "acme".parse().expect("ctx");
    let default_ctx = ContextId::default();

    // Epoch 1: adopt `shared-box` into `acme`, then delete it.
    {
        let started = open_r6_daemon(
            &db_path,
            provider.clone(),
            contexts_path.clone(),
            201,
            "2026-11-28T10:00:00Z",
        );
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "inv-1",
                sw_family_machines::INVENTORY,
                json!({}),
                default_ctx.clone()
            )
            .await
            .result
            .expect("inv")
            .state,
            TerminalKind::Succeeded
        );
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "adopt-acme",
                sw_family_machines::ADOPT,
                json!({"machine": "local/shared-box"}),
                acme.clone()
            )
            .await
            .result
            .expect("adopt")
            .state,
            TerminalKind::Succeeded
        );
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "del-acme",
                sw_names::MACHINE_DELETE_V1,
                json!({"machine": "local/shared-box", "force": true}),
                acme.clone()
            )
            .await
            .result
            .expect("del")
            .state,
            TerminalKind::Succeeded
        );
        daemon.stop();
        let _ = started.thread.join();
    }

    // Epoch 2: restart from the SAME db_path + data_dir; re-observe `shared-box` in default context!
    {
        let started = open_r6_daemon(
            &db_path,
            provider.clone(),
            contexts_path.clone(),
            202,
            "2026-11-28T10:05:00Z",
        );
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);
        provider.insert(R6Provider::make_res(
            "shared-box",
            MachineState::Stopped,
            BTreeMap::new(),
        ));
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "inv-2",
                sw_family_machines::INVENTORY,
                json!({}),
                default_ctx.clone()
            )
            .await
            .result
            .expect("inv2")
            .state,
            TerminalKind::Succeeded
        );
        let default_view = daemon
            .view(ViewRequest {
                view: sw_family_machines::VIEW.into(),
                context: default_ctx,
                ..ViewRequest::default()
            })
            .await
            .expect("default view");
        let default_row = default_view
            .rows
            .iter()
            .find(|r| {
                r.pointer("/current/fleet/name").and_then(Value::as_str) == Some("shared-box")
            })
            .unwrap_or_else(|| {
                panic!(
                    "new default-context machine missing: {:?}",
                    default_view.rows
                )
            });
        assert!(
            default_row.pointer("/current/context").is_none()
                || default_row.pointer("/current/context") == Some(&Value::Null),
            "new default-context machine MUST NOT inherit deleted adopt context: {default_row}"
        );
        let persisted = std::fs::read_to_string(&contexts_path).unwrap_or_default();
        assert!(
            !persisted.contains("shared-box"),
            "machine-contexts.json must not resurrect deleted adopt context: {persisted}"
        );
        let started_box = run_op(
            &daemon,
            &me,
            "start-default-after-restart",
            sw_family_machines::START,
            json!({"machine": "local/shared-box"}),
            ContextId::default(),
        )
        .await;
        assert_eq!(
            started_box.result.expect("start").state,
            TerminalKind::Succeeded,
            "default context must own the newly observed machine"
        );
        let _ = acme;
        daemon.stop();
        let _ = started.thread.join();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_delete_clears_adopted_context_and_unwritable_store_fails_delete_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("forged-r7-reap.db");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    let provider = Arc::new(R6Provider::default());
    let acme: ContextId = "acme".parse().expect("acme");
    let default_ctx = ContextId::default();

    let started = open_r6_daemon(
        &db_path,
        provider.clone(),
        contexts_path.clone(),
        211,
        "2026-11-28T11:00:00Z",
    );
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let owner_daemon = daemon.info().id.to_string();

    // 1. Reap-by-delete clears machine-contexts.json so name reuse in default inherits no context.
    let scope = "acct_r7";
    provider.insert(R6Provider::make_res(
        "reap-box",
        MachineState::Running,
        BTreeMap::from([
            ("sw.managed".into(), "true".into()),
            ("sw.owner_daemon".into(), owner_daemon.clone()),
            ("sw.account_scope".into(), scope.into()),
            ("sw.lease_until".into(), "2026-11-28T10:30:00Z".into()),
            ("sw.reap_action".into(), "delete".into()),
        ]),
    ));
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "inv-reap-1",
            sw_family_machines::INVENTORY,
            json!({}),
            default_ctx.clone()
        )
        .await
        .result
        .expect("inv")
        .state,
        TerminalKind::Succeeded
    );
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "adopt-reap-box",
            sw_family_machines::ADOPT,
            json!({"machine": "local/reap-box"}),
            acme.clone()
        )
        .await
        .result
        .expect("adopt")
        .state,
        TerminalKind::Succeeded
    );
    assert!(
        std::fs::read_to_string(&contexts_path)
            .unwrap_or_default()
            .contains("reap-box"),
        "adopt must persist context binding"
    );

    let reaped = run_op(
        &daemon,
        &me,
        "reap-delete-box",
        sw_names::MACHINE_REAP_V1,
        json!({
            "machine": "local/reap-box",
            "owner_daemon": owner_daemon,
            "lease_until": "2026-11-28T10:30:00Z",
            "reap_action": "delete",
            "account_scope": scope,
            "resource_generation": 1
        }),
        default_ctx.clone(),
    )
    .await;
    assert_eq!(
        reaped.result.expect("reap").state,
        TerminalKind::Succeeded,
        "reap delete must succeed"
    );
    assert!(
        !std::fs::read_to_string(&contexts_path)
            .unwrap_or_default()
            .contains("reap-box"),
        "reap delete must remove persisted context binding"
    );
    daemon.stop();
    let _ = started.thread.join();

    // Restart past the 60s deletion tombstone window and observe a fresh default-context machine
    // with the SAME name: zero stale context inheritance from memory or disk!
    let started = open_r6_daemon(
        &db_path,
        provider.clone(),
        contexts_path.clone(),
        212,
        "2026-11-28T11:05:00Z",
    );
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    provider.insert(R6Provider::make_res(
        "reap-box",
        MachineState::Stopped,
        BTreeMap::new(),
    ));
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "inv-reap-2",
            sw_family_machines::INVENTORY,
            json!({}),
            default_ctx.clone()
        )
        .await
        .result
        .expect("inv2")
        .state,
        TerminalKind::Succeeded
    );
    let default_view = daemon
        .view(ViewRequest {
            view: sw_family_machines::VIEW.into(),
            context: default_ctx.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("default view");
    let reused = default_view
        .rows
        .iter()
        .find(|r| r.pointer("/current/fleet/name").and_then(Value::as_str) == Some("reap-box"))
        .expect("reused reap-box in default view");
    assert!(
        reused.pointer("/current/context").is_none()
            || reused.pointer("/current/context") == Some(&Value::Null),
        "reused machine after reap delete must NOT inherit old acme context: {reused}"
    );

    // 2. Unwritable machine-contexts.json fails machine.delete.v1 closed and preserves in-memory binding.
    provider.insert(R6Provider::make_res(
        "locked-box",
        MachineState::Stopped,
        BTreeMap::new(),
    ));
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "inv-locked",
            sw_family_machines::INVENTORY,
            json!({}),
            default_ctx.clone()
        )
        .await
        .result
        .expect("inv")
        .state,
        TerminalKind::Succeeded
    );
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "adopt-locked",
            sw_family_machines::ADOPT,
            json!({"machine": "local/locked-box"}),
            acme.clone()
        )
        .await
        .result
        .expect("adopt locked")
        .state,
        TerminalKind::Succeeded
    );
    // Replace machine-contexts.json with a non-empty directory so durable::replace fails even as root!
    std::fs::remove_file(&contexts_path).expect("remove contexts file");
    std::fs::create_dir_all(contexts_path.join("blocker")).expect("create blocking dir");

    let failed_del = run_op(
        &daemon,
        &me,
        "del-locked-fails-closed",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/locked-box", "force": true}),
        acme.clone(),
    )
    .await;
    assert_eq!(
        failed_del.result.expect("del").state,
        TerminalKind::Failed,
        "machine.delete.v1 MUST fail closed when machine-contexts.json cannot be persisted"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_delete_atomically_purges_all_aliases_on_same_daemon_and_reopen_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("forged-r8-reap-aliases.db");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    let provider = Arc::new(R6Provider::default());
    let acme: ContextId = "acme".parse().expect("acme");
    let default_ctx = ContextId::default();

    let scope = "acct_r8_aliases";

    // Helper: seed a machine with explicit `external_id`, observe inventory, adopt into `acme`,
    // and also seed `resource.id` and `external_id` into `machine-contexts.json`.
    let seed_res = |name: &str, ext_id: &str, owner_daemon: &str| {
        let mut res = R6Provider::make_res(
            name,
            MachineState::Running,
            BTreeMap::from([
                ("sw.managed".into(), "true".into()),
                ("sw.owner_daemon".into(), owner_daemon.to_owned()),
                ("sw.account_scope".into(), scope.into()),
                ("sw.lease_until".into(), "2026-11-28T10:30:00Z".into()),
                ("sw.reap_action".into(), "delete".into()),
            ]),
        );
        res.external_id = Some(ext_id.to_owned());
        let rid = res.id.0.clone();
        provider.insert(res);
        rid
    };

    // Case A: Same-daemon retry after persistence failure post-delete purges qualified + id + external_id.
    {
        let started = open_r6_daemon(
            &db_path,
            provider.clone(),
            contexts_path.clone(),
            221,
            "2026-11-28T11:00:00Z",
        );
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);
        let owner_daemon = daemon.info().id.to_string();
        let rid = seed_res("alias-box-a", "ext-alias-a", &owner_daemon);
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "inv-a",
                sw_family_machines::INVENTORY,
                json!({}),
                default_ctx.clone()
            )
            .await
            .result
            .expect("inv")
            .state,
            TerminalKind::Succeeded
        );
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "adopt-a",
                sw_family_machines::ADOPT,
                json!({"machine": "local/alias-box-a"}),
                acme.clone()
            )
            .await
            .result
            .expect("adopt")
            .state,
            TerminalKind::Succeeded
        );
        daemon.stop();
        let _ = started.thread.join();

        // Seed all 3 keys (qualified, resource.id, external_id) on disk, then reopen so Instances
        // loads all 3 keys while the durable `machines` View holds the row.
        let seeded_json = serde_json::to_string(&json!({
            "r6/alias-box-a": "acme",
            rid.clone(): "acme",
            "ext-alias-a": "acme",
            "r6/unrelated-keep": "acme"
        }))
        .unwrap();
        std::fs::write(&contexts_path, &seeded_json).expect("write seeded contexts");

        let started = open_r6_daemon(
            &db_path,
            provider.clone(),
            contexts_path.clone(),
            222,
            "2026-11-28T11:01:00Z",
        );
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);

        // Block persistence right AFTER provider deletes the machine (after durable staging!).
        let cp_a = contexts_path.clone();
        let staged_snapshot_a: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let snap_a = staged_snapshot_a.clone();
        provider.set_on_delete(move || {
            let staged = std::fs::read_to_string(&cp_a).expect("staged contexts before delete");
            assert!(
                staged.contains("pending_removals") && staged.contains("ext-alias-a"),
                "aliases must be durably staged on disk BEFORE provider delete: {staged}"
            );
            *snap_a.lock().unwrap() = staged;
            std::fs::remove_file(&cp_a).expect("rm contexts file");
            std::fs::create_dir_all(cp_a.join("blocker")).expect("mkdir blocker");
        });
        let failed = run_op(
            &daemon,
            &me,
            "reap-a-fail",
            sw_names::MACHINE_REAP_V1,
            json!({
                "machine": "local/alias-box-a",
                "owner_daemon": owner_daemon,
                "lease_until": "2026-11-28T10:30:00Z",
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            failed.result.expect("reap fail").state,
            TerminalKind::Failed,
            "reap MUST fail closed when machine-contexts.json cannot be persisted"
        );

        // Restore permissions/file (with staged pending_removals) and retry reap on the SAME daemon (now `live == None`!):
        std::fs::remove_dir_all(&contexts_path).expect("rm blocker");
        std::fs::write(&contexts_path, staged_snapshot_a.lock().unwrap().as_str())
            .expect("restore staged contexts");
        let retry = run_op(
            &daemon,
            &me,
            "reap-a-retry",
            sw_names::MACHINE_REAP_V1,
            json!({
                "machine": "local/alias-box-a",
                "owner_daemon": owner_daemon,
                "lease_until": "2026-11-28T10:30:00Z",
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            retry.result.expect("reap retry").state,
            TerminalKind::Succeeded
        );
        let after = std::fs::read_to_string(&contexts_path).expect("read contexts");
        assert!(
            !after.contains("r6/alias-box-a"),
            "qualified leaked: {after}"
        );
        assert!(!after.contains(&rid), "resource.id leaked: {after}");
        assert!(
            !after.contains("ext-alias-a"),
            "external_id leaked: {after}"
        );
        assert!(
            after.contains("r6/unrelated-keep"),
            "unrelated key dropped: {after}"
        );

        daemon.stop();
        let _ = started.thread.join();
    }

    // Case B: Freshly reopened daemon retry (empty pending_context_aliases, backed by durable
    // `machines` View!) purges qualified + resource.id + external_id atomically!
    {
        let started = open_r6_daemon(
            &db_path,
            provider.clone(),
            contexts_path.clone(),
            223,
            "2026-11-28T11:02:00Z",
        );
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);
        let owner_daemon = daemon.info().id.to_string();
        let rid = seed_res("alias-box-b", "ext-alias-b", &owner_daemon);
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "inv-b",
                sw_family_machines::INVENTORY,
                json!({}),
                default_ctx.clone()
            )
            .await
            .result
            .expect("inv-b")
            .state,
            TerminalKind::Succeeded
        );
        assert_eq!(
            run_op(
                &daemon,
                &me,
                "adopt-b",
                sw_family_machines::ADOPT,
                json!({"machine": "local/alias-box-b"}),
                acme.clone()
            )
            .await
            .result
            .expect("adopt-b")
            .state,
            TerminalKind::Succeeded
        );
        daemon.stop();
        let _ = started.thread.join();

        let seeded_json = serde_json::to_string(&json!({
            "r6/alias-box-b": "acme",
            rid.clone(): "acme",
            "ext-alias-b": "acme",
            "r6/unrelated-keep": "acme"
        }))
        .unwrap();
        std::fs::write(&contexts_path, &seeded_json).expect("write seeded b");

        let started = open_r6_daemon(
            &db_path,
            provider.clone(),
            contexts_path.clone(),
            224,
            "2026-11-28T11:03:00Z",
        );
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);
        let cp_b = contexts_path.clone();
        let staged_snapshot_b: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let snap_b = staged_snapshot_b.clone();
        provider.set_on_delete(move || {
            let staged = std::fs::read_to_string(&cp_b).expect("staged contexts b");
            assert!(
                staged.contains("pending_removals") && staged.contains("ext-alias-b"),
                "aliases must be durably staged on disk BEFORE provider delete: {staged}"
            );
            *snap_b.lock().unwrap() = staged;
            std::fs::remove_file(&cp_b).expect("rm contexts b");
            std::fs::create_dir_all(cp_b.join("blocker")).expect("mkdir blocker b");
        });
        let failed = run_op(
            &daemon,
            &me,
            "reap-b-fail",
            sw_names::MACHINE_REAP_V1,
            json!({
                "machine": "local/alias-box-b",
                "owner_daemon": owner_daemon,
                "lease_until": "2026-11-28T10:30:00Z",
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
            default_ctx.clone(),
        )
        .await;
        assert_eq!(
            failed.result.expect("reap b fail").state,
            TerminalKind::Failed
        );
        daemon.stop();
        let _ = started.thread.join();

        // Restore staged contexts file and reopen a BRAND-NEW daemon on a FRESH EMPTY DB (empty
        // `machines` View!): durable `pending_removals` alone MUST purge all 3 keys + clear itself!
        std::fs::remove_dir_all(&contexts_path).expect("rm blocker b");
        std::fs::write(&contexts_path, staged_snapshot_b.lock().unwrap().as_str())
            .expect("restore staged contexts b");
        let empty_db_path = dir.path().join("forged-r9-empty-view.db");
        let reopened = open_r6_daemon(
            &empty_db_path,
            provider.clone(),
            contexts_path.clone(),
            225,
            "2026-11-28T11:04:00Z",
        );
        let daemon = reopened.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);
        let retry = run_op(
            &daemon,
            &me,
            "reap-b-reopen-retry",
            sw_names::MACHINE_REAP_V1,
            json!({
                "machine": "local/alias-box-b",
                "owner_daemon": owner_daemon,
                "lease_until": "2026-11-28T10:30:00Z",
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
            default_ctx,
        )
        .await;
        assert_eq!(
            retry.result.expect("reap b reopen retry").state,
            TerminalKind::Succeeded
        );
        let after = std::fs::read_to_string(&contexts_path).expect("read contexts b");
        assert!(
            !after.contains("r6/alias-box-b"),
            "qualified leaked after reopen: {after}"
        );
        assert!(
            !after.contains(&rid),
            "resource.id leaked after reopen: {after}"
        );
        assert!(
            !after.contains("ext-alias-b"),
            "external_id leaked after reopen: {after}"
        );
        assert!(
            !after.contains("pending_removals"),
            "pending_removals must be cleared after purge: {after}"
        );
        assert!(
            after.contains("r6/unrelated-keep"),
            "unrelated key dropped: {after}"
        );

        daemon.stop();
        let _ = reopened.thread.join();
    }
}
