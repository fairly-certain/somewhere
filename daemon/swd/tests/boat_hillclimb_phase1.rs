//! Deterministic Phase 1 integration tests for the Somewhere boat-hillclimb bug-fix campaign:
//!
//! 1. P0-1 Seam (a): Cross-context `machine.create.v1` is refused up front with
//!    `SW_CONTEXT_BOUNDARY_VIOLATION` and an actionable owning-context hint on BOTH HTTP
//!    `POST /v1/intents` (0 Operations / 0 leases created) and direct `daemon.submit(...)`
//!    (propagating `SW_CONTEXT_BOUNDARY_VIOLATION` instead of masking as `SW_CHILD_FAILED`).
//! 2. P0-1 Seams (b), (c), (d): Stranded cross-context orphans on single-owner providers are
//!    hidden from barred contexts, visible to the owning context (and non-delegated `default`),
//!    and target-lookup parity holds across `machines` View, `machine.exec.v1`,
//!    `machine.start.v1`, and `machine.delete.v1` (with `delete` purging `machine-contexts.json`).
//! 3. P1-4 (Rust): `GET /v1/views/compute-brief` enriches `active_pools` with `owner_context`
//!    and `accessible`, and adds `--context <owner>` to `next_actions` when all remote pools
//!    are inaccessible.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: creates temporary fixtures and Unix socket HTTP server under /tmp"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_compute::{
    Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Clock,
    Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory, Instance, Inventory,
    InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, LookupContext,
    MachineState, ManualClock, OperationContext, PageCoverage, Persistence, Platform,
    ProviderError, ProviderKind, ProviderRefusal, Resource, ResourceGeneration, ResourceId,
    RunReply, RunRequest, TransitionReceipt, TransitionRequest, Verb,
};
use sw_config::{Config, ContextConfig, InstanceSpec};
use sw_core::DriverConfig;
use sw_core::driver::{self, Open, Started};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, Disposition, FoldSpec, Intent, IntentKey,
    KernelConfig, Observation, Principal, ProviderClass, RngIds, Submitted,
};
use sw_names as names;
use sw_transport::{Owner, Transport};
use swd::readiness::Running;
use swd::serve::{Extras, Paths, compose_offline};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const KIND: &str = "mockcloud";
const BOUNDARY_REASON: &str = "SW_CONTEXT_BOUNDARY_VIOLATION";

#[derive(Debug, Default)]
struct FakeState {
    machines: BTreeMap<String, MachineState>,
    creates: usize,
    deletes: usize,
}

#[derive(Debug, Clone)]
struct FakeProvider {
    state: Arc<Mutex<FakeState>>,
}

impl FakeProvider {
    fn new(initial: &[(&str, MachineState)]) -> Self {
        let machines = initial
            .iter()
            .map(|(n, s)| ((*n).to_owned(), s.clone()))
            .collect();
        Self {
            state: Arc::new(Mutex::new(FakeState {
                machines,
                creates: 0,
                deletes: 0,
            })),
        }
    }

    fn resource(name: &str, state: MachineState) -> Resource {
        Resource {
            id: ResourceId(format!("id-{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(1),
            state,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: BTreeSet::from([LifecycleAction::Start, LifecycleAction::Stop]),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
        }
    }
}

impl Inventory for FakeProvider {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> sw_kernel::EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let st = self.state.lock().expect("state");
        let resources: Vec<Resource> = st
            .machines
            .iter()
            .filter(|(name, _)| query.names.is_empty() || query.names.contains(*name))
            .map(|(name, state)| Self::resource(name, state.clone()))
            .collect();
        let page = InventoryPage {
            resources,
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: None,
            not_modified: false,
        };
        Box::pin(async move { Ok(page) })
    }
}

impl Lifecycle for FakeProvider {
    fn transition(
        &self,
        _op: &OperationContext,
        req: TransitionRequest,
    ) -> sw_kernel::EffectFuture<'_, Result<TransitionReceipt, ProviderError>> {
        let mut st = self.state.lock().expect("state");
        let Some(entry) = st.machines.get_mut(&req.resource) else {
            return Box::pin(async move {
                Err(ProviderError::from(ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("missing {}", req.resource),
                )))
            });
        };
        let next = match req.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        let changed = *entry != next;
        *entry = next.clone();
        let receipt = TransitionReceipt {
            action: req.action,
            resource: Self::resource(&req.resource, next),
            changed,
            repeated: false,
            native: json!({"ok": true}),
        };
        Box::pin(async move { Ok(receipt) })
    }

    fn reconcile(
        &self,
        _at: &LookupContext,
        _req: &TransitionRequest,
    ) -> sw_kernel::EffectFuture<'_, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: KIND.into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for FakeProvider {
    fn plan(&self, req: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        let name = match &req {
            AllocationRequest::Create { name, .. } => name.clone().unwrap_or_default(),
            AllocationRequest::Delete { id, .. } => {
                id.0.strip_prefix("id-").unwrap_or(&id.0).to_owned()
            }
        };
        Ok(AllocationPlan {
            request: req,
            detail: json!({"name": name}),
        })
    }

    fn apply(
        &self,
        _op: &OperationContext,
        plan: AllocationPlan,
    ) -> sw_kernel::EffectFuture<'_, Result<AllocationReceipt, ProviderError>> {
        let name = plan.detail["name"].as_str().unwrap_or_default().to_owned();
        let is_delete = matches!(plan.request, AllocationRequest::Delete { .. });
        let mut st = self.state.lock().expect("state");
        let (action, state) = if is_delete {
            st.deletes += 1;
            st.machines.remove(&name);
            (sw_compute::Action::DELETE, MachineState::Stopped)
        } else {
            st.creates += 1;
            st.machines.insert(name.clone(), MachineState::Running);
            (sw_compute::Action::CREATE, MachineState::Running)
        };
        let receipt = AllocationReceipt {
            action,
            resource: Self::resource(&name, state),
            repeated: false,
            native: json!({"ok": true}),
        };
        Box::pin(async move { Ok(receipt) })
    }

    fn reconcile(
        &self,
        _at: &LookupContext,
        _req: &AllocationRequest,
    ) -> sw_kernel::EffectFuture<'_, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: KIND.into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Executor for FakeProvider {
    fn run(
        &self,
        _op: &OperationContext,
        req: RunRequest,
    ) -> sw_kernel::EffectFuture<'_, Result<RunReply, ProviderError>> {
        let st = self.state.lock().expect("state");
        let Some(state) = st.machines.get(&req.machine).cloned() else {
            return Box::pin(async move {
                Err(ProviderError::from(ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("missing {}", req.machine),
                )))
            });
        };
        if state != MachineState::Running {
            return Box::pin(async move { Ok(RunReply::NotRunning { state }) });
        }
        let session =
            ExecSession::replay([ExecChunk::Stdout(b"ok\n".to_vec()), ExecChunk::Exit(0)]);
        Box::pin(async move { Ok(RunReply::Ran(session)) })
    }

    fn reconcile(
        &self,
        _at: &LookupContext,
        _request: &RunRequest,
    ) -> sw_kernel::EffectFuture<'_, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: KIND.into(),
                    native: json!({}),
                },
            })
        })
    }
}

struct TestExtras {
    providers: BTreeMap<String, FakeProvider>,
}

impl Extras for TestExtras {
    fn command(&self) -> &'static str {
        "swd"
    }

    fn owner_principal(&self) -> Result<Principal, swd::SwdError> {
        Ok("alice@workstation".parse().expect("principal"))
    }

    fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
        let providers = self.providers.clone();
        Ok(vec![Factory {
            kind: ProviderKind::new(KIND).expect("kind"),
            schema: sw_kernel::SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
            verbs: [
                Verb::Inventory,
                Verb::Start,
                Verb::Stop,
                Verb::Allocate,
                Verb::Delete,
                Verb::Run,
            ]
            .into(),
            constraints: Constraints {
                architectures: vec!["amd64".into()],
                isolation: Isolation::Container,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Allocate,
                hosts: Vec::new(),
                channel: false,
            },
            class: ProviderClass::EvidenceOnly,
            build: Arc::new(move |factory, cfg, _deps| {
                let mut inst = Instance::new(cfg.id.clone(), factory);
                if let Some(fake) = providers.get(cfg.id.as_str()) {
                    let fake = Arc::new(fake.clone());
                    inst.inventory = Some(fake.clone());
                    inst.lifecycle = Some(fake.clone());
                    inst.allocator = Some(fake.clone());
                    inst.executor = Some(fake);
                }
                Ok(inst)
            }),
        }])
    }

    fn observe_accounts_at_start(&self) -> bool {
        false
    }
    fn follow_aws_session(&self, _configured: bool) -> bool {
        false
    }
    fn follow_vpn(&self, _configured: bool) -> bool {
        false
    }
    fn follow_mirrors(&self) -> bool {
        false
    }
    fn serve_web_proxy(&self) -> bool {
        false
    }
    fn vpn_family(&self) -> bool {
        false
    }
    fn auto_enroll_hostdir(&self) -> bool {
        false
    }
}

fn make_paths(home: &Path) -> Paths {
    let config_dir = home.join("config");
    let state_dir = home.join("state");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    Paths {
        home: home.to_path_buf(),
        config: config_dir.join("config.toml"),
        state: state_dir.clone(),
        store: state_dir.join("swd.db"),
        socket: state_dir.join("sw-api.sock"),
        control: None,
    }
}

fn allow_all_policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse(
                "policy.yaml",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
            )
            .expect("user layer"),
        ],
        ceilings: BTreeMap::from([(
            "all".into(),
            Layer::parse(
                "ceiling.yaml",
                "layer: ceiling\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
            )
            .expect("ceiling"),
        )]),
        saved: Saved::new(
            "approvals",
            ["default", "ops", "work", "personal"]
                .into_iter()
                .map(|ctx| SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: sw_kernel::policy::SavedContext::Exact(
                        ctx.parse().expect("context id"),
                    ),
                })
                .collect(),
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

async fn submit_and_settle(
    daemon: &sw_core::Daemon,
    context: ContextId,
    key: &str,
    capability: &str,
    arguments: Value,
) -> sw_kernel::Operation {
    let person: Principal = "alice@workstation".parse().expect("person");
    let intent = Intent {
        principal: person,
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("key"),
        capability: CapabilityName::new(capability).expect("capability"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    let op_id = match daemon.submit(intent).await.expect("submit") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        Submitted::Asked { operation, .. } => {
            daemon
                .deliver(
                    operation,
                    sw_kernel::OperationIntent::Answer {
                        key: IntentKey::new(format!("ans-{key}")).expect("answer key"),
                        reply: Some(sw_kernel::Reply::Once),
                        code: None,
                    },
                    "alice@workstation".parse().expect("person"),
                )
                .await
                .expect("answer ask");
            operation
        }
        other => panic!("unexpected submit result for {key}: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(read) = daemon.operation(op_id).await.expect("read op")
            && (read.record.settled()
                || (read.record.schedule.is_some() && read.record.result.is_some()))
        {
            return read.record;
        }
        assert!(
            changes.changed().await.is_ok(),
            "daemon feed closed before {op_id} settled"
        );
    }
}

async fn http_unix_json(
    socket: &Path,
    method: &str,
    path: &str,
    context: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = tokio::net::UnixStream::connect(socket)
        .await
        .expect("connect unix socket");
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-Sw-API: 1\r\nConnection: close\r\n"
    );
    if !context.is_empty() {
        req.push_str(&format!("X-Sw-Context: {context}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let text = String::from_utf8_lossy(&raw);
    let (head, body_str) = text.split_once("\r\n\r\n").expect("http response");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("http status");
    let json: Value = serde_json::from_str(body_str).expect("json body");
    (status, json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p0_1_all_four_seams_create_orphan_reclaim_and_target_parity() {
    let dir = tempfile::Builder::new()
        .prefix("sw-hc1-")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let paths = make_paths(dir.path());

    // Pre-seed machine-contexts.json with stranded orphans and a shared-provider active machine.
    let contexts_file = paths.state.join("machine-contexts.json");
    std::fs::write(
        &contexts_file,
        serde_json::to_string(&json!({
            "bindings": {
                "instance:cloud-default/orphan-def": "work",
                "instance:cloud-ops/orphan-ops": "work",
                "instance:cloud-ops/orphan-unadopted": "work",
                "instance:local/active-work": "work"
            }
        }))
        .expect("json"),
    )
    .expect("seed machine-contexts.json");

    let cloud_default = FakeProvider::new(&[
        ("orphan-def", MachineState::Running),
        ("untagged-def", MachineState::Running),
    ]);
    let cloud_ops = FakeProvider::new(&[
        ("orphan-ops", MachineState::Running),
        ("orphan-unadopted", MachineState::Stopped),
    ]);
    let local = FakeProvider::new(&[("active-work", MachineState::Running)]);

    let mut cfg = Config {
        instances: vec![
            InstanceSpec {
                id: "cloud-default".into(),
                kind: KIND.into(),
                configuration: json!({}),
                placement: Default::default(),
            },
            InstanceSpec {
                id: "cloud-ops".into(),
                kind: KIND.into(),
                configuration: json!({}),
                placement: Default::default(),
            },
            InstanceSpec {
                id: "local".into(),
                kind: "localshare".into(),
                configuration: json!({}),
                placement: Default::default(),
            },
        ],
        ..Config::default()
    };
    cfg.contexts.insert(
        "default".into(),
        ContextConfig {
            providers: vec!["cloud-default".into(), "local".into()],
            ..ContextConfig::default()
        },
    );
    cfg.contexts.insert(
        "ops".into(),
        ContextConfig {
            providers: vec!["cloud-ops".into()],
            ..ContextConfig::default()
        },
    );
    cfg.contexts.insert(
        "work".into(),
        ContextConfig {
            providers: vec!["local".into()],
            ..ContextConfig::default()
        },
    );
    cfg.contexts.insert(
        "personal".into(),
        ContextConfig {
            providers: vec!["local".into()],
            ..ContextConfig::default()
        },
    );

    // Register `localshare` as a compiled-in non-bundle kind so `local` may be shared.
    struct TwoKindExtras {
        cloud_default: FakeProvider,
        cloud_ops: FakeProvider,
        local: FakeProvider,
    }
    impl Extras for TwoKindExtras {
        fn command(&self) -> &'static str {
            "swd"
        }
        fn owner_principal(&self) -> Result<Principal, swd::SwdError> {
            Ok("alice@workstation".parse().expect("principal"))
        }
        fn kinds(&self) -> Result<Vec<Factory>, swd::SwdError> {
            let make = |kind_name: &str, map: BTreeMap<String, FakeProvider>| Factory {
                kind: ProviderKind::new(kind_name).expect("kind"),
                schema: sw_kernel::SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
                verbs: [
                    Verb::Inventory,
                    Verb::Start,
                    Verb::Stop,
                    Verb::Allocate,
                    Verb::Delete,
                    Verb::Run,
                ]
                .into(),
                constraints: Constraints {
                    architectures: vec!["amd64".into()],
                    isolation: Isolation::Container,
                    persistence: Persistence::Persistent,
                    max_memory_mib: None,
                    allocation: Allocation::Allocate,
                    hosts: Vec::new(),
                    channel: false,
                },
                class: ProviderClass::EvidenceOnly,
                build: Arc::new(move |factory, cfg, _deps| {
                    let mut inst = Instance::new(cfg.id.clone(), factory);
                    if let Some(fake) = map.get(cfg.id.as_str()) {
                        let fake = Arc::new(fake.clone());
                        inst.inventory = Some(fake.clone());
                        inst.lifecycle = Some(fake.clone());
                        inst.allocator = Some(fake.clone());
                        inst.executor = Some(fake);
                    }
                    if cfg.id.as_str() == "local" {
                        inst.economics = Some(Arc::new(sw_compute::LocalFreeEconomics::new(None)));
                    } else {
                        #[derive(Debug)]
                        struct TestIncludedEconomics(String);
                        impl sw_compute::Economics for TestIncludedEconomics {
                            fn observe(
                                &self,
                            ) -> sw_kernel::EffectFuture<
                                '_,
                                Result<sw_compute::ProviderEconomics, ProviderError>,
                            > {
                                let econ = sw_compute::ProviderEconomics {
                                    currency: "USD".into(),
                                    billing_model: sw_compute::BillingModel::IncludedPool,
                                    source: sw_compute::EconomicsSource::Api,
                                    as_of: None,
                                    observed_at: Some("2026-12-27T12:00:00Z".into()),
                                    tiers: vec![sw_compute::PriceTier {
                                        size: "default".into(),
                                        vcpu: 4,
                                        memory_mib: 4096,
                                        running_usd_per_hour: 0.05,
                                        stopped_usd_per_day: Some(0.0),
                                        available: Some(true),
                                        unavailable_reason: None,
                                    }],
                                    allowance: Some(sw_compute::Allowance {
                                        included_remaining_usd: Some(15.0),
                                        included_total_usd: Some(20.0),
                                        wallet_usd: None,
                                        renews_at: None,
                                    }),
                                    quotas: Some(sw_compute::Quotas {
                                        active_sandboxes: Some(sw_compute::QuotaWindow {
                                            used: 1,
                                            limit: 10,
                                            remaining: Some(9),
                                            overage_usd_per_unit: None,
                                        }),
                                        ..sw_compute::Quotas::default()
                                    }),
                                    account_scope: Some(self.0.clone()),
                                    server_ttl_exempt: false,
                                    data_locality: None,
                                    notes: None,
                                };
                                Box::pin(async move { Ok(econ) })
                            }
                        }
                        inst.economics = Some(Arc::new(TestIncludedEconomics(cfg.id.to_string())));
                    }
                    Ok(inst)
                }),
            };
            Ok(vec![
                make(
                    KIND,
                    BTreeMap::from([
                        ("cloud-default".into(), self.cloud_default.clone()),
                        ("cloud-ops".into(), self.cloud_ops.clone()),
                    ]),
                ),
                make(
                    "localshare",
                    BTreeMap::from([("local".into(), self.local.clone())]),
                ),
            ])
        }
        fn observe_accounts_at_start(&self) -> bool {
            false
        }
        fn follow_aws_session(&self, _configured: bool) -> bool {
            false
        }
        fn follow_vpn(&self, _configured: bool) -> bool {
            false
        }
        fn follow_mirrors(&self) -> bool {
            false
        }
        fn serve_web_proxy(&self) -> bool {
            false
        }
        fn vpn_family(&self) -> bool {
            false
        }
        fn auto_enroll_hostdir(&self) -> bool {
            false
        }
    }

    let _ = std::marker::PhantomData::<TestExtras>;
    let extras = TwoKindExtras {
        cloud_default: cloud_default.clone(),
        cloud_ops: cloud_ops.clone(),
        local: local.clone(),
    };
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-12-27T12:00:00Z".parse().expect("ts"),
    ));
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

    let Started { daemon, thread, .. } = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all_policy(),
            kernel: KernelConfig {
                build: "test".into(),
                protocol: BTreeMap::new(),
                own: sw_kernel::OwnSchedules::default(),
                served_beside: sw_transport::VIEWS.iter().map(|&v| v.to_owned()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(101)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open daemon");

    let transport = Transport::new(daemon.clone())
        .with_shared_allowed_contexts(composed.allowed_contexts.clone())
        .with_context_view_policy(composed.context_policies.view.clone())
        .with_context_boundary_policy(composed.context_policies.boundary.clone());
    let uid = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata(&paths.state).expect("state dir metadata"),
    );
    let owner = Owner {
        uid,
        principal: "alice@workstation".parse().expect("owner"),
    };
    let app = sw_transport::app(transport, owner);
    let listener = tokio::net::UnixListener::bind(&paths.socket).expect("bind socket");
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let server_task = tokio::spawn(async move {
        let _ = sw_transport::serve(listener, app, async move {
            let _ = stop_rx.wait_for(|v| *v).await;
        })
        .await;
    });

    let default_ctx = ContextId::default();
    let ops: ContextId = "ops".parse().expect("ops");
    let work: ContextId = "work".parse().expect("work");
    let personal: ContextId = "personal".parse().expect("personal");

    // Populate machines View for all three instances and adopt seeded owned machines.
    for (inst, ctx) in [
        ("cloud-default", default_ctx.clone()),
        ("cloud-ops", ops.clone()),
        ("local", default_ctx.clone()),
    ] {
        let op = submit_and_settle(
            &daemon,
            ctx,
            &format!("obs-{inst}"),
            names::INVENTORY_OBSERVE_V1,
            json!({"instance": inst}),
        )
        .await;
        assert_eq!(op.state.as_str(), "succeeded", "{op:?}");
    }
    for (label, ctx, machine, inst) in [
        (
            "adopt-active-work",
            work.clone(),
            "local/active-work",
            "local",
        ),
        (
            "adopt-orphan-def",
            default_ctx.clone(),
            "cloud-default/orphan-def",
            "cloud-default",
        ),
    ] {
        let op = submit_and_settle(
            &daemon,
            ctx,
            label,
            names::MACHINE_ADOPT_V1,
            json!({"machine": machine, "instance": inst}),
        )
        .await;
        assert_eq!(op.state.as_str(), "succeeded", "{label}: {op:?}");
    }

    // 1. Seam (a): Cross-context machine.create.v1 refused up front via HTTP (no op created!)
    let create_cap = CapabilityName::new(names::MACHINE_CREATE_V1).expect("cap");
    let create_schema = daemon
        .schema(&create_cap)
        .and_then(|s| daemon.schema_digest(&s.capability))
        .expect("machine.create.v1 schema digest")
        .to_string();
    let create_args = json!({"machine": "cloud-default/newbox", "instance": "cloud-default"});
    let create_digest = sw_digest::digest::<sw_digest::Payload>(&create_args.to_string())
        .expect("payload digest")
        .to_string();
    let (http_status, http_body) = http_unix_json(
        &paths.socket,
        "POST",
        "/v1/intents",
        "work",
        Some(&json!({
            "contract_version": sw_contract::CONTRACT_VERSION,
            "authority": daemon.info().id.to_string(),
            "key": "http-cross-create",
            "capability": names::MACHINE_CREATE_V1,
            "schema": create_schema,
            "payload_digest": create_digest,
            "arguments": create_args,
        })),
    )
    .await;
    assert_eq!(http_status, 422, "http create refusal: {http_body}");
    assert_eq!(
        http_body.pointer("/error/reason").and_then(Value::as_str),
        Some(BOUNDARY_REASON),
        "http body: {http_body}"
    );
    let http_msg = http_body
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        http_msg.contains("pass --context default") && http_msg.contains("sw context use default"),
        "expected owning-context hint, got: {http_msg}"
    );
    assert!(
        daemon
            .by_key(
                sw_kernel::Scope::root_in(work.clone(), "alice@workstation".parse().unwrap()),
                IntentKey::new("http-cross-create").unwrap(),
            )
            .await
            .unwrap()
            .is_none(),
        "pre-submit guard must reject before admitting an Operation or acquiring a lease"
    );

    // 2. Seam (a): Direct daemon.submit(machine.create.v1) propagates SW_CONTEXT_BOUNDARY_VIOLATION
    let direct_create = submit_and_settle(
        &daemon,
        work.clone(),
        "direct-cross-create",
        names::MACHINE_CREATE_V1,
        json!({"machine": "cloud-default/newbox", "instance": "cloud-default"}),
    )
    .await;
    let create_err = direct_create
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .expect("direct cross-context create must fail");
    assert_eq!(create_err.reason.as_str(), BOUNDARY_REASON);
    assert!(
        create_err.message.contains("pass --context default"),
        "expected owning-context hint, got: {}",
        create_err.message
    );
    assert_eq!(
        cloud_default.state.lock().unwrap().creates,
        0,
        "0 machines created"
    );
    // Verify 0 held leases on the target machine and inspect child disposition explicitly.
    let direct_read = daemon
        .operation(direct_create.id)
        .await
        .expect("read direct create")
        .expect("direct create exists");
    assert!(
        direct_read.record.leases.is_empty(),
        "expected 0 held leases on refused direct create, got: {:?}",
        direct_read.record.leases
    );
    let (ownership_status, ownership_body) = http_unix_json(
        &paths.socket,
        "GET",
        "/v1/views/ownership?all_contexts=true",
        "",
        None,
    )
    .await;
    assert_eq!(ownership_status, 200, "ownership view: {ownership_body}");
    let held_target_leases: Vec<&Value> = ownership_body["rows"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter(|r| r.to_string().contains("newbox"))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        held_target_leases.is_empty(),
        "expected 0 held ownership entries on target machine, got: {held_target_leases:?}"
    );
    let child_ops: Vec<sw_kernel::OperationId> = direct_read
        .journal
        .iter()
        .filter_map(|entry| match &entry.body {
            sw_kernel::Body::Admitted(sw_kernel::Admitted::Child { child }) => child.id,
            _ => None,
        })
        .collect();
    assert!(
        !child_ops.is_empty(),
        "expected direct machine.create.v1 child entries to be inspected: {:?}",
        direct_read.journal
    );
    for child_id in child_ops {
        let child = daemon
            .operation(child_id)
            .await
            .expect("read child op")
            .expect("child op exists");
        assert!(child.record.settled(), "child {child_id} must be settled");
        assert!(
            child.record.leases.is_empty(),
            "child {child_id} must hold 0 leases, got: {:?}",
            child.record.leases
        );
        let child_err = child
            .record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .expect("child must carry refusal error");
        assert_eq!(
            child_err.reason.as_str(),
            BOUNDARY_REASON,
            "child {child_id} disposition must propagate SW_CONTEXT_BOUNDARY_VIOLATION: {child_err:?}"
        );
    }

    // 2b. P1-4 (Rust): compute-brief HTTP & MCP reads enrich owner_context, accessible, and
    // consistent --context across all 3 `sw dev` commands within <= 2048 bytes.
    let prov_obs = submit_and_settle(
        &daemon,
        default_ctx.clone(),
        "obs-providers",
        names::PROVIDERS_OBSERVE_V1,
        json!({}),
    )
    .await;
    assert!(
        prov_obs.result.as_ref().is_some_and(|r| r.error.is_none()),
        "providers.observe.v1 failed: {prov_obs:?}"
    );
    let assert_compute_brief = |row: &Value, label: &str| {
        let serialized_len = serde_json::to_vec(row).expect("serialize brief").len();
        assert!(
            serialized_len <= 2048,
            "{label}: compute-brief exceeded 2048 bytes ({serialized_len})"
        );
        let pools = row["active_pools"].as_array().expect("active_pools");
        let find_pool = |inst: &str| {
            pools
                .iter()
                .find(|p| {
                    p["profiles"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|pr| pr["id"] == json!(inst)))
                })
                .unwrap_or_else(|| panic!("{label}: missing pool for {inst}: {row}"))
        };
        let local_pool = find_pool("local");
        assert_eq!(
            local_pool["accessible"],
            json!(true),
            "{label}: {local_pool}"
        );
        let def_pool = find_pool("cloud-default");
        assert_eq!(
            def_pool["owner_context"],
            json!("default"),
            "{label}: {def_pool}"
        );
        assert_eq!(def_pool["accessible"], json!(false), "{label}: {def_pool}");
        let ops_pool = find_pool("cloud-ops");
        assert_eq!(
            ops_pool["owner_context"],
            json!("ops"),
            "{label}: {ops_pool}"
        );
        assert_eq!(ops_pool["accessible"], json!(false), "{label}: {ops_pool}");
        let dev_cap = row["next_actions"]
            .as_array()
            .expect("next_actions")
            .iter()
            .filter_map(|a| a["capability"].as_str())
            .find(|c| c.contains("dev up --provider"))
            .unwrap_or_else(|| panic!("{label}: missing sw dev next_action: {row}"));
        assert_eq!(
            dev_cap.matches("--context default").count(),
            3,
            "{label}: expected consistent --context default on all 3 sw dev commands, got: {dev_cap}"
        );
    };
    let (cb_status, cb_body) = http_unix_json(
        &paths.socket,
        "GET",
        "/v1/views/compute-brief",
        "work",
        None,
    )
    .await;
    assert_eq!(cb_status, 200, "http compute-brief: {cb_body}");
    assert_compute_brief(&cb_body["rows"][0], "HTTP");
    // MCP resources/read for sw://views/compute-brief.
    let mut mcp_stream = tokio::net::UnixStream::connect(&paths.socket)
        .await
        .expect("connect mcp");
    let mcp_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/read",
        "params": {
            "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
            "uri": "sw://views/compute-brief"
        }
    })
    .to_string();
    let mcp_req = format!(
        "POST /v1/mcp HTTP/1.1\r\nHost: localhost\r\nX-Sw-API: 1\r\nX-Sw-Context: work\r\nMCP-Protocol-Version: {}\r\nMcp-Method: resources/read\r\nMcp-Name: sw://views/compute-brief\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mcp_payload}",
        sw_transport::mcp::REVISION,
        mcp_payload.len()
    );
    mcp_stream
        .write_all(mcp_req.as_bytes())
        .await
        .expect("write mcp");
    let mut mcp_raw = Vec::new();
    mcp_stream
        .read_to_end(&mut mcp_raw)
        .await
        .expect("read mcp");
    let mcp_text = String::from_utf8_lossy(&mcp_raw);
    let (_, mcp_body_str) = mcp_text.split_once("\r\n\r\n").expect("mcp http split");
    let mcp_json: Value = serde_json::from_str(mcp_body_str).expect("mcp json");
    let resource_text = mcp_json["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("mcp compute-brief missing contents text: {mcp_json}"));
    let mcp_view: Value = serde_json::from_str(resource_text).expect("mcp view json");
    assert_compute_brief(&mcp_view["rows"][0], "MCP");

    // 3. Seams (b) & (d): View visibility parity across work / ops / default / personal.
    let list_machines = |ctx: &'static str| {
        let sock = paths.socket.clone();
        async move {
            let (status, body) =
                http_unix_json(&sock, "GET", "/v1/views/machines", ctx, None).await;
            assert_eq!(status, 200, "machines view in {ctx}: {body}");
            let mut names: Vec<String> = body
                .get("rows")
                .and_then(Value::as_array)
                .map(|rows| {
                    rows.iter()
                        .map(|r| r["current"]["machine"].as_str().unwrap().to_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        }
    };
    assert_eq!(list_machines("work").await, vec!["localshare/active-work"]);
    assert_eq!(
        list_machines("ops").await,
        vec!["mockcloud/orphan-ops", "mockcloud/orphan-unadopted"]
    );
    assert_eq!(
        list_machines("default").await,
        vec![
            "mockcloud/orphan-def",
            "mockcloud/orphan-ops",
            "mockcloud/orphan-unadopted",
            "mockcloud/untagged-def",
        ]
    );
    assert!(list_machines("personal").await.is_empty());

    // 4. Seam (c): Target-lookup parity across exec, start, stop, delete, and facts.observe.v1.
    // Shared-provider sibling (`personal` -> `local/active-work`) gets SW_MACHINE_NOT_FOUND.
    for (label, cap, args) in [
        (
            "personal-exec-active-work",
            names::MACHINE_EXEC_V1,
            json!({"machine": "local/active-work", "instance": "local", "argv": ["true"]}),
        ),
        (
            "personal-start-active-work",
            names::MACHINE_START_V1,
            json!({"machine": "local/active-work", "instance": "local"}),
        ),
        (
            "personal-stop-active-work",
            names::MACHINE_STOP_V1,
            json!({"machine": "local/active-work", "instance": "local"}),
        ),
        (
            "personal-facts-active-work",
            names::FACTS_OBSERVE_V1,
            json!({"machine": "local/active-work", "instance": "local", "fields": ["readiness"]}),
        ),
        (
            "personal-delete-active-work",
            names::MACHINE_DELETE_V1,
            json!({"machine": "local/active-work", "instance": "local", "force": true}),
        ),
    ] {
        let op = submit_and_settle(&daemon, personal.clone(), label, cap, args).await;
        let err = op.result.as_ref().and_then(|r| r.error.as_ref()).unwrap();
        assert_eq!(
            err.reason.as_str(),
            sw_family_machines::SW_MACHINE_NOT_FOUND.as_str(),
            "{label}: {err:?}"
        );
    }

    // Barred context (`work` -> `cloud-default/orphan-def`) gets SW_CONTEXT_BOUNDARY_VIOLATION.
    for (label, cap, args) in [
        (
            "work-exec-orphan-def",
            names::MACHINE_EXEC_V1,
            json!({"machine": "cloud-default/orphan-def", "instance": "cloud-default", "argv": ["true"]}),
        ),
        (
            "work-start-orphan-def",
            names::MACHINE_START_V1,
            json!({"machine": "cloud-default/orphan-def", "instance": "cloud-default"}),
        ),
        (
            "work-stop-orphan-def",
            names::MACHINE_STOP_V1,
            json!({"machine": "cloud-default/orphan-def", "instance": "cloud-default"}),
        ),
        (
            "work-facts-orphan-def",
            names::FACTS_OBSERVE_V1,
            json!({"machine": "cloud-default/orphan-def", "instance": "cloud-default", "fields": ["readiness"]}),
        ),
        (
            "work-delete-orphan-def",
            names::MACHINE_DELETE_V1,
            json!({"machine": "cloud-default/orphan-def", "instance": "cloud-default", "force": true}),
        ),
    ] {
        let op = submit_and_settle(&daemon, work.clone(), label, cap, args).await;
        let err = op.result.as_ref().and_then(|r| r.error.as_ref()).unwrap();
        assert_eq!(err.reason.as_str(), BOUNDARY_REASON, "{label}: {err:?}");
    }

    // Owning context (`ops` -> `cloud-ops/orphan-ops`) can exec, resolve facts, stop, adopt, and delete.
    let ops_exec = submit_and_settle(
        &daemon,
        ops.clone(),
        "ops-exec-orphan",
        names::MACHINE_EXEC_V1,
        json!({"machine": "cloud-ops/orphan-ops", "instance": "cloud-ops", "argv": ["true"]}),
    )
    .await;
    assert_eq!(ops_exec.state.as_str(), "succeeded", "{ops_exec:?}");

    let ops_facts = submit_and_settle(
        &daemon,
        ops.clone(),
        "ops-facts-orphan",
        names::FACTS_OBSERVE_V1,
        json!({"machine": "cloud-ops/orphan-ops", "instance": "cloud-ops", "fields": ["readiness"]}),
    )
    .await;
    let ops_facts_reason = ops_facts
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map(|e| e.reason.as_str());
    assert!(
        ops_facts_reason != Some(BOUNDARY_REASON)
            && ops_facts_reason != Some(sw_family_machines::SW_MACHINE_NOT_FOUND.as_str()),
        "owning context must pass Target::resolve for facts.observe.v1: {ops_facts:?}"
    );

    let ops_adopt = submit_and_settle(
        &daemon,
        ops.clone(),
        "adopt-orphan-ops",
        names::MACHINE_ADOPT_V1,
        json!({"machine": "cloud-ops/orphan-ops", "instance": "cloud-ops"}),
    )
    .await;
    assert_eq!(ops_adopt.state.as_str(), "succeeded", "{ops_adopt:?}");

    let ops_stop = submit_and_settle(
        &daemon,
        ops.clone(),
        "ops-stop-orphan",
        names::MACHINE_STOP_V1,
        json!({"machine": "cloud-ops/orphan-ops", "instance": "cloud-ops"}),
    )
    .await;
    assert_eq!(ops_stop.state.as_str(), "succeeded", "{ops_stop:?}");
    // Once adopted by `ops`, `orphan-ops` is no longer a stranded orphan: `default` hides it,
    // while `orphan-unadopted` remains visible until deleted.
    assert_eq!(
        list_machines("default").await,
        vec![
            "mockcloud/orphan-def",
            "mockcloud/orphan-unadopted",
            "mockcloud/untagged-def",
        ]
    );

    let ops_del = submit_and_settle(
        &daemon,
        ops.clone(),
        "ops-delete-orphan",
        names::MACHINE_DELETE_V1,
        json!({"machine": "cloud-ops/orphan-ops", "instance": "cloud-ops", "force": true}),
    )
    .await;
    assert_eq!(ops_del.state.as_str(), "succeeded", "{ops_del:?}");

    // Non-default owning context (`ops`) deletes a stranded cross-context orphan WITHOUT
    // calling machine.adopt.v1 first: confirm original `work` binding is intact right before
    // delete, then confirm delete purges it.
    let before_unadopted: Value =
        serde_json::from_str(&std::fs::read_to_string(&contexts_file).expect("read before"))
            .expect("json before");
    assert_eq!(
        before_unadopted["bindings"]["instance:cloud-ops/orphan-unadopted"],
        json!("work"),
        "orphan-unadopted must still carry cross-context work binding prior to direct delete"
    );
    let ops_del_unadopted = submit_and_settle(
        &daemon,
        ops.clone(),
        "ops-delete-unadopted",
        names::MACHINE_DELETE_V1,
        json!({"machine": "cloud-ops/orphan-unadopted", "instance": "cloud-ops", "force": true}),
    )
    .await;
    assert_eq!(
        ops_del_unadopted.state.as_str(),
        "succeeded",
        "{ops_del_unadopted:?}"
    );

    // Default owning context (`default` -> `cloud-default/orphan-def`) can delete (purging binding).
    let def_del = submit_and_settle(
        &daemon,
        default_ctx.clone(),
        "def-delete-orphan",
        names::MACHINE_DELETE_V1,
        json!({"machine": "cloud-default/orphan-def", "instance": "cloud-default", "force": true}),
    )
    .await;
    assert_eq!(def_del.state.as_str(), "succeeded", "{def_del:?}");

    let after_contexts = std::fs::read_to_string(&contexts_file).expect("read contexts");
    assert!(
        !after_contexts.contains("orphan-ops"),
        "delete from ops must purge orphan-ops binding: {after_contexts}"
    );
    assert!(
        !after_contexts.contains("orphan-unadopted"),
        "direct unadopted delete from ops must purge orphan-unadopted binding: {after_contexts}"
    );
    assert!(
        !after_contexts.contains("orphan-def"),
        "delete from default must purge orphan-def binding: {after_contexts}"
    );
    assert!(
        after_contexts.contains("active-work"),
        "unrelated active-work binding must remain intact: {after_contexts}"
    );

    let _ = stop_tx.send(true);
    let _ = server_task.await;
    daemon.stop();
    let _ = thread.join();
}
