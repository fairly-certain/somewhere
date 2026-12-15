//! Integration tests for `F186` stream isolation and deterministic Operation / trace-ID
//! propagation over the provider JSON-RPC protocol (`forge-bundle`).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_bundle::Role;
use sw_bundle::serve::current_trace;
use sw_bundle::testing::loopback;
use sw_bundle::wire::{WireTrace, span_id, trace_id};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    Constraints, CoverageScope, Deps, ExecChunk, ExecIo, ExecSession, Executor, Factory, Instance,
    InstanceConfig, InstanceId, InstanceRegistry, Inventory, InventoryPage, InventoryQuery,
    Isolation, LifecycleAction, LookupContext, MachineState, OperationContext, PageCoverage,
    Persistence, Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
    RunReply, RunRequest, Spec, SystemClock, Verb,
};
use sw_kernel_types::{
    CapabilityName, CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture,
    Observation, OperationId, ProviderClass, RestartCount, SchemaDoc,
};
use tokio::sync::Notify;

struct TraceStub {
    seen: Arc<Mutex<Vec<WireTrace>>>,
    burst_chunks: usize,
    burst_started: Arc<Notify>,
}

impl Inventory for TraceStub {
    fn observe(
        &self,
        _query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            Ok(InventoryPage {
                resources: Vec::new(),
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

impl Allocator for TraceStub {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            request,
            detail: Value::Null,
        })
    }

    fn apply<'a>(
        &'a self,
        _op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let seen = self.seen.clone();
        Box::pin(async move {
            if let Some(trace) = current_trace() {
                seen.lock().expect("lock").push(trace);
            }
            let name = match plan.request {
                AllocationRequest::Create { name, .. } => name.unwrap_or_else(|| "vm".into()),
                AllocationRequest::Delete { .. } => "deleted".into(),
            };
            Ok(AllocationReceipt {
                action: Action::CREATE,
                resource: Resource {
                    id: ResourceId(format!("res_{name}")),
                    name,
                    external_id: None,
                    generation: ResourceGeneration(1),
                    state: MachineState::Stopped,
                    platform: Platform::default(),
                    memory_mib: None,
                    actions: [LifecycleAction::Start].into(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: BTreeMap::new(),
                },
                repeated: false,
                native: json!({"ok": true}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let seen = self.seen.clone();
        Box::pin(async move {
            if let Some(trace) = current_trace() {
                seen.lock().expect("lock").push(trace);
            }
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "stub".into(),
                    native: Value::Null,
                },
            })
        })
    }
}

impl Executor for TraceStub {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        _request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let seen = self.seen.clone();
        let count = self.burst_chunks;
        let started = self.burst_started.clone();
        Box::pin(async move {
            if let Some(trace) = current_trace() {
                seen.lock().expect("lock").push(trace);
            }
            let mut chunks: Vec<ExecChunk> = (0..count)
                .map(|i| ExecChunk::Stdout(format!("line-{i:05}\n").into_bytes()))
                .collect();
            chunks.push(ExecChunk::Exit(0));
            started.notify_one();
            Ok(RunReply::Ran(ExecSession::replay(chunks)))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "stub".into(),
                    native: Value::Null,
                },
            })
        })
    }
}

fn factory(
    seen: Arc<Mutex<Vec<WireTrace>>>,
    burst_chunks: usize,
    burst_started: Arc<Notify>,
) -> Factory {
    Factory {
        kind: ProviderKind::new("tracestub").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: [Verb::Inventory, Verb::Allocate, Verb::Delete, Verb::Run].into(),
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
        build: Arc::new(move |factory, config, _| {
            let mut instance = Instance::new(config.id.clone(), factory);
            let p = Arc::new(TraceStub {
                seen: seen.clone(),
                burst_chunks,
                burst_started: burst_started.clone(),
            });
            instance.inventory = Some(p.clone());
            instance.allocator = Some(p.clone());
            instance.executor = Some(p);
            Ok(instance)
        }),
    }
}

fn role() -> Role {
    Role {
        bundle: "sw-kind-tracestub".into(),
        version: "0.1.0".into(),
        publisher: "forge".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        file_transfer: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 4,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}

fn op_ctx(op_id: OperationId) -> OperationContext {
    let attempt = sw_kernel_types::faults::attempt(op_id, RestartCount::ZERO, 1);
    OperationContext::new(
        attempt,
        DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.create.v1").expect("cap"),
        Some("2100-01-01T00:00:00Z".parse().expect("deadline")),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_frames_propagate_operation_id_and_deterministic_trace_id() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let burst_started = Arc::new(Notify::new());
    let (_session, built, _looped) =
        loopback(factory(seen.clone(), 0, burst_started), &role(), 4).await;
    let mut registry = InstanceRegistry::new();
    registry.register(built).expect("register");
    let inst = registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("stub-1").expect("id"),
                kind: ProviderKind::new("tracestub").expect("kind"),
                configuration: json!({}),
            },
            &Deps::clock(Arc::new(SystemClock)),
        )
        .expect("configure")
        .clone();

    let op_id: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().expect("op");
    let ctx = op_ctx(op_id);
    let alloc = inst.allocator.as_ref().expect("allocator");
    let req = AllocationRequest::Create {
        name: Some("vm-1".into()),
        purpose: None,
        spec: Spec::default(),
        metadata: BTreeMap::new(),
        ttl_seconds: None,
        reap_action: None,
        lease_until: None,
    };
    let plan = alloc.plan(req.clone()).expect("plan");
    let receipt = alloc.apply(&ctx, plan).await.expect("apply");
    assert_eq!(receipt.resource.name, "vm-1");

    // Lookup also propagates the deterministic trace envelope.
    let lookup = LookupContext::new(ctx.attempt, ctx.daemon.clone(), ctx.capability.clone());
    let _ = alloc.reconcile(&lookup, &req).await.expect("reconcile");

    let recorded = seen.lock().expect("lock").clone();
    assert_eq!(recorded.len(), 2);
    for trace in recorded {
        assert_eq!(trace.operation_id, op_id);
        assert_eq!(trace.trace_id, trace_id(op_id));
        assert_eq!(trace.trace_id.len(), 32);
        assert_eq!(trace.span_id, span_id(op_id));
        assert_eq!(trace.span_id.len(), 16);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_output_stream_cannot_wedge_sibling_rpc_f186() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let burst_started = Arc::new(Notify::new());
    // Emit 2,500 output chunks (exceeding MAX_STREAM_FRAMES) while the caller holds the session unread.
    let (_session, built, _looped) = loopback(
        factory(seen.clone(), 2_500, burst_started.clone()),
        &role(),
        4,
    )
    .await;
    let mut registry = InstanceRegistry::new();
    registry.register(built).expect("register");
    let inst = registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("stub-2").expect("id"),
                kind: ProviderKind::new("tracestub").expect("kind"),
                configuration: json!({}),
            },
            &Deps::clock(Arc::new(SystemClock)),
        )
        .expect("configure")
        .clone();

    let op_id: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().expect("op");
    let ctx = op_ctx(op_id);
    let exec = inst.executor.as_ref().expect("executor");
    let run_reply = exec
        .run(
            &ctx,
            RunRequest {
                machine: "res_vm".into(),
                argv: vec!["burst".into()],
                env: BTreeMap::new(),
                dir: sw_compute::RunDir::Home,
                credentials: false,
                terminal: None,
                io: ExecIo::Stream,
                stdin: Some(Vec::new()),
                timeout: jiff::SignedDuration::from_secs(30),
            },
        )
        .await
        .expect("run");

    burst_started.notified().await;

    // Hold `run_reply` completely unread while invoking a sibling Inventory RPC.
    let inv = inst.inventory.as_ref().expect("inventory");
    let page = inv
        .observe(InventoryQuery::default())
        .await
        .expect("inventory");
    assert_eq!(page.coverage.len(), 1);

    // Drop the unread stream cleanly.
    drop(run_reply);

    // Verify trace propagated to Executor::run as well.
    let recorded = seen.lock().expect("lock").clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].operation_id, op_id);
    assert_eq!(recorded[0].trace_id, trace_id(op_id));
}
