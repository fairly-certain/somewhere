//! Protocol 2 wire round-trip and backward-compatibility tests for all additive Wave 1a fields:
//! - `Resource::metadata`
//! - `AllocationRequest::Create::{metadata, ttl_seconds, reap_action, lease_until}`
//! - `InventoryQuery::if_none_match` and `InventoryPage::{etag, not_modified}`
//! - `ProviderEconomics::{account_scope, server_ttl_exempt}`
//! - Third-party `text::answer` preserving `Resource::metadata` as opaque data
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_bundle::testing::loopback;
use sw_bundle::{Role, text};
use sw_compute::{
    Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, BillingModel,
    Constraints, CoverageScope, Deps, Economics, EconomicsSource, Factory, Instance,
    InstanceConfig, InstanceId, InstanceRegistry, Inventory, InventoryPage, InventoryQuery,
    Isolation, LifecycleAction, LookupContext, MachineState, OperationContext, PageCoverage,
    Persistence, Platform, ProviderEconomics, ProviderError, ProviderKind, ReapAction, Resource,
    ResourceGeneration, ResourceId, Spec, SystemClock, Verb,
};
use sw_kernel_types::{
    CapabilityName, CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture,
    Observation, OperationId, ProviderClass, RestartCount, SchemaDoc,
};

struct EchoProvider;

impl Inventory for EchoProvider {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            let not_modified = query.if_none_match.as_deref() == Some("\"etag-v1\"");
            let mut metadata = BTreeMap::new();
            metadata.insert("forge.owner".into(), "agent-42".into());
            metadata.insert("forge.ttl".into(), "1800".into());
            Ok(InventoryPage {
                resources: if not_modified {
                    Vec::new()
                } else {
                    vec![Resource {
                        id: ResourceId("res_echo_1".into()),
                        name: "echo-1".into(),
                        external_id: Some("ext-1".into()),
                        generation: ResourceGeneration(2),
                        state: MachineState::Running,
                        platform: Platform::default(),
                        memory_mib: Some(4096),
                        actions: [LifecycleAction::Stop].into(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata,
                    }]
                },
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: Some("\"etag-v1\"".into()),
                not_modified,
            })
        })
    }
}

impl Allocator for EchoProvider {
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
        Box::pin(async move {
            let AllocationRequest::Create {
                name,
                metadata,
                ttl_seconds,
                reap_action,
                lease_until,
                ..
            } = plan.request
            else {
                panic!("expected Create");
            };
            let name = name.unwrap_or_else(|| "unnamed".into());
            Ok(AllocationReceipt {
                action: sw_compute::Action::CREATE,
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
                    metadata,
                },
                repeated: false,
                native: json!({
                    "ttl_seconds": ttl_seconds,
                    "reap_action": reap_action,
                    "lease_until": lease_until,
                }),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "echo".into(),
                    native: Value::Null,
                },
            })
        })
    }
}

impl Economics for EchoProvider {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        Box::pin(async {
            Ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::IncludedPool,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: None,
                tiers: Vec::new(),
                allowance: None,
                quotas: None,
                data_locality: None,
                notes: None,
                account_scope: Some("sha256:0123456789abcdef".into()),
                server_ttl_exempt: true,
            })
        })
    }
}

fn factory() -> Factory {
    Factory {
        kind: ProviderKind::new("echo").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: [Verb::Inventory, Verb::Allocate, Verb::Delete].into(),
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
        build: Arc::new(|factory, config, _| {
            let mut instance = Instance::new(config.id.clone(), factory);
            let p = Arc::new(EchoProvider);
            instance.inventory = Some(p.clone());
            instance.allocator = Some(p.clone());
            instance.economics = Some(p);
            Ok(instance)
        }),
    }
}

fn role() -> Role {
    Role {
        bundle: "sw-kind-echo".into(),
        version: "0.1.0".into(),
        publisher: "forge".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: true,
        file_transfer: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}

fn op(n: u128) -> OperationContext {
    let attempt = sw_kernel_types::faults::attempt(
        OperationId::from_parts(Timestamp::UNIX_EPOCH, n),
        RestartCount::ZERO,
        1,
    );
    OperationContext::new(
        attempt,
        DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.create.v1").expect("cap"),
        Some("2100-01-01T00:00:00Z".parse().expect("deadline")),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol2_round_trips_all_additive_fields_and_preserves_third_party_metadata() {
    let (_session, built, _looped) = loopback(factory(), &role(), 2).await;
    let mut registry = InstanceRegistry::new();
    registry.register(built).expect("register");
    let inst = registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("echo-1").expect("id"),
                kind: ProviderKind::new("echo").expect("kind"),
                configuration: json!({}),
            },
            &Deps::clock(Arc::new(SystemClock)),
        )
        .expect("configure")
        .clone();

    // 1. Inventory full read + Resource::metadata + etag
    let inventory = inst.inventory.as_ref().expect("inventory");
    let full = inventory
        .observe(InventoryQuery::default())
        .await
        .expect("full inventory");
    assert!(!full.not_modified);
    assert_eq!(full.etag.as_deref(), Some("\"etag-v1\""));
    assert_eq!(full.resources.len(), 1);
    assert_eq!(
        full.resources[0]
            .metadata
            .get("forge.owner")
            .map(String::as_str),
        Some("agent-42")
    );
    assert_eq!(
        full.resources[0]
            .metadata
            .get("forge.ttl")
            .map(String::as_str),
        Some("1800")
    );

    // 2. Conditional InventoryQuery with if_none_match -> 304 not_modified
    let not_mod = inventory
        .observe(InventoryQuery {
            names: Default::default(),
            if_none_match: Some("\"etag-v1\"".into()),
        })
        .await
        .expect("conditional inventory");
    assert!(not_mod.not_modified);
    assert_eq!(not_mod.etag.as_deref(), Some("\"etag-v1\""));
    assert!(not_mod.resources.is_empty());

    // 3. AllocationRequest::Create with metadata, ttl_seconds, reap_action, lease_until
    let allocator = inst.allocator.as_ref().expect("allocator");
    let lease: Timestamp = "2026-11-26T22:00:00Z".parse().expect("ts");
    let plan = allocator
        .plan(AllocationRequest::Create {
            name: Some("worker-1".into()),
            spec: Spec::default(),
            purpose: Some("dev".into()),
            metadata: BTreeMap::from([("env".into(), "sandbox".into())]),
            ttl_seconds: Some(3600),
            reap_action: Some(ReapAction::Delete),
            lease_until: Some(lease),
        })
        .expect("plan");
    let receipt = allocator.apply(&op(1), plan).await.expect("apply");
    assert_eq!(
        receipt.resource.metadata.get("env").map(String::as_str),
        Some("sandbox")
    );
    assert_eq!(receipt.native["ttl_seconds"], 3600);
    assert_eq!(receipt.native["reap_action"], "delete");
    assert_eq!(receipt.native["lease_until"], "2026-11-26T22:00:00Z");

    // 4. ProviderEconomics with account_scope & server_ttl_exempt
    let economics = inst.economics.as_ref().expect("economics");
    let econ = economics.observe().await.expect("economics observe");
    assert_eq!(
        econ.account_scope.as_deref(),
        Some("sha256:0123456789abcdef")
    );
    assert!(econ.server_ttl_exempt);

    // 5. Third-party text filter keeps `metadata` intact as opaque data.
    let filtered = text::answer(
        "third-party-cloud",
        json!({
            "resources": [{
                "name": "sandbox-1",
                "metadata": {
                    "summary": "opaque-value-not-prefixed",
                    "detail": "raw-tag"
                }
            }]
        }),
    )
    .expect("third-party answer");
    assert_eq!(
        filtered["resources"][0]["metadata"]["summary"],
        "opaque-value-not-prefixed"
    );
    assert_eq!(filtered["resources"][0]["metadata"]["detail"], "raw-tag");
}
