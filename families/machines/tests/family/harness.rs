//! Composable test harness for the consolidated `machines` family integration binary.
//!
//! # Capability-absence invariant
//! `FakeCloud` stores every provider capability facet as a genuine `Option<Arc<dyn ...>>`.
//! Absent capabilities stay `None` on the resulting `sw_compute::Instance` — this harness MUST
//! NEVER flatten absent capabilities into trait objects returning `Unsupported`.
#![allow(
    dead_code,
    reason = "shared helpers used across different test submodules"
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::{
    Allocation, Allocator, Captures, Constraints, Economics, Executor, Factory, Instance,
    InstanceId, Inventory, Isolation, Lifecycle, LifecycleAction, MachineState, Persistence,
    Platform, ProviderKind, Ready, Resource, ResourceGeneration, ResourceId,
};
use sw_family_machines::{Settings, service_verbs};
use sw_kernel::{CapabilityName, DynamicFeed, FoldSpec, ProviderClass, SchemaDoc, ViewDecl};

/// Composable builder for a `sw_compute::Instance` whose capability facets remain genuinely
/// optional (`None` when not supplied).
#[derive(Default)]
pub(crate) struct FakeCloud {
    inventory: Option<Arc<dyn Inventory>>,
    allocator: Option<Arc<dyn Allocator>>,
    lifecycle: Option<Arc<dyn Lifecycle>>,
    captures: Option<Arc<dyn Captures>>,
    executor: Option<Arc<dyn Executor>>,
    ready: Option<Arc<dyn Ready>>,
    economics: Option<Arc<dyn Economics>>,
}

impl FakeCloud {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_inventory(mut self, inventory: Arc<dyn Inventory>) -> Self {
        self.inventory = Some(inventory);
        self
    }

    pub(crate) fn with_allocator(mut self, allocator: Arc<dyn Allocator>) -> Self {
        self.allocator = Some(allocator);
        self
    }

    pub(crate) fn with_lifecycle(mut self, lifecycle: Arc<dyn Lifecycle>) -> Self {
        self.lifecycle = Some(lifecycle);
        self
    }

    pub(crate) fn with_captures(mut self, captures: Arc<dyn Captures>) -> Self {
        self.captures = Some(captures);
        self
    }

    pub(crate) fn with_executor(mut self, executor: Arc<dyn Executor>) -> Self {
        self.executor = Some(executor);
        self
    }

    pub(crate) fn with_ready(mut self, ready: Arc<dyn Ready>) -> Self {
        self.ready = Some(ready);
        self
    }

    pub(crate) fn with_economics(mut self, economics: Arc<dyn Economics>) -> Self {
        self.economics = Some(economics);
        self
    }

    /// Builds a `sw_compute::Instance`, preserving every absent facet as `None`.
    pub(crate) fn into_instance(self, id: &str, factory: &Factory) -> Instance {
        let mut instance = Instance::new(InstanceId::new(id).expect("instance id"), factory);
        instance.inventory = self.inventory;
        instance.allocator = self.allocator;
        instance.lifecycle = self.lifecycle;
        instance.captures = self.captures;
        instance.executor = self.executor;
        instance.ready = self.ready;
        instance.economics = self.economics;
        instance
    }
}

/// Minimal `Factory` helper for test provider instances.
pub(crate) fn test_factory(kind: &str, isolation: Isolation, class: ProviderClass) -> Factory {
    Factory {
        kind: ProviderKind::new(kind).expect("provider kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("factory schema"),
        verbs: BTreeSet::new(),
        class,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Enroll,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built directly by test harness")),
    }
}

/// Standard `Resource` constructor for fake in-memory inventory entries.
pub(crate) fn resource(id_prefix: &str, name: &str, state: &str, generation: u64) -> Resource {
    Resource {
        id: ResourceId(format!("{id_prefix}{name}")),
        name: name.to_owned(),
        external_id: Some(format!("ext-{name}")),
        generation: ResourceGeneration(generation),
        state: MachineState::from_word(state),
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
        metadata: Default::default(),
    }
}

/// Standard `Settings` baseline for single-host test compositions.
pub(crate) fn default_settings(host: &str, idle_timeout: Option<SignedDuration>) -> Settings {
    Settings {
        host: host.into(),
        idle_timeout,
        managed_guests: BTreeSet::new(),
        idle_probe: BTreeSet::new(),
        programs: Default::default(),
        profiles: Default::default(),
        channels: None,
        terminals: None,
        forwarder: None,
        resizer: None,
        hostdir: None,
    }
}

/// The `claims` dynamic view declaration used by `machine.service.*` tests.
pub(crate) fn claims_view_decl() -> ViewDecl {
    ViewDecl {
        fold: FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(service_verbs::ENSURE).expect("ensure cap"),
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
    }
}

#[test]
fn fake_cloud_preserves_absent_facets_as_none() {
    let factory = test_factory("bare-check", Isolation::Vm, ProviderClass::EvidenceOnly);
    let inst = FakeCloud::new().into_instance("bare-check", &factory);
    assert!(inst.inventory.is_none());
    assert!(inst.allocator.is_none());
    assert!(inst.lifecycle.is_none());
    assert!(inst.captures.is_none());
    assert!(inst.executor.is_none());
    assert!(inst.ready.is_none());
    assert!(inst.economics.is_none());
}
