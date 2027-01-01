//! Shared typed checkpoint fixtures for the restore and read handlers.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use sw_compose::{
    CheckpointSummary, ComposeFuture, CoreError, DaemonHandle, DaemonInfo, FamilyDaemon,
    FamilyDaemonSlot, OperationSummary,
};
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, Captures, InstanceId, Inventory,
    InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, MachineState, Platform,
    ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, RestoreInto,
    TransitionReceipt, TransitionRequest,
};
use sw_kernel_types::checkpoint::Seal;
use sw_kernel_types::{
    CapabilityName, Cursor, DaemonId, DecisionId, Disposition, Epoch, IntentKey, Observation,
    OperationId, OperationState, Principal, ProviderClass, Scope, ViewPage, ViewRequest,
};

use crate::freshness::{FreshnessHandles, InventoryFreshness};
use crate::handlers::{Idleness, Served};
use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{LookupContext, OperationContext};
use sw_kernel_types::ContextId;

#[derive(Debug)]
pub(crate) struct MockCaptures {
    pub(crate) restored: std::sync::Mutex<Vec<(CaptureId, RestoreInto)>>,
}

impl Captures for MockCaptures {
    fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }
    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        capture
            .get("capture")
            .and_then(Value::as_str)
            .map(|c| CaptureId(c.to_owned()))
    }
    fn apply<'a>(
        &'a self,
        _: &'a OperationContext,
        req: CaptureRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        if let CaptureRequest::Restore { capture, into } = req {
            self.restored
                .lock()
                .expect("lock")
                .push((capture.clone(), into));
            return Box::pin(async move {
                Ok(CaptureReceipt {
                    action: Action::RESTORE,
                    capture,
                    resource: dummy_resource("new-vm"),
                    repeated: false,
                    native: json!({}),
                })
            });
        }
        unreachable!("only restore expected")
    }
    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a CaptureRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "boat".into(),
                    native: json!({}),
                },
            })
        })
    }
    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Value,
        _: &'a Path,
    ) -> sw_kernel_types::EffectFuture<'a, Result<sw_compute::ExportedCapture, ProviderError>> {
        unreachable!("not used")
    }
    fn import<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Path,
    ) -> sw_kernel_types::EffectFuture<'a, Result<sw_compute::ImportedCapture, ProviderError>> {
        unreachable!("not used")
    }
}

#[derive(Debug)]
pub(crate) struct NoopInv;
impl Inventory for NoopInv {
    fn observe(
        &self,
        _: InventoryQuery,
    ) -> sw_kernel_types::EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async {
            Ok(InventoryPage {
                resources: Vec::new(),
                coverage: Vec::new(),
                etag: None,
                not_modified: false,
            })
        })
    }
}

#[derive(Debug)]
pub(crate) struct NoopLc;
impl Lifecycle for NoopLc {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        req: TransitionRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: req.action,
                resource: dummy_resource(&req.resource),
                changed: false,
                repeated: false,
                native: json!({}),
            })
        })
    }
    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a TransitionRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<Disposition, ProviderError>> {
        unreachable!()
    }
}

#[derive(Debug)]
pub(crate) struct MockDaemon {
    pub(crate) info: DaemonInfo,
    pub(crate) ops: BTreeMap<OperationId, OperationSummary>,
    pub(crate) checkpoints: BTreeMap<String, CheckpointSummary>,
}

impl DaemonHandle for MockDaemon {
    fn info(&self) -> &DaemonInfo {
        &self.info
    }
    fn now(&self) -> Timestamp {
        self.info.started
    }
    fn view<'a>(&'a self, _: ViewRequest) -> ComposeFuture<'a, Result<ViewPage, CoreError>> {
        unreachable!()
    }
    fn by_key<'a>(
        &'a self,
        _: Scope,
        _: IntentKey,
    ) -> ComposeFuture<'a, Result<Option<OperationId>, CoreError>> {
        unreachable!()
    }
    fn operation_summary<'a>(
        &'a self,
        id: OperationId,
    ) -> ComposeFuture<'a, Result<Option<OperationSummary>, CoreError>> {
        let found = self.ops.get(&id).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn operations_of<'a>(
        &'a self,
        caps: Vec<CapabilityName>,
    ) -> ComposeFuture<'a, Result<Vec<OperationSummary>, CoreError>> {
        let found: Vec<OperationSummary> = self
            .ops
            .values()
            .filter(|op| caps.contains(&op.capability))
            .cloned()
            .collect();
        Box::pin(async move { Ok(found) })
    }
    fn grant_holds<'a>(&'a self, _: DecisionId) -> ComposeFuture<'a, Result<bool, CoreError>> {
        unreachable!()
    }
    fn checkpoint<'a>(
        &'a self,
        resource: &'a str,
    ) -> ComposeFuture<'a, Result<Option<CheckpointSummary>, CoreError>> {
        let found = self.checkpoints.get(resource).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn snapshot_store_into<'a>(&'a self, _: &'a Path) -> ComposeFuture<'a, Result<(), String>> {
        unreachable!()
    }
}

fn dummy_resource(name: &str) -> Resource {
    Resource {
        id: ResourceId(format!("res_{name}")),
        name: name.to_owned(),
        external_id: None,
        generation: ResourceGeneration(1),
        state: MachineState::Stopped,
        platform: Platform::default(),
        memory_mib: None,
        actions: LifecycleAction::both(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: BTreeMap::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn mk_summary(
    id: OperationId,
    context: ContextId,
    cap: &str,
    instance: &str,
    machine: &str,
    state: OperationState,
    sealed: Option<Seal>,
    ts: Timestamp,
) -> OperationSummary {
    OperationSummary {
        id,
        parent: None,
        context,
        capability: CapabilityName::new(cap).unwrap(),
        principal: "alice@test".parse::<Principal>().unwrap(),
        delegation: None,
        arguments: json!({"machine": machine, "instance": instance}),
        accepted_at: ts,
        state,
        result_output: Some(Default::default()),
        sealed,
    }
}

pub(crate) fn mock_captures() -> Arc<MockCaptures> {
    Arc::new(MockCaptures {
        restored: std::sync::Mutex::new(Vec::new()),
    })
}
pub(crate) fn info(ts: Timestamp) -> DaemonInfo {
    DaemonInfo {
        id: DaemonId::from_parts(ts, 1),
        epoch: Epoch::FIRST,
        lifetime: OperationId::from_parts(ts, 99),
        build: "test".into(),
        started: ts,
        protocol: BTreeMap::new(),
    }
}
pub(crate) fn seal(ts: Timestamp, resource: &str, capture: &str) -> Option<Seal> {
    Some(Seal {
        resource: resource.into(),
        boundary: Cursor {
            authority: DaemonId::from_parts(ts, 1),
            epoch: Epoch::FIRST,
            seq: sw_kernel_types::Seq::new(1),
        },
        capture: json!({"capture": capture}),
    })
}
pub(crate) fn mk_slot(daemon: MockDaemon) -> FamilyDaemonSlot {
    let slot = FamilyDaemonSlot::default();
    slot.fill(&FamilyDaemon::new(Arc::new(daemon)));
    slot
}
fn served(kind: &str, captures: Arc<MockCaptures>) -> Served {
    Served {
        kind: ProviderKind::new(kind).unwrap(),
        emulator_path: None,
        class: ProviderClass::EvidenceOnly,
        isolation: Isolation::Container,
        inventory: Some(Arc::new(NoopInv)),
        lifecycle: Some(Arc::new(NoopLc)),
        provisioning: crate::provisioning::Provisioning::None,
        ready: None,
        guest: None,
        idleness: Idleness::Reported,
        captures: Some(captures),
        executor: None,
        file_transfer: None,
        preview: None,
        channel: false,
        restores: None,
        data_locality: None,
        cost: None,
        economics: None,
    }
}
pub(crate) fn mk_instances(
    host: &str,
    slot: FamilyDaemonSlot,
    captures: Arc<MockCaptures>,
    kinds: &[(&str, &str)],
) -> crate::handlers::Instances {
    crate::handlers::Instances::new(
        InstanceId::new(host).unwrap(),
        "host".into(),
        kinds
            .iter()
            .map(|&(id, kind)| (InstanceId::new(id).unwrap(), served(kind, captures.clone())))
            .collect(),
        slot,
        Arc::new(InventoryFreshness::new(FreshnessHandles::new())),
        &crate::GuestUpgradeOptions::default(),
        None,
    )
}
