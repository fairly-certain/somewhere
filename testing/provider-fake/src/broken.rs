//! The seven broken variants of the fake, each with one defect, so the conformance suite is
//! shown not to be vacuous: each must fail the line that names its defect.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CoverageScope,
    Economics, Executor, Factory, Instance, Inventory, InventoryPage, InventoryQuery, Lifecycle,
    LifecycleAction, LookupContext, OperationContext, PageCoverage, Preview, PreviewAccess,
    ProviderEconomics, ProviderError, ProviderKind, ProviderRefusal, Resource, ResourceGeneration,
    ResourceId, RunReply, RunRequest, TransitionReceipt, TransitionRequest, reason,
};
use sw_kernel_types::{
    CoverageStatus, Disposition, EffectFuture, Observation, OperationId, RestartCount,
};

use crate::{FactoryError, Fake};

/// One defect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken {
    /// A delete reads the resource's current Generation instead of the one it was given,
    /// so it removes a changed target: the exact-target line.
    DeleteIgnoresGeneration,
    /// An unknown outcome is reported as a plain failure that says nothing about the
    /// effect: the ambiguous-outcome line.
    SilentOutcome,
    /// A listing that failed reads as an empty, complete one: the partial-observation line.
    EmptyWhenFailed,
    /// Every create runs under a fresh attempt, so a repeat performs again: the
    /// duplicate-Intent line.
    DuplicatePerformsTwice,
    /// Every resource names a start, and every start is refused as unsupported, as the
    /// Apple kind's base once was: the unsupported-actions line.
    RefusesNamedStart,
    /// A command for a stopped machine starts it and runs: the run-command line.
    RunStartsTheMachine,
    /// A run's lookup answers absent from the machine's state, which a command leaves no
    /// trace in: the run-command line (F147).
    RunLookupAbsentFromState,
    /// Large binary stdin payloads are silently truncated at 64 KiB: the large-binary-stdin line.
    CorruptsLargeStdin,
    /// A deleted resource lingers in inventory in an `archiving` tombstone state: the
    /// post-delete-visibility line.
    TombstoneAfterDelete,
    /// Preview returns a malformed URL with double-slash and bare query artifacts: the
    /// preview-access line.
    MalformedPreviewUrl,
    /// Inventory drops `Resource.metadata` that allocation returned: the
    /// metadata-and-attempt-lookup line.
    DropsMetadata,
    /// Metered provider refuses allocations that pass `ttl_seconds`: the server-ttl-ceiling line.
    RejectsTtlCeiling,
    /// `economics.observe()` leaks a raw email address in `account_scope`: the
    /// account-scope-privacy line.
    LeaksAccountScopeSecret,
}

impl Broken {
    pub const ALL: [Broken; 13] = [
        Broken::DeleteIgnoresGeneration,
        Broken::SilentOutcome,
        Broken::EmptyWhenFailed,
        Broken::DuplicatePerformsTwice,
        Broken::RefusesNamedStart,
        Broken::RunStartsTheMachine,
        Broken::RunLookupAbsentFromState,
        Broken::CorruptsLargeStdin,
        Broken::TombstoneAfterDelete,
        Broken::MalformedPreviewUrl,
        Broken::DropsMetadata,
        Broken::RejectsTtlCeiling,
        Broken::LeaksAccountScopeSecret,
    ];
}

/// The fake with one defect.
struct Variant {
    fake: Fake,
    broken: Broken,
    creates: Mutex<u128>,
    tombstones: Mutex<Vec<Resource>>,
}

impl Inventory for Variant {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let inner = Inventory::observe(&self.fake, query);
        let broken = self.broken;
        Box::pin(async move {
            let answer = inner.await;
            match answer {
                Ok(page) if broken == Broken::EmptyWhenFailed && !page.complete() => {
                    Ok(InventoryPage {
                        resources: Vec::new(),
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Checked,
                            complete: true,
                            detail: None,
                        }],
                        ..InventoryPage::default()
                    })
                }
                Ok(mut page) if broken == Broken::TombstoneAfterDelete => {
                    let ghosts = self
                        .tombstones
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    for ghost in ghosts {
                        if !page.resources.iter().any(|r| r.id == ghost.id) {
                            page.resources.push(ghost);
                        }
                    }
                    Ok(page)
                }
                Ok(mut page) if broken == Broken::DropsMetadata => {
                    for resource in &mut page.resources {
                        resource.metadata.clear();
                    }
                    Ok(page)
                }
                other => other,
            }
        })
    }
}

impl Allocator for Variant {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        let request = match (self.broken, request) {
            (Broken::DeleteIgnoresGeneration, AllocationRequest::Delete { id, generation }) => {
                let current = self.current(&id).unwrap_or(generation);
                AllocationRequest::Delete {
                    id,
                    generation: current,
                }
            }
            (_, request) => request,
        };
        if self.broken == Broken::RejectsTtlCeiling
            && let AllocationRequest::Create {
                ttl_seconds: Some(ttl),
                ..
            } = &request
        {
            return Err(ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("broken provider rejects ttl_seconds={ttl}"),
                )
                .action(Action::CREATE),
            ));
        }
        self.fake.plan(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let broken = self.broken;
        let fresh = (broken == Broken::DuplicatePerformsTwice
            && matches!(plan.request, AllocationRequest::Create { .. }))
        .then(|| {
            let mut creates = self.creates.lock().unwrap_or_else(PoisonError::into_inner);
            *creates += 1;
            OperationContext::new(
                sw_kernel_types::faults::attempt(
                    OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, *creates),
                    RestartCount::ZERO,
                    1,
                ),
                op.daemon.clone(),
                op.capability.clone(),
                op.deadline,
            )
        });
        let name = match &plan.request {
            AllocationRequest::Create { name, .. } => name.clone().unwrap_or_default(),
            AllocationRequest::Delete { .. } => String::new(),
        };
        let deleted_snapshot = if broken == Broken::TombstoneAfterDelete
            && let AllocationRequest::Delete { id, .. } = &plan.request
        {
            self.fake
                .lock()
                .resources
                .values()
                .find(|r| &r.id == id)
                .cloned()
        } else {
            None
        };
        Box::pin(async move {
            let answer = match &fresh {
                Some(fresh) => self.fake.apply(fresh, plan).await,
                None => self.fake.apply(op, plan).await,
            };
            if broken == Broken::TombstoneAfterDelete
                && answer.is_ok()
                && let Some(mut ghost) = deleted_snapshot
            {
                ghost.state = sw_compute::MachineState::Moving {
                    native: "archiving".into(),
                };
                self.tombstones
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(ghost);
            }
            match answer {
                Err(ProviderError::OutcomeUnknown { .. }) if broken == Broken::SilentOutcome => {
                    Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: "exit status 1".into(),
                    })
                }
                Err(ProviderError::Refused(r))
                    if broken == Broken::DuplicatePerformsTwice
                        && r.reason == reason::SW_PROVIDER_RESOURCE_EXISTS =>
                {
                    Ok(AllocationReceipt {
                        action: sw_compute::Action::CREATE,
                        resource: Resource {
                            id: ResourceId(String::new()),
                            name,
                            external_id: None,
                            generation: ResourceGeneration(0),
                            state: sw_compute::MachineState::Stopped,
                            platform: crate::state::platform(),
                            memory_mib: None,
                            actions: sw_compute::LifecycleAction::both(),
                            idle_since: None,
                            provenance: None,
                            channel: None,
                            address: None,
                            metadata: Default::default(),
                        },
                        repeated: false,
                        native: json!({}),
                    })
                }
                other => other,
            }
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Allocator::reconcile(&self.fake, at, request)
    }
}

impl Lifecycle for Variant {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        if self.broken == Broken::RefusesNamedStart
            && request.action == sw_compute::LifecycleAction::Start
        {
            let refused = ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!("{} is never started here", request.resource),
            )
            .action(Action::START)
            .resource(request.resource)
            .constraint("start: none");
            return Box::pin(std::future::ready(Err(refused.into())));
        }
        Lifecycle::transition(&self.fake, op, request)
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Lifecycle::reconcile(&self.fake, at, request)
    }
}

impl Executor for Variant {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        mut request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        if self.broken == Broken::CorruptsLargeStdin
            && let Some(stdin) = request.stdin.as_mut()
            && stdin.len() > 65_536
        {
            stdin.truncate(65_536);
        }
        if self.broken != Broken::RunStartsTheMachine {
            return Executor::run(&self.fake, op, request);
        }
        Box::pin(async move {
            if let Ok(RunReply::NotRunning { .. }) =
                Executor::run(&self.fake, op, request.clone()).await
            {
                let start = TransitionRequest {
                    resource: request.machine.clone(),
                    action: LifecycleAction::Start,
                    generation: None,
                    force: false,
                };
                Lifecycle::transition(&self.fake, op, start).await?;
            }
            Executor::run(&self.fake, op, request).await
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        if self.broken != Broken::RunLookupAbsentFromState {
            return Executor::reconcile(&self.fake, at, request);
        }
        let observation = Observation {
            provider: self.fake.name(),
            native: json!({"machine": request.machine}),
        };
        let machine = request.machine.clone();
        Box::pin(async move {
            Ok(Disposition::absent_from_state(
                observation,
                format!("{machine} shows nothing of the command"),
            ))
        })
    }
}

impl Preview for Variant {
    fn resolve<'a>(
        &'a self,
        machine: &'a str,
        port: u16,
    ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>> {
        if self.broken == Broken::MalformedPreviewUrl {
            let url = format!("https://{machine}.broken.preview.test:{port}//bad?");
            return Box::pin(std::future::ready(Ok(PreviewAccess {
                url,
                token_protected: false,
                launch_url: None,
                headers: std::collections::BTreeMap::new(),
            })));
        }
        Preview::resolve(&self.fake, machine, port)
    }
}

impl Economics for Variant {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let inner = Economics::observe(&self.fake);
        let broken = self.broken;
        Box::pin(async move {
            let mut econ = inner.await?;
            if broken == Broken::LeaksAccountScopeSecret {
                econ.account_scope = Some("leaked-owner@example.com".into());
            }
            Ok(econ)
        })
    }
}

impl Variant {
    fn current(&self, id: &ResourceId) -> Option<ResourceGeneration> {
        let state = self.fake.lock();
        state
            .resources
            .values()
            .find(|r| &r.id == id)
            .map(|r| r.generation)
    }
}

/// The factory of the `broken` kind: the fake with `broken`'s defect, and the fake's own
/// lifecycle, executor and fault points.
pub fn factory(broken: Broken) -> Result<Factory, FactoryError> {
    let mut factory = crate::factory()?;
    factory.kind = ProviderKind::new("broken")?;
    factory.build = Arc::new(move |factory, config, deps| {
        let (fake, mut instance): (Fake, Instance) = crate::build(factory, config, deps)?;
        let variant = Arc::new(Variant {
            fake,
            broken,
            creates: Mutex::new(0),
            tombstones: Mutex::new(Vec::new()),
        });
        instance.inventory = Some(variant.clone());
        instance.allocator = Some(variant.clone());
        instance.executor = Some(variant.clone());
        instance.economics = Some(variant.clone());
        instance.preview = Some(variant.clone());
        if broken == Broken::RefusesNamedStart {
            instance.lifecycle = Some(variant);
        }
        Ok(instance)
    });
    Ok(factory)
}
