//! How the family runs an instance's machine lifecycle (provider-kinds.md, "How an instance's
//! lifecycle is chosen"): composed from the instance's verbs, run by the program the instance
//! root gives it, or not at all. The family reads which from the program the composition root
//! names for the instance and the traits the instance fills, never from its kind's name.
//!
//! On an instance's verbs a create is two children of `machine.create.v1`: the machine stage,
//! an allocation or a restore, then `machine.start.v1`. "Made and not started" is the
//! composite's own position between them, so the machine stage makes one effect and its lookup
//! has two answers. A cloud answers an allocation with a machine that already runs, and then
//! the create runs no start. A delete is the allocator's, of a stopped or
//! broken machine; a running one is stopped first when the caller asked for force.

use std::sync::Arc;

use sw_compute::{
    Action, AllocationRequest, Allocator, CaptureId, CaptureRequest, Captures, Executor, Instance,
    InstanceId, Inventory, InventoryQuery, Lifecycle, MachineState, ProviderError, ProviderRefusal,
    Resource, RestoreInto, Spec, Standing, Verb, reason, resource_of,
};
use sw_kernel_types::Disposition;

use crate::START;
use crate::program::Program;
use crate::stages::profile::{GuestProfile, resource_profile_sizing};
use crate::stages::{LifecycleKind, LifecycleRequest, Provisioner, Stage};

/// One child of a lifecycle composite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// A stage, as the child `machine.stage.<stage>.v1` keyed by the stage's name.
    Stage(Stage),
    /// The start of the machine a create's machine stage made on an instance's verbs, as the
    /// child `machine.start.v1` keyed `start`. A `refresh_db` refresh starts its machine
    /// again after its checkpoint too.
    Start,
    /// The stop of the machine before a `refresh_db` refresh's checkpoint, as the child
    /// `machine.stop.v1` keyed `stop`.
    Stop,
    /// The checkpoint a `refresh_db` refresh takes before any stage changes the machine's
    /// disk, as the child `machine.checkpoint.v1` keyed `checkpoint`: its undo reverts to it.
    Checkpoint,
}

impl Step {
    const START_KEY: &'static str = "start";
    const STOP_KEY: &'static str = "stop";
    pub(crate) const CHECKPOINT_KEY: &'static str = "checkpoint";

    /// The child's key under its composite.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Step::Stage(stage) => stage.as_str(),
            Step::Start => Self::START_KEY,
            Step::Stop => Self::STOP_KEY,
            Step::Checkpoint => Self::CHECKPOINT_KEY,
        }
    }

    /// The child's capability.
    pub(crate) fn capability(self) -> String {
        match self {
            Step::Stage(stage) => stage.capability(),
            Step::Start => START.to_owned(),
            Step::Stop => crate::STOP.to_owned(),
            Step::Checkpoint => crate::CHECKPOINT.to_owned(),
        }
    }

    /// The step a child's key names.
    pub(crate) fn of_key(key: &str) -> Option<Step> {
        match key {
            Self::START_KEY => Some(Step::Start),
            Self::STOP_KEY => Some(Step::Stop),
            Self::CHECKPOINT_KEY => Some(Step::Checkpoint),
            _ => key.parse().ok().map(Step::Stage),
        }
    }
}

/// An instance's lifecycle as the family runs it.
#[derive(Clone)]
pub(crate) enum Provisioning {
    /// The family composes the lifecycle from the instance's verbs.
    Verbs(Verbs),
    /// A lifecycle program runs it, which the composition root gives the instance: the
    /// host's `sw host runtime lifecycle` for a Firecracker instance, and the harness's
    /// simulation for its fake.
    Program(Arc<dyn Provisioner>),
    /// The instance creates no machines, as Apple's does not.
    None,
}

/// The verbs a lifecycle is composed from: the inventory a verb's admission reads, allocate
/// and delete, start and stop, and capture and restore when the instance serves them.
#[derive(Clone)]
pub(crate) struct Verbs {
    pub(crate) inventory: Arc<dyn Inventory>,
    /// None on an instance whose program makes its machines: its verbs only restore a
    /// capture into a new machine.
    pub(crate) allocator: Option<Arc<dyn Allocator>>,
    pub(crate) lifecycle: Arc<dyn Lifecycle>,
    pub(crate) captures: Option<Arc<dyn Captures>>,
    /// Makes each new machine's broker channel directory, where the instance takes one.
    pub(crate) channels: Option<Arc<dyn crate::Channels>>,
    /// Runs guest commands for staged guest provisioning stages when `profile` is set.
    pub(crate) executor: Option<Arc<dyn Executor>>,
    /// staged guest provisioning stage profile when the composition root attaches one.
    pub(crate) profile: Option<Arc<GuestProfile>>,
}

impl Provisioning {
    /// The lifecycle `instance` runs: the program the composition root gave it, else its
    /// verbs when it lists, allocates and transitions machines, else none.
    pub(crate) fn of(
        instance: &Instance,
        program: Option<&Program>,
        profile: Option<&GuestProfile>,
        channels: Option<Arc<dyn crate::Channels>>,
    ) -> Provisioning {
        if let Some(program) = program {
            return Provisioning::Program(program.provisioner.clone());
        }
        match (
            &instance.inventory,
            &instance.allocator,
            &instance.lifecycle,
        ) {
            (Some(inventory), Some(allocator), Some(lifecycle)) => Provisioning::Verbs(Verbs {
                inventory: inventory.clone(),
                allocator: Some(allocator.clone()),
                lifecycle: lifecycle.clone(),
                captures: instance.captures.clone(),
                channels,
                executor: instance.executor.clone(),
                profile: profile.cloned().map(Arc::new),
            }),
            _ => Provisioning::None,
        }
    }

    /// The verbs that make a machine from a capture on an instance whose program makes its
    /// other machines: a fork's copy, or a restore into a new machine (track D on Firecracker).
    /// None unless the instance lists, transitions and restores machines.
    pub(crate) fn restores(
        instance: &Instance,
        channels: Option<Arc<dyn crate::Channels>>,
    ) -> Option<Verbs> {
        match (&instance.inventory, &instance.lifecycle, &instance.captures) {
            (Some(inventory), Some(lifecycle), Some(captures)) => Some(Verbs {
                inventory: inventory.clone(),
                allocator: instance.allocator.clone(),
                lifecycle: lifecycle.clone(),
                captures: Some(captures.clone()),
                channels,
                executor: instance.executor.clone(),
                profile: None,
            }),
            _ => None,
        }
    }

    /// Whether the instance creates machines at all.
    pub(crate) fn creates(&self) -> bool {
        !matches!(self, Provisioning::None)
    }
}

/// What a create's machine stage asks of an instance's verbs: an allocation, or a restore of a
/// capture into a new machine. The provider leaves the machine stopped or running.
pub(crate) enum Making {
    Allocate {
        allocator: Arc<dyn Allocator>,
        request: AllocationRequest,
    },
    Restore {
        captures: Arc<dyn Captures>,
        request: CaptureRequest,
    },
}

/// Mutable view over the common ownership and lifecycle metadata fields of a create or
/// restore-into-new request (`AllocationRequest::Create` or `RestoreInto::New`).
pub(crate) struct MetadataTarget<'a> {
    pub(crate) metadata: &'a mut std::collections::BTreeMap<String, String>,
    pub(crate) reap_action: &'a mut Option<sw_compute::ReapAction>,
    pub(crate) lease_until: &'a mut Option<jiff::Timestamp>,
    pub(crate) ttl_seconds: Option<&'a mut Option<u64>>,
}

impl<'a> MetadataTarget<'a> {
    /// Extracts the mutable metadata target from an [`AllocationRequest::Create`].
    pub(crate) fn from_allocation_mut(request: &'a mut AllocationRequest) -> Option<Self> {
        match request {
            AllocationRequest::Create {
                metadata,
                ttl_seconds,
                reap_action,
                lease_until,
                ..
            } => Some(Self {
                metadata,
                reap_action,
                lease_until,
                ttl_seconds: Some(ttl_seconds),
            }),
            _ => None,
        }
    }

    /// Extracts the mutable metadata target from a [`CaptureRequest::Restore`] into a new machine.
    pub(crate) fn from_restore_mut(request: &'a mut CaptureRequest) -> Option<Self> {
        match request {
            CaptureRequest::Restore {
                into:
                    RestoreInto::New {
                        metadata,
                        reap_action,
                        lease_until,
                        ..
                    },
                ..
            } => Some(Self {
                metadata,
                reap_action,
                lease_until,
                ttl_seconds: None,
            }),
            _ => None,
        }
    }

    /// Stamps `sw.attempt` and `sw.managed = "true"` onto the target metadata.
    pub(crate) fn stamp_attempt_and_managed(&mut self, attempt_key: &str) {
        self.metadata.insert(
            crate::intent::ATTEMPT_METADATA_KEY.to_owned(),
            attempt_key.to_owned(),
        );
        self.metadata.insert(
            crate::intent::MANAGED_METADATA_KEY.to_owned(),
            crate::intent::MANAGED_METADATA_VALUE.to_owned(),
        );
    }

    /// Stamps `reap_action` when absent (and mirrors it into metadata when `mirror_meta` is true).
    pub(crate) fn stamp_default_reap_action(
        &mut self,
        idle_action: sw_compute::IdleAction,
        mirror_meta: bool,
    ) {
        if self.reap_action.is_none() {
            *self.reap_action = Some(crate::intent::reap_action_for(idle_action));
        }
        if mirror_meta && let Some(action) = *self.reap_action {
            self.metadata
                .entry(crate::reap::META_REAP_ACTION.to_owned())
                .or_insert_with(|| action.as_str().to_owned());
        }
    }

    /// Sets `lease_until` when absent and inserts `sw.lease_until` if missing.
    pub(crate) fn stamp_default_lease(
        &mut self,
        lease_until: Option<jiff::Timestamp>,
        mirror_existing: bool,
    ) {
        if self.lease_until.is_none()
            && let Some(until) = lease_until
        {
            *self.lease_until = Some(until);
            if !mirror_existing {
                self.metadata
                    .entry(crate::reap::META_LEASE_UNTIL.to_owned())
                    .or_insert_with(|| until.to_string());
            }
        }
        if mirror_existing && let Some(until) = *self.lease_until {
            self.metadata
                .entry(crate::reap::META_LEASE_UNTIL.to_owned())
                .or_insert_with(|| until.to_string());
        }
    }

    /// Applies a pre-flight [`AllocationIntent`](crate::intent::AllocationIntent) snapshot
    /// onto the target fields. When `fallback_when_unrecorded` is true and
    /// `intent.snapshot_recorded` is false, non-empty/present legacy fields are applied instead.
    pub(crate) fn apply_intent_snapshot(
        &mut self,
        intent: &crate::intent::AllocationIntent,
        fallback_when_unrecorded: bool,
    ) {
        if intent.snapshot_recorded {
            *self.metadata = intent.effective_metadata.clone();
            *self.lease_until = intent.effective_lease_until;
            match intent.effective_lease_until {
                Some(until) => {
                    self.metadata
                        .insert(crate::reap::META_LEASE_UNTIL.to_owned(), until.to_string());
                }
                None => {
                    self.metadata.remove(crate::reap::META_LEASE_UNTIL);
                }
            }
            *self.reap_action = intent.effective_reap_action;
        } else if fallback_when_unrecorded {
            if !intent.effective_metadata.is_empty() {
                *self.metadata = intent.effective_metadata.clone();
            }
            if let Some(until) = intent.effective_lease_until {
                *self.lease_until = Some(until);
                self.metadata
                    .insert(crate::reap::META_LEASE_UNTIL.to_owned(), until.to_string());
            }
            if let Some(ra) = intent.effective_reap_action {
                *self.reap_action = Some(ra);
            }
        }
    }

    /// Materialises canonical TTL metadata, `ttl_seconds`, `reap_action`, and `lease_until`.
    pub(crate) fn stamp_canonical_ttl(
        &mut self,
        ttl_secs: u64,
        mode: &str,
        canonical_action: sw_compute::ReapAction,
        canonical_lease: Option<jiff::Timestamp>,
    ) {
        if let Some(ttl_seconds) = self.ttl_seconds.as_deref_mut() {
            *ttl_seconds = Some(ttl_secs);
        }
        *self.reap_action = Some(canonical_action);
        self.metadata
            .insert(crate::reap::META_MANAGED.to_owned(), "true".to_owned());
        self.metadata.insert(
            crate::reap::META_REAP_ACTION.to_owned(),
            canonical_action.as_str().to_owned(),
        );
        self.metadata.insert(
            crate::idle::lease::META_TTL_SECONDS.to_owned(),
            ttl_secs.to_string(),
        );
        self.metadata.insert(
            crate::idle::lease::META_TTL_MODE.to_owned(),
            mode.to_owned(),
        );
        if let Some(until) = canonical_lease {
            *self.lease_until = Some(until);
            self.metadata
                .insert(crate::reap::META_LEASE_UNTIL.to_owned(), until.to_string());
        }
    }
}

impl Making {
    /// Returns a mutable view over the common ownership/lifecycle metadata fields of `self`.
    pub(crate) fn metadata_target_mut(&mut self) -> Option<MetadataTarget<'_>> {
        match self {
            Making::Allocate { request, .. } => MetadataTarget::from_allocation_mut(request),
            Making::Restore { request, .. } => MetadataTarget::from_restore_mut(request),
        }
    }

    /// Whether `self` records a pre-flight `AllocationIntent` (`Allocate::Create` or
    /// `RestoreInto::New`).
    pub(crate) fn has_preflight_intent(&self) -> bool {
        matches!(
            self,
            Making::Allocate {
                request: AllocationRequest::Create { .. },
                ..
            } | Making::Restore {
                request: CaptureRequest::Restore {
                    into: RestoreInto::New { .. },
                    ..
                },
                ..
            }
        )
    }

    /// The bare target machine name for a create or restore-into-new request, if present.
    pub(crate) fn target_name(&self) -> Option<&str> {
        match self {
            Making::Allocate {
                request: AllocationRequest::Create { name, .. },
                ..
            } => name.as_deref(),
            Making::Restore {
                request:
                    CaptureRequest::Restore {
                        into: RestoreInto::New { name, .. },
                        ..
                    },
                ..
            } => Some(name.as_str()),
            _ => None,
        }
    }

    /// Makes the machine under `op`'s attempt, or answers what the attempt made already.
    pub(crate) async fn apply(
        &self,
        op: &sw_compute::OperationContext,
    ) -> Result<Resource, ProviderError> {
        match self {
            Making::Allocate { allocator, request } => {
                let plan = allocator.plan(request.clone())?;
                Ok(allocator.apply(op, plan).await?.resource)
            }
            Making::Restore { captures, request } => {
                Ok(captures.apply(op, request.clone()).await?.resource)
            }
        }
    }

    /// The lookup of the attempt `at`: completed with the machine it made, or absent.
    pub(crate) async fn reconcile(
        &self,
        at: &sw_compute::LookupContext,
    ) -> Result<Disposition, ProviderError> {
        match self {
            Making::Allocate { allocator, request } => allocator.reconcile(at, request).await,
            Making::Restore { captures, request } => captures.reconcile(at, request).await,
        }
    }
}

/// The machine a completed lookup of a making names.
pub(crate) fn resource_made(disposition: &Disposition) -> Option<Resource> {
    match disposition {
        Disposition::Completed { outcome, .. } => resource_of(outcome),
        _ => None,
    }
}

/// The request members of staged guest provisioning that a create sets. No verb composes them in
/// K1, so a create on an instance's verbs refuses them.
fn ticket_members(request: &LifecycleRequest) -> Vec<&'static str> {
    [
        ("branch", request.branch.is_some()),
        ("seed", request.seed.is_some()),
        ("resource_profile", request.resource_profile.is_some()),
        ("refresh_db", request.refresh_db),
        ("resume", request.resume),
        ("repair", request.repair),
    ]
    .into_iter()
    .filter_map(|(member, set)| set.then_some(member))
    .collect()
}

fn unsupported(action: Action, machine: &str, constraint: &str, message: String) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, message)
        .action(action)
        .resource(machine)
        .constraint(constraint)
        .into()
}

/// The refusal of a stage other than the machine stage on an instance's verbs: the other
/// stages are staged guest provisioning, which no verb composes in K1.
pub(crate) fn only_the_machine_stage(
    id: &InstanceId,
    stage: Stage,
    machine: &str,
) -> ProviderError {
    unsupported(
        Action::named(stage.capability()),
        machine,
        "stages: machine",
        format!(
            "the {id} instance composes only the machine stage from its verbs; {stage} is staged guest provisioning"
        ),
    )
}

impl Verbs {
    /// The children of `request` over the instance's verbs: when a [`GuestProfile`] is
    /// configured, its full multi-stage plan; otherwise a create is `[Machine, Start]`.
    pub(crate) fn plan(
        &self,
        id: &InstanceId,
        request: &LifecycleRequest,
    ) -> Result<Vec<Step>, ProviderError> {
        if let Some(profile) = &self.profile {
            let steps = profile.plan(request, self.captures.is_some())?;
            if request.operation == LifecycleKind::Create {
                self.making(id, request, None)?;
            }
            return Ok(steps);
        }
        self.making(id, request, None)?;
        Ok(vec![Step::Stage(Stage::Machine), Step::Start])
    }

    /// What a create's machine stage asks of the verbs, refused before any effect when they
    /// cannot serve it. A plan reads it with no Operation, and the machine is given no channel
    /// then: only the machine stage's own Operation names the directory its machine is given.
    pub(crate) fn making(
        &self,
        id: &InstanceId,
        request: &LifecycleRequest,
        operation: Option<sw_kernel_types::OperationId>,
    ) -> Result<Making, ProviderError> {
        let machine = request.machine.as_str();
        if request.operation != LifecycleKind::Create {
            return Err(unsupported(
                Action::named(request.operation.as_str()),
                machine,
                "lifecycle: create",
                format!(
                    "the {id} instance creates machines from its verbs; a {} runs staged guest provisioning, which no verb composes yet",
                    request.operation.as_str()
                ),
            ));
        }
        if self.profile.is_none() {
            let members = ticket_members(request);
            if !members.is_empty() {
                return Err(unsupported(
                    Action::CREATE,
                    machine,
                    "create: machine, from, memory_mib",
                    format!(
                        "the {id} instance takes no {}: they name staged guest provisioning, which no verb composes yet",
                        members.join(", ")
                    ),
                ));
            }
        }
        let channel = match (&self.channels, operation) {
            (Some(channels), Some(operation)) => Some(
                channels
                    .directory(id, machine, operation)
                    .map_err(|message| ProviderError::Failed {
                        reason: crate::reason::SW_MACHINE_CHANNEL,
                        message: format!(
                            "{machine}'s broker channel on {id} could not be made: {message}"
                        ),
                    })?,
            ),
            _ => None,
        };
        let (profile_cpus, profile_mem) = request
            .resource_profile
            .as_deref()
            .and_then(resource_profile_sizing)
            .map_or((None, None), |(c, m)| (Some(c), Some(m)));
        let memory_mib = request
            .memory_mib
            .and_then(|m| u32::try_from(m).ok())
            .or(profile_mem);
        let source = request.seed.clone().or_else(|| {
            self.profile
                .as_ref()
                .and_then(|p| p.flow.default_seed().map(str::to_owned))
        });
        let spec = Spec {
            memory_mib,
            cpus: profile_cpus,
            source,
            channel,
            ..Spec::default()
        };
        let mut metadata = request.metadata.clone();
        if let Some(lease) = request.lease_until {
            metadata
                .entry(crate::reap::META_LEASE_UNTIL.to_owned())
                .or_insert_with(|| lease.to_string());
        }
        if let Some(reap_action) = request.reap_action {
            metadata
                .entry(crate::reap::META_REAP_ACTION.to_owned())
                .or_insert_with(|| reap_action.as_str().to_owned());
        }
        match &request.from {
            None => {
                let Some(allocator) = self.allocator.clone() else {
                    return Err(unsupported(
                        Action::CREATE,
                        machine,
                        "create: from a capture",
                        format!(
                            "the {id} instance's program makes its machines; its verbs make one only from a capture"
                        ),
                    ));
                };
                let request = AllocationRequest::Create {
                    name: Some(machine.to_owned()),
                    spec,
                    purpose: None,
                    metadata,
                    ttl_seconds: None,
                    reap_action: request.reap_action,
                    lease_until: request.lease_until,
                };
                allocator.plan(request.clone())?;
                Ok(Making::Allocate { allocator, request })
            }
            Some(from) => {
                let Some(captures) = self.captures.clone() else {
                    return Err(unsupported(
                        Action::RESTORE,
                        machine,
                        "captures: none",
                        format!(
                            "the {id} instance restores no capture, so {machine} cannot be made from {from}"
                        ),
                    ));
                };
                let request = CaptureRequest::Restore {
                    capture: CaptureId(from.clone()),
                    into: RestoreInto::New {
                        name: machine.to_owned(),
                        spec,
                        metadata,
                        reap_action: request.reap_action,
                        lease_until: request.lease_until,
                    },
                };
                captures.plan(&request)?;
                Ok(Making::Restore { captures, request })
            }
        }
    }

    /// The machine `machine` as the instance lists it now, or none. Only a whole read proves
    /// a machine unlisted, so a read that is not whole fails, to be read again.
    pub(crate) async fn listed(&self, machine: &str) -> Result<Option<Resource>, ProviderError> {
        let page = self
            .inventory
            .observe(InventoryQuery {
                names: vec![machine.to_owned()],
                ..InventoryQuery::default()
            })
            .await?;
        if !page.complete() {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: format!("the read of {machine} is not whole: {:?}", page.coverage),
            });
        }
        Ok(page.find(machine).cloned())
    }
}

/// How a delete on an instance's verbs goes on from the machine's standing (decision 5). A
/// kind deletes a stopped or broken machine only, so the family stops a running one first
/// when the caller asked for `stop_first` or `force`, force-stops a stuck moving one (such
/// as a wedged `archiving` snapshot) when `force` is asked on a force-stop-capable provider,
/// and refuses otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Removal {
    /// Stopped or broken: the allocator deletes it.
    Delete(Resource),
    /// Running, with `stop_first` or `force` asked: the family stops it, then the allocator deletes it.
    StopFirst(Resource),
    /// Moving (for example stuck `archiving`), with `force` asked on a force-stop-capable
    /// provider: the family force-stops it directly, then the allocator deletes it.
    ForceStopFirst(Resource),
}

impl Removal {
    /// The removal of `machine` as `listed`, or the refusal before any effect, naming its
    /// state: an unlisted machine, a running one without `stop_first`/`force`, a paused one,
    /// and a moving one unless `allow_force_stop_moving` is set.
    pub(crate) fn of(
        machine: &str,
        listed: Option<Resource>,
        allow_stop_first: bool,
        allow_force_stop_moving: bool,
    ) -> Result<Removal, ProviderRefusal> {
        let Some(resource) = listed else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("the instance lists no machine {machine}"),
            )
            .action(Action::DELETE)
            .resource(machine));
        };
        if resource.state == MachineState::Running && allow_stop_first {
            return Ok(Removal::StopFirst(resource));
        }
        if matches!(resource.state, MachineState::Moving { .. }) && allow_force_stop_moving {
            return Ok(Removal::ForceStopFirst(resource));
        }
        match Verb::Delete.admit(machine, &Standing::Listed(resource.state.clone())) {
            Ok(()) => Ok(Removal::Delete(resource)),
            Err(mut refusal) => {
                if resource.state == MachineState::Running {
                    refusal
                        .message
                        .push_str("; stop it first, or delete it with force");
                }
                Err(refusal)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use sw_compute::{LifecycleAction, Platform, ResourceGeneration, ResourceId};

    use super::*;

    fn resource(state: MachineState) -> Resource {
        Resource {
            id: ResourceId("res_m".into()),
            name: "m".into(),
            external_id: None,
            generation: ResourceGeneration(3),
            state,
            platform: Platform::default(),
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    #[test]
    fn a_step_reads_back_from_its_key() {
        for step in Stage::ALL.into_iter().map(Step::Stage).chain([Step::Start]) {
            assert_eq!(Step::of_key(step.key()), Some(step));
        }
        assert_eq!(Step::Start.capability(), START);
        assert_eq!(Step::of_key("everything"), None);
    }

    /// Decision 5: the state decides; force stops a running machine first and can force-stop
    /// a stuck moving machine when the provider supports force-stop.
    #[test]
    fn a_delete_goes_on_from_the_machines_state_and_force_only_stops_a_running_one() {
        let broken = MachineState::Broken {
            native: "dead".into(),
        };
        let moving = MachineState::Moving {
            native: "restarting".into(),
        };
        let paused = MachineState::Paused {
            native: "paused".into(),
        };
        for force in [false, true] {
            assert_eq!(
                Removal::of("m", Some(resource(MachineState::Stopped)), force, false),
                Ok(Removal::Delete(resource(MachineState::Stopped)))
            );
            assert_eq!(
                Removal::of("m", Some(resource(broken.clone())), force, false),
                Ok(Removal::Delete(resource(broken.clone())))
            );
            for refused in [paused.clone(), moving.clone()] {
                let word = refused.word().to_owned();
                let Err(refusal) = Removal::of("m", Some(resource(refused)), force, false) else {
                    panic!("{word} was admitted");
                };
                assert_eq!(refusal.reason, reason::SW_PROVIDER_ACTION_UNSUPPORTED);
                assert!(refusal.message.contains(&word), "{}", refusal.message);
            }
            let Err(absent) = Removal::of("m", None, force, false) else {
                panic!("an unlisted machine was admitted");
            };
            assert_eq!(absent.reason, reason::SW_PROVIDER_TARGET_ABSENT);
        }
        assert_eq!(
            Removal::of("m", Some(resource(MachineState::Running)), true, false),
            Ok(Removal::StopFirst(resource(MachineState::Running)))
        );
        assert_eq!(
            Removal::of("m", Some(resource(moving.clone())), true, true),
            Ok(Removal::ForceStopFirst(resource(moving)))
        );
        let Err(paused_refusal) = Removal::of("m", Some(resource(paused)), true, true) else {
            panic!("paused was admitted for force-stop");
        };
        assert_eq!(
            paused_refusal.reason,
            reason::SW_PROVIDER_ACTION_UNSUPPORTED
        );
        let Err(running) = Removal::of("m", Some(resource(MachineState::Running)), false, false)
        else {
            panic!("a running machine was deleted without force");
        };
        assert_eq!(running.reason, reason::SW_PROVIDER_ACTION_UNSUPPORTED);
        assert_eq!(
            running.message,
            "m is running, and a delete starts from a stopped or broken machine; stop it first, or delete it with force"
        );
    }
}
