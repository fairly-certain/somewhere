//! The stages, `machine.stage.<stage>.v1`: one verb for each stage, made by
//! [`sw_verb::variants!`] with its own name, class and descriptor; how each is declared;
//! the one handler over an instance's verbs or the program an instance brings; and the
//! machine stage's recovery.

#[cfg(test)]
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{LookupContext, MachineState, OperationContext, Resource};
use sw_kernel_types::{
    Delegation, DispositionKind, EffectCall, EffectError, Interruption, Observation, ProviderClass,
    Receipt,
};
use sw_verb::{
    AfterEffect, Described, IdempotentWrite, NonReplayable, Plain, Ran as Run, ReconcilableWrite,
    Reconcile, Reconciled, Recovery, RepeatableRead, Variant, Verb,
};

use super::intent_hooks::{
    adopt_if_own, apply_with_intent, prepare_making, reconcile_machine_stage_verbs,
    record_created_context, resolve_from_checkpoint, settle_moving, stamp_context_metadata,
};
#[cfg(test)]
use super::stage_types::StageShape;
use super::stage_types::{
    MACHINE_STAGE_SEMANTIC, StageArguments, StageInput, Staged, made_report, made_running,
};
pub(super) use super::stage_types::{reap_action_schema, ttl_mode_schema};
use super::{LifecycleDurability, Resolved, no_lifecycle};
use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::provisioning::{Provisioning, Verbs};
use crate::reason;
use crate::stages::{LifecycleKind, Stage, StageLookup, StageReport};
use crate::verb::{Failure, Out, described, of_receipt, passed};

sw_verb::variants! {
    /// `machine.stage.machine.v1`: makes the machine.
    pub(crate) MachineStage = "machine.stage.machine.v1", ReconcilableWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.database.v1`: checks the inherited database copy.
    pub(crate) DatabaseStage = "machine.stage.database.v1", RepeatableRead,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.credentials.v1`: pushes the credential copies.
    pub(crate) CredentialsStage = "machine.stage.credentials.v1", IdempotentWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.companion.v1`: installs the Forge companion.
    pub(crate) CompanionStage = "machine.stage.companion.v1", IdempotentWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.repositories.v1`: selects the repository branches.
    pub(crate) RepositoriesStage = "machine.stage.repositories.v1", ReconcilableWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.build.v1`: builds the frontend and MIS.
    pub(crate) BuildStage = "machine.stage.build.v1", IdempotentWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.stack.v1`: activates the service units.
    pub(crate) StackStage = "machine.stage.stack.v1", ReconcilableWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.services.v1`: runs the guest's provisioning.
    pub(crate) ServicesStage = "machine.stage.services.v1", ReconcilableWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stage.base.v1`: refreshes a base.
    pub(crate) BaseStage = "machine.stage.base.v1", NonReplayable,
        described(crate::describe::of(Self::NAME));
}

/// How a stage's capability is declared beside its class, which its variant names: its
/// lowered restart limit, whether a cancel stops it midway, and its timeout. A build, a guest
/// provisioning or a machine creation costs minutes, so those stop at two resumes and the
/// repository selection at three; the others keep the default five.
#[derive(Debug, Clone, Copy)]
pub(super) struct StageDecl {
    pub(super) restart_limit: Option<u8>,
    pub(super) interruptible: bool,
    pub(super) timeout: SignedDuration,
}

pub(super) fn stage_decl(stage: Stage) -> StageDecl {
    let minutes = SignedDuration::from_mins;
    let (restart_limit, interruptible, timeout) = match stage {
        Stage::Machine => (Some(2), false, minutes(30)),
        Stage::Database => (None, true, minutes(30)),
        Stage::Credentials => (None, true, minutes(10)),
        Stage::Companion => (None, true, minutes(10)),
        Stage::Repositories => (Some(3), false, minutes(30)),
        Stage::Build => (Some(2), true, minutes(90)),
        Stage::Stack => (None, false, minutes(30)),
        Stage::Services => (Some(2), false, minutes(90)),
        // A base refresh never runs again after a loss, and is never stopped midway.
        Stage::Base => (None, false, minutes(180)),
    };
    StageDecl {
        restart_limit,
        interruptible,
        timeout,
    }
}

/// The class `stage`'s verb names, as the kernel reads it.
#[cfg(test)]
pub(super) fn stage_class(stage: Stage) -> sw_kernel_types::EffectClass {
    use sw_verb::Class;
    match stage {
        Stage::Machine => <MachineStage as Variant>::Class::CLASS,
        Stage::Database => <DatabaseStage as Variant>::Class::CLASS,
        Stage::Credentials => <CredentialsStage as Variant>::Class::CLASS,
        Stage::Companion => <CompanionStage as Variant>::Class::CLASS,
        Stage::Repositories => <RepositoriesStage as Variant>::Class::CLASS,
        Stage::Build => <BuildStage as Variant>::Class::CLASS,
        Stage::Stack => <StackStage as Variant>::Class::CLASS,
        Stage::Services => <ServicesStage as Variant>::Class::CLASS,
        Stage::Base => <BaseStage as Variant>::Class::CLASS,
    }
}

/// A stage's options: its lowered restart limit, whether a cancel stops it, the machine as
/// its resource, and the owned Lease on the machine. Each stage acts on the machine under
/// its owner (O5), in turn with a start or a stop, waiting for one that holds the machine
/// rather than failing the lifecycle.
fn options(o: &mut sw_verb::Options, instances: &Arc<Instances>, stage: Stage) {
    let declared = stage_decl(stage);
    if let Some(limit) = declared.restart_limit.and_then(std::num::NonZeroU8::new) {
        o.restart_limit = sw_kernel_types::RestartLimit::lowered(limit);
    }
    o.interruptible = declared.interruptible;
    o.bind_machine = Some(crate::resolve::machine_binding(instances));
    o.resource = Some("/machine".into());
    o.leases = vec![
        crate::handlers::machine_lease(instances, declared.timeout)
            .owned()
            .waiting(),
    ];
    if stage == Stage::Machine {
        o.publishes = vec![crate::VIEW.into(), "operation".into()];
    }
    o.timeout = declared.timeout;
}

fn draft<S: Variant>(
    instances: &Arc<Instances>,
    host: &str,
    stage: Stage,
    durability: &LifecycleDurability,
) -> sw_verb::Draft<StageHandler<S>> {
    let handler = StageHandler {
        instances: instances.clone(),
        stage,
        durability: durability.clone(),
        variant: PhantomData,
    };
    sw_verb::declare(handler, host).options(|o| options(o, instances, stage))
}

/// A stage that recovers with no lookup.
fn plain<S: Variant>(
    composer: &mut sw_compose::FamilyRegistrar,
    instances: &Arc<Instances>,
    host: &str,
    stage: Stage,
    durability: &LifecycleDurability,
) -> Result<(), RegisterError>
where
    sw_verb::Draft<StageHandler<S>>: sw_verb::Complete,
{
    composer.capability(sw_verb::complete(draft::<S>(
        instances, host, stage, durability,
    ))?);
    Ok(())
}

/// A reconcilable stage with the interrupted histories `recovery` gives its draft.
fn reconciled<S: Variant<Class = ReconcilableWrite>>(
    composer: &mut sw_compose::FamilyRegistrar,
    instances: &Arc<Instances>,
    host: &str,
    stage: Stage,
    durability: &LifecycleDurability,
    recovery: impl FnOnce(
        &sw_verb::Draft<StageHandler<S>>,
    ) -> Result<Recovery<StageHandler<S>>, RegisterError>,
) -> Result<(), RegisterError> {
    let draft = draft::<S>(instances, host, stage, durability);
    let recovery = recovery(&draft)?;
    composer.capability(sw_verb::complete(draft.recovery(recovery))?);
    Ok(())
}

/// Registers `stage`'s verb on `host`, the reconcilable ones with their histories: the
/// machine stage's of its own revision and the one before K1 phase 3, and each other's of a
/// create on a machine its test provider holds.
pub(super) fn register(
    composer: &mut sw_compose::FamilyRegistrar,
    instances: &Arc<Instances>,
    host: &str,
    stage: Stage,
    durability: &LifecycleDurability,
) -> Result<(), RegisterError> {
    let create = || json!({"operation": "create"});
    match stage {
        Stage::Machine => {
            reconciled::<MachineStage>(composer, instances, host, stage, durability, |d| {
                machine_stage_recovery(d, instances)
            })
        }
        Stage::Database => plain::<DatabaseStage>(composer, instances, host, stage, durability),
        Stage::Credentials => {
            plain::<CredentialsStage>(composer, instances, host, stage, durability)
        }
        Stage::Companion => plain::<CompanionStage>(composer, instances, host, stage, durability),
        Stage::Repositories => {
            reconciled::<RepositoriesStage>(composer, instances, host, stage, durability, |_| {
                Ok(crate::verb::interrupted(0, create()))
            })
        }
        Stage::Build => plain::<BuildStage>(composer, instances, host, stage, durability),
        Stage::Stack => {
            reconciled::<StackStage>(composer, instances, host, stage, durability, |_| {
                Ok(crate::verb::interrupted(0, create()))
            })
        }
        Stage::Services => {
            reconciled::<ServicesStage>(composer, instances, host, stage, durability, |_| {
                Ok(crate::verb::interrupted(0, create()))
            })
        }
        Stage::Base => plain::<BaseStage>(composer, instances, host, stage, durability),
    }
}

/// `machine.stage.<stage>.v1`: the variant `S` names the verb, and `stage` the stage it runs.
pub(super) struct StageHandler<S> {
    pub(super) instances: Arc<Instances>,
    pub(super) stage: Stage,
    pub(super) durability: LifecycleDurability,
    pub(super) variant: PhantomData<fn() -> S>,
}

impl<S> StageHandler<S> {
    fn resolve(&self, staged: StageArguments) -> Result<Resolved, EffectError> {
        self.instances.resolve(
            staged.operation,
            &staged.machine,
            staged.instance.as_deref(),
            &staged.options,
        )
    }
}

/// The refusal of a create whose machine its instance already has: it names the machine,
/// its state when the instance read it, and the capabilities that act on an existing one,
/// since the create changed nothing.
fn exists(machine: &str, branch: Option<&str>, state: Option<&MachineState>) -> EffectError {
    let provision = match branch {
        Some(branch) => json!({"machine": machine, "branch": branch}),
        None => json!({"machine": machine}),
    };
    let standing = state.map_or_else(String::new, |s| format!(" and is {s}"));
    refused(
        reason::SW_MACHINE_EXISTS,
        format!(
            "{machine} already exists{standing}, so this create ran no stage and changed nothing. Bring it up to date with machine.provision.v1 {provision}, move it to its default branches with machine.refresh.v1, or wake it with machine.start.v1 if it is stopped."
        ),
    )
}

impl<S> StageHandler<S> {
    /// The machine stage on an instance's verbs: the allocation, or the restore when `from` names
    /// a capture, which makes the machine and leaves it as the provider does, stopped or running. A create admits a name the
    /// instance does not list (`Verb::Allocate`, `Verb::Restore`), so a listed one is refused
    /// `SW_MACHINE_EXISTS`, naming its state, unless the stage's own lookup reads it as this
    /// attempt's: the stage then answers what it made, as a reconcilable write asked again does.
    #[allow(clippy::too_many_arguments)]
    async fn make_on_verbs(
        &self,
        verbs: &Verbs,
        resolved: &Resolved,
        op: &OperationContext,
        named: &str,
        delegation: Option<&Delegation>,
        anchor_now: jiff::Timestamp,
        clock: &dyn sw_compute::Clock,
    ) -> Result<(StageReport, Option<Resource>), EffectError> {
        let request = &resolved.request;
        if self.stage != Stage::Machine {
            if let Some(profile) = &verbs.profile {
                let report =
                    crate::stages::run_stage(verbs, profile, op, request, self.stage).await?;
                return Ok((report, None));
            }
            return Err(crate::provisioning::only_the_machine_stage(
                &resolved.instance,
                self.stage,
                &request.machine,
            )
            .into());
        }
        let mut making = verbs.making(&resolved.instance, request, Some(op.attempt.operation))?;
        let is_allocate = prepare_making(
            &mut making,
            resolved,
            op.key.as_str(),
            &self.durability,
            delegation,
            Some(anchor_now),
        );
        let resource = match verbs.listed(&request.machine).await? {
            None => apply_with_intent(&making, resolved, op, &self.durability, is_allocate).await?,
            Some(listed) => {
                match adopt_if_own(verbs, &making, listed.clone(), op, &self.durability).await? {
                    Some(own) => own,
                    None => {
                        return Err(exists(
                            named,
                            request.branch.as_deref(),
                            Some(&listed.state),
                        ));
                    }
                }
            }
        };
        let resource = settle_moving(clock, verbs, &request.machine, op, resource).await;
        Ok((made_report(request, &resource), Some(resource)))
    }

    async fn effect(
        &self,
        staged: StageArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let op = OperationContext::of(&call, None);
        let resolved = self.resolve(staged);
        let named = call
            .arguments
            .get("machine")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut resolved = resolved?;
        resolve_from_checkpoint(&self.instances, self.stage, &mut resolved, call.context).await?;
        let anchor_now = self
            .durability
            .now
            .as_ref()
            .and_then(|f| f())
            .unwrap_or(call.accepted);
        let mut daily_charge = None;
        stamp_context_metadata(self.stage, &mut resolved.request, call.context);
        if self.stage == Stage::Machine && resolved.request.operation == LifecycleKind::Create {
            let now = anchor_now;
            let (person_id, under_offload) =
                super::ttl::resolve_caller_and_offload(&self.instances, &call).await;
            if let Some(served) = self.instances.by_id.get(&resolved.instance) {
                let effective_lease = super::ttl::effective_lease_until(&resolved.request, now);
                let enforced = super::allowance::enforce(
                    &self.instances,
                    resolved.instance.as_str(),
                    served,
                    resolved.request.memory_mib,
                    effective_lease,
                    now,
                    &person_id,
                    call.delegation,
                    self.durability.allowance.as_ref(),
                    &self.durability.daily_spend,
                    under_offload,
                )
                .await?;
                daily_charge = enforced.daily_charge;
                if resolved.request.lease_until.is_none()
                    && resolved.request.ttl_seconds.is_none()
                    && let Some(secs) = enforced.default_lease_seconds
                    && let Ok(secs_i64) = i64::try_from(secs)
                    && let Ok(lease) = now.checked_add(SignedDuration::from_secs(secs_i64))
                {
                    resolved.request.lease_until = Some(lease);
                    resolved
                        .request
                        .metadata
                        .entry(crate::reap::META_LEASE_UNTIL.to_owned())
                        .or_insert_with(|| lease.to_string());
                }
            }
        }
        let report_result = match &resolved.provisioning {
            Provisioning::Verbs(verbs) => {
                let clock = self.instances.clock();
                self.make_on_verbs(
                    verbs,
                    &resolved,
                    &op,
                    &named,
                    call.delegation,
                    anchor_now,
                    clock.as_ref(),
                )
                .await
            }
            Provisioning::Program(program) => {
                // A create's machine stage never runs over a machine its instance holds.
                if self.stage == Stage::Machine
                    && resolved.request.operation == LifecycleKind::Create
                {
                    match program.absent(&resolved.request.machine).await {
                        Ok(false) => Err(exists(&named, resolved.request.branch.as_deref(), None)),
                        Ok(true) => program
                            .run_stage(&op, &resolved.request, self.stage)
                            .await
                            .map(|report| (report, None))
                            .map_err(Into::into),
                        Err(err) => Err(err.into()),
                    }
                } else {
                    program
                        .run_stage(&op, &resolved.request, self.stage)
                        .await
                        .map(|report| (report, None))
                        .map_err(Into::into)
                }
            }
            Provisioning::None => Err(no_lifecycle(&resolved.instance)),
        };
        let (report, made) = match report_result {
            Ok(made) => made,
            Err(err) => {
                if let Some(charge) = daily_charge {
                    self.durability
                        .daily_spend
                        .refund(&charge.bucket_key, charge.micro_usd);
                }
                return Err(err);
            }
        };
        if self.stage == Stage::Machine && resolved.request.operation == LifecycleKind::Create {
            self.instances
                .freshness
                .tombstones
                .clear_resource(resolved.instance.as_str(), &resolved.request.machine);
        }
        record_created_context(&self.instances, self.stage, &resolved, call.context)?;
        let running = made.and_then(|made| made_running(&self.instances, &resolved, &made));
        Ok(resolved.ran(report).running(running).receipt())
    }

    async fn lookup(
        &self,
        staged: StageArguments,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Staged>>, Failure> {
        let at = LookupContext::of(&call);
        let mut resolved = self.resolve(staged)?;
        let provider = resolved.instance.to_string();
        let resolved_from_intent = match super::ttl::resolve_lookup_capture(
            self.stage,
            &mut resolved,
            &self.durability,
            at.key.as_str(),
        ) {
            Ok(found) => found,
            Err(err) => {
                return passed(sw_kernel_types::Disposition::Unknown {
                    observation: Observation {
                        provider,
                        native: json!({"stage": Stage::Machine, "intent_store_error": err}),
                    },
                });
            }
        };
        if !resolved_from_intent {
            resolve_from_checkpoint(&self.instances, self.stage, &mut resolved, call.context)
                .await?;
        }
        stamp_context_metadata(self.stage, &mut resolved.request, call.context);
        match &resolved.provisioning {
            // The machine stage's one effect is the allocation or the restore, so its
            // lookup is theirs: completed with the machine the attempt made, or absent.
            Provisioning::Verbs(verbs) => {
                if self.stage != Stage::Machine {
                    if let Some(profile) = &verbs.profile {
                        let lookup = crate::stages::lookup_stage(
                            verbs,
                            profile,
                            &at,
                            &resolved.request,
                            self.stage,
                        )
                        .await?;
                        return Ok(match lookup {
                            StageLookup::InPlace { report } => {
                                let native = json!({"stage": report.stage, "found": true});
                                Reconciled::Completed {
                                    ran: of_receipt(resolved.ran(report).receipt(), Out::new)?,
                                    observation: Observation { provider, native },
                                }
                            }
                            StageLookup::Absent { read } => Reconciled::absent_from_state(
                                Observation {
                                    provider,
                                    native: json!({"stage": self.stage, "found": false, "read": read}),
                                },
                                read,
                            ),
                        });
                    }
                    return Err(crate::provisioning::only_the_machine_stage(
                        &resolved.instance,
                        self.stage,
                        &resolved.request.machine,
                    )
                    .into());
                }
                Ok(
                    match reconcile_machine_stage_verbs(
                        verbs,
                        &resolved,
                        &at,
                        &provider,
                        &self.durability,
                        call.delegation,
                        call.accepted,
                    )
                    .await?
                    {
                        Ok((resource, observation)) => {
                            if let Err(err) = record_created_context(
                                &self.instances,
                                self.stage,
                                &resolved,
                                call.context,
                            ) {
                                return passed(sw_kernel_types::Disposition::Unknown {
                                    observation: Observation {
                                        provider,
                                        native: json!({
                                            "stage": self.stage,
                                            "context_persist_error": err.message,
                                        }),
                                    },
                                });
                            }
                            let report = made_report(&resolved.request, &resource);
                            let running = made_running(&self.instances, &resolved, &resource);
                            let done = resolved.ran(report).running(running).receipt();
                            Reconciled::Completed {
                                ran: of_receipt(done, Out::new)?,
                                observation,
                            }
                        }
                        Err(other) => passed(other)?,
                    },
                )
            }
            Provisioning::Program(program) => {
                let lookup = program
                    .lookup_stage(&at, &resolved.request, self.stage)
                    .await?;
                Ok(match lookup {
                    StageLookup::InPlace { report } => {
                        if let Err(err) = record_created_context(
                            &self.instances,
                            self.stage,
                            &resolved,
                            call.context,
                        ) {
                            return passed(sw_kernel_types::Disposition::Unknown {
                                observation: Observation {
                                    provider,
                                    native: json!({
                                        "stage": self.stage,
                                        "context_persist_error": err.message,
                                    }),
                                },
                            });
                        }
                        let native = json!({"stage": report.stage, "found": true});
                        Reconciled::Completed {
                            ran: of_receipt(resolved.ran(report).receipt(), Out::new)?,
                            observation: Observation { provider, native },
                        }
                    }
                    // The stage's read finds nothing in place: a state read, and a proof
                    // only because each stage converges, so run again it puts the same
                    // thing in place (F40).
                    StageLookup::Absent { read } => Reconciled::absent_from_state(
                        Observation {
                            provider,
                            native: json!({"stage": self.stage, "found": false, "read": read}),
                        },
                        read,
                    ),
                })
            }
            Provisioning::None => Err(no_lifecycle(&resolved.instance).into()),
        }
    }
}

impl<S: Variant> Verb for StageHandler<S> {
    const NAME: &'static str = S::NAME;
    type Input = StageInput;
    type Output = Out<Staged>;
    type Class = S::Class;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        S::describe()
    }

    async fn run(
        &self,
        staged: StageInput,
        call: EffectCall<'_>,
    ) -> Result<Run<Out<Staged>>, Failure> {
        of_receipt(self.effect(staged.0, call).await?, Out::new)
    }
}

impl<S: Variant<Class = ReconcilableWrite>> Reconcile for StageHandler<S> {
    async fn reconcile(
        &self,
        staged: StageInput,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Staged>>, Failure> {
        self.lookup(staged.0, call).await
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}

/// The machine stage's recovery (upgrade.md; K1 phase 3): its semantic revision, its own
/// interrupted histories, and a history of the revision it had before phase 3 for each
/// instance class it runs on, which declares that work resumable.
///
/// A create interrupted under the one-stage shape is resumed, never run twice: its machine
/// stage's lookup is now the allocation's, which reads a machine its attempt made as
/// completed, started or not, and the parent re-plans from what it dispatched, so it adds the
/// `machine.start.v1` child, which converges. On an instance that brings its own program the
/// stage did not change. Each history names a machine its family's test provider does not hold:
/// over one it holds, a create is refused unrun.
pub(super) fn machine_stage_recovery(
    draft: &sw_verb::Draft<StageHandler<MachineStage>>,
    instances: &Instances,
) -> Result<Recovery<StageHandler<MachineStage>>, RegisterError> {
    let mut earlier: Vec<[sw_kernel_types::InterruptedHistory; 2]> = Vec::new();
    for (id, served) in &instances.by_id {
        if !served.provisioning.creates() {
            continue;
        }
        let arguments = json!({"operation": "create", "machine": "int-0003", "instance": id});
        let nothing_done = Interruption::NothingDone {
            answers: DispositionKind::Absent,
        };
        let pinned = draft.earlier_history(0, arguments.clone(), nothing_done)?;
        if !earlier.iter().any(|[h, _]| h.of == pinned.of) {
            let ran = draft.earlier_history(0, arguments, Interruption::EffectRan)?;
            earlier.push([pinned, ran]);
        }
    }
    let own = json!({"operation": "create", "machine": "int-0002"});
    let mut recovery = Recovery::from_arguments(
        MACHINE_STAGE_SEMANTIC,
        own.clone(),
        DispositionKind::Absent,
        AfterEffect::Ran(own),
    );
    for [nothing_done, ran] in earlier {
        recovery = recovery.earlier(nothing_done).earlier(ran);
    }
    Ok(recovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stages::LifecycleRequest;

    /// A stage's shape names only members its arguments read: a full instance of it decodes
    /// through its wrapper, every request member into the options the provisioner reads.
    #[test]
    fn the_stage_shape_decodes_through_its_wrapper() {
        let shape = StageShape {
            machine: "fc/int-1".parse().expect("ref"),
            instance: Some("fc".parse().expect("id")),
            branch: Some("INT-1".into()),
            from: Some("capture-1".into()),
            seed: Some("base".into()),
            resource_profile: Some("solver".into()),
            memory_mib: Some(2048),
            offline: true,
            no_credentials: true,
            no_agent_credentials: true,
            refresh_db: true,
            resume: true,
            repair: true,
            lease_until: Some("2026-11-27T12:00:00Z".into()),
            ttl_seconds: None,
            ttl_mode: None,
            reap_action: Some("stop".into()),
            metadata: BTreeMap::from([("sw.managed".into(), "true".into())]),
            operation: "provision".into(),
        };
        let value = serde_json::to_value(&shape).expect("a value");
        let input: StageInput = serde_json::from_value(value).expect("decodes");
        let request: LifecycleRequest = serde_json::from_value(Value::Object(
            input
                .0
                .options
                .into_iter()
                .chain([
                    ("machine".to_owned(), json!("int-1")),
                    ("operation".to_owned(), json!(input.0.operation)),
                ])
                .collect(),
        ))
        .expect("the provisioner's request");
        assert_eq!(request.memory_mib, Some(2048));
        assert!(request.repair && request.offline);
    }

    mod settle_moving_tests {
        use std::collections::VecDeque;
        use std::sync::Mutex;

        use jiff::Timestamp;
        use sw_compute::{
            Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Clock,
            CoverageScope, InstanceId, Inventory, InventoryPage, InventoryQuery, LifecycleAction,
            LookupContext, PageCoverage, Platform, ProviderError, ResourceGeneration, ResourceId,
        };
        use sw_kernel_types::{
            CapabilityName, CoverageStatus, DaemonId, Disposition, EffectFuture,
        };

        use super::*;
        use crate::checkpoint_test::{
            MockDaemon, NoopLc, info, mk_instances, mk_slot, mock_captures,
        };

        #[derive(Debug)]
        struct StepClock {
            now: Mutex<Timestamp>,
            sleeps: Mutex<Vec<SignedDuration>>,
        }

        impl StepClock {
            fn new(start: Timestamp) -> Self {
                Self {
                    now: Mutex::new(start),
                    sleeps: Mutex::new(Vec::new()),
                }
            }

            fn sleeps(&self) -> Vec<SignedDuration> {
                self.sleeps.lock().unwrap().clone()
            }
        }

        impl Clock for StepClock {
            fn now(&self) -> Timestamp {
                *self.now.lock().unwrap()
            }

            fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
                Box::pin(async move {
                    self.sleeps.lock().unwrap().push(span);
                    let mut now = self.now.lock().unwrap();
                    *now = now.checked_add(span).unwrap_or(*now);
                })
            }
        }

        enum PollOutcome {
            Resources(Vec<Resource>),
            Err(ProviderError),
            Pending,
        }

        struct ScriptedInv {
            pages: Mutex<VecDeque<PollOutcome>>,
            polls: Mutex<usize>,
        }

        impl ScriptedInv {
            fn scripted(pages: Vec<PollOutcome>) -> Self {
                Self {
                    pages: Mutex::new(pages.into()),
                    polls: Mutex::new(0),
                }
            }

            fn polls(&self) -> usize {
                *self.polls.lock().unwrap()
            }
        }

        impl Inventory for ScriptedInv {
            fn observe(
                &self,
                _query: InventoryQuery,
            ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
                *self.polls.lock().unwrap() += 1;
                let outcome = self
                    .pages
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(PollOutcome::Resources(Vec::new()));
                Box::pin(async move {
                    let resources = match outcome {
                        PollOutcome::Resources(resources) => resources,
                        PollOutcome::Err(err) => return Err(err),
                        PollOutcome::Pending => return std::future::pending().await,
                    };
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

        struct FixedAllocator {
            state: MachineState,
        }

        impl Allocator for FixedAllocator {
            fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
                Ok(AllocationPlan {
                    request,
                    detail: json!({}),
                })
            }

            fn apply<'a>(
                &'a self,
                _op: &'a OperationContext,
                plan: AllocationPlan,
            ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
                let name = match plan.request {
                    AllocationRequest::Create { name, .. } => name.unwrap_or_default(),
                    AllocationRequest::Delete { .. } => unreachable!("delete not used"),
                };
                let state = self.state.clone();
                Box::pin(async move {
                    Ok(AllocationReceipt {
                        action: Action::CREATE,
                        resource: mk_resource(&name, state),
                        repeated: false,
                        native: json!({}),
                    })
                })
            }

            fn reconcile<'a>(
                &'a self,
                _at: &'a LookupContext,
                _request: &'a AllocationRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                unreachable!("not used")
            }
        }

        fn mk_resource(name: &str, state: MachineState) -> Resource {
            Resource {
                id: ResourceId(format!("id-{name}")),
                name: name.to_owned(),
                external_id: None,
                generation: ResourceGeneration(1),
                state,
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

        fn mk_fixture(
            alloc_state: MachineState,
            inv_pages: Vec<Vec<Resource>>,
        ) -> (
            StageHandler<MachineStage>,
            Verbs,
            Arc<ScriptedInv>,
            Resolved,
            OperationContext,
            Timestamp,
        ) {
            mk_fixture_scripted(
                alloc_state,
                inv_pages.into_iter().map(PollOutcome::Resources).collect(),
                SignedDuration::from_secs(30),
            )
        }

        fn mk_fixture_scripted(
            alloc_state: MachineState,
            inv_pages: Vec<PollOutcome>,
            budget: SignedDuration,
        ) -> (
            StageHandler<MachineStage>,
            Verbs,
            Arc<ScriptedInv>,
            Resolved,
            OperationContext,
            Timestamp,
        ) {
            let ts: Timestamp = "2026-12-30T12:00:00Z".parse().unwrap();
            let slot = mk_slot(MockDaemon {
                info: info(ts),
                ops: BTreeMap::new(),
                checkpoints: BTreeMap::new(),
            });
            let instances = Arc::new(mk_instances(
                "boat",
                slot,
                mock_captures(),
                &[("boat", "boat")],
            ));
            let inv = Arc::new(ScriptedInv::scripted(inv_pages));
            let verbs = Verbs {
                inventory: inv.clone(),
                allocator: Some(Arc::new(FixedAllocator { state: alloc_state })),
                lifecycle: Arc::new(NoopLc),
                captures: None,
                channels: None,
                executor: None,
                profile: None,
            };
            let request = crate::lifecycle::request_of(
                LifecycleKind::Create,
                "vm-async",
                &serde_json::Map::new(),
            )
            .unwrap();
            let resolved = Resolved {
                instance: InstanceId::new("boat").unwrap(),
                provisioning: Provisioning::Verbs(verbs.clone()),
                request,
                reverts: false,
            };
            let op = OperationContext::unleased(
                sw_kernel_types::OperationId::from_parts(ts, 1),
                sw_kernel_types::DaemonIdentity::alone(DaemonId::from_parts(ts, 1)),
                CapabilityName::new(Stage::Machine.capability()).unwrap(),
                ts.checked_add(budget).ok(),
            );
            let handler = StageHandler {
                instances,
                stage: Stage::Machine,
                durability: LifecycleDurability::default(),
                variant: PhantomData,
            };
            (handler, verbs, inv, resolved, op, ts)
        }

        #[tokio::test]
        async fn make_on_verbs_waits_for_moving_to_settle_running() {
            let (handler, verbs, inv, resolved, op, ts) = mk_fixture(
                MachineState::Moving {
                    native: "provisioning".into(),
                },
                vec![
                    // Initial pre-create check: unlisted.
                    vec![],
                    // Poll 1: still moving.
                    vec![mk_resource(
                        "vm-async",
                        MachineState::Moving {
                            native: "provisioning".into(),
                        },
                    )],
                    // Poll 2: settled to running.
                    vec![mk_resource("vm-async", MachineState::Running)],
                ],
            );
            let clock = StepClock::new(ts);
            let (_report, resource) = handler
                .make_on_verbs(&verbs, &resolved, &op, "boat/vm-async", None, ts, &clock)
                .await
                .expect("should settle to running");
            assert_eq!(resource.expect("resource").state, MachineState::Running);
            assert_eq!(inv.polls(), 3, "1 pre-create check + 2 settle polls");
            assert_eq!(
                clock.sleeps(),
                vec![
                    SignedDuration::from_millis(250),
                    SignedDuration::from_millis(500),
                ]
            );
        }

        #[tokio::test]
        async fn make_on_verbs_returns_broken_resource_for_tracking() {
            let (handler, verbs, inv, resolved, op, ts) = mk_fixture(
                MachineState::Moving {
                    native: "creating".into(),
                },
                vec![
                    // Initial pre-create check: unlisted.
                    vec![],
                    // Poll 1: transiently absent (eventual consistency).
                    vec![],
                    // Poll 2: transitioned to broken.
                    vec![mk_resource(
                        "vm-async",
                        MachineState::Broken {
                            native: "failed".into(),
                        },
                    )],
                ],
            );
            let clock = StepClock::new(ts);
            let (_report, resource) = handler
                .make_on_verbs(&verbs, &resolved, &op, "boat/vm-async", None, ts, &clock)
                .await
                .expect("broken machine must still return settled resource for tracking");
            assert_eq!(
                resource.expect("resource").state,
                MachineState::Broken {
                    native: "failed".into(),
                }
            );
            assert_eq!(inv.polls(), 3, "1 pre-create check + 2 settle polls");
        }

        #[tokio::test]
        async fn make_on_verbs_returns_last_observed_on_transient_poll_error() {
            let (handler, verbs, inv, resolved, op, ts) = mk_fixture_scripted(
                MachineState::Moving {
                    native: "provisioning".into(),
                },
                vec![
                    // Initial pre-create check: unlisted.
                    PollOutcome::Resources(vec![]),
                    // Poll 1: transient provider error after allocation already succeeded.
                    PollOutcome::Err(ProviderError::from(sw_compute::ProviderRefusal::new(
                        sw_compute::reason::SW_PROVIDER_TIMEOUT,
                        "list timed out",
                    ))),
                ],
                SignedDuration::from_secs(30),
            );
            let clock = StepClock::new(ts);
            let (_report, resource) = handler
                .make_on_verbs(&verbs, &resolved, &op, "boat/vm-async", None, ts, &clock)
                .await
                .expect("poll error after allocate must keep allocated resource");
            assert_eq!(
                resource.expect("resource").state,
                MachineState::Moving {
                    native: "provisioning".into(),
                }
            );
            assert_eq!(inv.polls(), 2, "1 pre-create check + 1 failed settle poll");
        }

        #[tokio::test]
        async fn make_on_verbs_skips_post_deadline_poll_when_sleep_reaches_deadline() {
            let (handler, verbs, inv, resolved, op, ts) = mk_fixture_scripted(
                MachineState::Moving {
                    native: "provisioning".into(),
                },
                vec![
                    // Initial pre-create check: unlisted.
                    PollOutcome::Resources(vec![]),
                    // Would only be reached if settle_moving polled after deadline.
                    PollOutcome::Resources(vec![mk_resource("vm-async", MachineState::Running)]),
                ],
                SignedDuration::from_millis(250),
            );
            let clock = StepClock::new(ts);
            let (_report, resource) = handler
                .make_on_verbs(&verbs, &resolved, &op, "boat/vm-async", None, ts, &clock)
                .await
                .expect("deadline expiry must return last observed resource");
            assert_eq!(
                resource.expect("resource").state,
                MachineState::Moving {
                    native: "provisioning".into(),
                }
            );
            assert_eq!(
                inv.polls(),
                1,
                "only pre-create check; zero post-deadline settle polls"
            );
            assert_eq!(clock.sleeps(), vec![SignedDuration::from_millis(250)]);
        }

        #[tokio::test]
        async fn make_on_verbs_bounds_hanging_poll_to_deadline() {
            let (handler, verbs, inv, resolved, op, ts) = mk_fixture_scripted(
                MachineState::Moving {
                    native: "provisioning".into(),
                },
                vec![
                    // Initial pre-create check: unlisted.
                    PollOutcome::Resources(vec![]),
                    // Settle poll hangs forever; clock timeout must cancel it.
                    PollOutcome::Pending,
                ],
                SignedDuration::from_secs(1),
            );
            let clock = StepClock::new(ts);
            let (_report, resource) = handler
                .make_on_verbs(&verbs, &resolved, &op, "boat/vm-async", None, ts, &clock)
                .await
                .expect("hung poll must stop at deadline and return last observed resource");
            assert_eq!(
                resource.expect("resource").state,
                MachineState::Moving {
                    native: "provisioning".into(),
                }
            );
            assert_eq!(inv.polls(), 2, "1 pre-create check + 1 bounded settle poll");
            assert_eq!(
                clock.sleeps(),
                vec![
                    SignedDuration::from_millis(250),
                    SignedDuration::from_millis(750),
                ]
            );
        }

        #[tokio::test]
        async fn make_on_verbs_does_zero_extra_polls_when_running_immediately() {
            let (handler, verbs, inv, resolved, op, ts) = mk_fixture(
                MachineState::Running,
                vec![
                    // Initial pre-create check: unlisted.
                    vec![],
                ],
            );
            let clock = StepClock::new(ts);
            let (_report, resource) = handler
                .make_on_verbs(&verbs, &resolved, &op, "boat/vm-async", None, ts, &clock)
                .await
                .expect("should return running immediately");
            assert_eq!(resource.expect("resource").state, MachineState::Running);
            assert_eq!(
                inv.polls(),
                1,
                "only the pre-create check, zero settle polls"
            );
            assert!(clock.sleeps().is_empty());
        }
    }
}
