//! `machine.delete.v1`: a reconcilable write on one machine under its exclusive Lease,
//! looked up by observing that the machine is gone.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{
    AllocationRequest, InstanceId, LifecycleAction, OperationContext, ProviderError,
    TransitionRequest,
};
use sw_kernel_types::{EffectCall, EffectError, Observation, ProviderClass, Receipt};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Verb};

use super::no_lifecycle;
use crate::alerts::AlertSink;
use crate::handlers::{Instances, Written, refused};
use crate::idle::Now;
use crate::provisioning::{Provisioning, Removal, Verbs};
use crate::reason;
use crate::stages::Deleted;
use crate::verb::{Failure, Out, described, of_receipt};

/// How long a deletion may run: the destruction analysis reads the guest first.
pub(super) const DELETE_TIMEOUT: SignedDuration = SignedDuration::from_mins(30);

/// `machine.delete.v1`'s arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteArguments {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
    #[serde(default)]
    force: bool,
    /// Stop a running machine cleanly before deleting it without setting `force`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "bool")]
    stop_first: Option<bool>,
    /// The create this delete reverses, when an undo made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    compensates: Option<String>,
    /// The machine's Generation precondition checked by the kernel at Pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    resource_generation: Option<u64>,
}

/// `machine.delete.v1`.
pub(super) struct Delete {
    pub(super) instances: Arc<Instances>,
    pub(super) alerts: Option<Arc<dyn AlertSink>>,
    pub(super) now: Option<Now>,
}

/// A delete resolved against its instance: the machine by its bare name there.
struct DeleteTarget {
    instance: InstanceId,
    qualified: String,
    provisioning: Provisioning,
    machine: String,
    force: bool,
    stop_first: bool,
    compensates: Option<String>,
}

impl DeleteTarget {
    /// The delete's receipt. `listed` is the instance's machines read after the delete,
    /// which the machines View takes as a whole read of the instance, so the deleted
    /// machine's row leaves the View at once; a delete whose instance could not be listed
    /// leaves the View to the next inventory read.
    fn receipt(&self, deleted: &Deleted, listed: Option<Vec<crate::row::MachineRow>>) -> Receipt {
        let mut output = Map::new();
        output.insert("machine".into(), json!(deleted));
        if let Some(rows) = listed {
            output.insert("machines".into(), json!(rows));
        }
        let summary = match &self.compensates {
            Some(create) => format!(
                "{} is deleted, reversing its creation by {create}.",
                deleted.machine
            ),
            None => format!("{} is deleted.", deleted.machine),
        };
        Receipt {
            provider: self.instance.to_string(),
            native: json!(deleted),
            output,
            summary,
            resource_generation: None,
        }
    }
}

impl Delete {
    /// The instance's machines after the delete, read under the attempt `op`, or none when
    /// they cannot be read whole.
    async fn listed(
        &self,
        op: &OperationContext,
        target: &DeleteTarget,
    ) -> Option<Vec<crate::row::MachineRow>> {
        self.instances
            .listing_unprobed(op, &target.instance)
            .await
            .ok()
            .map(|(rows, _)| rows)
    }

    fn target(&self, delete: DeleteArguments) -> Result<DeleteTarget, EffectError> {
        let _ = delete.resource_generation;
        let (instance, served, name) = self
            .instances
            .target(&delete.machine, delete.instance.as_deref())?;
        if !served.provisioning.creates() {
            return Err(refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("the {instance} instance deletes no machines"),
            ));
        }
        let qualified = format!("{}/{}", served.kind, name.name);
        Ok(DeleteTarget {
            instance,
            qualified,
            provisioning: served.provisioning.clone(),
            machine: name.name,
            force: delete.force,
            stop_first: delete.stop_first.unwrap_or(false),
            compensates: delete.compensates,
        })
    }
}

impl DeleteTarget {
    /// Deletes the machine through the instance's verbs (decision 5): the allocator deletes a
    /// stopped or broken machine, and a running one with `stop_first` or `force` asked is
    /// stopped first. The state decides, and a refusal names it before any effect.
    async fn delete_on_verbs(
        &self,
        instances: &Instances,
        verbs: &Verbs,
        op: &OperationContext,
    ) -> Result<(Deleted, Vec<String>, Option<String>, Option<u64>), EffectError> {
        let machine = self.machine.as_str();
        let removal = Removal::of(
            machine,
            verbs.listed(machine).await?,
            self.force || self.stop_first,
        )
        .map_err(ProviderError::from)?;
        let (initial_aliases, initial_ext, initial_gen) = match &removal {
            Removal::Delete(r) | Removal::StopFirst(r) => {
                let mut a = vec![r.id.0.clone()];
                if let Some(ext) = &r.external_id {
                    a.push(ext.clone());
                }
                (a, r.external_id.clone(), Some(r.generation.0))
            }
        };
        instances.stage_pending_context_aliases(
            &self.instance,
            &self.qualified,
            &initial_aliases,
        )?;
        let was_running = matches!(removal, Removal::StopFirst(_));
        let resource = match removal {
            Removal::Delete(resource) => resource,
            Removal::StopFirst(_) => {
                let stop = TransitionRequest {
                    resource: machine.to_owned(),
                    action: LifecycleAction::Stop,
                    generation: None,
                };
                let stopped_receipt = verbs.lifecycle.transition(op, stop).await?;
                // If the stop transition receipt already settled Stopped or Broken, reuse its
                // fresh post-stop resource directly instead of paying an extra full inventory
                // sweep; otherwise re-observe the machine.
                let candidate = if matches!(
                    stopped_receipt.resource.state,
                    sw_compute::MachineState::Stopped | sw_compute::MachineState::Broken { .. }
                ) {
                    stopped_receipt.resource
                } else {
                    let Some(listed) = verbs.listed(machine).await? else {
                        return Ok((self.gone(), initial_aliases, initial_ext, initial_gen));
                    };
                    listed
                };
                if matches!(candidate.state, sw_compute::MachineState::Moving { .. }) {
                    // The stop ran out of its own wait while the machine still saves its disk,
                    // which on boat has taken over 30 s. The kind knows what its moving states
                    // lead to, so its delete waits for that or refuses. A refusal here would
                    // leave a machine that somebody asked to delete, stopped, for good.
                    candidate
                } else {
                    match Removal::of(machine, Some(candidate), false)
                        .map_err(ProviderError::from)?
                    {
                        Removal::Delete(resource) | Removal::StopFirst(resource) => resource,
                    }
                }
            }
        };
        let Some(allocator) = &verbs.allocator else {
            return Err(ProviderError::from(
                sw_compute::ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("{machine}'s instance deletes through its program"),
                )
                .resource(machine)
                .constraint("delete: the instance's program"),
            )
            .into());
        };
        let mut aliases = initial_aliases;
        if !aliases.iter().any(|a| a == &resource.id.0) {
            aliases.push(resource.id.0.clone());
        }
        if let Some(ext) = &resource.external_id
            && !aliases.iter().any(|a| a == ext)
        {
            aliases.push(ext.clone());
        }
        let deleted_ext = resource.external_id.clone().or(initial_ext);
        let deleted_gen = Some(resource.generation.0);
        instances.stage_pending_context_aliases(&self.instance, &self.qualified, &aliases)?;
        let plan = allocator.plan(AllocationRequest::Delete {
            id: resource.id,
            generation: resource.generation,
        })?;
        let _ = was_running;
        allocator.apply(op, plan).await?;
        Ok((
            Deleted {
                machine: self.machine.clone(),
                deleted: true,
                credentials_removed: false,
                observed: false,
            },
            aliases,
            deleted_ext,
            deleted_gen,
        ))
    }

    /// A delete that found the machine gone.
    fn gone(&self) -> Deleted {
        Deleted {
            machine: self.machine.clone(),
            deleted: true,
            credentials_removed: false,
            observed: true,
        }
    }

    /// Whether the instance no longer lists the machine: the lookup of a delete.
    async fn absent(&self) -> Result<bool, EffectError> {
        match &self.provisioning {
            Provisioning::Verbs(verbs) => Ok(verbs.listed(&self.machine).await?.is_none()),
            Provisioning::Program(program) => Ok(program.absent(&self.machine).await?),
            Provisioning::None => Err(no_lifecycle(&self.instance)),
        }
    }
}

impl Delete {
    async fn effect(
        &self,
        delete: DeleteArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let op = OperationContext::of(&call, None);
        let target = self.target(delete);
        let target = target?;
        let (deleted, aliases, deleted_ext, deleted_gen) = match &target.provisioning {
            Provisioning::Verbs(verbs) => {
                match target.delete_on_verbs(&self.instances, verbs, &op).await {
                    Ok(deleted) => deleted,
                    Err(err) => {
                        if let Some(alerts) = &self.alerts {
                            let at = self
                                .now
                                .as_ref()
                                .and_then(|f| f())
                                .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
                            let known = usize::from(target.force);
                            if let Some(alert) = crate::alerts::evaluate_billing_unmanageable_effect(
                                &target.instance,
                                &err,
                                known,
                                at,
                            ) {
                                alerts.emit(alert);
                            }
                        }
                        return Err(err);
                    }
                }
            }
            Provisioning::Program(program) => {
                let mut prog_aliases = Vec::new();
                let mut prog_ext: Option<String> = None;
                let mut prog_gen: Option<u64> = None;
                let has_inventory = self
                    .instances
                    .by_id
                    .get(&target.instance)
                    .and_then(|served| served.inventory.as_ref());
                if let Some(inventory) = has_inventory {
                    let page = inventory
                        .observe(sw_compute::InventoryQuery {
                            names: vec![target.machine.clone()],
                            ..sw_compute::InventoryQuery::default()
                        })
                        .await?;
                    if !page.complete() {
                        return Err(ProviderError::Failed {
                            reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
                            message: format!(
                                "the {} instance's inventory is incomplete while staging aliases for {}",
                                target.instance, target.machine
                            ),
                        }
                        .into());
                    }
                    if let Some(res) = page
                        .resources
                        .into_iter()
                        .find(|r| r.name == target.machine)
                    {
                        prog_aliases.push(res.id.0);
                        prog_gen = Some(res.generation.0);
                        if let Some(ext) = res.external_id {
                            prog_aliases.push(ext.clone());
                            prog_ext = Some(ext);
                        }
                    }
                } else {
                    let (has_bindings, has_pending) = self
                        .instances
                        .context_store_presence(&target.instance, &target.qualified)?;
                    let scan = self
                        .instances
                        .view_aliases_for_machine_with_presence(&target.instance, &target.qualified)
                        .await?;
                    if (has_bindings || scan.has_sibling_row)
                        && !scan.found_for_instance
                        && !has_pending
                    {
                        return Err(refused(
                            sw_compute::reason::SW_PROVIDER_READ_FAILED,
                            format!(
                                "cannot delete {} on program instance {} without inventory or a machines View row to resolve persisted context aliases",
                                target.qualified, target.instance
                            ),
                        ));
                    }
                    prog_aliases.extend(scan.aliases);
                }
                self.instances.stage_pending_context_aliases(
                    &target.instance,
                    &target.qualified,
                    &prog_aliases,
                )?;
                (
                    program.delete(&op, &target.machine, target.force).await?,
                    prog_aliases,
                    prog_ext,
                    prog_gen,
                )
            }
            Provisioning::None => return Err(no_lifecycle(&target.instance)),
        };
        self.instances
            .purge_machine_contexts(
                &target.instance,
                &target.machine,
                &target.qualified,
                &aliases,
            )
            .await?;
        let listed = self.listed(&op, &target).await;
        let now = self.now.as_ref().and_then(|f| f()).unwrap_or(call.accepted);
        let mut refs: Vec<&str> = vec![target.qualified.as_str()];
        refs.extend(aliases.iter().map(String::as_str));
        self.instances
            .freshness
            .tombstones
            .record_deleted_incarnation(
                target.instance.as_str(),
                &target.machine,
                &refs,
                deleted_ext.as_deref(),
                deleted_gen,
                now,
            );
        Ok(target.receipt(&deleted, listed))
    }
}

impl Verb for Delete {
    const NAME: &'static str = "machine.delete.v1";
    type Input = DeleteArguments;
    type Output = Out<Written>;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        let mut d = crate::describe::of(Self::NAME);
        d.arguments.insert(
            "stop_first".into(),
            "Stop a running machine cleanly before deleting it without setting force.".into(),
        );
        d.arguments.insert(
            "resource_generation".into(),
            "The machine's Generation as you read it; refused if it moved since.".into(),
        );
        described(d)
    }

    async fn run(
        &self,
        delete: DeleteArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Written>>, Failure> {
        of_receipt(self.effect(delete, call).await?, Out::new)
    }
}

impl Reconcile for Delete {
    async fn reconcile(
        &self,
        delete: DeleteArguments,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Written>>, Failure> {
        let op = OperationContext::of(&call, None);
        let target = self.target(delete);
        let target = target?;
        let observation = |found: bool| Observation {
            provider: target.instance.to_string(),
            native: json!({"machine": target.machine, "listed": found}),
        };
        if target.absent().await? {
            self.instances
                .purge_machine_contexts(&target.instance, &target.machine, &target.qualified, &[])
                .await?;
            let deleted = target.gone();
            let outcome = target.receipt(&deleted, self.listed(&op, &target).await);
            Ok(Reconciled::Completed {
                ran: of_receipt(outcome, Out::new)?,
                observation: observation(false),
            })
        } else {
            // The instance still lists the machine: a state read, and a proof only
            // because a delete converges, so asked again it deletes the machine once
            // (F40).
            Ok(Reconciled::absent_from_state(
                observation(true),
                format!("{} still lists {}", target.instance, target.machine),
            ))
        }
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}
