//! The handlers: `inventory.observe.v1` reads one instance's inventory into machine rows,
//! `machine.start.v1` and `machine.stop.v1` transition one machine through its instance's
//! lifecycle under the effect's attempt, `machine.checkpoint.v1` captures one through its
//! instance's capture verbs, and `machine.adopt.v1` takes one machine as it is
//! into the daemon's account. Each write answers the machine's row, so the View and the
//! resource Generation fold take its result at once.

use std::marker::PhantomData;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, CaptureReceipt, CaptureRequest, Captures, InstanceId, Lifecycle, LifecycleAction,
    MachineState, OperationContext, ProviderError, ProviderKind, ProviderRefusal, Resource,
    TransitionReceipt, TransitionRequest, capture_of, resource_of,
};
use sw_kernel_types::schedule::UNCHANGED_KEY;
use sw_kernel_types::{Disposition, EffectCall, EffectError, ProviderClass, Receipt};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Described, IdempotentWrite, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled,
    RepeatableRead, Variant, Verb,
};

use crate::reason;
use crate::row::MachineRow;
use crate::verb::{Failure, Out, described, of_receipt, passed, ran};

mod context_visibility;
mod contexts;
mod instances;
mod instances_observe;

pub(crate) use instances::{
    Idleness, Instances, Served, machine_lease, machine_lease_on, machine_resource, refused,
};

/// A write's arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct WriteArguments {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    resource_generation: Option<u64>,
}

/// A machine write's output: the machine, its row and whether the write changed it.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Written {
    #[schemars(schema_with = "sw_verb::schema::object")]
    machine: Value,
}

/// A read's arguments.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
}

/// `inventory.observe.v1`'s output: the instance and its machines' rows.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Listed {
    #[schemars(schema_with = "sw_verb::schema::string")]
    instance: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    machines: Value,
}

/// `inventory.observe.v1`: one-shot inventory read of one instance's machines as rows.
pub(crate) struct Observe {
    pub(crate) instances: Arc<Instances>,
}

/// `inventory.poll.v1`: recurring adaptive backoff poll of one instance's machines as rows.
pub(crate) struct Poll {
    pub(crate) instances: Arc<Instances>,
}

async fn run_inventory_read(
    instances: &Instances,
    read: ReadArguments,
    call: EffectCall<'_>,
    recurring: bool,
) -> Result<Ran<Out<Listed>>, Failure> {
    let (id, _) = instances.named(read.instance.as_deref())?;
    let op = OperationContext::of(&call, None);
    let observed = instances.observe_inventory(&op, &id).await?;
    let count = observed.rows.len();
    let mut output = Map::new();
    output.insert("instance".into(), json!(id));
    output.insert("machines".into(), json!(observed.rows));
    output.insert(
        "alert_states".into(),
        json!([crate::tombstone::alert_state_row(
            id.as_str(),
            &observed.resurrected,
        )]),
    );
    if !observed.resurrected.is_empty() {
        output.insert("resurrected".into(), json!(observed.resurrected));
    }
    let native = if recurring {
        observed.decision.delay.write_to(&mut output);
        output.insert(
            UNCHANGED_KEY.into(),
            Value::Bool(observed.decision.unchanged),
        );
        json!({
            "listed": count,
            "coverage": observed.coverage,
            "unchanged": observed.decision.unchanged,
        })
    } else {
        json!({
            "listed": count,
            "coverage": observed.coverage,
        })
    };
    ran(
        Out::new(output),
        native,
        format!("{id} lists {count} machines."),
        None,
        id.to_string(),
    )
}

impl Verb for Observe {
    const NAME: &'static str = "inventory.observe.v1";
    type Input = ReadArguments;
    type Output = Out<Listed>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        read: ReadArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Listed>>, Failure> {
        run_inventory_read(&self.instances, read, call, false).await
    }
}

impl Verb for Poll {
    const NAME: &'static str = crate::INVENTORY_POLL;
    type Input = ReadArguments;
    type Output = Out<Listed>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Poll one provider instance's machines on an adaptive schedule into the machines View.",
            "Never directly: the daemon follows it on its adaptive schedule; read sw://views/machines.",
        )
        .arguments(&[("instance", "The provider instance to poll.")])
        .example(json!({"instance": "local"}))
    }

    async fn run(
        &self,
        read: ReadArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Listed>>, Failure> {
        run_inventory_read(&self.instances, read, call, true).await
    }
}

/// The instance, its kind and the machine's bare name a machine write's arguments name.
fn written(
    instances: &Instances,
    write: WriteArguments,
    context: &sw_kernel_types::ContextId,
    delegated: bool,
) -> Result<(InstanceId, Served, String), EffectError> {
    let (id, served, name) = instances.target(&write.machine, write.instance.as_deref())?;
    let qualified = format!("{}/{}", served.kind, name.name);
    instances.check_machine_context_visibility(&id, &name.name, &qualified, context, delegated)?;
    // The caller's `resource_generation` is a precondition the kernel checks at Pin against
    // its own resource fold, where the caller read it. The provider is not asked again: a
    // runtime's own record can move without the machine changing, such as a journal note
    // after a start, and the fold, not a provider read, is what was read.
    let _ = write.resource_generation;
    Ok((id, served.clone(), name.name))
}

/// A machine write's receipt: the machine's row, whether the write changed it, and its
/// state, with the provider's own answer as the native part.
pub(crate) fn machine_receipt(
    instances: &Instances,
    id: &InstanceId,
    kind: &ProviderKind,
    resource: &Resource,
    changed: bool,
    native: &Value,
    summary: impl FnOnce(&MachineRow) -> String,
) -> Receipt {
    let preview_capable = instances.by_id.get(id).is_some_and(|s| s.preview.is_some());
    let mut row = MachineRow::of(&instances.host_name, kind.as_str(), id, resource)
        .with_preview_capable(preview_capable);
    instances.enrich_guestd_version(&mut row);
    instances.enrich_machine_context(&mut row);
    let state = resource.state.word().to_owned();
    let summary = summary(&row);
    let mut output = Map::new();
    output.insert(
        "machine".into(),
        json!({
            "name": row.machine,
            "instance": id,
            "changed": changed,
            "state": state,
            "row": row,
        }),
    );
    Receipt {
        provider: id.to_string(),
        native: native.clone(),
        output,
        summary,
        resource_generation: Some(resource.generation.0),
    }
}

/// `machine.start.v1` and `machine.stop.v1`.
pub(crate) struct Transition<S> {
    pub(crate) instances: Arc<Instances>,
    pub(crate) action: LifecycleAction,
    pub(crate) variant: PhantomData<fn() -> S>,
}

sw_verb::variants! {
    /// `machine.start.v1`.
    pub(crate) Start = "machine.start.v1", ReconcilableWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.stop.v1`.
    pub(crate) Stop = "machine.stop.v1", ReconcilableWrite,
        described(crate::describe::of(Self::NAME));
}

impl<S> Transition<S> {
    pub(crate) fn new(instances: &Arc<Instances>, action: LifecycleAction) -> Self {
        Self {
            instances: instances.clone(),
            action,
            variant: PhantomData,
        }
    }

    /// The lifecycle, the request and what the receipt names, from the arguments.
    fn request(
        &self,
        write: WriteArguments,
        context: &sw_kernel_types::ContextId,
        delegated: bool,
    ) -> Result<
        (
            Arc<dyn Lifecycle>,
            TransitionRequest,
            InstanceId,
            ProviderKind,
        ),
        EffectError,
    > {
        let (id, served, name) = written(&self.instances, write, context, delegated)?;
        let lifecycle = served.lifecycle.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("the {id} instance transitions no machines"),
            )
        })?;
        let request = TransitionRequest {
            resource: name,
            action: self.action,
            generation: None,
            force: false,
        };
        Ok((lifecycle, request, id, served.kind))
    }

    fn receipt(
        &self,
        id: &InstanceId,
        kind: &ProviderKind,
        done: &TransitionReceipt,
        wake: Option<&crate::guest_wake::WakeConvergenceResult>,
    ) -> Receipt {
        let mut receipt = machine_receipt(
            &self.instances,
            id,
            kind,
            &done.resource,
            done.changed,
            &done.native,
            |row| {
                transitioned(
                    self.action,
                    &row.machine,
                    &done.resource.name,
                    &done.resource.state,
                )
            },
        );
        if let Some(wake) = wake {
            if let Some(Value::Object(machine)) = receipt.output.get_mut("machine") {
                machine.insert("guest_converged".into(), json!(wake.guest_converged));
                machine.insert(
                    "guest_upgrade_status".into(),
                    json!(wake.guest_upgrade_status),
                );
                if let Some(detail) = &wake.detail {
                    machine.insert("guest_upgrade_detail".into(), json!(detail));
                }
                if let Some(ver) = &wake.guestd_version {
                    machine.insert("guestd_version".into(), json!(ver));
                }
                if let Some(commit) = &wake.guestd_commit {
                    machine.insert("guestd_commit".into(), json!(commit));
                }
                if let Some(sw_commit) = &wake.guest_sw_commit {
                    machine.insert("guest_sw_commit".into(), json!(sw_commit));
                }
                if let Some(manifest_digest) = &wake.manifest_digest {
                    machine.insert("guest_manifest_digest".into(), json!(manifest_digest));
                }
            }
            if let Value::Object(native) = &mut receipt.native {
                native.insert("guest_converged".into(), json!(wake.guest_converged));
                native.insert(
                    "guest_upgrade_status".into(),
                    json!(wake.guest_upgrade_status),
                );
            }
        }
        receipt
    }
}

/// What a transition's result says: the machine's state, and after a start that left it
/// running, the readiness read on it by its qualified name, since facts read before the
/// start describe a stopped machine (evidence_coverage on machine-wake-readiness;
/// notes/2026-11-08-next-action-audit.md).
pub(crate) fn transitioned(
    action: LifecycleAction,
    qualified: &str,
    bare: &str,
    state: &MachineState,
) -> String {
    match (action, state) {
        (LifecycleAction::Start, MachineState::Running) => format!(
            "{qualified} is running. Read whether its services are ready with {}; facts read before this start are stale.",
            crate::facts::readiness_next(qualified)
        ),
        _ => format!("{bare} is {state}."),
    }
}

/// `machine.checkpoint.v1`: a capture of one stopped machine through its instance's
/// [`Captures`], inside the kernel's checkpoint boundary. The receipt's native part is the
/// capture as the kind answered it, which the kernel seals.
pub(crate) struct Checkpoint {
    pub(crate) instances: Arc<Instances>,
}

impl Checkpoint {
    /// The capture verbs, the request and what the receipt names, from the arguments. An
    /// instance that serves no capture refuses it before any effect, as unsupported.
    fn request(
        &self,
        write: WriteArguments,
        context: &sw_kernel_types::ContextId,
        delegated: bool,
    ) -> Result<(Arc<dyn Captures>, CaptureRequest, InstanceId, ProviderKind), EffectError> {
        let (id, served, name) = written(&self.instances, write, context, delegated)?;
        let Some(captures) = served.captures.clone() else {
            return Err(ProviderError::from(
                ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "the {} instance {id} captures no machine, so {name} cannot be checkpointed",
                        served.kind
                    ),
                )
                .action(Action::CHECKPOINT)
                .resource(name)
                .constraint("captures: none"),
            )
            .into());
        };
        let request = CaptureRequest::Capture {
            resource: name,
            generation: None,
        };
        captures.plan(&request)?;
        Ok((captures, request, id, served.kind))
    }

    fn receipt(&self, id: &InstanceId, kind: &ProviderKind, done: &CaptureReceipt) -> Receipt {
        instances::checkpoint_receipt(&self.instances, id, kind, done)
    }
}

impl Verb for Checkpoint {
    const NAME: &'static str = "machine.checkpoint.v1";
    type Input = WriteArguments;
    type Output = Out<Written>;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Written>>, Failure> {
        let op = OperationContext::of(&call, None);
        let prepared = self.request(write, call.context, call.delegation.is_some());
        let (captures, request, id, kind) = prepared?;
        let done = captures.apply(&op, request).await?;
        of_receipt(self.receipt(&id, &kind, &done), Out::new)
    }
}

impl Reconcile for Checkpoint {
    async fn reconcile(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Written>>, Failure> {
        let at = sw_compute::LookupContext::of(&call);
        let prepared = self.request(write, call.context, call.delegation.is_some());
        let (captures, request, id, kind) = prepared?;
        Ok(match captures.reconcile(&at, &request).await? {
            Disposition::Completed {
                outcome,
                observation,
            } => match (resource_of(&outcome), capture_of(&outcome)) {
                (Some(resource), Some(capture)) => {
                    let done = CaptureReceipt {
                        action: Action::CHECKPOINT,
                        capture,
                        resource,
                        repeated: true,
                        native: outcome.native.clone(),
                    };
                    Reconciled::Completed {
                        ran: of_receipt(self.receipt(&id, &kind, &done), Out::new)?,
                        observation,
                    }
                }
                _ => Reconciled::unknown(observation),
            },
            other => passed(other)?,
        })
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}

impl<S: Variant> Verb for Transition<S> {
    const NAME: &'static str = S::NAME;
    type Input = WriteArguments;
    type Output = Out<Written>;
    type Class = S::Class;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        S::describe()
    }

    async fn run(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Written>>, Failure> {
        let op = OperationContext::of(&call, None);
        let prepared = self.request(write, call.context, call.delegation.is_some());
        let (lifecycle, request, id, kind) = prepared?;
        let done = lifecycle.transition(&op, request).await?;
        let wake = if self.action == LifecycleAction::Start
            && done.resource.state == MachineState::Running
        {
            crate::guest_wake::converge_on_wake(
                &self.instances,
                &id,
                &kind,
                &done.resource.name,
                &op,
            )
            .await
        } else {
            None
        };
        of_receipt(self.receipt(&id, &kind, &done, wake.as_ref()), Out::new)
    }
}

/// `machine.adopt.v1`: the person's resolution of unaccounted work (durability design,
/// "Recover the actual execution"). It finds the machine its instance lists now, by the name
/// and Generation the person read, and answers its row unchanged: the machine is not started,
/// stopped or touched, and the receipt's Generation enters the kernel's resource fold as
/// this daemon's own, so the row is no longer unaccounted. The kernel's Pin has already
/// refused a Generation that moved since the person read it, which is the identity check:
/// a machine replaced under the same name since is not adopted.
pub(crate) struct Adopt {
    pub(crate) instances: Arc<Instances>,
}

impl Adopt {
    async fn effect(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let (id, served, name) = self
            .instances
            .target(&write.machine, write.instance.as_deref())?;
        let op = sw_compute::OperationContext::of(&call, None);
        let (rows, _) = self.instances.listing(&op, &id).await?;
        let qualified = format!("{}/{}", served.kind, name.name);
        let Some(mut row) = rows.into_iter().find(|row| row.machine == qualified) else {
            return Err(refused(
                crate::target::SW_MACHINE_NOT_FOUND,
                format!(
                    "{id} lists no machine {}, so there is nothing to adopt",
                    name.name
                ),
            ));
        };
        // The instance records this daemon as the machine's owner, so the daemon that
        // owned it before is refused from now on where the kind fences by owner (F58).
        // Record context ownership ONLY after adoption succeeds so failed adoption never mutates state.
        if let Some(lifecycle) = &served.lifecycle {
            lifecycle.adopt(&op, &name.name).await?;
        }
        if !call.context.is_default() {
            let ctx = call.context.as_str();
            self.instances
                .record_machine_context_for_instance(&id, &name.name, &qualified, ctx)?;
            row.context = Some(ctx.to_owned());
            row.metadata.insert("sw.context".to_owned(), ctx.to_owned());
        }
        let generation = row.resource.generation;
        let state = row.observed.clone();
        let mut output = Map::new();
        output.insert(
            "machine".into(),
            json!({
                "name": row.machine,
                "instance": id,
                "changed": false,
                "state": state,
                "row": row,
            }),
        );
        if !call.context.is_default() {
            output.insert(
                "claims".into(),
                json!([{
                    "subject": qualified,
                    "resource": qualified,
                    "type": "machine-context",
                    "cardinality": "one",
                    "object": {
                        "kind": "value",
                        "value": { "context": call.context.as_str() }
                    },
                    "observed_at": call.accepted,
                }]),
            );
        }
        Ok(Receipt {
            provider: id.to_string(),
            native: json!({"adopted": qualified, "generation": generation}),
            output,
            summary: format!("Adopted {qualified} as it is: {state}."),
            resource_generation: Some(generation),
        })
    }
}

impl<S: Variant<Class = ReconcilableWrite>> Reconcile for Transition<S> {
    async fn reconcile(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Written>>, Failure> {
        let at = sw_compute::LookupContext::of(&call);
        let prepared = self.request(write, call.context, call.delegation.is_some());
        let (lifecycle, request, id, kind) = prepared?;
        Ok(match lifecycle.reconcile(&at, &request).await? {
            Disposition::Completed {
                outcome,
                observation,
            } => match resource_of(&outcome) {
                Some(resource) => {
                    let changed = outcome
                        .output
                        .get("changed")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let done = TransitionReceipt {
                        action: request.action,
                        resource,
                        changed,
                        repeated: true,
                        native: outcome.native.clone(),
                    };
                    Reconciled::Completed {
                        ran: of_receipt(self.receipt(&id, &kind, &done, None), Out::new)?,
                        observation,
                    }
                }
                None => Reconciled::unknown(observation),
            },
            other => passed(other)?,
        })
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}

impl Verb for Adopt {
    const NAME: &'static str = "machine.adopt.v1";
    type Input = WriteArguments;
    type Output = Out<Written>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        write: WriteArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Written>>, Failure> {
        of_receipt(self.effect(write, call).await?, Out::new)
    }
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::next::{Named, named};

    use super::*;

    // machine-wake-readiness on MCP, warm (the R2-cut GLM baseline, 2026-11-08): the start's
    // result named only the note, and the model read a facts View from before the start, so
    // the readiness facts were never evidenced. A running start names the readiness read on
    // the machine by its qualified name; a stop names none.
    #[test]
    fn a_start_names_the_readiness_read_on_its_machine_next() {
        let start = transitioned(
            LifecycleAction::Start,
            "apple/int-9440",
            "int-9440",
            &MachineState::Running,
        );
        assert_eq!(
            named(&start),
            [Named::Capability(crate::facts::FACTS.into())],
            "{start}"
        );
        assert!(
            start.contains(r#"{"fields":["readiness"],"machine":"apple/int-9440"}"#),
            "{start}"
        );
        assert_eq!(
            transitioned(
                LifecycleAction::Stop,
                "apple/int-9440",
                "int-9440",
                &MachineState::Stopped
            ),
            "int-9440 is stopped."
        );
    }

    #[test]
    fn checkpoint_receipt_surfaces_capture_id_under_machine_without_dropping_fields() {
        let receipt = Receipt {
            provider: "boat".into(),
            native: json!({"snapshot": "forge-boat-abc"}),
            output: Map::from_iter([(
                "machine".into(),
                json!({
                    "name": "boat/sbx-1",
                    "instance": "boat",
                    "changed": false,
                    "state": "stopped",
                    "row": {"observed": "stopped"}
                }),
            )]),
            summary: "captured".into(),
            resource_generation: Some(4),
        };
        let out = instances::with_capture(receipt, "forge-boat-abc");
        let machine = out.output.get("machine").expect("machine object");
        assert_eq!(machine["capture"], "forge-boat-abc");
        assert_eq!(machine["name"], "boat/sbx-1");
        assert_eq!(machine["state"], "stopped");
        assert_eq!(machine["row"]["observed"], "stopped");
    }
}
