//! A machine's create, provision and refresh as composite Operations, one child per stage,
//! and its deletion (kernel.md, Operation; rust-r2.md, commit 9).
//!
//! - **The parents**, `machine.create.v1`, `machine.provision.v1` and `machine.refresh.v1`,
//!   are idempotent writes the kernel schedules. Their plan is pure: on an instance whose
//!   lifecycle the family composes from its verbs, a create is the machine stage, an
//!   allocation or a restore, then a `machine.start.v1` child unless the provider made the
//!   machine running; on an instance that brings its own program, the program names the stages. The
//!   parent dispatches one child per step, keyed by the stage's name or `start`, each once
//!   the one before it succeeded. The kernel records a `progress` entry as it dispatches each
//!   step and `done` before the parent's own effect, which composes the result from its
//!   children's. A child that ends other than succeeded fails the parent, naming it. The
//!   parent holds the workflow Lease on the machine, so a create, a provision and a refresh
//!   of one machine never run at once.
//! - **Steer.** `machine.provision.v1` declares `when_busy: steer` over `offline` (S12): a
//!   steer applies at the boundary the waiting parent is at and a queue once the running
//!   stage has settled, and every stage dispatched after reads the steered arguments. A
//!   stage already running keeps what it started with.
//! - **The stages**, `machine.stage.<stage>.v1`, each run under the child's attempt, with
//!   the effect class and lowered restart limit the stage declares: the machine stage over
//!   an instance's verbs, and every stage through the program an instance brings. A
//!   reconcilable stage is looked up before it runs again. A stage whose work can be stopped
//!   midway declares itself interruptible, so a cancel reaches it while it runs.
//! - **`machine.delete.v1`**, a reconcilable write on one machine under its exclusive
//!   Lease, looked up by observing that the machine is gone. On an instance's verbs the
//!   allocator deletes a stopped or broken machine, and a running one is stopped first when
//!   the caller asked for force.
//! - **Undo and cleanup** (commit 10). `machine.create.v1` declares its compensation, the
//!   delete of the machine its arguments name, and a cancel's cleanup: a create cancelled
//!   after its machine stage booted the machine stops it through a `machine.stop.v1`
//!   child and ends cancelled naming it stopped and incomplete; its undo deletes it, with
//!   force once the cleanup stopped it. What a create left is the explicit [`Left`].
//!
//! The progression of a lifecycle through its plan is the explicit [`Progression`] over its
//! steps; each stage's run moves from [`Resolved`] to [`Ran`] to its receipt.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{IdleAction, InstanceId};
use sw_kernel_types::{
    CapabilityName, ChildOutcome, ChildSpec, Compensation, Composite, Dispatched, EffectCall,
    EffectError, IntentKey, LeaseDecl, Mode, Planned, Receipt, ResourceKind, TerminalKind,
    WaitPolicy, WhenBusy,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Variant, Verb};

use crate::handlers::{Instances, refused};
use crate::provisioning::{Provisioning, Step};
use crate::stages::{LifecycleKind, LifecycleRequest, Stage};
use crate::verb::{Failure, Out, described, of_receipt};
use crate::{RegisterError, VIEW, name, reason};

mod allowance;
mod delete;
mod delete_stop;
mod intent_hooks;
mod stage_types;
mod staging;
mod undo;

pub use allowance::PersonAllowancePolicy;
use delete::{DELETE_TIMEOUT, Delete};
#[cfg(test)]
use staging::{stage_class, stage_decl};
pub(crate) use sw_compute::DailySpendTracker;
use undo::{cleanup_create, reverse_create, reverse_refresh};

pub const CREATE: &str = <CreateParent as Variant>::NAME;
pub const PROVISION: &str = <ProvisionParent as Variant>::NAME;
pub const REFRESH: &str = <RefreshParent as Variant>::NAME;
pub const DELETE: &str = <delete::Delete as sw_verb::Verb>::NAME;

/// The argument a steer of a provision may change.
pub const STEERABLE: &str = "offline";

/// How long the parent's own effect, the composition, may run.
const COMPOSE_TIMEOUT: SignedDuration = SignedDuration::from_mins(1);

/// How long a workflow Lease lasts: a lifecycle may run for hours.
const WORKFLOW_TTL: SignedDuration = SignedDuration::from_hours(24);

/// A parent's arguments: the request without its operation, the instance, and whether it
/// only validates. Admission checked them against the input schema, which names every
/// member, and the request the provisioner reads refuses any other.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ParentArguments {
    machine: String,
    #[serde(default)]
    instance: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(flatten)]
    options: Map<String, Value>,
}

/// A parent's input: its arguments, with the members its schema names.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct ParentInput(#[schemars(with = "ParentShape")] ParentArguments);

/// The members a parent's schema names: the lifecycle request and whether it only
/// validates.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct ParentShape {
    pub(crate) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) resource_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) memory_mib: Option<u64>,
    #[serde(default)]
    pub(crate) offline: bool,
    #[serde(default)]
    pub(crate) no_credentials: bool,
    #[serde(default)]
    pub(crate) no_agent_credentials: bool,
    #[serde(default)]
    pub(crate) refresh_db: bool,
    #[serde(default)]
    pub(crate) resume: bool,
    #[serde(default)]
    pub(crate) repair: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) lease_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "staging::reap_action_schema")]
    pub(crate) reap_action: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) dry_run: bool,
}

/// A parent's output: the lifecycle's result and its stages.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Composed {
    machine: ComposedMachine,
}

/// A parent's result as its output's schema names it.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct ComposedMachine {
    #[schemars(schema_with = "sw_verb::schema::object")]
    result: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    stages: Value,
}

sw_verb::variants! {
    /// `machine.create.v1`.
    pub(crate) CreateParent = "machine.create.v1", IdempotentWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.provision.v1`.
    pub(crate) ProvisionParent = "machine.provision.v1", IdempotentWrite,
        described(crate::describe::of(Self::NAME));
    /// `machine.refresh.v1`.
    pub(crate) RefreshParent = "machine.refresh.v1", IdempotentWrite,
        described(crate::describe::of(Self::NAME));
}

/// A lifecycle resolved against its instance: how the instance runs it, the instance and the
/// request, with the machine by its bare name.
struct Resolved {
    instance: InstanceId,
    provisioning: Provisioning,
    request: LifecycleRequest,
    /// The instance serves `machine.revert.v1`: it captures, restores in place and lists.
    reverts: bool,
}

/// The refusal of a lifecycle on an instance that creates no machines.
fn no_lifecycle(id: &InstanceId) -> EffectError {
    refused(
        reason::SW_MACHINE_INSTANCE_UNKNOWN,
        format!("the {id} instance runs no machine lifecycle"),
    )
}

fn request_of(
    operation: LifecycleKind,
    machine: &str,
    options: &Map<String, Value>,
) -> Result<LifecycleRequest, EffectError> {
    let mut members = options.clone();
    members.insert("operation".into(), json!(operation));
    members.insert("machine".into(), json!(machine));
    serde_json::from_value(Value::Object(members))
        .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))
}

impl Instances {
    fn resolve(
        &self,
        operation: LifecycleKind,
        machine: &str,
        instance: Option<&str>,
        options: &Map<String, Value>,
    ) -> Result<Resolved, EffectError> {
        let (id, served, name) = self.target(machine, instance)?;
        if !served.provisioning.creates() {
            return Err(no_lifecycle(&id));
        }
        let request = request_of(operation, &name.name, options)?;
        // A create from a capture on an instance whose program makes its machines is the
        // instance's restore into a new machine, then a start, as on an instance's verbs.
        let provisioning = match (&served.provisioning, &served.restores) {
            (Provisioning::Program(_), Some(verbs))
                if request.operation == LifecycleKind::Create && request.from.is_some() =>
            {
                Provisioning::Verbs(verbs.clone())
            }
            (provisioning, _) => provisioning.clone(),
        };
        Ok(Resolved {
            instance: id,
            provisioning,
            request,
            reverts: served.captures.is_some()
                && served.inventory.is_some()
                && served.lifecycle.is_some(),
        })
    }
}

impl Resolved {
    /// The steps the lifecycle runs, in order. Pure: the kernel asks for them on its step
    /// loop.
    fn plan(&self) -> Result<Vec<Step>, EffectError> {
        match &self.provisioning {
            Provisioning::Verbs(verbs) => Ok(verbs.plan(&self.instance, &self.request)?),
            Provisioning::Program(program) => {
                let stages = program.plan(&self.request)?.into_iter().map(Step::Stage);
                // A refresh that replaces the database checkpoints first, where the instance
                // can revert, so its undo puts the disk back (D1). The program's refresh does
                // not stop the machine, so the family stops it, checkpoints it and starts it
                // again before any stage changes its disk.
                let guarded = self.request.operation == LifecycleKind::Refresh
                    && self.request.refresh_db
                    && self.reverts;
                Ok(if guarded {
                    [Step::Stop, Step::Checkpoint, Step::Start]
                        .into_iter()
                        .chain(stages)
                        .collect()
                } else {
                    stages.collect()
                })
            }
            Provisioning::None => Err(no_lifecycle(&self.instance)),
        }
    }
}

/// Where a lifecycle stands in its plan, from the children it dispatched: the one decision
/// the parent's plan makes each time the kernel wakes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Progression {
    /// The step at `index` is the next to dispatch, or is in flight.
    At { index: usize },
    /// The step at `index` ended other than succeeded: nothing after it is dispatched.
    Stopped { index: usize },
    /// Every step succeeded.
    Done,
}

impl Progression {
    /// Each step moves the lifecycle on only once it succeeded.
    pub(crate) fn of(plan: &[Step], dispatched: &[Dispatched]) -> Progression {
        for (index, step) in plan.iter().enumerate() {
            let ended = dispatched
                .iter()
                .find(|d| d.key.as_str() == step.key())
                .and_then(|d| d.settled);
            match ended {
                Some(TerminalKind::Succeeded) => {}
                Some(_) => return Progression::Stopped { index },
                None => return Progression::At { index },
            }
        }
        Progression::Done
    }

    /// How many steps of the plan the parent has dispatched or may dispatch now.
    fn reached(self, plan: &[Step]) -> usize {
        match self {
            Progression::At { index } | Progression::Stopped { index } => index + 1,
            Progression::Done => plan.len(),
        }
    }
}

/// The plan of a parent running `operation`: the steps its instance's lifecycle names, each a
/// child keyed by the step with the parent's current arguments, up to the one the progression
/// reached. A request the instance cannot plan names no child, so the parent's own effect
/// runs at once and fails with the instance's reason.
fn plan(instances: &Instances, operation: LifecycleKind, arguments: &Value) -> Option<Planned> {
    let parent: ParentArguments = serde_json::from_value(arguments.clone()).ok()?;
    if parent.dry_run {
        return None;
    }
    let resolved = instances
        .resolve(
            operation,
            &parent.machine,
            parent.instance.as_deref(),
            &parent.options,
        )
        .ok()?;
    let steps = resolved.plan().ok()?;
    Some(Planned {
        children: steps
            .iter()
            .map(|step| child(*step, operation, &parent))
            .collect::<Option<Vec<_>>>()?,
        stages: u32::try_from(steps.len()).ok(),
        ..Planned::default()
    })
}

/// Leaves the start out of a create whose machine stage answered with a running machine and its
/// row: there is nothing left to start. A stage an earlier build recorded names no row, and a
/// start already dispatched stays in the plan.
fn skip_needless_start(planned: &mut Planned, dispatched: &[Dispatched]) {
    let recorded = |step: Step| dispatched.iter().find(|d| d.key.as_str() == step.key());
    let running = recorded(Step::Stage(Stage::Machine)).is_some_and(|made| {
        made.settled == Some(TerminalKind::Succeeded)
            && made
                .output
                .get("machine")
                .is_some_and(|m| m["state"] == "running" && m["row"].is_object())
    });
    if !running || recorded(Step::Start).is_some() {
        return;
    }
    let before = planned.children.len();
    planned
        .children
        .retain(|c| c.key.as_ref().map(IntentKey::as_str) != Some(Step::Start.key()));
    if planned.children.len() < before {
        planned.stages = planned.stages.map(|total| total.saturating_sub(1));
    }
}

/// The child that runs `step`: a stage reads the parent's request and the operation, and a
/// start names the machine alone.
fn child(step: Step, operation: LifecycleKind, parent: &ParentArguments) -> Option<ChildSpec> {
    let mut arguments = match step {
        Step::Stage(_) => parent.options.clone(),
        Step::Start | Step::Stop | Step::Checkpoint => Map::new(),
    };
    arguments.insert("machine".into(), json!(parent.machine));
    if let Some(instance) = &parent.instance {
        arguments.insert("instance".into(), json!(instance));
    }
    if let Step::Stage(_) = step {
        arguments.insert("operation".into(), json!(operation));
    }
    Some(ChildSpec {
        key: Some(IntentKey::new(step.key()).ok()?),
        capability: CapabilityName::new(step.capability()).ok()?,
        arguments: Value::Object(arguments),
        background: false,
        after: Vec::new(),
        authority: None,
    })
}

/// The parent's own effect: it composes its children's results, or, for a dry run, says
/// what the plan would run.
struct Compose<S> {
    instances: Arc<Instances>,
    operation: LifecycleKind,
    variant: PhantomData<fn() -> S>,
}

/// One step as the parent's result lists it: a stage ran when it reports so, and a start when
/// it changed the machine.
fn stage_row(child: &ChildOutcome) -> Value {
    let ran = child
        .output
        .get("stage")
        .and_then(|s| s.get("ran"))
        .or_else(|| child.output.get("machine").and_then(|m| m.get("changed")))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json!({
        "stage": child.key,
        "operation": child.operation.to_string(),
        "state": child.state,
        "ran": ran,
    })
}

/// The lifecycle result members a child reports: a stage's own, or the state a start left.
fn child_result(child: &ChildOutcome) -> Option<Map<String, Value>> {
    if let Some(Value::Object(staged)) = child.output.get("stage").and_then(|s| s.get("result")) {
        return Some(staged.clone());
    }
    let state = child.output.get("machine")?.get("state")?.clone();
    Some(Map::from_iter([("state".to_owned(), state)]))
}

/// Composes a child's lifecycle result into the parent's: every member the child set
/// replaces the parent's, an empty text or a false never clears a member, and lists join,
/// so no member a stage reports is lost.
fn merge(into: &mut Map<String, Value>, result: &Map<String, Value>) {
    for (name, value) in result {
        match value {
            Value::Null => continue,
            Value::String(text) if text.is_empty() => continue,
            Value::Bool(false) if into.contains_key(name) => continue,
            Value::Array(items) => {
                if let Some(Value::Array(have)) = into.get_mut(name) {
                    have.extend(items.iter().cloned());
                    continue;
                }
            }
            _ => {}
        }
        into.insert(name.clone(), value.clone());
    }
}

impl<S> Compose<S> {
    fn new(instances: &Arc<Instances>, operation: LifecycleKind) -> Self {
        Self {
            instances: instances.clone(),
            operation,
            variant: PhantomData,
        }
    }

    async fn effect(
        &self,
        parent: ParentArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let resolved = self.instances.resolve(
            self.operation,
            &parent.machine,
            parent.instance.as_deref(),
            &parent.options,
        )?;
        let steps = resolved.plan()?;
        let branch = resolved.request.branch.clone().unwrap_or_default();
        let mut result = Map::new();
        result.insert("machine".into(), json!(parent.machine));
        result.insert("branch".into(), json!(branch));
        let rows: Vec<Value>;
        let summary;
        if parent.dry_run {
            result.insert(
                "action".into(),
                json!(format!("would-{}", self.operation.as_str())),
            );
            result.insert("dry_run".into(), json!(true));
            rows = steps
                .iter()
                .map(|s| json!({"stage": s.key(), "state": "planned", "ran": false}))
                .collect();
            summary = format!(
                "A {} of {} would run {}.",
                self.operation.as_str(),
                parent.machine,
                steps.iter().map(|s| s.key()).collect::<Vec<_>>().join(", ")
            );
        } else {
            result.insert("action".into(), json!(self.operation.done()));
            for child in call.children {
                if let Some(reported) = child_result(child) {
                    merge(&mut result, &reported);
                }
            }
            // A stage names the machine by its bare name on its instance; the result
            // names it as the request did.
            result.insert("machine".into(), json!(parent.machine));
            // The checkpoint a refresh_db refresh took, which its undo reverts to.
            if let Some(checkpoint) = call
                .children
                .iter()
                .find(|c| c.key.as_str() == Step::CHECKPOINT_KEY)
            {
                result.insert("checkpoint".into(), json!(checkpoint.operation.to_string()));
                result.insert("disk_only".into(), json!(true));
            }
            rows = call.children.iter().map(stage_row).collect();
            let action = result
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or(self.operation.done())
                .to_owned();
            summary = if branch.is_empty() {
                format!("{action} {}.", parent.machine)
            } else {
                format!("{action} {} for branch {branch}.", parent.machine)
            };
        }
        let mut output = Map::new();
        output.insert("machine".into(), json!({"result": result, "stages": rows}));
        Ok(Receipt {
            provider: resolved.instance.to_string(),
            native: json!({"stages": call.children.len()}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl<S: Variant> Verb for Compose<S> {
    const NAME: &'static str = S::NAME;
    type Input = ParentInput;
    type Output = Out<Composed>;
    type Class = S::Class;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        S::describe()
    }

    async fn run(
        &self,
        parent: ParentInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Composed>>, Failure> {
        of_receipt(self.effect(parent.0, call).await?, Out::new)
    }
}

/// Optional durability and alert wiring handed into the lifecycle handlers.
#[derive(Clone, Default)]
pub(crate) struct LifecycleDurability {
    pub(crate) idle_actions: Arc<BTreeMap<InstanceId, IdleAction>>,
    pub(crate) intents: Option<Arc<crate::intent::IntentStore>>,
    pub(crate) alerts: Option<Arc<dyn crate::alerts::AlertSink>>,
    pub(crate) now: Option<crate::idle::Now>,
    pub(crate) allowance: Option<PersonAllowancePolicy>,
    pub(crate) daily_spend: Arc<DailySpendTracker>,
}

/// Registers the lifecycle on the host's instance: the three parents, every stage and the
/// deletion.
pub(crate) fn register(
    composer: &mut sw_compose::FamilyRegistrar,
    instances: &Arc<Instances>,
    durability: &LifecycleDurability,
) -> Result<(), RegisterError> {
    let host = instances.host.clone();
    let stops = instances.by_id.values().any(|s| s.lifecycle.is_some());
    for operation in [
        LifecycleKind::Create,
        LifecycleKind::Provision,
        LifecycleKind::Refresh,
    ] {
        let compensation = match operation {
            LifecycleKind::Create => Some(Compensation {
                capability: name(DELETE)?,
                reverse: Arc::new(reverse_create),
            }),
            // A refresh that replaces the database reverts to its checkpoint on undo, where
            // an instance serves the revert.
            LifecycleKind::Refresh if instances.by_id.values().any(|s| s.lifecycle.is_some()) => {
                Some(Compensation {
                    capability: name(crate::revert::REVERT)?,
                    reverse: Arc::new(reverse_refresh),
                })
            }
            LifecycleKind::Provision | LifecycleKind::Refresh => None,
        };
        let planner = instances.clone();
        let options = |o: &mut sw_verb::Options| {
            o.leases = vec![LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::Owner,
                crate::handlers::machine_lease_on(instances),
                WORKFLOW_TTL,
            )];
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.timeout = COMPOSE_TIMEOUT;
            o.composite = Some(Composite {
                plan: Arc::new(move |arguments: &Value, dispatched: &[Dispatched]| {
                    let Some(mut planned) = plan(&planner, operation, arguments) else {
                        return Planned::default();
                    };
                    if operation == LifecycleKind::Create {
                        skip_needless_start(&mut planned, dispatched);
                    }
                    let plan: Vec<Step> = planned
                        .children
                        .iter()
                        .filter_map(|c| Step::of_key(c.key.as_ref()?.as_str()))
                        .collect();
                    let reached = Progression::of(&plan, dispatched).reached(&plan);
                    planned.children.truncate(reached);
                    planned
                }),
                policy: WaitPolicy::FailFast,
                // A create owns the cleanup of the machine it booted, through a stop, when
                // the daemon can stop machines.
                cleanup: (operation == LifecycleKind::Create && stops)
                    .then(|| Arc::new(cleanup_create) as sw_kernel_types::CleanupPlan),
            });
            o.compensation = compensation;
            if operation == LifecycleKind::Provision {
                o.when_busy = WhenBusy::Steer;
                o.steerable = vec![STEERABLE.into()];
            }
        };
        let decl = match operation {
            LifecycleKind::Create => sw_verb::complete(
                sw_verb::declare(
                    Compose::<CreateParent>::new(instances, operation),
                    host.as_str(),
                )
                .options(options),
            ),
            LifecycleKind::Provision => sw_verb::complete(
                sw_verb::declare(
                    Compose::<ProvisionParent>::new(instances, operation),
                    host.as_str(),
                )
                .options(options),
            ),
            LifecycleKind::Refresh => sw_verb::complete(
                sw_verb::declare(
                    Compose::<RefreshParent>::new(instances, operation),
                    host.as_str(),
                )
                .options(options),
            ),
        };
        composer.capability(decl?);
    }
    for stage in Stage::ALL {
        staging::register(composer, instances, host.as_str(), stage, durability)?;
    }
    let delete = Delete {
        instances: instances.clone(),
        alerts: durability.alerts.clone(),
        now: durability.now.clone(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(delete, host.as_str())
            .options(|o| {
                o.leases = vec![crate::handlers::machine_lease(instances, DELETE_TIMEOUT).owned()];
                o.resource = Some("/machine".into());
                // A delete ends the machine: once it succeeds, the machine's owner releases
                // it (O5).
                o.releases = true;
                o.publishes = vec![VIEW.into(), "operation".into()];
                o.timeout = DELETE_TIMEOUT;
            })
            .recovery(crate::verb::interrupted(0, json!({}))),
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::{CLEANUP_KEY, Cancelled, Cleanup, Reverse, Undone};

    use super::*;

    fn dispatched(key: &str, settled: Option<TerminalKind>) -> Dispatched {
        Dispatched::new(IntentKey::new(key).expect("a key"), settled)
    }

    const CREATE_OP: &str = "op_01JBQB3C4D5E6F7G8H9J0K1M2N";

    fn outcome(key: &str, capability: &str, state: TerminalKind, ran: bool) -> ChildOutcome {
        let mut output = Map::new();
        output.insert("stage".into(), json!({"stage": key, "ran": ran}));
        ChildOutcome {
            key: IntentKey::new(key).expect("a key"),
            operation: CREATE_OP.parse().expect("an ID"),
            capability: CapabilityName::new(capability).expect("a name"),
            state,
            output,
            summary: String::new(),
            error: None,
        }
    }

    #[test]
    fn a_cancelled_create_stops_the_machine_it_booted_once_and_names_what_it_left() {
        let arguments = json!({"machine": "apple/int-9403", "branch": "INT-9403"});
        let operation = CREATE_OP.parse().expect("an ID");
        let mut children = vec![
            outcome(
                "machine",
                "machine.stage.machine.v1",
                TerminalKind::Succeeded,
                true,
            ),
            outcome(
                "build",
                "machine.stage.build.v1",
                TerminalKind::Cancelled,
                false,
            ),
        ];
        let plan = |children: &[ChildOutcome]| {
            cleanup_create(&Cancelled {
                operation,
                arguments: &arguments,
                children,
            })
        };
        let Cleanup::Child(stop) = plan(&children) else {
            panic!("the booted machine is not stopped");
        };
        assert_eq!(stop.capability.as_str(), crate::STOP);
        assert_eq!(stop.arguments["machine"], "apple/int-9403");
        children.push(outcome(
            CLEANUP_KEY,
            crate::STOP,
            TerminalKind::Succeeded,
            false,
        ));
        let Cleanup::Done { output, summary } = plan(&children) else {
            panic!("a settled cleanup ends the create");
        };
        assert_eq!(
            summary,
            "Cancelled in the build stage. int-9403 is stopped and incomplete; undo deletes it."
        );
        assert_eq!(output["machine"]["cleanup"]["state"], "stopped");
        assert_eq!(
            output["machine"]["stages"].as_array().map(Vec::len),
            Some(2)
        );
        let unbooted = [outcome(
            "machine",
            "machine.stage.machine.v1",
            TerminalKind::Cancelled,
            false,
        )];
        assert_eq!(
            plan(&unbooted),
            Cleanup::Nothing,
            "nothing booted, nothing to stop"
        );
    }

    #[test]
    fn a_creates_undo_deletes_what_it_left_and_names_no_effect_otherwise() {
        let arguments = json!({"machine": "apple/int-9403", "branch": "INT-9403"});
        let booted = [
            outcome(
                "machine",
                "machine.stage.machine.v1",
                TerminalKind::Succeeded,
                true,
            ),
            outcome(CLEANUP_KEY, crate::STOP, TerminalKind::Succeeded, false),
        ];
        let undone = |state, children: &[ChildOutcome]| {
            reverse_create(&Undone {
                operation: CREATE_OP.parse().expect("an ID"),
                arguments: &arguments,
                state,
                summary: "",
                output: &Map::new(),
                children,
            })
        };
        assert_eq!(
            undone(TerminalKind::Succeeded, &booted),
            Ok(Reverse::With(
                json!({"machine": "apple/int-9403", "compensates": CREATE_OP})
            ))
        );
        assert_eq!(
            undone(TerminalKind::Cancelled, &booted),
            Ok(Reverse::With(
                json!({"machine": "apple/int-9403", "force": true, "compensates": CREATE_OP})
            )),
            "a stopped incomplete machine is deleted with force"
        );
        assert!(matches!(
            undone(TerminalKind::Cancelled, &[]),
            Ok(Reverse::NoEffect(why)) if why.contains("before its machine stage recorded a machine")
        ));
    }

    #[test]
    fn a_lifecycle_moves_on_only_once_a_step_succeeded() {
        let plan = [
            Step::Stage(Stage::Credentials),
            Step::Stage(Stage::Companion),
            Step::Stage(Stage::Repositories),
        ];
        assert_eq!(Progression::of(&plan, &[]), Progression::At { index: 0 });
        let first = [dispatched("credentials", None)];
        assert_eq!(Progression::of(&plan, &first), Progression::At { index: 0 });
        let second = [dispatched("credentials", Some(TerminalKind::Succeeded))];
        assert_eq!(
            Progression::of(&plan, &second),
            Progression::At { index: 1 }
        );
        let failed = [
            dispatched("credentials", Some(TerminalKind::Succeeded)),
            dispatched("companion", Some(TerminalKind::Cancelled)),
        ];
        assert_eq!(
            Progression::of(&plan, &failed),
            Progression::Stopped { index: 1 }
        );
        assert_eq!(Progression::of(&plan, &failed).reached(&plan), 2);
        let done: Vec<Dispatched> = plan
            .iter()
            .map(|s| dispatched(s.key(), Some(TerminalKind::Succeeded)))
            .collect();
        assert_eq!(Progression::of(&plan, &done), Progression::Done);
        assert_eq!(Progression::Done.reached(&plan), 3);
        // A create on an instance's verbs: the start follows the machine stage only once the
        // machine stage succeeded.
        let create = [Step::Stage(Stage::Machine), Step::Start];
        let made = [dispatched("machine", Some(TerminalKind::Succeeded))];
        assert_eq!(
            Progression::of(&create, &made),
            Progression::At { index: 1 }
        );
        let started = [
            dispatched("machine", Some(TerminalKind::Succeeded)),
            dispatched("start", Some(TerminalKind::Succeeded)),
        ];
        assert_eq!(Progression::of(&create, &started), Progression::Done);
    }

    /// A parent's shape names only members its arguments read: a full instance of it decodes
    /// through its wrapper, every request member into the options a stage is given.
    #[test]
    fn the_parent_shape_decodes_through_its_wrapper() {
        let shape = ParentShape {
            machine: "fc/int-1".into(),
            instance: Some("fc".into()),
            branch: Some("INT-1".into()),
            from: Some("capture-1".into()),
            seed: Some("base".into()),
            resource_profile: Some("standard".into()),
            memory_mib: Some(4096),
            offline: true,
            no_credentials: true,
            no_agent_credentials: true,
            refresh_db: true,
            resume: true,
            repair: true,
            lease_until: Some("2026-11-27T12:00:00Z".into()),
            reap_action: Some("delete".into()),
            metadata: BTreeMap::from([("sw.managed".into(), "true".into())]),
            dry_run: true,
        };
        let value = serde_json::to_value(&shape).expect("a value");
        let input: ParentInput = serde_json::from_value(value).expect("decodes");
        assert!(input.0.dry_run);
        let request = request_of(LifecycleKind::Refresh, "int-1", &input.0.options)
            .expect("the provisioner's request");
        assert_eq!(request.memory_mib, Some(4096));
        assert!(request.repair && request.refresh_db);
        assert_eq!(request.reap_action, Some(sw_compute::ReapAction::Delete));
        assert_eq!(
            request.metadata.get("sw.managed").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn a_merge_keeps_every_member_a_stage_reports() {
        let mut into = Map::new();
        merge(
            &mut into,
            json!({"machine": "m", "repositories": [1], "provisioned": true})
                .as_object()
                .expect("an object"),
        );
        merge(
            &mut into,
            json!({"machine": "", "repositories": [2], "provisioned": false, "companion": "synced"})
                .as_object()
                .expect("an object"),
        );
        assert_eq!(
            Value::Object(into),
            json!({"machine": "m", "repositories": [1, 2], "provisioned": true, "companion": "synced"})
        );
    }

    #[test]
    fn every_stage_declares_a_class_and_only_unreconciled_work_is_interruptible() {
        for stage in Stage::ALL {
            let declared = stage_decl(stage);
            if declared.interruptible {
                assert!(
                    matches!(
                        stage_class(stage),
                        sw_kernel_types::EffectClass::RepeatableRead
                            | sw_kernel_types::EffectClass::IdempotentWrite
                    ),
                    "{stage}"
                );
            }
        }
    }
}
