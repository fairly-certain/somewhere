//! The agent-run vocabulary scenarios S13 and S15 share (`scenario-s13.yaml`,
//! `scenario-s15.yaml`): delegation ceilings and grants in the setup, an Intent a principal
//! invokes under its delegation, a capability a run registers for itself, Discover as each
//! principal sees it, an undo and a client's rewind, and what an Operation recorded, its
//! compensation and a composite's resume View.
//!
//! The readings, where the Go runner reads them otherwise:
//!
//! - The setup's grants are made by the person at the first daemon once every daemon has
//!   opened, each keyed `grant-<run>`; a grant the policy asks about is answered `once` by
//!   the person. A sweep kill during a grant restarts the daemon and the grant is sent again
//!   by its key, as Go's `prepare` does.
//! - A run's own script is non-replayable and reads each log its manifest names once through
//!   the fake provider, which counts the reads; it changes nothing, so its result carries no
//!   receipt and the truth ledger records no effect, as Go's script records none.
//! - The `compensation` expectation reads the reverse's Decision from the reverse's journal:
//!   `ask` when its acceptance recorded a wait on a person's answer, `allow` otherwise. Go
//!   reads the Decision record.
//! - `appended` counts the entries every daemon's log gained during the step.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{
    AllocationRequest, Allocator, OperationContext, ProviderError, Spec, resource_of,
};
use sw_kernel::delegation::{RunHost, RunManifest};
use sw_kernel::{
    Await, Body, CapabilityDecl, CapabilityName, Checked, Code, Compensation, Delegation,
    Disposition, Effect, EffectCall, EffectClass, EffectError, EffectFuture, Execute, Intent,
    IntentKey, Interacted, InteractionReply, LeaseDecl, OperationId, OperationIntent, Principal,
    Receipt, Reconcilable, Reverse, SchemaDoc, Submitted, ViewRequest, WaitSubject, reason,
};
use sw_provider_fake::Fake;

use crate::capabilities::CapabilityError;
use crate::load::{IntentOutcome, Span};
use crate::world::{World, WorldError, action};

/// The agent session capability.
pub const SESSION: &str = "agent.session.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
/// The machine create capability, which `machine.delete.v1` compensates.
pub const CREATE: &str = sw_names::MACHINE_CREATE_V1;
/// The machine delete capability.
pub const DELETE: &str = sw_names::MACHINE_DELETE_V1;

/// How long an agent session waits before it ends, as Go's `SessionLength`.
const SESSION_LENGTH: SignedDuration = SignedDuration::from_hours(1);

/// A grant the person makes before the first step: `run` acts for `for` under the named
/// ceiling until `lasts` from the start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationSpec {
    pub run: String,
    #[serde(rename = "for")]
    pub for_person: String,
    pub ceiling: String,
    pub lasts: Span,
}

/// `invoke`: an Intent a principal sends, to the authority its arguments name or under the
/// Operation at `parent`, carrying the principal's delegation when it holds one.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvokeSpec {
    pub principal: String,
    pub key: String,
    pub capability: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
    pub parent: Option<String>,
}

/// `register_run`: the fake script registered as a capability of `run` at the first daemon:
/// it reads `logs`, and its manifest asks for network access to the hosts named.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRunSpec {
    pub run: String,
    pub capability: String,
    pub logs: Vec<String>,
    #[serde(default)]
    pub network: Vec<String>,
}

/// `undo`: an undo Intent, keyed `key`, delivered to the Operation at a path, from its
/// principal unless the file names another.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoSpec {
    pub operation: String,
    pub key: String,
    pub principal: Option<String>,
}

/// A run-scoped row of the registry View.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRowSpec {
    pub capability: String,
    pub effect: EffectClass,
    #[serde(default)]
    pub unknown_effects: bool,
    pub expires_with: String,
}

/// Discover at a daemon, by default the first, as `principal` through its delegation, over
/// the target, domain and terms named, every page read: exactly the capabilities named, the
/// ones it lists, the ones nothing in it names, the run-scoped row it shows, and with
/// `unchanged`, as many rows as before the first step over one registry, so no count reveals
/// another principal's run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverSpec {
    pub id: Option<String>,
    pub principal: String,
    pub target: Option<String>,
    pub domain: Option<String>,
    pub terms: Option<String>,
    pub capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub sees: Vec<String>,
    #[serde(default)]
    pub hides: Vec<String>,
    pub run_row: Option<RunRowSpec>,
    #[serde(default)]
    pub unchanged: bool,
    /// The rows S6 names, with their bundle, example, renderer and schema.
    #[serde(default)]
    pub rows: Vec<crate::bundles::DiscoverRow>,
}

/// What the record of the Operation at a path holds: its effect class and the run registry
/// Generation it pinned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedSpec {
    pub operation: String,
    pub effect: Option<EffectClass>,
    pub run_registry: Option<u64>,
}

/// The Decision outcome a compensation expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionName {
    Allow,
    Ask,
}

/// The compensation the Operation at a path records: the Operation accepted under the
/// undo's key, of the capability named, under the original's parent, with a Decision of its
/// own whose outcome is the one named, in the state named. The original keeps its state and
/// records it in an undo entry after its settled entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensationSpec {
    pub operation: String,
    pub by: String,
    pub capability: Option<String>,
    pub decision: Option<DecisionName>,
    pub state: Option<crate::load::StateName>,
}

/// The steps the resume View of the composite at a path shows as completed, each succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeSpec {
    pub operation: String,
    pub completed: Vec<String>,
}

/// The run host of a scenario's daemon: a run's own script runs in the daemon's process over
/// the fake provider, where delivery slice 9's guest extension runtime will run it.
#[derive(Debug, Clone)]
pub struct Scripts {
    pub fake: Fake,
}

impl RunHost for Scripts {
    fn handler(&self, _run: &Principal, manifest: &RunManifest) -> Arc<dyn Execute> {
        Arc::new(Script {
            fake: self.fake.clone(),
            logs: manifest
                .resources
                .iter()
                .filter(|r| !r.starts_with("net:"))
                .cloned()
                .collect(),
        })
    }
}

/// One run's script: it reads each log once per invocation.
#[derive(Debug, Clone)]
struct Script {
    fake: Fake,
    logs: Vec<String>,
}

impl Execute for Script {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "a run's script runs through interact".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }

    fn interact<'a>(
        &'a self,
        _call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        Box::pin(async move {
            for log in &self.logs {
                self.fake.read(log);
            }
            let mut output = Map::new();
            output.insert("logs".into(), json!(self.logs));
            Ok(Interacted::Checked(Checked {
                output,
                summary: format!("Searched {} logs.", self.logs.len()),
            }))
        })
    }
}

/// `agent.session.v1`: a repeatable read that waits an hour from its first run, then ends.
/// Children the run submits under it settle before it does.
#[derive(Debug, Default)]
struct Session {
    clock: Option<Arc<dyn sw_compute::Clock>>,
    due: Mutex<BTreeMap<OperationId, Timestamp>>,
}

impl Execute for Session {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "a session runs through interact".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let operation = call.attempt.operation;
        let now = self.clock.as_ref().map(|c| c.now());
        Box::pin(async move {
            let now = now.ok_or_else(|| EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "the session reads no clock".into(),
                chain: Vec::new(),
                retryable: false,
            })?;
            let due = *self
                .due
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(operation)
                .or_insert_with(|| now.checked_add(SESSION_LENGTH).unwrap_or(now));
            if now < due {
                let on: WaitSubject =
                    format!("session:{operation}:ended")
                        .parse()
                        .map_err(|_| EffectError {
                            code: Code::Failed,
                            reason: reason::SW_EFFECT_FAILED,
                            message: "the session's subject".into(),
                            chain: Vec::new(),
                            retryable: false,
                        })?;
                return Ok(Interacted::Await(Await {
                    on,
                    until: due,
                    purpose: None,
                }));
            }
            Ok(Interacted::Checked(Checked {
                output: Map::new(),
                summary: "The session ended.".into(),
            }))
        })
    }
}

fn effect_error(error: ProviderError) -> EffectError {
    match error {
        ProviderError::Refused(refusal) => EffectError {
            code: Code::Failed,
            reason: reason::SW_EFFECT_FAILED,
            message: refusal.message,
            chain: Vec::new(),
            retryable: false,
        },
        other => other.into(),
    }
}

fn machine_of(arguments: &Value) -> String {
    arguments
        .get("machine")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// `machine.create.v1`: the provider's allocator creates the machine its arguments name, under
/// the Operation, so a repeated run of the same Operation makes nothing more.
#[derive(Debug, Clone)]
struct Create {
    fake: Fake,
}

fn created(provider: &str, name: &str, generation: u64, native: Value) -> Receipt {
    let short = name.rsplit('/').next().unwrap_or(name);
    let mut output = Map::new();
    output.insert(
        "machine".into(),
        json!({"machine": name, "resource_generation": generation}),
    );
    Receipt {
        provider: provider.to_owned(),
        native,
        output,
        summary: format!("Created {short}."),
        resource_generation: Some(generation),
    }
}

impl Execute for Create {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let name = machine_of(call.arguments);
        let from = call
            .arguments
            .get("from")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let fake = self.fake.clone();
        Box::pin(async move {
            // A machine made from a capture needs the capture loaded into this provider first,
            // as machine.checkpoint.import.v1 loads it (S23).
            if let Some(from) = &from
                && fake.imported(from).is_none()
            {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_EFFECT_FAILED,
                    message: format!("{} holds no loaded capture {from}", fake.name()),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            // An idempotent write keeps its promise whether or not the fake keys allocations by
            // attempt: a rerun of the same Operation, after a power loss took the receipt of a
            // create the provider performed, answers the machine it made and makes nothing more.
            let made_here = fake.ledger().effects().iter().any(|e| {
                e.attempt.operation == op.attempt.operation
                    && e.action == "create"
                    && e.resource == name
            });
            if made_here && let Some(resource) = fake.resource(&name) {
                return Ok(created(
                    &fake.name(),
                    &name,
                    resource.generation.0,
                    json!({"repeated": true}),
                ));
            }
            let plan = fake
                .plan(AllocationRequest::create(
                    Some(name.clone()),
                    Spec::default(),
                    None,
                ))
                .map_err(effect_error)?;
            let receipt = fake.apply(&op, plan).await.map_err(effect_error)?;
            Ok(created(
                &fake.name(),
                &name,
                receipt.resource.generation.0,
                receipt.native,
            ))
        })
    }
}

/// `machine.delete.v1`: the provider's allocator deletes the machine its arguments name at
/// the Generation the provider holds; its reconcile read is the allocator's.
#[derive(Debug, Clone)]
struct Delete {
    fake: Fake,
}

/// The delete of `name` the lookup asks about. The arguments name only the machine, and the
/// delete read its ID and Generation from the provider's listing, so the lookup reads them the
/// same way. Once the delete has removed the machine nothing lists them, and the request names
/// the machine alone at Generation zero. The fake answers every lookup from its record of
/// attempts, so it reads the attempt and never the request.
fn delete_of(fake: &Fake, name: &str) -> AllocationRequest {
    match fake.resource(name) {
        Some(resource) => AllocationRequest::Delete {
            id: resource.id,
            generation: resource.generation,
        },
        None => AllocationRequest::Delete {
            id: sw_compute::ResourceId(name.to_owned()),
            generation: sw_compute::ResourceGeneration(0),
        },
    }
}

fn deleted(provider: &str, name: &str, native: Value) -> Receipt {
    let short = name.rsplit('/').next().unwrap_or(name);
    let mut output = Map::new();
    output.insert("machine".into(), json!({"machine": name, "deleted": true}));
    Receipt {
        provider: provider.to_owned(),
        native,
        output,
        summary: format!("Deleted {short}."),
        resource_generation: None,
    }
}

impl Execute for Delete {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let name = machine_of(call.arguments);
        let fake = self.fake.clone();
        Box::pin(async move {
            let Some(resource) = fake.resource(&name) else {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_EFFECT_FAILED,
                    message: format!("the provider has no machine {name}"),
                    chain: Vec::new(),
                    retryable: false,
                });
            };
            let plan = fake
                .plan(AllocationRequest::Delete {
                    id: resource.id,
                    generation: resource.generation,
                })
                .map_err(effect_error)?;
            let receipt = fake.apply(&op, plan).await.map_err(effect_error)?;
            Ok(deleted(&fake.name(), &name, receipt.native))
        })
    }
}

impl Reconcilable for Delete {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let name = machine_of(call.arguments);
        let fake = self.fake.clone();
        Box::pin(async move {
            let disposition = Allocator::reconcile(&fake, &at, &delete_of(&fake, &name))
                .await
                .map_err(effect_error)?;
            Ok(match disposition {
                Disposition::Completed {
                    outcome,
                    observation,
                } => match resource_of(&outcome) {
                    Some(_) => Disposition::Completed {
                        outcome: deleted(&fake.name(), &name, outcome.native),
                        observation,
                    },
                    None => Disposition::Unknown { observation },
                },
                other => other,
            })
        })
    }

    fn class(&self, _arguments: &Value) -> sw_kernel::ProviderClass {
        self.fake.class()
    }
}

const MACHINE_INPUT: &str = r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"},"resource_generation":{"type":"integer"},"compensates":{"type":"string"},"from":{"type":"string"}}}"#;
const ANY: &str = r#"{"type":"object"}"#;

fn schema(text: &str) -> Result<SchemaDoc, CapabilityError> {
    Ok(SchemaDoc::parse(text)?)
}

fn name(text: &str) -> Result<CapabilityName, CapabilityError> {
    Ok(CapabilityName::new(text)?)
}

/// The Lease a machine write takes: the world's, under the machine's owner (O4).
fn machine_lease() -> LeaseDecl {
    crate::capabilities::machine_lease()
}

/// S15's setup capability named `capability`, or none for another name.
pub(crate) fn capability(
    capability: &str,
    fake: &Fake,
    clock: Arc<dyn sw_compute::Clock>,
) -> Result<Option<CapabilityDecl>, CapabilityError> {
    let decl = match capability {
        SESSION => CapabilityDecl::new(
            name(SESSION)?,
            schema(ANY)?,
            schema(ANY)?,
            Effect::RepeatableRead(Arc::new(Session {
                clock: Some(clock),
                due: Mutex::default(),
            })),
            fake.name(),
        ),
        CREATE => {
            let mut create = CapabilityDecl::new(
                name(CREATE)?,
                schema(MACHINE_INPUT)?,
                schema(ANY)?,
                Effect::IdempotentWrite(Arc::new(Create { fake: fake.clone() })),
                fake.name(),
            );
            create.leases = vec![machine_lease()];
            create.resource = Some("/machine".into());
            create.compensation = Some(Compensation {
                capability: name(DELETE)?,
                reverse: Arc::new(|undone: &sw_kernel::Undone<'_>| {
                    let made = undone
                        .output
                        .get("machine")
                        .ok_or_else(|| "the create's result names no machine".to_owned())?;
                    Ok(Reverse::With(json!({
                        "machine": made.get("machine").cloned().unwrap_or(Value::Null),
                        "resource_generation": made.get("resource_generation").cloned().unwrap_or(Value::Null),
                        "compensates": undone.operation.to_string(),
                    })))
                }),
            });
            create
        }
        DELETE => {
            let mut delete = CapabilityDecl::new(
                name(DELETE)?,
                schema(MACHINE_INPUT)?,
                schema(ANY)?,
                Effect::ReconcilableWrite(Arc::new(Delete { fake: fake.clone() })),
                fake.name(),
            );
            delete.leases = vec![machine_lease()];
            delete.resource = Some("/machine".into());
            // A delete ends the machine, so its owner releases it once the delete settles.
            delete.releases = true;
            crate::capabilities::interrupted(delete, json!({"machine": "fake/int-0001"}))
        }
        _ => return Ok(None),
    };
    Ok(Some(decl))
}

/// What the agent vocabulary keeps across steps: each run's delegation and how many rows
/// each principal's Discover listed before the first step.
#[derive(Debug, Clone, Default)]
pub struct Agents {
    pub delegations: BTreeMap<String, Delegation>,
    pub discovered: BTreeMap<String, usize>,
}

/// Every page of Discover for one reader: its rows, how many registries its scopes name,
/// and its text.
struct Discovered {
    rows: Vec<Value>,
    registries: usize,
    text: String,
}

impl World {
    /// The setup's delegations.
    fn delegation_specs(&self) -> Vec<DelegationSpec> {
        self.scenario
            .setup
            .delegations
            .as_ref()
            .and_then(crate::install::typed::<Vec<DelegationSpec>>)
            .unwrap_or_default()
    }

    /// Makes the setup's grants at the first daemon, each running before the first step,
    /// and keeps each run's delegation for the Intents it sends. Then it notes what each
    /// principal's Discover lists, for the steps that compare with it.
    pub(crate) fn prepare(&mut self) -> Result<(), WorldError> {
        let start = self.now;
        for spec in self.delegation_specs() {
            if !self.principals.contains(&spec.for_person) || !self.principals.contains(&spec.run) {
                return Err(action(format!(
                    "delegation of {} for {}: both are principals of the scenario",
                    spec.run, spec.for_person
                )));
            }
            let person: Principal = spec
                .for_person
                .parse()
                .map_err(|e| action(format!("principal {}: {e}", spec.for_person)))?;
            let expires = start.checked_add(spec.lasts.0).unwrap_or(start);
            let key = format!("grant-{}", spec.run);
            let intent = Intent {
                principal: person.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new(key.clone()).map_err(|e| action(e.to_string()))?,
                capability: name(sw_kernel::delegation::GRANT)
                    .map_err(|e| action(e.to_string()))?,
                arguments: json!({"run": spec.run, "ceiling": spec.ceiling, "expires": expires}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            };
            // A sweep kill may stop the daemon at the grant's boundaries: it is restarted as
            // the init system restarts it, and the grant is sent again by its key.
            let mut answer = None;
            for _ in 0..3 {
                answer = self.send(0, &intent)?;
                if answer.is_some() {
                    break;
                }
                self.run()?;
            }
            let operation = match answer {
                Some(Ok(submitted)) => crate::world::operation_of(&submitted),
                Some(Err(refusal)) => {
                    return Err(action(format!("the grant for {}: {refusal}", spec.run)));
                }
                None => return Err(action(format!("the grant for {} never landed", spec.run))),
            };
            self.run()?;
            if self.nodes[0]
                .kernel
                .as_ref()
                .and_then(|k| k.operation(operation))
                .is_some_and(|r| r.waiting.as_ref().is_some_and(|w| w.ask.is_some()))
            {
                let answer = OperationIntent::Answer {
                    key: IntentKey::new("attempt-1").map_err(|e| action(e.to_string()))?,
                    reply: Some(sw_kernel::Reply::Once),
                    code: None,
                };
                self.deliver(0, operation, answer, &person)?;
                self.run()?;
            }
            let now = self.now;
            let grant = self.nodes[0]
                .kernel
                .as_ref()
                .and_then(|k| k.grant(operation, now))
                .ok_or_else(|| action(format!("the grant for {} cannot be read", spec.run)))?;
            if !grant.at.holds() {
                return Err(action(format!(
                    "the grant for {} is {:?}, not in force: list a saved approval for {} on {}",
                    spec.run,
                    grant.at,
                    sw_kernel::delegation::GRANT,
                    spec.run
                )));
            }
            self.agents
                .delegations
                .insert(spec.run.clone(), grant.delegation);
        }
        let unchanged = self.scenario.steps.iter().any(|s| {
            s.expect
                .as_ref()
                .and_then(|e| e.discover.as_ref())
                .and_then(crate::install::typed::<Vec<DiscoverSpec>>)
                .is_some_and(|d| d.iter().any(|d| d.unchanged))
        });
        if unchanged {
            for principal in self.principals.clone() {
                let found = self.discover(0, &principal, &BTreeMap::new())?;
                self.agents.discovered.insert(principal, found.rows.len());
            }
        }
        Ok(())
    }

    /// Every page of Discover at daemon `index` as `principal`, through its delegation.
    fn discover(
        &self,
        index: usize,
        principal: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<Discovered, WorldError> {
        let reader: Principal = principal
            .parse()
            .map_err(|e| action(format!("principal {principal}: {e}")))?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or_else(|| action(format!("{} is down", self.nodes[index].alias)))?;
        let mut out = Discovered {
            rows: Vec::new(),
            registries: 0,
            text: String::new(),
        };
        let mut offset = 0;
        for _ in 0..1000 {
            let page = kernel
                .view(
                    ViewRequest {
                        view: sw_kernel::describe::VIEW.into(),
                        operation: None,
                        budget: sw_kernel::Budget::PACKET,
                        offset,
                        principal: Some(reader.clone()),
                        delegation: self.agents.delegations.get(principal).cloned(),
                        arguments: arguments.clone(),
                        context: Default::default(),
                    },
                    self.now,
                )
                .map_err(|r| action(format!("discover as {principal}: {r}")))?;
            out.text
                .push_str(&serde_json::to_string(&page).unwrap_or_default());
            out.rows.extend(page.rows.iter().cloned());
            let registries = page
                .scope
                .as_ref()
                .and_then(|s| s.get("registries"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            out.registries = out.registries.max(registries);
            match page.omissions.continuation {
                Some(next) if next.offset > offset => offset = next.offset,
                _ => return Ok(out),
            }
        }
        Err(action("Discover never ended"))
    }

    /// `invoke`: the Intent, then the daemons run. A refusal is the step's; an admitted
    /// Intent's outcome is what `accepted` reads.
    pub(crate) fn invoke(&mut self, spec: &InvokeSpec) -> Result<(), WorldError> {
        let principal: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        if !self.principals.contains(&spec.principal) {
            return Err(action(format!(
                "{} is not a principal of this scenario",
                spec.principal
            )));
        }
        let (index, parent) = match &spec.parent {
            Some(path) => self.find(path).map(|(i, r)| (i, Some(r.id)))?,
            None => (self.authority(&spec.arguments)?, None),
        };
        let intent = Intent {
            principal,
            delegation: self.agents.delegations.get(&spec.principal).cloned(),
            parent,
            key: IntentKey::new(spec.key.clone()).map_err(|e| action(e.to_string()))?,
            capability: CapabilityName::new(spec.capability.clone())
                .map_err(|e| action(format!("capability {}: {e}", spec.capability)))?,
            arguments: Value::Object(spec.arguments.clone()),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let mut answer = self.send(index, &intent)?;
        if answer.is_none() {
            // A kill interrupted it: the daemon is restarted and the Intent sent again.
            self.run()?;
            answer = self.send(index, &intent)?;
        }
        self.answered_with(answer);
        self.run()
    }

    /// Notes what an action was answered: its outcome and Operation, or its refusal.
    pub(crate) fn answered_with(&mut self, answer: Option<Result<Submitted, sw_kernel::Refusal>>) {
        match answer {
            Some(Ok(submitted)) => {
                self.answered = Some(match submitted {
                    Submitted::Existing { .. } => IntentOutcome::Existing,
                    _ => IntentOutcome::New,
                });
                self.answered_operation = Some(crate::world::operation_of(&submitted));
            }
            Some(Err(refusal)) => self.refusals.push(refusal),
            None => {}
        }
    }

    /// `register_run`: the script registered at the first daemon; a refusal is the step's.
    pub(crate) fn register_run(&mut self, spec: &RegisterRunSpec) -> Result<(), WorldError> {
        let run: Principal = spec
            .run
            .parse()
            .map_err(|e| action(format!("run {}: {e}", spec.run)))?;
        let manifest = RunManifest {
            capability: CapabilityName::new(spec.capability.clone())
                .map_err(|e| action(format!("capability {}: {e}", spec.capability)))?,
            summary: "Search the run's logs for one request ID.".into(),
            resources: spec
                .logs
                .iter()
                .cloned()
                .chain(spec.network.iter().map(|host| format!("net:{host}")))
                .collect(),
            input: None,
        };
        let registered = self.call(0, |k, now| match k.register_run(&run, manifest, now) {
            Ok(generation) => Ok(Ok(generation)),
            Err(sw_kernel::KernelError::Refused(refusal)) => Ok(Err(refusal)),
            Err(other) => Err(other),
        })?;
        match registered {
            Some(Ok(_)) => self.answered = Some(IntentOutcome::New),
            Some(Err(refusal)) => self.refusals.push(refusal),
            None => {}
        }
        self.run()
    }

    /// `undo`: delivered by the Operation's principal unless the step names another, then
    /// the daemons run.
    pub(crate) fn undo(&mut self, spec: &UndoSpec) -> Result<(), WorldError> {
        let (index, record) = self.find(&spec.operation)?;
        let by: Principal = match &spec.principal {
            Some(p) => p
                .parse()
                .map_err(|e| action(format!("principal {p}: {e}")))?,
            None => record.principal.clone(),
        };
        let intent = OperationIntent::Undo {
            key: IntentKey::new(spec.key.clone()).map_err(|e| action(e.to_string()))?,
        };
        let mut answer = self.deliver(index, record.id, intent.clone(), &by)?;
        if answer.is_none() {
            // A kill or a power cut lost the answer: the daemon is restarted and the undo
            // delivered again by its key, as an agent retries.
            self.run()?;
            answer = self.deliver(index, record.id, intent, &by)?;
        }
        self.answered_with(answer);
        self.run()
    }

    pub(crate) fn expect_discover(&self, specs: &[DiscoverSpec]) -> Result<(), String> {
        let mut problems = Vec::new();
        for spec in specs {
            if let Err(why) = self.expect_one_discover(spec) {
                problems.push(why);
            }
        }
        problems
            .is_empty()
            .then_some(())
            .ok_or_else(|| problems.join("; "))
    }

    fn expect_one_discover(&self, spec: &DiscoverSpec) -> Result<(), String> {
        let index = match &spec.id {
            Some(alias) => self.node(alias).map_err(|e| e.to_string())?,
            None => 0,
        };
        let mut arguments = BTreeMap::new();
        for (name, value) in [
            ("target", &spec.target),
            ("domain", &spec.domain),
            ("terms", &spec.terms),
        ] {
            if let Some(value) = value {
                arguments.insert(name.to_owned(), value.clone());
            }
        }
        let found = self
            .discover(index, &spec.principal, &arguments)
            .map_err(|e| e.to_string())?;
        let ids: BTreeSet<String> = found
            .rows
            .iter()
            .filter_map(|r| r["capability"].as_str().map(str::to_owned))
            .collect();
        let mut problems = Vec::new();
        if let Some(want) = &spec.capabilities {
            let want: BTreeSet<String> = want.iter().cloned().collect();
            if want != ids {
                problems.push(format!("discover found {ids:?}, want {want:?}"));
            }
        }
        for id in &spec.sees {
            if !ids.contains(id) {
                problems.push(format!("{}'s Discover does not list {id}", spec.principal));
            }
        }
        for id in &spec.hides {
            if found.text.contains(id.as_str()) {
                problems.push(format!("{}'s Discover names {id}", spec.principal));
            }
        }
        if spec.unchanged {
            if !arguments.is_empty() || index != 0 {
                problems.push(
                    "unchanged compares with Discover at the first daemon before the first step, which names no target, domain or terms".into(),
                );
            }
            let before = self.agents.discovered.get(&spec.principal).copied();
            if Some(found.rows.len()) != before || found.registries != 1 {
                problems.push(format!(
                    "{}'s Discover lists {} rows over {} registries, {before:?} rows before the first step over one",
                    spec.principal,
                    found.rows.len(),
                    found.registries
                ));
            }
        }
        problems.extend(World::expect_rows(&found.rows, &spec.rows));
        if let Some(want) = &spec.run_row {
            match found
                .rows
                .iter()
                .find(|r| r["capability"].as_str() == Some(want.capability.as_str()))
            {
                None => problems.push(format!(
                    "{}'s Discover has no row {}",
                    spec.principal, want.capability
                )),
                Some(row) => {
                    let effect = serde_json::to_value(want.effect).unwrap_or(Value::Null);
                    let holds = row["visibility"] == "run"
                        && row["effect"] == effect
                        && row["unknown_effects"].as_bool().unwrap_or(false)
                            == want.unknown_effects
                        && row["expires_with"].as_str() == Some(want.expires_with.as_str())
                        && row
                            .pointer("/generation/run_registry")
                            .is_some_and(|g| !g.is_null());
                    if !holds {
                        problems.push(format!(
                            "{}'s row {} is {row}",
                            spec.principal, want.capability
                        ));
                    }
                }
            }
        }
        problems
            .is_empty()
            .then_some(())
            .ok_or_else(|| problems.join("; "))
    }

    pub(crate) fn expect_recorded(&self, spec: &RecordedSpec) -> Result<(), String> {
        let (_, record) = self.find(&spec.operation).map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        if let Some(effect) = spec.effect
            && record.effect != effect
        {
            problems.push(format!(
                "{} is recorded {}, want {:?}",
                spec.operation,
                record.effect.as_str(),
                effect
            ));
        }
        if let Some(want) = spec.run_registry
            && record.pinned.run_registry != Some(want)
        {
            problems.push(format!(
                "{} pinned run registry {:?}, want {want}",
                spec.operation, record.pinned.run_registry
            ));
        }
        problems
            .is_empty()
            .then_some(())
            .ok_or_else(|| problems.join("; "))
    }

    pub(crate) fn expect_compensation(&self, spec: &CompensationSpec) -> Result<(), String> {
        let (index, original) = self.find(&spec.operation).map_err(|e| e.to_string())?;
        let (_, reverse) = self.one(&spec.by).map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        if original.compensation != Some(reverse.id) {
            problems.push(format!(
                "{} records compensation {:?}, want {}",
                spec.operation, original.compensation, reverse.id
            ));
        }
        if original.state.as_str() != "succeeded" {
            problems.push(format!(
                "{} is {} after its undo, want succeeded",
                spec.operation,
                original.state.as_str()
            ));
        }
        if let Some(capability) = &spec.capability
            && reverse.capability.as_str() != capability
        {
            problems.push(format!(
                "the compensation is {}, want {capability}",
                reverse.capability
            ));
        }
        if original.parent != reverse.parent {
            problems.push(format!(
                "the compensation is under {:?}, the original under {:?}",
                reverse.parent, original.parent
            ));
        }
        if reverse.arguments.get("compensates").and_then(Value::as_str)
            != Some(original.id.to_string().as_str())
        {
            problems.push(format!(
                "the compensation's arguments {} do not name {}",
                reverse.arguments, original.id
            ));
        }
        match reverse.decisions.first() {
            Some(first) if !original.decisions.contains(first) => {}
            _ => problems.push(format!(
                "the compensation's Decisions {:?} are not its own beside {:?}",
                reverse.decisions, original.decisions
            )),
        }
        let journal = self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.journal(reverse.id).to_vec())
            .unwrap_or_default();
        if let Some(want) = spec.decision {
            let asked = journal.iter().any(|e| {
                matches!(
                    &e.body,
                    Body::Admitted(sw_kernel::Admitted::Wait { ask: Some(_), .. })
                )
            });
            let got = if asked {
                DecisionName::Ask
            } else {
                DecisionName::Allow
            };
            if got != want {
                problems.push(format!(
                    "the compensation's Decision was {got:?}, want {want:?}"
                ));
            }
        }
        if let Some(state) = spec.state
            && reverse.state.as_str() != state.as_str()
        {
            problems.push(format!(
                "the compensation is {}, want {state}",
                reverse.state.as_str()
            ));
        }
        let original_journal = self.nodes[index]
            .kernel
            .as_ref()
            .map(|k| k.journal(original.id).to_vec())
            .unwrap_or_default();
        let settled = original_journal
            .iter()
            .position(|e| matches!(e.body, Body::Settled(_)));
        let undone = original_journal.iter().position(|e| {
            matches!(&e.body, Body::Admitted(sw_kernel::Admitted::Undo { compensation: Some(c), .. }) if *c == reverse.id)
        });
        match (settled, undone) {
            (Some(s), Some(u)) if u > s => {}
            _ => problems.push(format!(
                "{} records its undo at entry {undone:?}, its settled entry at {settled:?}",
                spec.operation
            )),
        }
        problems
            .is_empty()
            .then_some(())
            .ok_or_else(|| problems.join("; "))
    }

    pub(crate) fn expect_resume(&self, spec: &ResumeSpec) -> Result<(), String> {
        let (index, record) = self.find(&spec.operation).map_err(|e| e.to_string())?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or_else(|| format!("{}'s daemon is down", spec.operation))?;
        let page = kernel
            .view(
                ViewRequest {
                    view: sw_kernel::resume::VIEW.into(),
                    operation: Some(record.id),
                    budget: sw_kernel::Budget::PACKET,
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: BTreeMap::new(),
                    context: Default::default(),
                },
                self.now,
            )
            .map_err(|r| format!("the resume View of {}: {r}", spec.operation))?;
        let [row] = page.rows.as_slice() else {
            return Err(format!(
                "the resume View of {} has {} rows",
                spec.operation,
                page.rows.len()
            ));
        };
        let completed = row["completed"].as_array().cloned().unwrap_or_default();
        let mut problems = Vec::new();
        for key in &spec.completed {
            let shown = completed
                .iter()
                .any(|s| s["key"].as_str() == Some(key) && s["state"] == "succeeded");
            if !shown {
                problems.push(format!(
                    "the resume View of {} does not show {key} as a completed step: {}",
                    spec.operation,
                    Value::Array(completed.clone())
                ));
            }
        }
        problems
            .is_empty()
            .then_some(())
            .ok_or_else(|| problems.join("; "))
    }

    /// Notes each daemon's last log position as a step begins, for `appended`.
    pub(crate) fn note_step_start(&mut self) {
        self.step_start = (0..self.nodes.len()).map(|i| self.last_seq(i)).collect();
    }

    pub(crate) fn expect_appended(&self, want: u64) -> Result<(), String> {
        let mut appended = 0;
        for index in 0..self.nodes.len() {
            let before = self.step_start.get(index).copied().flatten();
            appended += self
                .entries(index)
                .iter()
                .filter(|e| before.is_none_or(|b| e.seq > b))
                .count() as u64;
        }
        if appended == want {
            Ok(())
        } else {
            Err(format!("the step appended {appended} entries, want {want}"))
        }
    }

    /// The `accepted` expectation's Operation: the one the step's action was answered with.
    pub(crate) fn expect_answered_operation(&self, key: &str) -> Result<(), String> {
        let (_, record) = self.one(key).map_err(|e| e.to_string())?;
        if self.answered_operation == Some(record.id) {
            Ok(())
        } else {
            Err(format!(
                "the step was answered with {:?}, want {key}'s {}",
                self.answered_operation, record.id
            ))
        }
    }
}
