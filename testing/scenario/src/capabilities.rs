//! The capabilities a scenario's daemons register, over the fake provider's consumer traits
//! (rust-r2.md, commit 1: `forge-scenario` uses the fake through the traits). Each handler
//! asks the provider through `Lifecycle`, `Allocator` or `Executor` under the effect's
//! attempt, and turns the typed answer into the kernel's receipt; a reconcilable write's
//! reconcile read is the provider's.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{
    AllocationRequest, Allocator, CaptureRequest, Captures, ExecChunk, Executor, Inventory,
    InventoryQuery, Lifecycle, LifecycleAction, OperationContext, ProviderError, Resource,
    RunReply, RunRequest, Spec, TransitionRequest, resource_of,
};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ChildSpec, Code, Composite, Dispatched, Disposition, Effect,
    EffectCall, EffectClass, EffectError, EffectFuture, Execute, IntentKey, LeaseDecl, Mode,
    Receipt, Reconcilable, Registry, RegistryBuilder, RegistryError, ResourceKind, RestartLimit,
    SchemaDoc, TerminalKind, WaitPolicy, reason,
};
use sw_provider_fake::Fake;

use crate::load::CapabilitySpec;

/// The capabilities every daemon of a scenario registers.
pub const STANDARD_CAPABILITIES: &[&str] = &[
    sw_names::INVENTORY_OBSERVE_V1,
    sw_names::MACHINE_START_V1,
    crate::names::COMPUTE_ALLOCATE,
    sw_names::BUILD_RUN_V1,
    crate::names::WORKLOAD_START,
    crate::names::WORKFLOW_PREVIEW,
];

/// The capabilities a scenario's setup may add beside the standard ones.
pub const SETUP_CAPABILITIES: &[&str] = &[
    crate::names::BUILD_FLAKY,
    sw_names::MACHINE_STOP_V1,
    crate::names::MACHINE_SIGNAL,
    sw_names::MACHINE_CHECKPOINT_V1,
    sw_names::MACHINE_REFRESH_V1,
    sw_names::VPN_PROFILE_CONNECT_V1,
    crate::names::VPN_SETUP_ROOT,
    sw_names::GCLOUD_LOGIN_V1,
    crate::namespace::OBSERVE,
    crate::steer::SUITE_RUN,
    crate::steer::SUITE_STEP,
    crate::generations::REVIEW,
    crate::generations::WORKFLOW,
    crate::views::PIPELINES,
    crate::agents::SESSION,
    crate::agents::CREATE,
    crate::agents::DELETE,
    crate::workspace::EDIT,
    crate::workspace::TEST,
    crate::workspace::REVERT,
    crate::workspace::COMBINE,
    crate::fleet::LIST,
    crate::fleet::START,
    crate::fleet::LOGS,
    crate::documents::READ,
    crate::documents::SUMMARISE,
    crate::exports::EXPORT,
    crate::exports::IMPORT,
];

/// Why the world cannot build a daemon's registry.
#[derive(Debug, thiserror::Error)]
pub enum CapabilityError {
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("the fake provider has no capability {0}")]
    Unknown(String),
    #[error("{name} is {declared:?} in the fake provider, not {file:?}")]
    Class {
        name: String,
        declared: EffectClass,
        file: EffectClass,
    },
    #[error("restart limit {0} is not between 1 and 255")]
    RestartLimit(u8),
    #[error(transparent)]
    Suite(#[from] crate::steer::SuiteError),
    #[error(transparent)]
    Name(#[from] sw_kernel::InvalidCapability),
    #[error("a compiled fold's Generation: {0}")]
    Fold(#[from] sw_digest::CanonicalError),
}

/// What one build of a daemon registers beside the setup's capabilities (S14): the
/// capabilities it no longer registers, and the registrations, by name such as
/// `change.workflow.v1@next`, that it puts in place of the capability before the `@`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Build {
    pub drop: Vec<String>,
    pub add: Vec<String>,
}

impl Build {
    /// The registry Generation of this build: each registration it adds is a later one.
    fn generation(&self) -> u64 {
        1 + u64::try_from(self.add.len()).unwrap_or(u64::MAX - 1)
    }
}

/// The registry every daemon of a scenario registers over its fake: the standard
/// capabilities, the ones the setup adds, as `build` changes them, and the saved approvals
/// an always reply adds to, which outlive the daemon's restarts beside its consumers.
pub fn registry(
    fake: &Fake,
    outside: &crate::interaction::Outside,
    setup: &[CapabilitySpec],
    build: &Build,
) -> Result<Registry, CapabilityError> {
    let mut builder = RegistryBuilder::new(build.generation());
    builder.approvals(outside.approvals.clone())?;
    if let Some(bundles) = &outside.bundles {
        builder.modules(&bundles.handlers())?;
    }
    for decl in standard(fake)? {
        builder.register(decl)?;
    }
    for spec in setup {
        if build.drop.contains(&spec.name)
            || build
                .add
                .iter()
                .any(|r| crate::generations::replaces(r) == spec.name)
        {
            continue;
        }
        let fleet = match crate::fleet::capability(&spec.name, &fake.name(), &outside.fleet)? {
            Some(decl) => Some(decl),
            None => crate::exports::capability(&spec.name, fake, &outside.exports)?,
        };
        let decl = match fleet
            .or_else(|| crate::interaction::capability(&spec.name, &outside.consumers))
        {
            Some(decl) => decl,
            None => match crate::views::capability(&spec.name, &fake.name(), &outside.sources)? {
                Some(decl) => decl,
                None => match crate::steer::capability(
                    &spec.name,
                    &fake.name(),
                    &outside.timers,
                    run(fake, "preview"),
                )? {
                    Some(decl) => decl,
                    None => match crate::generations::capability(
                        &spec.name,
                        &fake.name(),
                        run(fake, "preview"),
                    )? {
                        Some(decl) => decl,
                        None => match crate::agents::capability(
                            &spec.name,
                            fake,
                            outside.timers.clock(),
                        )? {
                            Some(decl) => decl,
                            None => match crate::workspace::capability(
                                &spec.name,
                                fake,
                                &outside.workspaces,
                                outside.timers.clock(),
                            )? {
                                Some(decl) => decl,
                                None => {
                                    match crate::documents::capability(&spec.name, &fake.name())
                                        .map_err(|e| CapabilityError::Unknown(e.message))?
                                    {
                                        Some(decl) => decl,
                                        None => setup_capability(fake, spec)?,
                                    }
                                }
                            },
                        },
                    },
                },
            },
        };
        if decl.class() != spec.effect {
            return Err(CapabilityError::Class {
                name: spec.name.clone(),
                declared: decl.class(),
                file: spec.effect,
            });
        }
        builder.register(with_restart_limit(decl, spec)?)?;
    }
    for name in &build.add {
        let decl = crate::generations::capability(name, &fake.name(), run(fake, "preview"))?
            .ok_or_else(|| CapabilityError::Unknown(name.clone()))?;
        builder.register(decl)?;
    }
    Ok(builder.build()?)
}

/// `decl` with the restart limit the file's setup states for it, whatever capability it is
/// (F151): a limit the file states is never ignored. A capability may only lower the
/// default.
fn with_restart_limit(
    mut decl: CapabilityDecl,
    spec: &CapabilitySpec,
) -> Result<CapabilityDecl, CapabilityError> {
    if let Some(limit) = spec.restart_limit {
        let limit = std::num::NonZeroU8::new(limit).ok_or(CapabilityError::RestartLimit(limit))?;
        decl.restart_limit = RestartLimit::lowered(limit);
    }
    Ok(decl)
}

fn effect_error(error: ProviderError) -> EffectError {
    match error {
        // A provider's refusal of a machine it does not hold is the effect's failure, as
        // the scenario files record it.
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

fn member(arguments: &Value, name: &str) -> String {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// `machine.start.v1` and `machine.stop.v1`: the provider's lifecycle moves the machine its
/// arguments name, under the machine's owner (O4).
#[derive(Debug, Clone)]
pub(crate) struct Start {
    pub(crate) fake: Fake,
    pub(crate) action: LifecycleAction,
}

/// A machine write's receipt: the machine, whether the write changed it and its state, with
/// the provider's own answer as the native part.
fn machine_receipt(provider: &str, resource: &Resource, changed: bool, native: &Value) -> Receipt {
    let name = &resource.name;
    let short = name.rsplit('/').next().unwrap_or(name).to_owned();
    let state = resource.state.word();
    let mut output = Map::new();
    output.insert(
        "machine".into(),
        json!({"name": name, "changed": changed, "state": state}),
    );
    Receipt {
        provider: provider.to_owned(),
        native: native.clone(),
        output,
        summary: format!("{short} is {state}."),
        resource_generation: Some(resource.generation.0),
    }
}

/// `machine.checkpoint.v1`: the provider's capture verbs capture the machine its arguments
/// name, inside the kernel's checkpoint boundary (durability/checkpoint.md).
#[derive(Debug, Clone)]
struct Capture {
    fake: Fake,
}

fn capture_request(arguments: &Value) -> CaptureRequest {
    CaptureRequest::Capture {
        resource: member(arguments, "machine"),
        generation: None,
    }
}

impl Execute for Capture {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let request = capture_request(call.arguments);
        let fake = self.fake.clone();
        Box::pin(async move {
            let receipt = Captures::apply(&fake, &op, request)
                .await
                .map_err(effect_error)?;
            Ok(machine_receipt(
                &fake.name(),
                &receipt.resource,
                false,
                &receipt.native,
            ))
        })
    }
}

impl Reconcilable for Capture {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let fake = self.fake.clone();
        let request = capture_request(call.arguments);
        Box::pin(async move {
            let disposition = Captures::reconcile(&fake, &at, &request)
                .await
                .map_err(effect_error)?;
            Ok(match disposition {
                Disposition::Completed {
                    outcome,
                    observation,
                } => match resource_of(&outcome) {
                    Some(resource) => Disposition::Completed {
                        outcome: machine_receipt(&fake.name(), &resource, false, &outcome.native),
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

impl Execute for Start {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let request = TransitionRequest {
            resource: member(call.arguments, "machine"),
            action: self.action,
            generation: None,
            force: false,
        };
        let fake = self.fake.clone();
        Box::pin(async move {
            let receipt = fake.transition(&op, request).await.map_err(effect_error)?;
            Ok(machine_receipt(
                &fake.name(),
                &receipt.resource,
                receipt.changed,
                &receipt.native,
            ))
        })
    }
}

impl Reconcilable for Start {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let fake = self.fake.clone();
        let request = TransitionRequest {
            resource: member(call.arguments, "machine"),
            action: self.action,
            generation: None,
            force: false,
        };
        Box::pin(async move {
            let disposition = Lifecycle::reconcile(&fake, &at, &request)
                .await
                .map_err(effect_error)?;
            Ok(match disposition {
                Disposition::Completed {
                    outcome,
                    observation,
                } => match resource_of(&outcome) {
                    Some(resource) => {
                        let changed = outcome
                            .output
                            .get("changed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        Disposition::Completed {
                            outcome: machine_receipt(
                                &fake.name(),
                                &resource,
                                changed,
                                &outcome.native,
                            ),
                            observation,
                        }
                    }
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

/// `inventory.observe.v1`: the provider's inventory as rows of the daemon's `inventory`
/// View, whose machine names, Generations and states feed the kernel's resource fold.
#[derive(Debug, Clone)]
struct Observe {
    fake: Fake,
}

impl Execute for Observe {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let fake = self.fake.clone();
        Box::pin(async move {
            let page = Inventory::observe(&fake, InventoryQuery::default())
                .await
                .map_err(effect_error)?;
            let rows: Vec<Value> = page
                .resources
                .iter()
                .map(|r| {
                    json!({"machine": r.name, "resource": {"generation": r.generation.0}, "observed": r.state.word()})
                })
                .collect();
            let mut output = Map::new();
            output.insert("machines".into(), Value::Array(rows));
            Ok(Receipt {
                provider: fake.name(),
                native: json!({"listed": page.resources.len()}),
                output,
                summary: "The inventory is read.".into(),
                resource_generation: None,
            })
        })
    }
}

/// `compute.allocate.v1`: the provider's allocator creates a sandbox for the workspace.
#[derive(Debug, Clone)]
struct Allocate {
    fake: Fake,
}

fn sandbox_receipt(provider: &str, sandbox: &str, native: Value) -> Receipt {
    let mut output = Map::new();
    output.insert("sandbox".into(), json!(sandbox));
    Receipt {
        provider: provider.to_owned(),
        native,
        output,
        summary: "The sandbox is allocated.".into(),
        resource_generation: None,
    }
}

/// The allocation a sandbox's arguments ask for, the same for its write and its lookup.
fn allocation(arguments: &Value) -> AllocationRequest {
    AllocationRequest::Create {
        name: None,
        spec: Spec::default(),
        purpose: Some(member(arguments, "workspace")),
        metadata: Default::default(),
        ttl_seconds: None,
        reap_action: None,
        lease_until: None,
    }
}

impl Execute for Allocate {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let request = allocation(call.arguments);
        let fake = self.fake.clone();
        Box::pin(async move {
            let plan = Allocator::plan(&fake, request).map_err(effect_error)?;
            let receipt = Allocator::apply(&fake, &op, plan)
                .await
                .map_err(effect_error)?;
            Ok(sandbox_receipt(
                &fake.name(),
                &receipt.resource.name,
                receipt.native,
            ))
        })
    }
}

impl Reconcilable for Allocate {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let request = allocation(call.arguments);
        let fake = self.fake.clone();
        Box::pin(async move {
            let disposition = Allocator::reconcile(&fake, &at, &request)
                .await
                .map_err(effect_error)?;
            Ok(match disposition {
                Disposition::Completed {
                    outcome,
                    observation,
                } => match resource_of(&outcome) {
                    Some(resource) => Disposition::Completed {
                        outcome: sandbox_receipt(&fake.name(), &resource.name, outcome.native),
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

/// How long a command through the provider's executor may take. The fake answers on the
/// manual clock, so the bound is never reached.
const RUN_TIMEOUT: jiff::SignedDuration = jiff::SignedDuration::from_mins(10);

/// A command through the provider's executor: `build` reads a build's result, `workload`
/// writes the workload, `preview` publishes the preview.
#[derive(Debug, Clone)]
struct Run {
    fake: Fake,
    verb: &'static str,
}

impl Execute for Run {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let resource = member(call.arguments, "workspace");
        let fake = self.fake.clone();
        let verb = self.verb;
        Box::pin(async move {
            let request = RunRequest::home(resource.clone(), [verb], RUN_TIMEOUT);
            let mut session = match fake.run(&op, request).await.map_err(effect_error)? {
                RunReply::Ran(session) => session,
                RunReply::NotRunning { state } => {
                    return Err(EffectError {
                        code: Code::Failed,
                        reason: reason::SW_EFFECT_FAILED,
                        message: format!("{resource} is {state}; {verb} runs nothing"),
                        chain: Vec::new(),
                        retryable: false,
                    });
                }
            };
            let mut stdout = Vec::new();
            while let Some(chunk) = session.stream.next().await {
                match chunk.map_err(effect_error)? {
                    ExecChunk::Stdout(bytes) => stdout.extend(bytes),
                    ExecChunk::Stderr(_) | ExecChunk::Truncated => {}
                    ExecChunk::Exit(0) => break,
                    ExecChunk::Exit(status) => {
                        return Err(EffectError {
                            code: Code::Failed,
                            reason: reason::SW_EFFECT_FAILED,
                            message: format!("{verb} exited {status}"),
                            chain: Vec::new(),
                            retryable: false,
                        });
                    }
                }
            }
            let native: Value = serde_json::from_slice(&stdout).unwrap_or(Value::Null);
            Ok(run_receipt(&fake.name(), verb, &resource, native))
        })
    }
}

fn run_receipt(provider: &str, verb: &str, resource: &str, native: Value) -> Receipt {
    if verb == "build" {
        let n = native.get("n").cloned().unwrap_or(Value::Null);
        let mut output = Map::new();
        output.insert(
            "read".into(),
            json!({"what": "build", "of": resource, "n": n}),
        );
        return Receipt {
            provider: provider.to_owned(),
            native: json!({"read": "build", "n": n}),
            output,
            summary: "The build finished.".into(),
            resource_generation: None,
        };
    }
    let action = if verb == "workload" { "write" } else { verb };
    Receipt {
        provider: provider.to_owned(),
        native,
        output: Map::new(),
        summary: format!("{action} is done for {resource}."),
        resource_generation: None,
    }
}

pub(crate) fn schema(text: &str) -> Result<SchemaDoc, CapabilityError> {
    Ok(SchemaDoc::parse(text)?)
}

pub(crate) fn name(text: &str) -> Result<CapabilityName, CapabilityError> {
    CapabilityName::new(text).map_err(|_| CapabilityError::Unknown(text.to_owned()))
}

fn key(text: &str) -> Result<IntentKey, CapabilityError> {
    IntentKey::new(text).map_err(|_| CapabilityError::Unknown(text.to_owned()))
}

pub(crate) const MACHINE_INPUT: &str = r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"},"resource_generation":{"type":"integer"}}}"#;
const WORKSPACE_INPUT: &str =
    r#"{"type":"object","required":["workspace"],"properties":{"workspace":{"type":"string"}}}"#;
const WORKFLOW_INPUT: &str = r#"{"type":"object","required":["workspace"],"properties":{"workspace":{"type":"string"},"owner":{"type":"string"}}}"#;
const ANY_INPUT: &str = r#"{"type":"object"}"#;
pub(crate) const OUTPUT: &str = r#"{"type":"object"}"#;

fn run(fake: &Fake, verb: &'static str) -> Arc<Run> {
    Arc::new(Run {
        fake: fake.clone(),
        verb,
    })
}

/// The standard capabilities: S1's machine start, and S2's workflow with its allocation,
/// build and workload start.
fn standard(fake: &Fake) -> Result<Vec<CapabilityDecl>, CapabilityError> {
    let provider = fake.name();
    let mut start = CapabilityDecl::new(
        name(sw_names::MACHINE_START_V1)?,
        schema(MACHINE_INPUT)?,
        schema(OUTPUT)?,
        Effect::ReconcilableWrite(Arc::new(Start {
            fake: fake.clone(),
            action: LifecycleAction::Start,
        })),
        provider.clone(),
    );
    start.leases = vec![machine_lease()];
    start.resource = Some("/machine".into());
    start.publishes = vec!["machines".into(), "operation".into()];
    let start = interrupted(start, json!({"machine": "fake/int-0001"}));

    let mut observe = CapabilityDecl::new(
        name(sw_names::INVENTORY_OBSERVE_V1)?,
        schema(ANY_INPUT)?,
        schema(OUTPUT)?,
        Effect::RepeatableRead(Arc::new(Observe { fake: fake.clone() })),
        provider.clone(),
    );
    observe.publishes = vec!["inventory".into(), "operation".into()];

    let mut allocate = CapabilityDecl::new(
        name(crate::names::COMPUTE_ALLOCATE)?,
        schema(WORKSPACE_INPUT)?,
        schema(OUTPUT)?,
        Effect::ReconcilableWrite(Arc::new(Allocate { fake: fake.clone() })),
        provider.clone(),
    );
    allocate.recovery_budget = SignedDuration::from_mins(30);
    let allocate = interrupted(allocate, json!({"workspace": "ws-0001"}));

    let build = CapabilityDecl::new(
        name(sw_names::BUILD_RUN_V1)?,
        schema(WORKSPACE_INPUT)?,
        schema(OUTPUT)?,
        Effect::RepeatableRead(run(fake, "build")),
        provider.clone(),
    );

    let workload = CapabilityDecl::new(
        name(crate::names::WORKLOAD_START)?,
        schema(WORKSPACE_INPUT)?,
        schema(OUTPUT)?,
        Effect::IdempotentWrite(run(fake, "workload")),
        provider.clone(),
    );

    let mut workflow = CapabilityDecl::new(
        name(crate::names::WORKFLOW_PREVIEW)?,
        schema(WORKFLOW_INPUT)?,
        schema(OUTPUT)?,
        Effect::IdempotentWrite(run(fake, "preview")),
        provider,
    );
    workflow.leases = vec![LeaseDecl::member(
        ResourceKind::Workflow,
        Mode::Owner,
        "/workspace",
        SignedDuration::from_hours(24),
    )];
    workflow.resource = Some("/workspace".into());
    let (allocate_key, build_key, start_key) = (key("allocate")?, key("build")?, key("start")?);
    let (allocate_name, build_name, workload_name) = (
        allocate.name.clone(),
        build.name.clone(),
        workload.name.clone(),
    );
    workflow.composite = Some(Composite {
        plan: Arc::new(move |arguments: &Value, dispatched: &[Dispatched]| {
            let on =
                json!({"workspace": arguments.get("workspace").cloned().unwrap_or(Value::Null)});
            let child =
                |key: &IntentKey, capability: &CapabilityName, after: Vec<IntentKey>| ChildSpec {
                    key: Some(key.clone()),
                    capability: capability.clone(),
                    arguments: on.clone(),
                    background: false,
                    after,
                    authority: None,
                };
            let allocated = dispatched
                .iter()
                .any(|d| d.key == allocate_key && d.settled == Some(TerminalKind::Succeeded));
            let mut plan = vec![child(&allocate_key, &allocate_name, Vec::new())];
            if allocated {
                plan.push(child(&build_key, &build_name, Vec::new()));
                plan.push(child(&start_key, &workload_name, vec![build_key.clone()]));
            }
            plan.into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    Ok(vec![observe, start, allocate, build, workload, workflow])
}

/// Ships a reconcilable write's interrupted histories (durability design, "Preserve meaning
/// through an upgrade"): an Operation with `arguments` whose effect began and whose receipt
/// was lost, once with nothing done and once with the effect run. The fake keeps its work
/// by attempt, so asked about an attempt it never ran it answers absent with its ledger's
/// position, and recovery runs the write again. Asked about one it ran, it answers
/// completed, and recovery takes the outcome.
pub(crate) fn interrupted(mut decl: CapabilityDecl, arguments: Value) -> CapabilityDecl {
    let semantic = decl.recovery.semantic;
    decl.recovery.histories.extend([
        sw_kernel::InterruptedHistory::own(
            semantic,
            arguments.clone(),
            sw_kernel::DispositionKind::Absent,
        ),
        sw_kernel::InterruptedHistory::effect_ran(
            sw_kernel::HistoryOf::Own { semantic },
            arguments,
        ),
    ]);
    decl
}

/// The Lease a machine write takes: exclusive on the machine, under its owner (O4), and
/// refused while another owned write holds its sub-Lease, as before owners.
pub(crate) fn machine_lease() -> LeaseDecl {
    LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(10),
    )
    .owned()
}

fn setup_capability(fake: &Fake, spec: &CapabilitySpec) -> Result<CapabilityDecl, CapabilityError> {
    match spec.name.as_str() {
        sw_names::MACHINE_CHECKPOINT_V1 => {
            // The capture runs through the fake's capture verbs inside the kernel's checkpoint
            // boundary (durability/checkpoint.md).
            let mut decl = CapabilityDecl::new(
                name(sw_names::MACHINE_CHECKPOINT_V1)?,
                schema(MACHINE_INPUT)?,
                schema(OUTPUT)?,
                Effect::ReconcilableWrite(Arc::new(Capture { fake: fake.clone() })),
                fake.name(),
            );
            decl.leases = vec![machine_lease()];
            decl.resource = Some("/machine".into());
            decl.checkpoint = true;
            Ok(interrupted(decl, json!({"machine": "fake/int-0001"})))
        }
        sw_names::MACHINE_REFRESH_V1 => {
            // A refresh in three stages, as the machines family's lifecycle runs one (S22):
            // stop the machine, rebuild its workspace, start it. Each machine stage takes the
            // sub-Lease under the machine's owner in turn, and the composite holds none, so
            // while the rebuild runs nothing pauses the machine's writes.
            let mut refresh = CapabilityDecl::new(
                name(sw_names::MACHINE_REFRESH_V1)?,
                schema(MACHINE_INPUT)?,
                schema(OUTPUT)?,
                Effect::IdempotentWrite(run(fake, "preview")),
                fake.name(),
            );
            // The machine's workflow Lease, as the machines family's lifecycle holds it while
            // it dispatches its stages. It is not the machine's own Lease, so the refresh
            // holds no sub-Lease between its stages.
            refresh.leases = vec![LeaseDecl::member(
                ResourceKind::Workflow,
                Mode::Owner,
                "/machine",
                SignedDuration::from_hours(24),
            )];
            refresh.resource = Some("/machine".into());
            let (stop_key, build_key, start_key) = (key("stop")?, key("build")?, key("start")?);
            let (stop, build, start) = (
                name(sw_names::MACHINE_STOP_V1)?,
                name(sw_names::BUILD_RUN_V1)?,
                name(sw_names::MACHINE_START_V1)?,
            );
            refresh.composite = Some(Composite {
                // Each stage is planned once the one before it succeeded, so only one
                // machine stage is ever accepted at a time.
                plan: Arc::new(move |arguments: &Value, dispatched: &[Dispatched]| {
                    let machine = arguments.get("machine").cloned().unwrap_or(Value::Null);
                    let done = |key: &IntentKey| {
                        dispatched
                            .iter()
                            .any(|d| d.key == *key && d.settled == Some(TerminalKind::Succeeded))
                    };
                    let stage = |key: &IntentKey,
                                 capability: &CapabilityName,
                                 arguments: Value,
                                 after: Vec<IntentKey>| ChildSpec {
                        key: Some(key.clone()),
                        capability: capability.clone(),
                        arguments,
                        background: false,
                        after,
                        authority: None,
                    };
                    let mut plan = vec![stage(
                        &stop_key,
                        &stop,
                        json!({"machine": machine}),
                        Vec::new(),
                    )];
                    if done(&stop_key) {
                        plan.push(stage(
                            &build_key,
                            &build,
                            json!({"workspace": machine}),
                            vec![stop_key.clone()],
                        ));
                    }
                    if done(&build_key) {
                        plan.push(stage(
                            &start_key,
                            &start,
                            json!({"machine": machine}),
                            vec![build_key.clone()],
                        ));
                    }
                    plan.into()
                }),
                policy: WaitPolicy::FailFast,
                cleanup: None,
            });
            Ok(refresh)
        }
        crate::names::BUILD_FLAKY => {
            // The setup's restart limit is applied to every setup capability as it registers.
            Ok(CapabilityDecl::new(
                name(crate::names::BUILD_FLAKY)?,
                schema(ANY_INPUT)?,
                schema(OUTPUT)?,
                Effect::RepeatableRead(run(fake, "build")),
                fake.name(),
            ))
        }
        other => crate::ownership::capability(other, fake),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F151: a restart limit a file's setup states is applied to the capability it names,
    /// whatever capability it is, and a limit above the default is lowered to it.
    #[test]
    fn a_setup_restart_limit_applies_to_any_capability() {
        let clock: Arc<dyn sw_compute::Clock> = Arc::new(sw_compute::ManualClock::new(
            "2026-11-10T09:00:00Z".parse().expect("an instant"),
        ));
        let fake = Fake::new(
            "fake",
            sw_provider_fake::Profile::Instant,
            clock.clone(),
            &[],
        );
        let outside = crate::interaction::Outside::new(clock);
        let setup = [
            CapabilitySpec {
                name: "machine.stop.v1".into(),
                effect: sw_kernel::EffectClass::ReconcilableWrite,
                restart_limit: Some(3),
                fault: None,
            },
            CapabilitySpec {
                name: "build.flaky.v1".into(),
                effect: sw_kernel::EffectClass::RepeatableRead,
                restart_limit: Some(9),
                fault: None,
            },
        ];
        let registry = registry(
            &fake,
            &outside,
            &setup,
            &Build {
                drop: Vec::new(),
                add: Vec::new(),
            },
        )
        .expect("the registry");
        let limit = |n: &str| {
            registry
                .get(&name(n).expect("a name"))
                .expect("registered")
                .restart_limit
                .get()
        };
        assert_eq!(
            limit("machine.stop.v1"),
            3,
            "the stop takes the file's limit"
        );
        assert_eq!(
            limit("build.flaky.v1"),
            5,
            "a limit above the default is lowered"
        );
    }

    /// Every reconcilable write the scenario world registers answers both its interrupted
    /// histories as they declare (durability design, "Preserve meaning through an upgrade";
    /// F47): absent for an attempt the fake never ran, and completed once the hook's own
    /// effect ran under the replayed attempt on the fake.
    #[test]
    fn every_reconcilable_write_answers_its_interrupted_histories() {
        use sw_kernel::Interruption;

        let clock: Arc<dyn sw_compute::Clock> = Arc::new(sw_compute::ManualClock::new(
            "2026-11-09T09:00:00Z".parse().expect("an instant"),
        ));
        // The machine the histories name, so a history whose effect ran can run it.
        let fake = Fake::new(
            "fake",
            sw_provider_fake::Profile::Instant,
            clock.clone(),
            &[sw_provider_fake::Seed {
                name: "fake/int-0001".into(),
                state: sw_compute::MachineState::Stopped,
                generation: 1,
            }],
        );
        // As the scenario world's providers do: a delete takes the machine whatever its state.
        fake.delete_from(sw_provider_fake::Deletes::Any);
        let mut decls = standard(&fake).expect("the standard capabilities");
        let stop = CapabilitySpec {
            name: "machine.stop.v1".into(),
            effect: sw_kernel::EffectClass::ReconcilableWrite,
            restart_limit: None,
            fault: None,
        };
        decls.push(setup_capability(&fake, &stop).expect("the stop"));
        let checkpoint = CapabilitySpec {
            name: "machine.checkpoint.v1".into(),
            ..stop.clone()
        };
        decls.push(setup_capability(&fake, &checkpoint).expect("the checkpoint"));
        decls.extend(
            crate::agents::capability(crate::agents::DELETE, &fake, clock).expect("the delete"),
        );
        let mut replayed = Vec::new();
        for decl in &decls {
            for history in &decl.recovery.histories {
                let mut proof = sw_kernel::revision::prove(decl, history);
                let waker = std::task::Waker::noop();
                let mut context = std::task::Context::from_waker(waker);
                let std::task::Poll::Ready(proof) = proof.as_mut().poll(&mut context) else {
                    panic!("{}: the instant fake answers at once", decl.name);
                };
                assert_eq!(proof, Ok(()), "{}", decl.name);
                replayed.push((decl.name.to_string(), history.at));
            }
        }
        // Both endings of every reconcilable write: the fake performs each one's work.
        let both = |name: &str| {
            [
                (
                    name.to_owned(),
                    Interruption::NothingDone {
                        answers: sw_kernel::DispositionKind::Absent,
                    },
                ),
                (name.to_owned(), Interruption::EffectRan),
            ]
        };
        let expected: Vec<_> = [
            "machine.start.v1",
            "compute.allocate.v1",
            "machine.stop.v1",
            "machine.checkpoint.v1",
            "machine.delete.v1",
        ]
        .into_iter()
        .flat_map(both)
        .collect();
        assert_eq!(replayed, expected);
    }
}
