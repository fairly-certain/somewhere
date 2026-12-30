//! `machine.recipe.run.v1` (Stage 4 Contract #4): executes a validated
//! [`sw_conditions::Recipe`] over a running machine's [`Executor`](sw_compute::Executor),
//! gated by [`ContextOptions::recipe_runner`].

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{InventoryQuery, MachineState, OperationContext};
use sw_conditions::{ConditionRow, Recipe};
use sw_kernel_types::{Code, EffectCall, EffectError};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::recipe::{
    FaultSignature, ReadyReport, RecipeRunContext, RecipeRunError, RecipeSource,
    StepRecoveryEvidence, StepReport, execute_recipe,
};
use crate::verb::{Failure, ran};

/// The capability name.
pub const RUN: &str = <RecipeRun as sw_verb::Verb>::NAME;

const RUN_TIMEOUT: SignedDuration = SignedDuration::from_mins(60);

/// Input arguments for `machine.recipe.run.v1`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct RecipeRunArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
    /// Declarative recipe document validated against `sw_conditions::Recipe`.
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub recipe: Recipe,
    /// Optional context-scoped environment variables passed to recipe commands.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Validate the recipe and target without running guest commands.
    #[serde(default)]
    pub dry_run: bool,
}

/// Settled output of `machine.recipe.run.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct RecipeRunOutput {
    pub machine: String,
    pub instance: String,
    pub recipe: String,
    pub recipe_digest: String,
    pub dry_run: bool,
    pub all_ready: bool,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub steps: Vec<StepReport>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub step_evidence: Vec<StepRecoveryEvidence>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub ready: Vec<ReadyReport>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub conditions: Vec<ConditionRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub fault_signature: Option<FaultSignature>,
}

struct InlineSource;

impl RecipeSource for InlineSource {
    fn read_stdin(&self, path: &str) -> Result<Vec<u8>, String> {
        path.strip_prefix("inline:")
            .map(|body| body.as_bytes().to_vec())
            .ok_or_else(|| {
                format!(
                    "recipe script path {path:?} is unavailable over RPC (pass inline:<body> or use argv)"
                )
            })
    }
}

pub(crate) struct RecipeRun {
    instances: Arc<Instances>,
    workspace_dir: Option<String>,
}

impl Verb for RecipeRun {
    const NAME: &'static str = "machine.recipe.run.v1";
    type Input = RecipeRunArguments;
    type Output = RecipeRunOutput;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Execute a declarative recipe inside a running machine over its executor.",
            "Never directly: invoked by context orchestration when recipe_runner is enabled.",
        )
        .avoid_when("The machine is stopped; machine.recipe.run.v1 never starts a stopped machine.")
        .prerequisite(
            "the machine is running on an instance with an Executor",
            Some("Start the machine first with machine.start.v1; the target instance must provide an Executor."),
        )
        .example(json!({
            "machine": "docker/dev",
            "recipe": {
                "recipe": "demo",
                "version": 1,
                "needs": {},
                "steps": [{
                    "name": "hello",
                    "class": "idempotent_write",
                    "run": {"argv": ["echo", "ok"]}
                }]
            }
        }))
        .arguments(&[
            ("machine", "Its provider/name, as the machines View names it."),
            ("instance", "The provider instance ID; the host's own when absent."),
            ("recipe", "Validated sw_conditions::Recipe object to execute."),
            ("env", "Optional context-scoped environment variables injected into steps."),
            ("dry_run", "Validate the recipe and target without executing guest commands."),
        ])
    }

    async fn run(
        &self,
        input: RecipeRunArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<RecipeRunOutput>, Failure> {
        input
            .recipe
            .validate()
            .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))?;
        let recipe_digest = input
            .recipe
            .digest()
            .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))?;

        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let executor = served.executor.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_GUEST_UNREACHABLE,
                format!("the {id} instance has no executor for {RUN}"),
            )
        })?;
        let op = OperationContext::of(&call, None);
        let qualified = format!("{}/{}", served.kind, name.name);

        let resource_generation = if let Some(inventory) = &served.inventory {
            let page = served
                .observe(
                    &op,
                    inventory,
                    InventoryQuery {
                        names: vec![name.name.clone()],
                        ..InventoryQuery::default()
                    },
                )
                .await?;
            let Some(resource) = page.find(&name.name) else {
                return Err(refused(
                    reason::SW_MACHINE_NOT_FOUND,
                    format!("{id} lists no machine {}", name.name),
                )
                .into());
            };
            if resource.state != MachineState::Running {
                return Err(refused(
                    reason::SW_MACHINE_NOT_RUNNING,
                    format!(
                        "{qualified} is {}, not running; start it with machine.start.v1 first",
                        resource.state
                    ),
                )
                .into());
            }
            resource.generation.0
        } else {
            0
        };

        if input.dry_run {
            let step_evidence: Vec<StepRecoveryEvidence> = input
                .recipe
                .steps
                .iter()
                .map(|s| StepRecoveryEvidence {
                    step: s.name.clone(),
                    class: s.class.clone(),
                    attempts: 0,
                    exit_status: 0,
                    stderr_tail: String::new(),
                    fault_signature: None,
                    lookup_before_retry: s.class == "reconcilable_write" && s.lookup.is_some(),
                })
                .collect();
            let output = RecipeRunOutput {
                machine: qualified.clone(),
                instance: id.to_string(),
                recipe: input.recipe.recipe.clone(),
                recipe_digest: recipe_digest.clone(),
                dry_run: true,
                all_ready: true,
                steps: Vec::new(),
                step_evidence,
                ready: Vec::new(),
                conditions: Vec::new(),
                fault_signature: None,
            };
            let summary = format!(
                "Validated recipe {} ({recipe_digest}) for {qualified} (dry_run).",
                input.recipe.recipe
            );
            let native = json!({
                "machine": qualified,
                "recipe": input.recipe.recipe,
                "recipe_digest": recipe_digest,
                "dry_run": true,
            });
            return ran(output, native, summary, None, id.as_str());
        }

        let mut env = input.env;
        if let Some(dir) = &self.workspace_dir {
            env.entry("SOMEWHERE_WORKSPACE_DIR".into())
                .or_insert_with(|| dir.clone());
        }
        let ctx = RecipeRunContext {
            machine: name.name.clone(),
            resource_generation,
            daemon: call.daemon.id.to_string(),
            operation: call.attempt.operation.to_string(),
            instance: id.to_string(),
            env,
            now: call.accepted,
        };
        let report = execute_recipe(&*executor, &op, &input.recipe, &InlineSource, &ctx)
            .await
            .map_err(|err| map_run_error(&qualified, err))?;

        let fault_signature =
            report
                .ready
                .iter()
                .find(|r| !r.holds)
                .map(|failed_check| FaultSignature {
                    capability: RUN.to_owned(),
                    step: failed_check.name.clone(),
                    class: "ready_check".to_owned(),
                    exit_status: 1,
                    attempts: 1,
                    stderr_tail: failed_check.evidence.clone(),
                    signature: format!("{RUN}:ready:{}:failed", failed_check.name),
                });

        let summary = format!(
            "Applied recipe {} ({}) to {qualified} ({} step(s), all_ready={}).",
            report.recipe,
            report.recipe_digest,
            report.steps.len(),
            report.all_ready
        );
        let native = json!({
            "machine": qualified,
            "recipe": report.recipe,
            "recipe_digest": report.recipe_digest,
            "all_ready": report.all_ready,
            "steps": report.steps.len(),
        });
        let output = RecipeRunOutput {
            machine: qualified,
            instance: id.to_string(),
            recipe: report.recipe,
            recipe_digest: report.recipe_digest,
            dry_run: false,
            all_ready: report.all_ready,
            steps: report.steps,
            step_evidence: report.step_evidence,
            ready: report.ready,
            conditions: report.conditions,
            fault_signature,
        };
        ran(output, native, summary, None, id.as_str())
    }
}

fn map_run_error(qualified: &str, err: RecipeRunError) -> Failure {
    match err {
        RecipeRunError::InvalidRecipe(e) => {
            refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()).into()
        }
        RecipeRunError::Script { step, detail } => refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!("recipe step {step:?}: {detail}"),
        )
        .into(),
        RecipeRunError::NotRunning { state, .. } => refused(
            reason::SW_MACHINE_NOT_RUNNING,
            format!("{qualified} is {state}, not running; start it with machine.start.v1 first"),
        )
        .into(),
        RecipeRunError::Provider { source, .. } => source.into(),
        RecipeRunError::InvalidLookupOutput { step, detail } => Failure::Refused(EffectError {
            code: Code::Failed,
            reason: sw_kernel_types::reason::SW_EFFECT_FAILED,
            message: format!(
                "recipe step {step:?} lookup exited 0 with unrecognized output: {detail}"
            ),
            chain: Vec::new(),
            retryable: false,
        }),
        RecipeRunError::StepFailed {
            step,
            attempts,
            status,
            stderr,
            evidence,
            fault_signature,
        } => {
            let structured = json!({
                "fault_signature": fault_signature,
                "step_evidence": evidence,
            });
            Failure::Refused(EffectError {
                code: Code::Failed,
                reason: sw_kernel_types::reason::SW_EFFECT_FAILED,
                message: format!(
                    "recipe step {step:?} failed after {attempts} attempt(s) (exit {status}): {stderr}; fault_signature={structured}"
                ),
                chain: Vec::new(),
                retryable: false,
            })
        }
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    workspace_dir: Option<&str>,
) -> Result<(), RegisterError> {
    let verb = RecipeRun {
        instances: instances.clone(),
        workspace_dir: workspace_dir.map(str::to_owned),
    };
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.leases = vec![crate::handlers::machine_lease(instances, RUN_TIMEOUT)];
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.timeout = RUN_TIMEOUT + SignedDuration::from_mins(5);
            o.publishes = vec!["operation".into()];
            o.evidence = true;
            o.interruptible = true;
        },
    ))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use jiff::Timestamp;
    use serde_json::Value;
    use sw_compute::{
        Allocation, Constraints, CoverageScope, ExecChunk, ExecSession, Executor, Factory,
        Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation, LookupContext,
        OperationContext, PageCoverage, Persistence, Platform, ProviderError, ProviderKind,
        Resource, ResourceGeneration, ResourceId, RunReply, RunRequest,
    };
    use sw_conditions::{READY_V1, RECIPE_V1};
    use sw_core::Composer;
    use sw_kernel_types::{
        CapabilityName, CoverageStatus, Disposition, Effect, EffectFuture, Observation,
        OperationId, ProviderClass, SchemaDoc,
    };
    use sw_verb::snapshot::DirectCall;

    use super::*;
    use crate::{ContextOptions, Settings, offered_with_context, register_with_context};

    #[derive(Debug)]
    struct TestInstance {
        calls: Mutex<Vec<(String, BTreeMap<String, String>)>>,
        fail_step: Mutex<bool>,
    }

    impl Inventory for TestInstance {
        fn observe<'a>(
            &'a self,
            _query: InventoryQuery,
        ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
            Box::pin(async {
                Ok(InventoryPage {
                    resources: vec![Resource {
                        id: ResourceId("m1".into()),
                        name: "m1".into(),
                        external_id: None,
                        state: MachineState::Running,
                        generation: ResourceGeneration(7),
                        platform: Platform {
                            os: "linux".into(),
                            arch: "amd64".into(),
                        },
                        memory_mib: Some(4096),
                        actions: sw_compute::LifecycleAction::both(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata: Default::default(),
                    }],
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

    impl Executor for TestInstance {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            let cmd = request.argv.join(" ");
            self.calls
                .lock()
                .expect("lock")
                .push((cmd.clone(), request.env));
            let (status, stdout, stderr) = if cmd.contains("check-done") {
                (0, b"{\"complete\": false}\n".to_vec(), Vec::new())
            } else if cmd.contains("flaky") {
                let mut fail = self.fail_step.lock().expect("lock");
                if *fail {
                    *fail = false;
                    (1, Vec::new(), b"temporary failure\n".to_vec())
                } else {
                    (0, b"recovered\n".to_vec(), Vec::new())
                }
            } else if cmd.contains("always-fail") {
                (23, Vec::new(), b"fatal recipe boom\n".to_vec())
            } else {
                (0, b"healthy\n".to_vec(), Vec::new())
            };
            Box::pin(async move {
                Ok(RunReply::Ran(ExecSession::replay([
                    ExecChunk::Stdout(stdout),
                    ExecChunk::Stderr(stderr),
                    ExecChunk::Exit(status),
                ])))
            })
        }

        fn reconcile<'a>(
            &'a self,
            _lookup: &'a LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "docker".into(),
                        native: json!({}),
                    },
                })
            })
        }
    }

    fn test_settings() -> Settings {
        Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        }
    }

    fn test_instance(held: Arc<TestInstance>) -> Instance {
        let mut instance = Instance::new(
            InstanceId::new("docker").expect("id"),
            &Factory {
                kind: ProviderKind::new("docker").expect("kind"),
                schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
                verbs: BTreeSet::new(),
                class: ProviderClass::EvidenceOnly,
                constraints: Constraints {
                    architectures: vec!["amd64".into()],
                    isolation: Isolation::Container,
                    persistence: Persistence::Persistent,
                    max_memory_mib: None,
                    allocation: Allocation::Enroll,
                    hosts: Vec::new(),
                    channel: false,
                },
                build: Arc::new(|_, _, _| unreachable!("test instance")),
            },
        );
        instance.inventory = Some(held.clone());
        instance.executor = Some(held);
        instance
    }

    #[test]
    fn recipe_verb_gates_on_recipe_runner_and_describes_itself_strictly() {
        let held = Arc::new(TestInstance {
            calls: Mutex::new(Vec::new()),
            fail_step: Mutex::new(false),
        });
        let settings = test_settings();
        let instance = test_instance(held);

        let default_offered =
            offered_with_context(&instance, &settings, &ContextOptions::default());
        assert!(!default_offered.iter().any(|c| c.as_str() == RUN));

        let enabled_opts = ContextOptions {
            recipe_runner: true,
            workspace_dir: Some("work".into()),
            idle_probe_ports: Some(Vec::new()),
        };
        let enabled_offered = offered_with_context(&instance, &settings, &enabled_opts);
        assert!(enabled_offered.iter().any(|c| c.as_str() == RUN));

        let mut no_exec = instance.clone();
        no_exec.executor = None;
        assert!(
            !offered_with_context(&no_exec, &settings, &enabled_opts)
                .iter()
                .any(|c| c.as_str() == RUN)
        );

        let mut composer = Composer::new();
        composer.instance(instance);
        register_with_context(&mut composer, &settings, &enabled_opts).expect("register");
        let composition = composer.compose(1).expect("compose");
        let decl = composition
            .registry
            .get(&CapabilityName::new(RUN).expect("cap"))
            .expect("machine.recipe.run.v1 registered");

        let use_when = decl.describe.use_when.as_deref().expect("use_when");
        assert!(use_when.starts_with("Never directly"), "{use_when}");
        assert!(!decl.describe.prerequisites.is_empty());
        let example = decl.describe.example.as_ref().expect("example");
        decl.input.check(example).expect("example validates");
        let properties: BTreeSet<String> = decl
            .input
            .value()
            .get("properties")
            .and_then(Value::as_object)
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default();
        let described: BTreeSet<String> = decl.describe.arguments.keys().cloned().collect();
        assert_eq!(properties, described);
    }

    #[tokio::test]
    async fn recipe_verb_executes_returns_evidence_conditions_and_fault_signature() {
        let held = Arc::new(TestInstance {
            calls: Mutex::new(Vec::new()),
            fail_step: Mutex::new(true),
        });
        let settings = test_settings();
        let opts = ContextOptions {
            recipe_runner: true,
            workspace_dir: Some("projects".into()),
            idle_probe_ports: None,
        };
        let mut composer = Composer::new();
        composer.instance(test_instance(held.clone()));
        register_with_context(&mut composer, &settings, &opts).expect("register");
        let composition = composer.compose(1).expect("compose");
        let decl = composition
            .registry
            .get(&CapabilityName::new(RUN).expect("cap"))
            .expect("decl");
        let Effect::IdempotentWrite(handler) = &decl.effect else {
            panic!("idempotent write expected");
        };

        let recipe_json = json!({
            "recipe": "personal-dev",
            "version": 1,
            "needs": {},
            "steps": [{
                "name": "setup",
                "class": "reconcilable_write",
                "run": {"argv": ["sh", "-c", "flaky"]},
                "lookup": {"argv": ["sh", "-c", "check-done"]},
                "restart_limit": 2
            }],
            "ready": [{
                "name": "app",
                "run": {"argv": ["sh", "-c", "echo ready"]}
            }]
        });
        let call = DirectCall::new(
            decl,
            OperationId::from_parts(Timestamp::UNIX_EPOCH, 10),
            json!({
                "machine": "docker/m1",
                "recipe": recipe_json,
                "env": {"CONTEXT_TOKEN": "ctx_only"}
            }),
        )
        .expect("direct call");
        let receipt = handler.execute(call.call()).await.expect("recipe succeeds");
        let out: serde_json::Map<String, Value> = receipt.output;
        assert_eq!(out["all_ready"], json!(true));
        assert_eq!(out["step_evidence"][0]["step"], json!("setup"));
        assert_eq!(out["step_evidence"][0]["attempts"], json!(2));
        assert_eq!(out["step_evidence"][0]["lookup_before_retry"], json!(true));
        let conditions = out["conditions"].as_array().expect("conditions array");
        assert!(conditions.iter().any(|c| {
            c.pointer("/condition/type").and_then(Value::as_str) == Some(READY_V1)
                && c["holds"] == "true"
        }));
        assert!(conditions.iter().any(|c| {
            c.pointer("/condition/type").and_then(Value::as_str) == Some(RECIPE_V1)
                && c["holds"] == "true"
        }));
        {
            let calls = held.calls.lock().expect("lock");
            assert!(calls.iter().any(|(_, env)| {
                env.get("CONTEXT_TOKEN").map(String::as_str) == Some("ctx_only")
                    && env.get("SOMEWHERE_WORKSPACE_DIR").map(String::as_str) == Some("projects")
                    && env.contains_key("SOMEWHERE_RECIPE_STEP_ATTEMPT_KEY")
            }));
        }

        // Failure emits structured fault_signature in the refusal message.
        let fail_call = DirectCall::new(
            decl,
            OperationId::from_parts(Timestamp::UNIX_EPOCH, 11),
            json!({
                "machine": "docker/m1",
                "recipe": {
                    "recipe": "broken",
                    "version": 1,
                    "needs": {},
                    "steps": [{
                        "name": "boom",
                        "class": "idempotent_write",
                        "run": {"argv": ["sh", "-c", "always-fail"]}
                    }]
                }
            }),
        )
        .expect("direct call");
        let err = handler
            .execute(fail_call.call())
            .await
            .expect_err("failing step must error");
        assert!(err.message.contains("fault_signature="), "{err:?}");
        assert!(err.message.contains("fatal recipe boom"), "{err:?}");
    }
}
