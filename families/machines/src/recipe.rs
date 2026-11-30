//! Generic declarative recipe interpreter over compute's [`Executor`] verb
//! (docs/proposals/forge/core-platform/facts-and-offers.md, F4).
//!
//! Runs a validated [`Recipe`] step by step inside a running guest, checking `lookup` before
//! executing or retrying `reconcilable_write` steps, running each `ready` check, and emitting
//! checked `recipe.v1` and `ready.v1` [`ConditionRow`]s pinned to the recipe's digest.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{Executor, OperationContext, ProviderError, RunOutput, RunReply, RunRequest};
use sw_conditions::{
    Condition, ConditionError, ConditionEvidence, ConditionObserver, ConditionRow, DEFAULT_SCOPE,
    Holds, READY_V1, RECIPE_V1, Recipe, RecipeCommand, parse_recipe_timeout,
};

/// Loads optional `stdin` script files referenced by recipe steps or ready checks.
pub trait RecipeSource: Send + Sync {
    fn read_stdin(&self, path: &str) -> Result<Vec<u8>, String>;
}

/// In-memory script table for tests and embedded recipes.
#[derive(Debug, Default, Clone)]
pub struct MemoryRecipeSource {
    pub files: BTreeMap<String, Vec<u8>>,
}

impl MemoryRecipeSource {
    pub fn with_script(mut self, name: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        self.files.insert(name.into(), body.into());
        self
    }
}

impl RecipeSource for MemoryRecipeSource {
    fn read_stdin(&self, path: &str) -> Result<Vec<u8>, String> {
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| format!("recipe script {path:?} not found"))
    }
}

/// Directory-backed recipe script source rooted at a recipe directory.
#[derive(Debug, Clone)]
pub struct DirRecipeSource {
    root: PathBuf,
}

impl DirRecipeSource {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }
}

impl RecipeSource for DirRecipeSource {
    fn read_stdin(&self, rel: &str) -> Result<Vec<u8>, String> {
        let candidate = Path::new(rel);
        if candidate.is_absolute()
            || candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "recipe script path {rel:?} must be relative and stay inside the recipe directory"
            ));
        }
        std::fs::read(self.root.join(candidate))
            .map_err(|e| format!("reading recipe script {rel:?}: {e}"))
    }
}

/// Outcome of one step inside a recipe run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum StepOutcome {
    SkippedComplete,
    Executed { attempts: u32 },
}

/// Execution summary for one recipe step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReport {
    pub name: String,
    pub class: String,
    pub outcome: StepOutcome,
}

/// Structured fault signature emitted when a recipe step or readiness check fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultSignature {
    pub capability: String,
    pub step: String,
    pub class: String,
    pub exit_status: i32,
    pub attempts: u32,
    pub stderr_tail: String,
    pub signature: String,
}

/// Typed per-step recovery evidence recorded during recipe execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecoveryEvidence {
    pub step: String,
    pub class: String,
    pub attempts: u32,
    pub exit_status: i32,
    pub stderr_tail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_signature: Option<FaultSignature>,
    pub lookup_before_retry: bool,
}

/// Outcome of one readiness check after recipe steps finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyReport {
    pub name: String,
    pub holds: bool,
    pub evidence: String,
}

/// Full report of applying a recipe to a guest machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeRunReport {
    pub machine: String,
    pub recipe: String,
    pub recipe_digest: String,
    pub steps: Vec<StepReport>,
    pub step_evidence: Vec<StepRecoveryEvidence>,
    pub ready: Vec<ReadyReport>,
    pub all_ready: bool,
    pub conditions: Vec<ConditionRow>,
}

/// Why a recipe run failed.
#[derive(Debug, thiserror::Error)]
pub enum RecipeRunError {
    #[error(transparent)]
    InvalidRecipe(#[from] ConditionError),
    #[error("recipe script error for step {step:?}: {detail}")]
    Script { step: String, detail: String },
    #[error("guest {machine:?} is not running ({state})")]
    NotRunning { machine: String, state: String },
    #[error("provider execution error on step {step:?}: {source}")]
    Provider {
        step: String,
        #[source]
        source: ProviderError,
    },
    #[error("recipe step {step:?} lookup exited 0 with unrecognized output: {detail}")]
    InvalidLookupOutput { step: String, detail: String },
    #[error("recipe step {step:?} failed after {attempts} attempt(s) (exit {status}): {stderr}")]
    StepFailed {
        step: String,
        attempts: u32,
        status: i32,
        stderr: String,
        evidence: Vec<StepRecoveryEvidence>,
        fault_signature: Box<FaultSignature>,
    },
}

/// Context passed into [`execute_recipe`].
#[derive(Debug, Clone)]
pub struct RecipeRunContext {
    pub machine: String,
    pub resource_generation: u64,
    pub daemon: String,
    pub operation: String,
    pub instance: String,
    pub env: BTreeMap<String, String>,
    pub now: Timestamp,
}

fn clip_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

struct StepTarget<'a> {
    executor: &'a dyn Executor,
    op: &'a OperationContext,
    ctx: &'a RecipeRunContext,
    source: &'a dyn RecipeSource,
}

async fn run_command(
    target: &StepTarget<'_>,
    step_name: &str,
    attempt: u32,
    cmd: &RecipeCommand,
    timeout: SignedDuration,
) -> Result<RunOutput, RecipeRunError> {
    let mut req = RunRequest::home(&target.ctx.machine, cmd.argv.iter().cloned(), timeout);
    req.env = target.ctx.env.clone();
    req.env
        .entry("SOMEWHERE_RECIPE_STEP".into())
        .or_insert_with(|| step_name.to_owned());
    req.env
        .entry("SOMEWHERE_RECIPE_STEP_ATTEMPT".into())
        .or_insert_with(|| attempt.to_string());
    req.env
        .entry("SOMEWHERE_RECIPE_STEP_ATTEMPT_KEY".into())
        .or_insert_with(|| format!("{}:{step_name}:{attempt}", target.op.key));
    if let Some(stdin_path) = &cmd.stdin {
        let bytes =
            target
                .source
                .read_stdin(stdin_path)
                .map_err(|detail| RecipeRunError::Script {
                    step: step_name.to_owned(),
                    detail,
                })?;
        req.stdin = Some(bytes);
    }
    match target
        .executor
        .run(target.op, req)
        .await
        .map_err(|source| RecipeRunError::Provider {
            step: step_name.to_owned(),
            source,
        })? {
        RunReply::Ran(session) => {
            session
                .output()
                .await
                .map_err(|source| RecipeRunError::Provider {
                    step: step_name.to_owned(),
                    source,
                })
        }
        RunReply::NotRunning { state } => Err(RecipeRunError::NotRunning {
            machine: target.ctx.machine.clone(),
            state: format!("{state:?}"),
        }),
    }
}

/// Interprets a `reconcilable_write` step's `lookup` command output, failing loud when
/// exit 0 produces empty or unrecognized stdout rather than silently treating it as absent.
pub fn lookup_reports_complete(step: &str, out: &RunOutput) -> Result<bool, RecipeRunError> {
    if !out.succeeded() {
        return Ok(false);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(RecipeRunError::InvalidLookupOutput {
            step: step.to_owned(),
            detail: "empty stdout on exit 0; lookup must print \"complete\", \"incomplete\", \"absent\", or JSON {\"complete\": bool} / {\"state\": \"complete\"|\"absent\"|\"pending\"}".into(),
        });
    }
    if trimmed == "complete" {
        return Ok(true);
    }
    if matches!(trimmed, "incomplete" | "absent") {
        return Ok(false);
    }
    let val = serde_json::from_str::<Value>(trimmed).map_err(|_| {
        RecipeRunError::InvalidLookupOutput {
            step: step.to_owned(),
            detail: format!(
                "expected \"complete\", \"incomplete\", \"absent\", or JSON object, got {:?}",
                clip_tail(trimmed, 160)
            ),
        }
    })?;
    if let Some(complete) = val.get("complete") {
        return complete
            .as_bool()
            .ok_or_else(|| RecipeRunError::InvalidLookupOutput {
                step: step.to_owned(),
                detail: format!("JSON field \"complete\" must be a boolean, got {complete}"),
            });
    }
    if let Some(state) = val.get("state") {
        return match state.as_str() {
            Some("complete") => Ok(true),
            Some("absent" | "pending" | "incomplete") => Ok(false),
            _ => Err(RecipeRunError::InvalidLookupOutput {
                step: step.to_owned(),
                detail: format!(
                    "JSON field \"state\" must be \"complete\", \"absent\", \"pending\", or \"incomplete\", got {state}"
                ),
            }),
        };
    }
    Err(RecipeRunError::InvalidLookupOutput {
        step: step.to_owned(),
        detail: format!(
            "JSON lookup payload must contain boolean \"complete\" or string \"state\", got {:?}",
            clip_tail(trimmed, 160)
        ),
    })
}

/// Executes a validated [`Recipe`] over `executor` on a running guest, checking `lookup`
/// before running/retrying `reconcilable_write` steps, running all `ready` checks, and
/// emitting checked `recipe.v1` and `ready.v1` [`ConditionRow`]s.
pub async fn execute_recipe(
    executor: &dyn Executor,
    op: &OperationContext,
    recipe: &Recipe,
    source: &dyn RecipeSource,
    ctx: &RecipeRunContext,
) -> Result<RecipeRunReport, RecipeRunError> {
    recipe.validate()?;
    let recipe_digest = recipe.digest()?;
    let scope = if recipe.scope.is_empty() {
        DEFAULT_SCOPE
    } else {
        recipe.scope.as_str()
    };

    let target = StepTarget {
        executor,
        op,
        ctx,
        source,
    };
    let mut step_reports = Vec::with_capacity(recipe.steps.len());
    let mut step_evidence = Vec::with_capacity(recipe.steps.len());
    for step in &recipe.steps {
        let timeout = parse_recipe_timeout(step.timeout.as_deref(), 600);
        let max_attempts = step.restart_limit.unwrap_or(0).saturating_add(1);
        let lookup_before_retry = step.class == "reconcilable_write" && step.lookup.is_some();
        let mut completed_via_lookup = false;
        let mut attempts = 0_u32;
        let mut last_status = 0_i32;
        let mut last_stderr = String::new();

        for attempt in 1..=max_attempts {
            if step.class == "reconcilable_write"
                && let Some(lookup) = &step.lookup
            {
                let out = run_command(
                    &target,
                    &step.name,
                    attempt,
                    lookup,
                    SignedDuration::from_secs(60),
                )
                .await?;
                if lookup_reports_complete(&step.name, &out)? {
                    completed_via_lookup = true;
                    break;
                }
            }
            attempts = attempt;
            let out = run_command(&target, &step.name, attempt, &step.run, timeout).await?;
            if out.succeeded() {
                last_status = 0;
                break;
            }
            last_status = out.status;
            last_stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        }

        if completed_via_lookup {
            step_reports.push(StepReport {
                name: step.name.clone(),
                class: step.class.clone(),
                outcome: StepOutcome::SkippedComplete,
            });
            step_evidence.push(StepRecoveryEvidence {
                step: step.name.clone(),
                class: step.class.clone(),
                attempts: 0,
                exit_status: 0,
                stderr_tail: String::new(),
                fault_signature: None,
                lookup_before_retry,
            });
        } else if last_status == 0 {
            step_reports.push(StepReport {
                name: step.name.clone(),
                class: step.class.clone(),
                outcome: StepOutcome::Executed { attempts },
            });
            step_evidence.push(StepRecoveryEvidence {
                step: step.name.clone(),
                class: step.class.clone(),
                attempts,
                exit_status: 0,
                stderr_tail: String::new(),
                fault_signature: None,
                lookup_before_retry,
            });
        } else {
            let stderr_tail = clip_tail(&last_stderr, 512);
            let fault_signature = FaultSignature {
                capability: op.capability.to_string(),
                step: step.name.clone(),
                class: step.class.clone(),
                exit_status: last_status,
                attempts,
                stderr_tail: stderr_tail.clone(),
                signature: format!(
                    "{}:{}:{}:exit={last_status}",
                    op.capability, step.name, step.class
                ),
            };
            step_evidence.push(StepRecoveryEvidence {
                step: step.name.clone(),
                class: step.class.clone(),
                attempts,
                exit_status: last_status,
                stderr_tail: stderr_tail.clone(),
                fault_signature: Some(fault_signature.clone()),
                lookup_before_retry,
            });
            return Err(RecipeRunError::StepFailed {
                step: step.name.clone(),
                attempts,
                status: last_status,
                stderr: last_stderr,
                evidence: step_evidence,
                fault_signature: Box::new(fault_signature),
            });
        }
    }

    let mut ready_reports = Vec::with_capacity(recipe.ready.len());
    let mut conditions = Vec::with_capacity(recipe.ready.len() + 1);
    let mut all_ready = true;
    let ready_stale = ctx.now.checked_add(SignedDuration::from_mins(5)).ok();

    for check in &recipe.ready {
        let out = run_command(
            &target,
            &check.name,
            1,
            &check.run,
            SignedDuration::from_secs(60),
        )
        .await?;
        let holds = out.succeeded();
        if !holds {
            all_ready = false;
        }
        let evidence = if holds {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if stdout.is_empty() {
                format!("ready check {} passed", check.name)
            } else {
                stdout
            }
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if stderr.is_empty() {
                format!("ready check {} exited {}", check.name, out.status)
            } else {
                stderr
            }
        };
        let cond = Condition::new(
            READY_V1,
            BTreeMap::from([
                ("machine".into(), json!(ctx.machine)),
                ("check".into(), json!(check.name)),
            ]),
            scope,
        )?;
        conditions.push(ConditionRow {
            scope: scope.to_owned(),
            condition: cond,
            holds: if holds { Holds::True } else { Holds::False },
            observer: ConditionObserver {
                daemon: ctx.daemon.clone(),
                operation: ctx.operation.clone(),
                kind: "recipe".into(),
                instance: ctx.instance.clone(),
            },
            observed_generation: ctx.resource_generation,
            at: ctx.now,
            stale_at: ready_stale,
            evidence: vec![ConditionEvidence {
                kind: "guest-command".into(),
                selector: "stdout".into(),
                summary: evidence.clone(),
            }],
            access: None,
        });
        ready_reports.push(ReadyReport {
            name: check.name.clone(),
            holds,
            evidence,
        });
    }

    let recipe_cond = Condition::new(
        RECIPE_V1,
        BTreeMap::from([
            ("machine".into(), json!(ctx.machine)),
            ("recipe".into(), json!(recipe.recipe)),
            ("recipe_generation".into(), json!(recipe_digest)),
        ]),
        scope,
    )?;
    conditions.push(ConditionRow {
        scope: scope.to_owned(),
        condition: recipe_cond,
        holds: Holds::True,
        observer: ConditionObserver {
            daemon: ctx.daemon.clone(),
            operation: ctx.operation.clone(),
            kind: "recipe".into(),
            instance: ctx.instance.clone(),
        },
        observed_generation: ctx.resource_generation,
        at: ctx.now,
        stale_at: None,
        evidence: vec![ConditionEvidence {
            kind: "recipe-steps".into(),
            selector: "summary".into(),
            summary: format!(
                "recipe {} applied ({} step(s), all_ready={all_ready})",
                recipe.recipe,
                step_reports.len()
            ),
        }],
        access: None,
    });

    Ok(RecipeRunReport {
        machine: ctx.machine.clone(),
        recipe: recipe.recipe.clone(),
        recipe_digest,
        steps: step_reports,
        step_evidence,
        ready: ready_reports,
        all_ready,
        conditions,
    })
}
