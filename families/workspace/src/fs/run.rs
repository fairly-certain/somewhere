//! `workspace.run.v1`: one command, or ordered steps, in a running machine without a login
//! shell, each with its exit code and timing. It takes no Lease unless the call asks for
//! `exclusive_write`, which takes the workspace's writer Lease so no edit or patch runs
//! beside it. It commits no step, so `workspace.revert.v1` cannot undo what it changed.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::workspace_fs::{ExecStep, StepResult, WarmExecRequest};
use sw_compute::{OperationContext, RunDir, SecretReader, SecretScrubber};
use sw_kernel_types::{EffectCall, RestartCount};
use sw_verb::{Described, NonReplayable, Plain, Ran, Verb};

use super::ansi::{filter_lines, strip_ansi, tail_lines};
use super::args::{RunArguments, RunStepArgument, seconds};
use super::out::RunOut;
use super::read::{RUNNING, SCOPE};
use super::{Reached, running};
use crate::failure::WorkspaceFailure;
use crate::{COMMAND_TIMEOUT, Instances, writer};

/// How long a run takes by default.
const RUN_TIMEOUT: SignedDuration = SignedDuration::from_mins(10);
/// Each step's output kept per stream by default, and at most.
pub(super) const OUTPUT_BYTES: u64 = 32 << 10;
const OUTPUT_CAP: u64 = 1 << 20;

/// Zero-dependency `join_all` over boxed futures, preserving input order.
type BoxedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type StepExecOutput = Result<(bool, Vec<StepResult>, u64), WorkspaceFailure>;

async fn join_all<T>(mut futs: Vec<BoxedFuture<'_, T>>) -> Vec<T> {
    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    let mut remaining = futs.len();
    poll_fn(|cx| {
        for (i, fut) in futs.iter_mut().enumerate() {
            if results[i].is_none()
                && let Poll::Ready(val) = fut.as_mut().poll(cx)
            {
                results[i] = Some(val);
                remaining -= 1;
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    results.into_iter().map(Option::unwrap).collect()
}

/// Per-step output filter overrides; `None` inherits the call-level `StepExecution` default.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct StepFilterOverride {
    pub(super) strip_ansi: Option<bool>,
    pub(super) omit_stderr_on_success: Option<bool>,
}

/// Parameters shared by `workspace.run.v1` and `workspace.patch.v1`'s post-patch `verify`.
pub(super) struct StepExecution {
    pub(super) root: RunDir,
    pub(super) steps: Vec<ExecStep>,
    pub(super) stop_on_error: Option<bool>,
    pub(super) parallel: bool,
    pub(super) strip_ansi: bool,
    /// Trailing lines kept of each step's stdout, all when none.
    pub(super) stdout_tail_lines: Option<usize>,
    /// Trailing lines kept of each step's stderr, all when none.
    pub(super) stderr_tail_lines: Option<usize>,
    /// Clear the stderr of a step that exited 0 and did not time out.
    pub(super) omit_stderr_on_success: bool,
    /// Optional per-step overrides aligned by index with `steps`.
    pub(super) step_filters: Vec<StepFilterOverride>,
    /// Optional `|`-separated case-insensitive substring filter applied to stdout/stderr.
    pub(super) grep: Option<String>,
    /// Neighbouring lines kept around each `grep` match.
    pub(super) context_lines: usize,
    pub(super) env: BTreeMap<String, String>,
    pub(super) max_output_bytes: u64,
    pub(super) timeout: SignedDuration,
}

/// Outcome of executing one or more workspace steps.
pub(super) struct ExecutedSteps {
    pub(super) ok: bool,
    pub(super) exit_code: i64,
    pub(super) steps: Vec<StepResult>,
    pub(super) duration_ms: u64,
}

/// Derives a distinct [`OperationContext`] (and therefore distinct `AttemptKey` / `cx.key`)
/// for each concurrent step of a `parallel: true` run so external providers whose detached
/// runners or HTTP idempotency keys are keyed by `cx.key` never collide across sibling steps.
fn parallel_step_op(op: &OperationContext, index: usize) -> OperationContext {
    if index == 0 {
        return op.clone();
    }
    let mut attempt = op.attempt;
    let offset = u32::try_from(index).unwrap_or(u32::MAX);
    attempt.restart = RestartCount::new(
        attempt
            .restart
            .get()
            .saturating_mul(1024)
            .saturating_add(offset),
    );
    OperationContext::new(
        attempt,
        op.daemon.clone(),
        op.capability.clone(),
        op.deadline,
    )
}

/// Runs `exec.steps` sequentially or concurrently over `reached.fs.warm_exec`, applies ANSI
/// stripping, optional clearing of a passing step's stderr and per-stream tail-line capping,
/// and computes an accurate `exit_code` (0 on success, else the first failing step's exit
/// code).
pub(super) async fn execute_steps(
    reached: &Reached,
    op: &OperationContext,
    exec: StepExecution,
) -> Result<ExecutedSteps, WorkspaceFailure> {
    let (mut steps, ok, duration_ms) = if exec.parallel && exec.steps.len() > 1 {
        let mut futs: Vec<BoxedFuture<'_, StepExecOutput>> = Vec::with_capacity(exec.steps.len());
        for (index, step) in exec.steps.into_iter().enumerate() {
            let step_op = parallel_step_op(op, index);
            let request = WarmExecRequest {
                machine: reached.name.clone(),
                root: exec.root.clone(),
                steps: vec![step],
                stop_on_error: Some(true),
                env: exec.env.clone(),
                step_timeout: None,
                max_output_bytes: Some(exec.max_output_bytes),
                timeout: exec.timeout,
            };
            futs.push(Box::pin(async move {
                let reply = running(
                    &reached.machine,
                    reached.fs.warm_exec(&step_op, request).await?,
                )?;
                Ok((reply.ok, reply.steps, reply.duration_ms))
            }));
        }
        let replies = join_all(futs).await;
        let mut all_ok = true;
        let mut combined = Vec::with_capacity(replies.len());
        let mut max_ms = 0u64;
        for res in replies {
            let (step_ok, step_list, step_ms) = res?;
            all_ok &= step_ok;
            max_ms = max_ms.max(step_ms);
            combined.extend(step_list);
        }
        (combined, all_ok, max_ms)
    } else {
        let request = WarmExecRequest {
            machine: reached.name.clone(),
            root: exec.root,
            steps: exec.steps,
            stop_on_error: exec.stop_on_error,
            env: exec.env,
            step_timeout: None,
            max_output_bytes: Some(exec.max_output_bytes),
            timeout: exec.timeout,
        };
        let reply = running(&reached.machine, reached.fs.warm_exec(op, request).await?)?;
        (reply.steps, reply.ok, reply.duration_ms)
    };

    for (idx, step) in steps.iter_mut().enumerate() {
        let overrides = exec.step_filters.get(idx).copied().unwrap_or_default();
        let do_strip_ansi = overrides.strip_ansi.unwrap_or(exec.strip_ansi);
        let do_omit_stderr = overrides
            .omit_stderr_on_success
            .unwrap_or(exec.omit_stderr_on_success);
        if do_strip_ansi {
            step.stdout = strip_ansi(&step.stdout);
            step.stderr = strip_ansi(&step.stderr);
        }
        if do_omit_stderr && step.exit_code == 0 && !step.timed_out {
            step.stderr.clear();
            step.stderr_truncated = false;
        }
        if let Some(ref pattern) = exec.grep {
            if !step.stdout.is_empty() {
                step.stdout = filter_lines(&step.stdout, pattern, exec.context_lines);
            }
            if !step.stderr.is_empty() {
                step.stderr = filter_lines(&step.stderr, pattern, exec.context_lines);
            }
        }
        if let Some(limit) = exec.stdout_tail_lines {
            step.stdout = tail_lines(&step.stdout, limit);
        }
        if let Some(limit) = exec.stderr_tail_lines {
            step.stderr = tail_lines(&step.stderr, limit);
        }
    }

    let exit_code = if ok {
        0
    } else {
        steps
            .iter()
            .find(|s| s.exit_code != 0)
            .map_or(-1, |s| s.exit_code)
    };

    Ok(ExecutedSteps {
        ok,
        exit_code,
        steps,
        duration_ms,
    })
}

/// `workspace.run.v1`.
pub(crate) struct Run {
    pub(crate) instances: Instances,
    pub(crate) secrets: Option<Arc<dyn SecretReader>>,
}

impl Verb for Run {
    const NAME: &'static str = "workspace.run.v1";
    type Input = RunArguments;
    type Output = RunOut;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Run a command, or ordered or parallel steps such as typecheck, lint and test, in a running machine without a login shell, answering each step's exit code, clean output and time.",
            "Building, testing or checking guest code; parallel: true runs independent verification steps concurrently, and exclusive_write: true keeps every other writer out while it runs.",
        )
        .avoid_when("Editing files, which is workspace.patch.v1: a run's changes cannot be reverted.")
        .prerequisite(RUNNING, None)
        .example(json!({"machine": "firecracker/int-9313", "repository": "frontends/frontend",
            "parallel": true,
            "steps": [{"command": ["pnpm", "typecheck"]}, {"command": ["pnpm", "lint"]}]}))
        .arguments(
            &[
                &SCOPE[..],
                &[
                    ("repositories", "Further repositories the workspace spans."),
                    ("command", "One argument vector to run, never a shell string."),
                    (
                        "steps",
                        "Instead of command, steps: each a command, with env, timeout_seconds and a directory under the scope.",
                    ),
                    ("stop_on_error", "True by default: stop at the first step that fails (ignored when parallel is true)."),
                    ("parallel", "False by default: when true, run all steps concurrently and return their results in input order."),
                    ("strip_ansi", "True by default: strip ANSI escape codes and carriage-return progress redraws from stdout and stderr."),
                    ("tail_lines", "Optional maximum trailing lines kept per stream on each step."),
                    ("stdout_tail_lines", "Trailing stdout lines kept on each step; tail_lines when absent."),
                    ("stderr_tail_lines", "Trailing stderr lines kept on each step; tail_lines when absent."),
                    (
                        "omit_stderr_on_success",
                        "True by default: drop the stderr of a step that exits 0, keeping its stdout, so warnings from a passing step do not crowd the answer.",
                    ),
                    (
                        "grep",
                        "Optional case-insensitive substring filter (separate alternatives with '|', e.g. 'not ok|FAIL|Error') to keep only matching lines and surrounding context before tail capping.",
                    ),
                    (
                        "context_lines",
                        "Lines of context kept on each side of every grep match (default 2, max 20).",
                    ),
                    ("env", "Variables added to every step's environment."),
                    (
                        "secrets",
                        "Map of ENV_VAR -> named secret binding (from sw://views/secrets_bindings) resolved on the host, injected into step env, and scrubbed from returned stdout/stderr.",
                    ),
                    ("timeout_seconds", "The whole run's limit: 600 by default, 1200 at most."),
                    ("max_output_bytes", "Output kept per stream and step: 32768 by default."),
                    (
                        "exclusive_write",
                        "Hold the workspace's writer Lease while it runs, as an edit does.",
                    ),
                ],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        arguments: RunArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<RunOut>, WorkspaceFailure> {
        let scope = arguments.scope();
        let root = scope.dir()?;
        if arguments.exclusive_write {
            writer(&call)?;
        }
        let (steps, step_filters) = match (arguments.command.is_empty(), arguments.steps.is_empty())
        {
            (false, true) => (
                vec![
                    RunStepArgument {
                        command: arguments.command,
                        env: BTreeMap::new(),
                        timeout_seconds: None,
                        directory: None,
                        strip_ansi: None,
                        omit_stderr_on_success: None,
                    }
                    .step(COMMAND_TIMEOUT)?,
                ],
                Vec::new(),
            ),
            (true, false) => {
                let mut filters = Vec::with_capacity(arguments.steps.len());
                let mut steps = Vec::with_capacity(arguments.steps.len());
                for s in arguments.steps {
                    filters.push(StepFilterOverride {
                        strip_ansi: s.strip_ansi,
                        omit_stderr_on_success: s.omit_stderr_on_success,
                    });
                    steps.push(s.step(COMMAND_TIMEOUT)?);
                }
                (steps, filters)
            }
            (true, true) => return Err(WorkspaceFailure::NoCommand),
            (false, false) => {
                return Err(WorkspaceFailure::Arguments(
                    "name command or steps, not both".into(),
                ));
            }
        };
        let reached = self.instances.fs(&scope)?;
        let count = steps.len();
        let op = OperationContext::of(&call, None);
        let lines = |n: Option<u64>| {
            n.or(arguments.tail_lines)
                .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
        };
        let stdout_tail_lines = lines(arguments.stdout_tail_lines);
        let stderr_tail_lines = lines(arguments.stderr_tail_lines);
        let grep = match arguments.grep {
            Some(pattern) => {
                if pattern.split('|').all(|p| p.trim().is_empty()) {
                    return Err(WorkspaceFailure::Arguments(
                        "grep must contain at least one non-empty pattern".into(),
                    ));
                }
                Some(pattern)
            }
            None => None,
        };
        let context_lines =
            usize::try_from(arguments.context_lines.unwrap_or(2).min(20)).unwrap_or(2);
        let mut env = arguments.env;
        let mut scrubber = SecretScrubber::new();
        if !arguments.secrets.is_empty() {
            let Some(reader) = &self.secrets else {
                return Err(WorkspaceFailure::Arguments(
                    "secret bindings are not configured on this daemon".into(),
                ));
            };
            let ctx = call.context.as_str();
            for (var_name, binding_name) in &arguments.secrets {
                let resolved = reader
                    .resolve_binding(ctx, binding_name.trim(), None)
                    .await
                    .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))?;
                let val = resolved.bytes.as_str().map_err(|_| {
                    WorkspaceFailure::Arguments(format!(
                        "secret binding {binding_name:?} is not valid UTF-8"
                    ))
                })?;
                scrubber.add_secret(&resolved.bytes);
                env.insert(var_name.clone(), val.to_owned());
            }
        }
        let mut executed = execute_steps(
            &reached,
            &op,
            StepExecution {
                root,
                steps,
                stop_on_error: arguments.stop_on_error,
                parallel: arguments.parallel,
                strip_ansi: arguments.strip_ansi,
                stdout_tail_lines,
                stderr_tail_lines,
                omit_stderr_on_success: arguments.omit_stderr_on_success,
                step_filters,
                grep,
                context_lines,
                env,
                max_output_bytes: arguments
                    .max_output_bytes
                    .unwrap_or(OUTPUT_BYTES)
                    .min(OUTPUT_CAP),
                timeout: seconds(arguments.timeout_seconds, RUN_TIMEOUT, COMMAND_TIMEOUT),
            },
        )
        .await?;
        if !scrubber.is_empty() {
            for step in &mut executed.steps {
                step.stdout = scrubber.scrub(&step.stdout);
                step.stderr = scrubber.scrub(&step.stderr);
            }
        }
        let exit_code = executed.exit_code;
        let mode = if arguments.parallel && count > 1 {
            " in parallel"
        } else {
            ""
        };
        let summary = if executed.ok {
            format!(
                "Ran {} of {count} steps{mode} in {} on {}; every one exited 0 in {} ms.",
                executed.steps.len(),
                scope.label(),
                reached.machine,
                executed.duration_ms
            )
        } else {
            format!(
                "Ran {} of {count} steps{mode} in {} on {}; first failure exited {exit_code}.",
                executed.steps.len(),
                scope.label(),
                reached.machine
            )
        };
        let native = json!({"ok": executed.ok, "steps": executed.steps.len(), "parallel": arguments.parallel});
        let output = RunOut {
            machine: reached.machine,
            root: scope.label(),
            ok: executed.ok,
            exit_code,
            steps: executed.steps,
            duration_ms: executed.duration_ms,
        };
        Ok(Ran::new(output, native, summary))
    }
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::{CapabilityName, DaemonIdentity, OperationId};

    use super::*;

    #[test]
    fn parallel_steps_get_distinct_attempt_keys_preserving_operation_and_fence() {
        let now = "2026-11-26T19:00:00Z".parse().expect("ts");
        let base = OperationContext::unleased(
            OperationId::from_parts(now, 42),
            DaemonIdentity::alone("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().expect("id")),
            CapabilityName::new("workspace.run.v1").expect("cap"),
            None,
        );
        let op0 = parallel_step_op(&base, 0);
        let op1 = parallel_step_op(&base, 1);
        let op2 = parallel_step_op(&base, 2);
        assert_eq!(op0.key, base.key);
        assert_ne!(op0.key, op1.key);
        assert_ne!(op1.key, op2.key);
        assert_ne!(op0.key, op2.key);
        assert_eq!(op1.attempt.operation, base.attempt.operation);
        assert_eq!(op1.attempt.fence, base.attempt.fence);
    }
}
