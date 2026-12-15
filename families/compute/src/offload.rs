//! `offload.run.v1`: daemon-owned durable `Composite` offload orchestrator.
//!
//! Coordinates `compute.advise.v1` -> `placement.plan.v1` -> `placement.apply.v1` ->
//! optional ephemeral `machine.create.v1` -> `machine.exec.v1` (one or more shards) ->
//! guaranteed `machine.delete.v1` (when ephemeral & `!keep`) + `placement.release.v1` (when `!keep`)
//! on success, failure, and cancellation so remote sandboxes and spend reservations never leak.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel_types::{ChildOutcome, EffectCall, TerminalKind};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::Family;
use crate::advise::sanitize_command_head;
use crate::advise_types::AdviseMode;
use crate::allowance::DEFAULT_LEASE_MINUTES;
use crate::failure::ComputeFailure;
use crate::offload_artifacts::{
    OffloadArtifact, collect_verified_artifacts, is_hash_artifacts_key,
};
use crate::offload_capture::{is_capture_artifacts_key, merge_captured_artifacts};
use crate::offload_cleanup_admission::{checked, machines_listed};
use crate::offload_plan::{
    KEY_ADVISE, KEY_CLEANUP, KEY_RESERVE, is_cleanup_machine_key, is_create_key, is_execute_key,
};
use crate::requirements::ResidencyAsked;

/// Input arguments for internal `offload.cleanup.v1` cancellation teardown composite.
/// Admission holds `machines` to the ephemeral sandboxes of `placement` on `instance`
/// ([`crate::offload_cleanup_admission`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct OffloadCleanupArguments {
    pub(crate) instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) owner: Option<String>,
    pub(crate) placement: String,
    #[schemars(length(min = 1))]
    pub(crate) machines: Vec<String>,
}

/// Settled output of internal `offload.cleanup.v1`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct OffloadCleanupOutput {
    pub(crate) instance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    pub(crate) placement: String,
    /// The ephemeral machines the cleanup deleted.
    pub(crate) machines: Vec<String>,
    pub(crate) released: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) steps: Vec<OffloadStepSummary>,
}

/// Input arguments for `offload.run.v1`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct OffloadRunArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) workload: Option<String>,
    #[serde(default)]
    pub(crate) command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) checkout_dir: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::positive")]
    pub(crate) timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "AdviseMode")]
    pub(crate) mode: Option<AdviseMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::positive")]
    pub(crate) memory_mib: Option<u64>,
    #[serde(default)]
    pub(crate) tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::positive")]
    pub(crate) shards: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::positive")]
    pub(crate) lease_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) allow_payg: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::schema::budget")]
    pub(crate) budget_per_hour: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "ResidencyAsked")]
    pub(crate) residency: Option<ResidencyAsked>,
    #[serde(default)]
    pub(crate) keep: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    #[expect(
        dead_code,
        reason = "retained in wire schema for backwards compatibility; placement.apply.v1 derives spend scope server-side"
    )]
    pub(crate) spend_scope: Option<String>,
}

/// Summary of one child step executed by `offload.run.v1`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct OffloadStepSummary {
    pub(crate) key: String,
    pub(crate) capability: String,
    pub(crate) operation: String,
    pub(crate) state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<i32>,
}

/// Structured output of `offload.run.v1`.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct OffloadRunOutput {
    pub(crate) decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) workload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) command_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) billing_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) placement: Option<String>,
    pub(crate) shards: u32,
    pub(crate) lease_minutes: u32,
    pub(crate) keep: bool,
    pub(crate) released: bool,
    pub(crate) needs_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) exit_status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next_action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) output_artifacts: Vec<OffloadArtifact>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) steps: Vec<OffloadStepSummary>,
}

/// `offload.run.v1`.
#[derive(Debug)]
pub(crate) struct OffloadRun {
    pub(crate) family: Arc<Family>,
}

impl Verb for OffloadRun {
    const NAME: &'static str = "offload.run.v1";
    type Input = OffloadRunArguments;
    type Output = OffloadRunOutput;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Run a self-contained or declared .somewhere/workloads.yaml workload locally or on a remote sandbox with atomic spend reservation and guaranteed teardown.",
            "Run a self-contained command, sharded workload, or declared .somewhere/workloads.yaml task with zero leaked sandboxes.",
        )
        .avoid_when("You only want routing advice (call compute.advise.v1), or you need to sync a local git checkout to a remote sandbox (use `sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down`).")
        .prerequisite(
            "providers observed",
            Some("Check sw://views/compute-brief or compute.advise.v1."),
        )
        .example(json!({
            "workload": "rust-check",
            "command": ["cargo", "test", "--locked"],
            "mode": "auto",
            "shards": 1,
            "lease_minutes": 15,
            "allow_payg": false,
            "keep": false
        }))
        .arguments(&[
            ("workload", "Workload label."),
            ("command", "Command argv to run."),
            ("cwd", "Working directory for command execution."),
            (
                "checkout_dir",
                "Optional workspace checkout root directory for relative cwd and artifact resolution.",
            ),
            ("env", "Environment variables merged into command execution."),
            ("timeout_seconds", "Command timeout in seconds."),
            (
                "artifacts",
                "Declared relative output artifact paths to hash before teardown.",
            ),
            ("instance", "Provider instance override."),
            ("mode", "auto, local, or remote."),
            ("memory_mib", "Memory in MiB."),
            ("tags", "Required snapshot/toolchain tags."),
            ("shards", "Parallel shard count (default 1)."),
            ("lease_minutes", "Lease minutes (default 15)."),
            ("allow_payg", "Allow PAYG spend (default false)."),
            ("budget_per_hour", "Max hourly spend."),
            ("residency", "Data-residency zone."),
            ("keep", "Keep sandbox/reservation after run."),
            ("machine", "Bound target (<instance>/<machine>)."),
            ("spend_scope", "Deprecated; derived server-side."),
        ])
    }

    async fn run(
        &self,
        args: OffloadRunArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<OffloadRunOutput>, ComputeFailure> {
        let _ = &self.family;
        let shards = args.shards.unwrap_or(1).max(1);
        let lease_minutes = args.lease_minutes.unwrap_or(DEFAULT_LEASE_MINUTES).max(1);
        let command_head = sanitize_command_argv(&args.command);
        let advise = child(call.children, KEY_ADVISE);
        let reserve = child(call.children, KEY_RESERVE);
        let cleanup = child(call.children, KEY_CLEANUP);

        // If any create, execute, sandbox-deletion, or placement-release child failed, teardown
        // has ALREADY settled before compose runs: propagate the failure so offload.run.v1 NEVER
        // settles Succeeded when a workload step, sandbox deletion, or placement release failed.
        if let Some(failed_child) = call
            .children
            .iter()
            .find(|c| {
                (is_create_key(c.key.as_str()) || is_execute_key(c.key.as_str()))
                    && c.state != TerminalKind::Succeeded
            })
            .or_else(|| {
                call.children.iter().find(|c| {
                    (is_cleanup_machine_key(c.key.as_str()) || c.key.as_str() == KEY_CLEANUP)
                        && c.state != TerminalKind::Succeeded
                })
            })
        {
            let released_note = if cleanup.is_some_and(|c| c.state == TerminalKind::Succeeded) {
                " (teardown completed and placement reservation released)"
            } else {
                ""
            };
            let detail = failed_child
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("child effect failed");
            return Err(ComputeFailure::Effect(format!(
                "offload {} child {} ended {}: {detail}{released_note}",
                failed_child.key,
                failed_child.operation,
                failed_child.state.as_str()
            )));
        }

        let decision = advise
            .and_then(|c| c.output.get("decision").and_then(Value::as_str))
            .map(str::to_owned)
            .unwrap_or_else(|| match args.mode.unwrap_or(AdviseMode::Auto) {
                AdviseMode::Local => "local".into(),
                AdviseMode::Remote => "remote".into(),
                AdviseMode::Auto => "local".into(),
            });
        let reason = advise
            .and_then(|c| c.output.get("reason").and_then(Value::as_str))
            .map(str::to_owned);
        let next_action = advise
            .and_then(|c| c.output.get("next_action").and_then(Value::as_str))
            .map(str::to_owned);
        let needs_approval = advise
            .and_then(|c| c.output.get("needs_approval").and_then(Value::as_bool))
            .unwrap_or(decision == "ask_approval");

        if decision == "refused" {
            return Err(ComputeFailure::Allowance(reason.unwrap_or_else(|| {
                "offload refused: no eligible compute provider fits".into()
            })));
        }
        if decision == "ask_approval" {
            let mut message = reason
                .unwrap_or_else(|| "offload requires explicit PAYG approval before running".into());
            if let Some(next) = next_action.as_deref().filter(|s| !s.is_empty()) {
                message.push_str(&format!(" (next_action: {next})"));
            }
            return Err(ComputeFailure::Allowance(message));
        }

        let instance = reserve
            .and_then(|c| {
                c.output
                    .get("ledger")
                    .and_then(|l| l.get("instance"))
                    .and_then(Value::as_str)
            })
            .or_else(|| advise.and_then(|c| c.output.get("instance").and_then(Value::as_str)))
            .or(args.instance.as_deref())
            .map(str::to_owned);
        let owner = advise
            .and_then(|c| c.output.get("owner").and_then(Value::as_str))
            .map(str::to_owned);
        let billing_model = advise
            .and_then(|c| c.output.get("billing_model").and_then(Value::as_str))
            .map(str::to_owned);
        let placement = reserve
            .filter(|c| c.state == TerminalKind::Succeeded)
            .map(|c| c.operation.to_string());
        let released = cleanup.is_some_and(|c| c.state == TerminalKind::Succeeded);
        let exit_status = worst_exec_status(call.children);
        if let Some(code) = exit_status
            && code != 0
        {
            let released_note = if released {
                " (teardown completed and placement reservation released)"
            } else {
                ""
            };
            let sync_hint = if decision == "remote" && args.machine.is_none() {
                "; ephemeral offload sandboxes do not sync local git checkouts (use `sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down` for local repositories)"
            } else {
                ""
            };
            return Err(ComputeFailure::Effect(format!(
                "offload command exited with status {code}{released_note}{sync_hint}"
            )));
        }
        let output_artifacts = if decision != "local" && !args.artifacts.is_empty() {
            let hash_children: Vec<&ChildOutcome> = call
                .children
                .iter()
                .filter(|c| is_hash_artifacts_key(c.key.as_str()))
                .collect();
            let mut verified =
                collect_verified_artifacts(&args.artifacts, &hash_children, released)?;
            let capture_children: Vec<&ChildOutcome> = call
                .children
                .iter()
                .filter(|c| is_capture_artifacts_key(c.key.as_str()))
                .collect();
            merge_captured_artifacts(
                &mut verified,
                &capture_children,
                self.family.artifact_store.is_some(),
                released,
            )?;
            verified
        } else {
            Vec::new()
        };
        let steps = summarize_steps(call.children);

        let summary = format_summary(
            &decision,
            instance.as_deref(),
            command_head.as_deref(),
            shards,
            released,
            needs_approval,
            exit_status,
            reason.as_deref(),
        );
        let mut native = json!({
            "decision": decision,
            "instance": instance,
            "command_head": command_head,
            "placement": placement,
            "shards": shards,
            "released": released,
            "needs_approval": needs_approval,
            "exit_status": exit_status,
        });
        if !output_artifacts.is_empty()
            && let Some(obj) = native.as_object_mut()
        {
            obj.insert("output_artifacts".into(), json!(output_artifacts));
        }
        let output = OffloadRunOutput {
            decision,
            workload: args.workload,
            command_head,
            instance,
            owner,
            billing_model,
            placement,
            shards,
            lease_minutes,
            keep: args.keep,
            released,
            needs_approval,
            exit_status,
            reason,
            next_action,
            output_artifacts,
            steps,
        };
        Ok(Ran::new(output, native, summary))
    }
}

/// Internal `offload.cleanup.v1` composite dispatched by `offload.run.v1` on cancellation to
/// delete ephemeral machines and unconditionally release the placement reservation.
#[derive(Debug)]
pub(crate) struct OffloadCleanup;

impl Verb for OffloadCleanup {
    const NAME: &'static str = "offload.cleanup.v1";
    type Input = OffloadCleanupArguments;
    type Output = OffloadCleanupOutput;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Delete the ephemeral sandboxes one offload placement made, then release that \
             placement; the ask names the instance, the placement and each machine.",
            "Never directly: offload.run.v1 dispatches it to tear down a cancelled run.",
        )
        .prerequisite(
            "cancelled offload reservation",
            Some(
                "Dispatched automatically by offload.run.v1 cleanup when ephemeral machines \
                 exist. Any machine that is not an ephemeral sandbox of the placement is \
                 refused SW_REQUEST_PLACEMENT.",
            ),
        )
        .example(json!({
            "instance": "exe-eu",
            "placement": "op_01JBQB3C4D5E6F7G8H9J0K1M2N",
            "machines": ["exe-eu/offload-01jbqb3c4d5e6f7g8h9j0k1m2n"]
        }))
        .arguments(&[
            (
                "instance",
                "Provider instance ID owning the ephemeral machines and placement.",
            ),
            ("owner", "Optional daemon ID owning the placement ledger."),
            (
                "placement",
                "Placement apply Operation ID (op_...) to release; its sandboxes alone may be deleted.",
            ),
            (
                "machines",
                "Ephemeral machines to delete first, at least one: only \
                 <instance>/offload-<placement ID in lower case without op_>, or that name \
                 with -<shard> for each shard.",
            ),
        ])
    }

    async fn run(
        &self,
        args: OffloadCleanupArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<OffloadCleanupOutput>, ComputeFailure> {
        let cleanup = child(call.children, KEY_CLEANUP);
        let released = cleanup.is_some_and(|c| c.state == TerminalKind::Succeeded);
        // Admission checked these arguments, but an Operation recorded before it did may be
        // recovered here: its plan dispatched nothing, and it fails saying why.
        if let Err(refused) = checked(call.arguments) {
            return Err(ComputeFailure::Effect(format!(
                "{refused} (placement release succeeded={released})"
            )));
        }
        if let Some(failed_child) = call
            .children
            .iter()
            .find(|c| c.state != TerminalKind::Succeeded)
        {
            let detail = failed_child
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("child teardown failed");
            return Err(ComputeFailure::Effect(format!(
                "offload cleanup {} child {} ended {}: {detail} (placement release succeeded={released})",
                failed_child.key,
                failed_child.operation,
                failed_child.state.as_str()
            )));
        }
        let steps = summarize_steps(call.children);
        let summary = format!(
            "Offload cleanup on {}: deleted {}; placement {} {}.",
            args.instance,
            machines_listed(&args),
            args.placement,
            if released { "released" } else { "not released" }
        );
        let native = json!({
            "teardown": true,
            "released": released,
            "instance": args.instance,
            "placement": args.placement,
            "machines": args.machines,
        });
        let output = OffloadCleanupOutput {
            instance: args.instance,
            owner: args.owner,
            placement: args.placement,
            machines: args.machines,
            released,
            steps,
        };
        Ok(Ran::new(output, native, summary))
    }
}

pub(crate) fn sanitize_command_argv(argv: &[String]) -> Option<String> {
    if argv.is_empty() {
        return None;
    }
    let joined = argv.join(" ");
    let sanitized = sanitize_command_head(&joined);
    (!sanitized.is_empty()).then_some(sanitized)
}

fn child<'a>(children: &'a [ChildOutcome], key: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == key)
}

fn worst_exec_status(children: &[ChildOutcome]) -> Option<i32> {
    let mut worst: Option<i32> = None;
    for c in children.iter().filter(|c| is_execute_key(c.key.as_str())) {
        let status = c
            .output
            .get("status")
            .or_else(|| c.output.get("exit_code"))
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok());
        if let Some(code) = status {
            worst = Some(match worst {
                Some(prev) if prev != 0 => prev,
                _ => code,
            });
        }
    }
    worst
}

fn summarize_steps(children: &[ChildOutcome]) -> Vec<OffloadStepSummary> {
    children
        .iter()
        .map(|c| OffloadStepSummary {
            key: c.key.to_string(),
            capability: c.capability.to_string(),
            operation: c.operation.to_string(),
            state: c.state.as_str().to_owned(),
            status: c
                .output
                .get("status")
                .or_else(|| c.output.get("exit_code"))
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok()),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn format_summary(
    decision: &str,
    instance: Option<&str>,
    command_head: Option<&str>,
    shards: u32,
    released: bool,
    needs_approval: bool,
    exit_status: Option<i32>,
    reason: Option<&str>,
) -> String {
    if needs_approval {
        return format!(
            "Offload paused (ask_approval): {}",
            reason.unwrap_or("PAYG approval required; re-run with allow_payg=true.")
        );
    }
    let what = command_head.unwrap_or("workload");
    let where_str = instance.map_or_else(String::new, |i| format!(" on {i}"));
    let release_note = if released {
        "; reservation released"
    } else {
        ""
    };
    let status_note = exit_status.map_or_else(String::new, |s| format!(" (exit {s})"));
    format!(
        "Offload {decision} for {what}{where_str} ({shards} shard(s)){status_note}{release_note}."
    )
}
