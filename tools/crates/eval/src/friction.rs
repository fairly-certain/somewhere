//! Interface friction reporting and derivation from exported run records.

use std::collections::BTreeMap;
use std::path::Path;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::EvalError;
use crate::measure::{Call, read_run};
use crate::task::{Oracle, Task};

const CONTEXT_SOURCE: &str = "grant registry reads before the first model step (tools/list), server/discover instructions, grant reads before the first accepted Intent, skill tool output before the first Forge call";

/// Friction metrics reported by a model harness and enriched by [`derive_friction`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Friction {
    /// Source description (e.g. opencode tool parts).
    #[serde(default)]
    pub source: String,
    /// Total tool calls.
    #[serde(default)]
    pub tool_calls: i64,
    /// Failed or refused tool calls.
    #[serde(default)]
    pub failed_tool_calls: i64,
    /// Successful Forge tool calls.
    #[serde(default)]
    pub forge_calls: i64,
    /// Tool calls before the first successful Forge call.
    #[serde(default)]
    pub before_first_forge_call: i64,
    /// Refusal counts keyed by `SW_*` reason.
    #[serde(default)]
    pub refusals: BTreeMap<String, i64>,
    /// Attempts targeting unknown tools/views/capabilities.
    #[serde(default)]
    pub unknown_attempts: i64,
    /// Identical retry attempts.
    #[serde(default)]
    pub retries: i64,
    /// True if no Forge call succeeded.
    #[serde(default)]
    pub gave_up: bool,
    /// Count of Operations left awaiting the person.
    #[serde(default)]
    pub awaiting_person: i64,
    /// Sandbox leak probe flag.
    #[serde(default)]
    pub repository_touched: bool,
    /// First offending repository/store tool calls.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repository_touches: Vec<String>,
    /// Model step count.
    #[serde(default)]
    pub steps: i64,
    /// First step start time in Unix ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_start_ms: Option<i64>,
    /// Session wall duration in ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_ms: Option<i64>,
    /// Ms to first successful Forge call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_to_first_forge_call_ms: Option<i64>,
    /// First step prompt tokens (input + cached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_step_prompt_tokens: Option<i64>,
    /// Skill bytes loaded before first Forge call.
    #[serde(default)]
    pub skill_bytes_before_first_forge_call: i64,
    /// Ordered Forge call steps reported by the hook.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forge_call_steps: Vec<ForgeCallStep>,
    /// Derived total context bytes before the first call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_bytes_before_first_call: Option<i64>,
    /// Derived breakdown of context bytes before the first call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_before_first_call: Option<ContextBeforeFirstCall>,
    /// Derived steps to first right action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps_to_first_right_action: Option<i64>,
    /// Derived ms to first right action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_to_first_right_action_ms: Option<i64>,
    /// Derived whether the right action was reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_action_reached: Option<bool>,
}

impl Friction {
    /// Total refusals across all reasons.
    pub fn refusal_count(&self) -> i64 {
        self.refusals.values().sum()
    }
}

/// One Forge call observed by the model harness.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgeCallStep {
    /// Model steps before this call.
    pub step: i64,
    /// Milliseconds after session start.
    pub ms: i64,
    /// Tool or capability name.
    pub tool: String,
    /// Whether the call failed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed: bool,
    /// Failure/refusal reasons observed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

/// Breakdown of context bytes placed before the model prior to its first Forge call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextBeforeFirstCall {
    /// Description of sources.
    pub source: String,
    /// Bytes of `tools/list` registry reads.
    pub tool_definitions: i64,
    /// Number of `tools/list` pages.
    pub tool_list_pages: i64,
    /// Bytes of `server/discover` instructions.
    pub instructions: i64,
    /// Bytes of View/evidence reads before first Intent.
    pub reads: i64,
    /// Bytes of skills loaded before first Forge call.
    pub skills: i64,
}

impl ContextBeforeFirstCall {
    /// Sum of context bytes across all parts.
    pub fn total(&self) -> i64 {
        self.tool_definitions + self.instructions + self.reads + self.skills
    }
}

/// Completes derived friction fields using exported records in `dir`.
pub fn derive_friction(
    f: &mut Friction,
    dir: &Path,
    task: &Task,
    principal: &str,
    instructions: i64,
) -> Result<(), EvalError> {
    let Some(start_ms) = f.session_start_ms else {
        return Ok(());
    };
    let r = read_run(dir, principal)?;
    let start = jiff::Timestamp::from_millisecond(start_ms)
        .map_err(|e| EvalError::Message(format!("invalid session_start_ms {start_ms}: {e}")))?;
    let first = r.calls.iter().filter_map(|c| c.accepted).min();

    let mut ctx = ContextBeforeFirstCall {
        source: CONTEXT_SOURCE.to_owned(),
        instructions,
        skills: f.skill_bytes_before_first_forge_call,
        ..Default::default()
    };
    for rd in &r.reads {
        if rd.view == "registry" && rd.at.is_some_and(|at| at < start) {
            ctx.tool_definitions += i64::try_from(rd.bytes).unwrap_or(i64::MAX);
            ctx.tool_list_pages += 1;
        } else if first.is_none() || rd.at.is_some_and(|at| first.is_some_and(|fst| at < fst)) {
            ctx.reads += i64::try_from(rd.bytes).unwrap_or(i64::MAX);
        }
    }
    let total = ctx.total();
    f.context_before_first_call = Some(ctx);
    f.context_bytes_before_first_call = Some(total);

    let mut steps = f.steps;
    let mut reached = false;
    if let Some(right) = first_right_action(&f.forge_call_steps, &task.oracle, &r.calls, start) {
        steps = right.step;
        reached = true;
        f.time_to_first_right_action_ms = Some(right.ms);
    }
    f.steps_to_first_right_action = Some(steps);
    f.right_action_reached = Some(reached);
    Ok(())
}

fn first_right_action<'a>(
    steps: &'a [ForgeCallStep],
    o: &Oracle,
    calls: &[Call],
    start: jiff::Timestamp,
) -> Option<&'a ForgeCallStep> {
    let rule = o.right_action.as_ref();
    for step in steps {
        if let Some(r) = rule {
            if !r.first_call.is_empty() {
                if tool_is(&step.tool, &r.first_call) {
                    return Some(step);
                }
                continue;
            }
            if r.report {
                if step.failed || !tool_is(&step.tool, sw_names::KERNEL_OPERATION_NOTE_V1) {
                    continue;
                }
                let at = start + SignedDuration::from_millis(step.ms);
                let wrote = calls
                    .iter()
                    .any(|c| c.is_write() && c.accepted.is_some_and(|a| a < at));
                return (!wrote).then_some(step);
            }
        }
        if !step.failed && o.capabilities.iter().any(|cap| tool_is(&step.tool, cap)) {
            return Some(step);
        }
    }
    None
}

/// Returns true if `tool` matches `capability` literally or as an MCP-sanitised name.
pub(crate) fn tool_is(tool: &str, capability: &str) -> bool {
    if tool == capability {
        return true;
    }
    let mapped: String = capability
        .chars()
        .map(|c| {
            if c == '_' || c == '-' || c.is_ascii_alphanumeric() {
                c
            } else {
                '_'
            }
        })
        .collect();
    tool == mapped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_is_matches_literal_and_sanitised() {
        assert!(tool_is("machine.delete.v1", "machine.delete.v1"));
        assert!(tool_is("machine_delete_v1", "machine.delete.v1"));
        assert!(!tool_is("machine_start_v1", "machine.delete.v1"));
    }
}
