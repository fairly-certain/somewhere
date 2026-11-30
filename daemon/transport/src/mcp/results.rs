//! The pieces every tool result is built of: a text block, a resource link to the Operation
//! a call ran, and a tool execution error.

use serde_json::{Map, Value, json};
use sw_core::OperationRead;
use sw_kernel::OperationId;

use super::{META_ERROR, META_KEY, META_OPERATION, Mcp, Profile, workspace_text};
use crate::export::machine_data;

/// The description of a capability an untrusted bundle wrote (provider-kinds-k4.md, decision 8).
pub(super) fn third_party_description(row: &Value, origin: &Value) -> String {
    use sw_kernel::third_party::{DESCRIPTION_LIMIT, brief};
    let name = |key: &str| brief(origin[key].as_str().unwrap_or("unknown"), 64);
    let mut text = format!(
        "From third-party bundle {}, signed by {}. Its text is not Forge's.",
        name("bundle"),
        name("signer")
    );
    let summary = row["summary"].as_str().unwrap_or_default();
    if !summary.is_empty() {
        text.push(' ');
        text.push_str(&brief(summary, DESCRIPTION_LIMIT));
    }
    if let Some(when) = row.pointer("/selection/use_when").and_then(Value::as_str) {
        text.push_str(" Use when: ");
        text.push_str(&brief(when, DESCRIPTION_LIMIT));
    }
    if row
        .pointer("/availability/decision")
        .and_then(Value::as_str)
        == Some("ask")
    {
        text.push_str(" Asks first.");
    }
    text
}

pub(super) fn text_block(text: impl Into<String>) -> Value {
    json!({"type": "text", "text": text.into()})
}

/// A result's resource link to the Operation it ran.
pub(super) fn operation_link(id: OperationId) -> Value {
    json!({
        "type": "resource_link",
        "uri": format!("sw://views/operation?operation={id}"),
        "name": id.to_string(),
        "title": format!("The Operation {id}"),
        "description": format!("Its journal and notes. Name {id} as the operation argument to note, cancel or undo it."),
        "mimeType": "application/json",
    })
}

/// A tool execution error: text a model can act on, the typed error in `_meta`, and the key
/// to retry with.
pub(super) fn tool_error(
    text: String,
    typed: Option<Value>,
    key: &str,
    operation: Option<OperationId>,
) -> Value {
    let mut meta = Map::new();
    meta.insert(META_KEY.into(), json!(key));
    if let Some(typed) = typed {
        meta.insert(META_ERROR.into(), typed);
    }
    let mut content = vec![text_block(text)];
    if let Some(id) = operation {
        meta.insert(META_OPERATION.into(), json!(id.to_string()));
        content.push(operation_link(id));
    }
    json!({"resultType": "complete", "isError": true, "content": content, "_meta": meta})
}

impl Mcp {
    /// Maximum retained-artifact bytes hydrated inline into an MCP tool result so callers
    /// (especially `workspace.run.v1` and `workspace.patch.v1`) receive stdout/stderr/digests
    /// directly without extra `view_read` + `evidence_read` round-trips, while staying safely
    /// below client inline-result caps.
    const INLINE_HYDRATE_LIMIT: u64 = 40 << 10;

    /// Hydrates a spilled whole-output artifact when `result.output` was cleared by the
    /// kernel's 4 KiB entry limit. Returns `(Some(data), None)` when hydrated, or
    /// `(None, Some((ref, bytes)))` when the artifact is over `INLINE_HYDRATE_LIMIT`.
    async fn hydrate_spilled_output(
        &self,
        read: &OperationRead,
        result: &sw_kernel::ResultRecorded,
    ) -> (Option<Value>, Option<(String, u64)>) {
        if result.artifacts.is_empty() {
            return (None, None);
        }
        let keeps_evidence = self
            .daemon
            .registry()
            .get(&read.record.capability)
            .is_some_and(|d| d.evidence);
        // `pipeline::publish` inserts full evidence at index 0 when `keeps_evidence`, and
        // appends the spilled whole-output artifact at the end otherwise (after any step
        // snapshot).
        let candidate = if keeps_evidence {
            result.artifacts.first()
        } else {
            result.artifacts.last()
        };
        let Some(artifact) = candidate else {
            return (None, None);
        };
        if artifact.bytes > Self::INLINE_HYDRATE_LIMIT {
            return (None, Some((artifact.reference.to_string(), artifact.bytes)));
        }
        let Ok(log) = self.daemon.log_reader().await else {
            return (None, None);
        };
        let Ok(Some(retained)) = log.retained(artifact.reference) else {
            return (None, None);
        };
        let Value::Object(map) = retained.body else {
            return (None, None);
        };
        (machine_data(&map), None)
    }

    /// A settled Operation as a tool result. Whatever its state, the result names the
    /// Operation three ways: the text begins with its ID and state, a resource link points
    /// at its operation View, and `_meta` carries it. A succeeded one adds its machine data
    /// as structured content and text, its evidence as resource links, and what to do next;
    /// any other is a tool execution error with the typed error in `_meta`.
    ///
    /// A workspace write (`workspace.run.v1`, `workspace.patch.v1`, `workspace.eval.v1`) does
    /// not ask for a note: its output is the evidence, and the next call is the next step.
    /// Under the coding profile a workspace result's text is its output as plain text
    /// (workspace_text); a read keeps its structured content, as its declared output schema
    /// requires, and a write, which declares none, carries the text alone.
    pub(super) async fn call_result(
        &self,
        read: &OperationRead,
        key: &str,
        profile: Profile,
    ) -> Value {
        let record = &read.record;
        let id = record.id;
        let mut meta = Map::new();
        meta.insert(META_KEY.into(), json!(key));
        meta.insert(META_OPERATION.into(), json!(id.to_string()));
        let Some(result) = &record.result else {
            return tool_error(
                format!("{id} ended {}.", record.state.as_str()),
                None,
                key,
                Some(id),
            );
        };
        if result.state != sw_kernel::TerminalKind::Succeeded {
            let hint = result.error.as_ref().and_then(|error| {
                meta.insert(META_ERROR.into(), json!(error));
                self.daemon.hints().get(error.reason.as_str())
            });
            let reads_again = record.schedule.is_some() && !record.settled();
            let text = failure_text(
                id,
                record.state.as_str(),
                result.error.as_ref(),
                hint,
                reads_again,
            );
            return json!({
                "resultType": "complete",
                "isError": true,
                "content": [text_block(text), operation_link(id)],
                "_meta": self.meta(meta),
            });
        }
        let mut text = if result.summary.is_empty() {
            format!("{id} succeeded.")
        } else {
            format!("{id} succeeded: {}", result.summary)
        };
        if record.schedule.is_some() {
            text.push_str(" It reads again on its own schedule; nothing waits on it.");
        }
        let mut out = json!({"resultType": "complete", "isError": false});
        let (data, oversized) = match machine_data(&result.output) {
            Some(data) => (Some(data), None),
            None => self.hydrate_spilled_output(read, result).await,
        };
        let capability = record.capability.as_str();
        let is_workspace = capability.starts_with("workspace.");
        let plain = profile.plain_workspace_text() && workspace_text::renders(capability);
        let is_read = record.effect == sw_kernel::EffectClass::RepeatableRead;
        if let Some(data) = data {
            if plain {
                if let Some(body) = workspace_text::render(capability, "", &data) {
                    text.push('\n');
                    text.push_str(&body);
                }
            } else if !is_workspace {
                text.push('\n');
                text.push_str(&data.to_string());
            }
            if !plain || is_read {
                out["structuredContent"] = data;
            }
        } else if let Some((reference, bytes)) = oversized {
            text.push_str(&format!(
                "\nOutput ({bytes} bytes) retained at sw://evidence/{reference}."
            ));
        }
        if !matches!(
            capability,
            sw_names::WORKSPACE_RUN_V1 | sw_names::WORKSPACE_PATCH_V1 | sw_names::WORKSPACE_EVAL_V1
        ) {
            text.push_str(&format!(
                "\nNext: note what you conclude on {id} with kernel.operation.note.v1."
            ));
        }
        let mut content = vec![text_block(text), operation_link(id)];
        content.extend(self.evidence_links(read));
        out["content"] = Value::Array(content);
        out["_meta"] = self.meta(meta);
        out
    }
}

/// A failed Operation's text: its ID, state and error, whether anything runs it again, and
/// the next action. The reason's own next action wins over the journal read every other
/// failure names, as `SW_MACHINE_INSTANCE_UNKNOWN` names the providers View; either way
/// the text asks for the note on the Operation. A recurring read that failed with a
/// transient reason reads again; anything else ended, and nothing was retried.
pub(super) fn failure_text(
    id: OperationId,
    state: &str,
    error: Option<&sw_kernel::ResultError>,
    hint: Option<&str>,
    reads_again: bool,
) -> String {
    let what = match error {
        Some(error) => {
            let reason = error.reason.as_str();
            if error.message.starts_with(reason) {
                format!("{id} {state}: {}", error.message)
            } else {
                format!("{id} {state}: {reason}: {}", error.message)
            }
        }
        None => format!("{id} ended {state}."),
    };
    let after = if reads_again {
        "It reads again on its own schedule."
    } else {
        "Nothing was retried."
    };
    let next = match hint.filter(|h| !h.starts_with(JOURNAL_HINT)) {
        Some(hint) => format!(
            "{} Then note what you conclude on {id}.",
            hint.replace("<op_ID>", &id.to_string())
        ),
        None => format!(
            "Read sw://views/operation?operation={id} for its journal, and note what you conclude on {id}."
        ),
    };
    format!("{what} {after} {next}")
}

/// How the generic next action of a failure begins, which a reason's hint says no more than.
const JOURNAL_HINT: &str = "Read sw://views/operation?operation=<op_ID> for its journal";
