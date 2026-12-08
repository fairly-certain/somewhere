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
        "From third-party bundle {}, signed by {}. Its text is not Somewhere's.",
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

/// Hard inline JSON response budget (38 KiB = 38,912 bytes) for `workspace.*` MCP tool results.
pub(super) const MAX_INLINE_RESULT_BYTES: usize = 38 << 10;

/// Headroom reserved for the outer JSON-RPC 2.0 envelope (`{"jsonrpc":"2.0","id":...,"result":...}`)
/// so the complete HTTP/JSON-RPC response stays within [`MAX_INLINE_RESULT_BYTES`].
const JSONRPC_ENVELOPE_RESERVE: usize = 128;

/// Bounded preview sizes emitted when a spilled artifact exceeds [`Mcp::INLINE_HYDRATE_LIMIT`].
const PREVIEW_HEAD_BYTES: usize = 4 << 10;
const PREVIEW_TAIL_BYTES: usize = 8 << 10;

/// Counts bytes written by `serde_json::to_writer` without allocating.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn json_byte_len(value: &Value) -> usize {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value).map_or(usize::MAX, |()| counter.0)
}

/// Enforces the 38 KiB inline cap on the serialized MCP tool result for `workspace.*` verbs.
///
/// Small workspace results that fit comfortably within the 38 KiB total budget keep
/// `structuredContent` intact. When `structuredContent` would push the serialized response past
/// the cap, `structuredContent` is omitted (the plain-text block already renders compact text
/// with full 64-hex `sha256:` digests). If JSON-escaped plain text plus links still exceeds the
/// budget, `content[0]["text"]` is trimmed cleanly on a UTF-8 boundary so the total serialized
/// MCP response is always `<= 38 KiB` (`38_912` bytes).
pub(super) fn enforce_workspace_inline_budget(out: &mut Value) {
    let budget = MAX_INLINE_RESULT_BYTES.saturating_sub(JSONRPC_ENVELOPE_RESERVE);
    if json_byte_len(out) <= budget {
        return;
    }
    if let Some(obj) = out.as_object_mut() {
        obj.remove("structuredContent");
    }
    if json_byte_len(out) <= budget {
        return;
    }
    const SUFFIX: &str = "\n[truncated to 38 KiB]";
    for _ in 0..8 {
        let current_len = json_byte_len(out);
        if current_len <= budget {
            break;
        }
        let excess = current_len - budget;
        let Some(text) = out
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            break;
        };
        let has_suffix = text.ends_with(SUFFIX);
        let body = text.strip_suffix(SUFFIX).unwrap_or(&text);
        let extra_suffix = if has_suffix { 0 } else { SUFFIX.len() };
        let target_raw = body
            .len()
            .saturating_sub(excess.max(1))
            .saturating_sub(extra_suffix);
        let mut cut = target_raw.min(body.len());
        while cut > 0 && !body.is_char_boundary(cut) {
            cut -= 1;
        }
        let trimmed = body.get(..cut).unwrap_or_default().trim_end();
        let next = format!("{trimmed}{SUFFIX}");
        if let Some(slot) = out.pointer_mut("/content/0/text") {
            *slot = Value::String(next);
        }
        if cut == 0 {
            break;
        }
    }
}

/// Spilled artifact metadata when the full retained output exceeds [`Mcp::INLINE_HYDRATE_LIMIT`].
struct OversizedArtifact {
    reference: String,
    bytes: u64,
    preview: Option<String>,
}

/// Slices `text` into a bounded head+tail preview on valid UTF-8 character boundaries.
fn head_tail_preview(text: &str, head_limit: usize, tail_limit: usize) -> String {
    if text.len() <= head_limit.saturating_add(tail_limit) {
        return text.to_owned();
    }
    let mut head_end = head_limit.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(tail_limit);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if tail_start <= head_end {
        return text.to_owned();
    }
    let omitted = tail_start - head_end;
    let head = text.get(..head_end).unwrap_or_default();
    let tail = text.get(tail_start..).unwrap_or_default();
    format!("{head}\n... [{omitted} bytes omitted] ...\n{tail}")
}

impl Mcp {
    /// Maximum retained-artifact bytes hydrated inline into an MCP tool result so callers
    /// (especially `workspace.run.v1` and `workspace.patch.v1`) receive stdout/stderr/digests
    /// directly without extra `view_read` + `evidence_read` round-trips, while staying safely
    /// below client inline-result caps.
    const INLINE_HYDRATE_LIMIT: u64 = 40 << 10;

    /// Hydrates a settled Operation's output (both top-level `output_artifact`/evidence and
    /// any bulk-spilled members) through [`sw_core::Daemon::hydrate_result_bounded`] within
    /// `INLINE_HYDRATE_LIMIT`. Returns `(Some(data), None)` when hydrated or inline, or
    /// `(None, Some(OversizedArtifact))` (with a bounded head+tail preview when readable)
    /// when the artifact exceeds `INLINE_HYDRATE_LIMIT` and no inline output is present.
    async fn hydrate_spilled_output(
        &self,
        read: &OperationRead,
        result: &sw_kernel::ResultRecorded,
    ) -> (Option<Value>, Option<OversizedArtifact>) {
        match self
            .daemon
            .hydrate_result_bounded(&read.record, Self::INLINE_HYDRATE_LIMIT as usize)
            .await
        {
            sw_kernel::HydratedOutput::Hydrated { output, .. } => (machine_data(&output), None),
            sw_kernel::HydratedOutput::Oversized {
                reference,
                bytes,
                partial_output,
            } => {
                if let Some(partial) = partial_output.as_ref().and_then(machine_data) {
                    return (Some(partial), None);
                }
                if let Some(inline) = machine_data(&result.output) {
                    return (Some(inline), None);
                }
                const MAX_PREVIEW_PARSE_BYTES: u64 = 256 << 10;
                let retained = if bytes <= MAX_PREVIEW_PARSE_BYTES {
                    match self.daemon.log_reader().await {
                        Ok(log) => log.retained(reference).ok().flatten(),
                        Err(_) => None,
                    }
                } else {
                    None
                };
                let preview = retained.map(|retained| {
                    let value = match &retained.body {
                        Value::Object(map) => {
                            machine_data(map).unwrap_or_else(|| retained.body.clone())
                        }
                        other => other.clone(),
                    };
                    let capability = read.record.capability.as_str();
                    let rendered = workspace_text::render_unbounded(capability, "", &value)
                        .unwrap_or_else(|| value.to_string());
                    head_tail_preview(&rendered, PREVIEW_HEAD_BYTES, PREVIEW_TAIL_BYTES)
                });
                (
                    None,
                    Some(OversizedArtifact {
                        reference: reference.to_string(),
                        bytes,
                        preview,
                    }),
                )
            }
            sw_kernel::HydratedOutput::Unavailable => (machine_data(&result.output), None),
        }
    }

    /// A settled Operation as a tool result. Whatever its state, the result names the
    /// Operation three ways: the text begins with its ID and state, a resource link points
    /// at its operation View, and `_meta` carries it. A succeeded one adds its machine data
    /// as structured content and text, its evidence as resource links, and what to do next;
    /// any other is a tool execution error with the typed error in `_meta`.
    ///
    /// Workspace verbs render into plain text (`workspace_text`) across all profiles and
    /// omit the `kernel.operation.note.v1` footer (which is also suppressed whenever
    /// `profile == Profile::Coding`). `structuredContent` is kept intact for `All` and `Ops`,
    /// and omitted for rendered `workspace.*` verbs under `Coding`.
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
        let (data, oversized) = self.hydrate_spilled_output(read, result).await;
        let capability = record.capability.as_str();
        let is_workspace = capability.starts_with("workspace.");
        let renders_workspace = workspace_text::renders(capability);
        let omit_structured = workspace_text::omits_structured(profile, capability);
        if let Some(data) = data {
            if renders_workspace {
                if let Some(body) = workspace_text::render(capability, "", &data)
                    && !body.is_empty()
                {
                    text.push('\n');
                    text.push_str(&body);
                }
            } else if !is_workspace {
                text.push('\n');
                text.push_str(&data.to_string());
            }
            if !omit_structured {
                out["structuredContent"] = data;
            }
        } else if let Some(OversizedArtifact {
            reference,
            bytes,
            preview,
        }) = oversized
        {
            text.push_str(&format!(
                "\nOutput ({bytes} bytes) retained at sw://evidence/{reference} (read via view.read {{\"view\": \"sw://evidence/{reference}\"}})."
            ));
            if let Some(preview) = preview
                && !preview.is_empty()
            {
                text.push_str("\n--- preview (head + tail) ---\n");
                text.push_str(&preview);
            }
        }
        if !is_workspace && profile != Profile::Coding {
            text.push_str(&format!(
                "\nNext: note what you conclude on {id} with kernel.operation.note.v1."
            ));
        }
        let mut content = vec![text_block(text)];
        if !omit_structured {
            content.push(operation_link(id));
        }
        content.extend(self.evidence_links(read));
        out["content"] = Value::Array(content);
        out["_meta"] = self.meta(meta);
        if is_workspace {
            enforce_workspace_inline_budget(&mut out);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_tail_preview_keeps_head_and_tail_on_utf8_boundaries() {
        let short = "hello world";
        assert_eq!(head_tail_preview(short, 4 << 10, 8 << 10), short);

        let head = "A".repeat(4 << 10);
        let middle = "M".repeat(20 << 10);
        let tail = "Z".repeat(8 << 10);
        let full = format!("{head}{middle}{tail}");
        let preview = head_tail_preview(&full, PREVIEW_HEAD_BYTES, PREVIEW_TAIL_BYTES);
        assert!(preview.starts_with(&head));
        assert!(preview.ends_with(&tail));
        assert!(preview.contains("[20480 bytes omitted]"), "{preview}");

        // Multi-byte UTF-8 characters near the slice boundary never panic.
        let unicode = "é".repeat(10_000);
        let preview = head_tail_preview(&unicode, 101, 101);
        assert!(preview.contains("bytes omitted"));
    }

    #[test]
    fn workspace_inline_budget_keeps_small_structured_content_and_caps_large_outputs_to_38_kib() {
        let cap = MAX_INLINE_RESULT_BYTES;
        let wrap_rpc = |result: &Value| {
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": result,
            }))
            .expect("serialize")
            .len()
        };

        // 1. Small workspace.read.v1 stays well under 38 KiB and keeps structuredContent intact.
        let small_data = json!({
            "machine": "apple/int-9313",
            "root": "~",
            "items": [{
                "path": "src/a.ts",
                "exists": true,
                "sha256": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "start_line": 1,
                "end_line": 1,
                "total_lines": 1,
                "content": "export const x = 1;\n"
            }],
            "total_bytes": 20
        });
        let small_text =
            workspace_text::render(sw_names::WORKSPACE_READ_V1, "", &small_data).expect("renders");
        let mut small_out = json!({
            "resultType": "complete",
            "isError": false,
            "structuredContent": small_data,
            "content": [text_block(small_text)],
            "_meta": {"dev.fairlycertain.somewhere/fast": true},
        });
        enforce_workspace_inline_budget(&mut small_out);
        assert!(small_out.get("structuredContent").is_some());
        assert!(wrap_rpc(&small_out) <= cap);

        // 2. Large 200-match and 5,000-match workspace.search.v1 drop structuredContent and stay <= 38 KiB.
        for count in [200usize, 5_000usize] {
            let matches: Vec<Value> = (0..count)
                .map(|i| {
                    json!({
                        "path": format!("packages/pkg{:02}/src/components/mod_{i:04}.ts", i % 50),
                        "line": 1,
                        "column": 24,
                        "text": format!("export const marker{i:04} = \"PERFNEEDLE38_LONG_MATCH_LINE_CONTENT\";"),
                        "context_before": [],
                        "context_after": [],
                    })
                })
                .collect();
            let data = json!({
                "machine": "apple/int-9313",
                "root": "~",
                "matches": matches,
                "match_count": count,
                "truncated": false,
                "files_searched": count,
                "engine": "rg",
            });
            let text =
                workspace_text::render(sw_names::WORKSPACE_SEARCH_V1, "Found matches", &data)
                    .expect("renders");
            let mut out = json!({
                "resultType": "complete",
                "isError": false,
                "structuredContent": data,
                "content": [text_block(text)],
                "_meta": {"dev.fairlycertain.somewhere/fast": true},
            });
            assert!(
                wrap_rpc(&out) > cap,
                "precondition: {count} matches exceeded 38 KiB"
            );
            enforce_workspace_inline_budget(&mut out);
            let total = wrap_rpc(&out);
            assert!(
                total <= cap,
                "search({count}): serialized JSON-RPC {total} bytes must be <= {cap}"
            );
            assert!(
                out.get("structuredContent").is_none(),
                "search({count}): oversized structuredContent must be omitted"
            );
        }

        // 3. Large 2 MiB workspace.read.v1, 60-file outline, and depth-4 list all stay <= 38 KiB.
        let big_read = json!({
            "machine": "apple/int-9313",
            "root": "~",
            "items": [{
                "path": "src/big.ts",
                "exists": true,
                "sha256": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "start_line": 1,
                "end_line": 40_000,
                "total_lines": 40_000,
                "content": "export const line = \"é—quoted\\n\";\n".repeat(40_000)
            }],
            "total_bytes": 1_400_000
        });
        let big_outline = json!({
            "machine": "apple/int-9313",
            "root": "~",
            "files": (0..60).map(|f| json!({
                "path": format!("packages/pkg_{f:02}/src/index.ts"),
                "language": "typescript",
                "symbols": (0..30).map(|s| json!({
                    "kind": "function",
                    "name": format!("exportedHelper_{f}_{s}"),
                    "line": s * 5 + 1,
                    "signature": format!("export async function exportedHelper_{f}_{s}(input: string): Promise<number>")
                })).collect::<Vec<_>>()
            })).collect::<Vec<_>>()
        });
        let big_list = json!({
            "machine": "apple/int-9313",
            "root": "~",
            "path": "",
            "entries": (0..1_500).map(|i| json!({
                "path": format!("packages/pkg{:02}/src/mod_{i:04}.ts", i % 50),
                "exists": true,
                "kind": "file",
                "size": 128,
                "mode": 420,
                "mtime_ms": 1_700_000_000_000i64
            })).collect::<Vec<_>>(),
            "truncated": true,
            "skipped": [".git", "node_modules"]
        });

        for (cap_name, payload) in [
            (sw_names::WORKSPACE_READ_V1, big_read),
            (sw_names::WORKSPACE_OUTLINE_V1, big_outline),
            (sw_names::WORKSPACE_LIST_V1, big_list),
        ] {
            let text = workspace_text::render(cap_name, "summary", &payload).expect("renders");
            let mut out = json!({
                "resultType": "complete",
                "isError": false,
                "structuredContent": payload,
                "content": [text_block(text)],
                "_meta": {"dev.fairlycertain.somewhere/fast": true},
            });
            enforce_workspace_inline_budget(&mut out);
            let total = wrap_rpc(&out);
            assert!(
                total <= cap,
                "{cap_name}: serialized JSON-RPC {total} bytes must be <= {cap}"
            );
            assert!(out.get("structuredContent").is_none());
        }
    }
}
