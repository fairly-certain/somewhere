//! `tools/call` of a read the composition serves outside any Operation (crate::fast): when
//! the policy allows it, its result is the read's output as structured content and text
//! (or compact plain text alone under `Profile::Coding`), with no Operation to name;
//! otherwise the call goes on as an Intent.

use serde_json::{Map, Value, json};
use sw_kernel::ContextId;

use super::results::{text_block, tool_error};
use super::{Mcp, Request, text_of, workspace_text};
use crate::fast::{self, Fast};

/// The `_meta` member saying a result was served outside any Operation.
const META_FAST: &str = "dev.fairlycertain.somewhere/fast";

impl Mcp {
    /// The result of `name` called with `arguments` on the fast path, or none when the call
    /// goes through an Intent: no fast reads are served, the call carries a request state or
    /// input responses, or the fast path declines it.
    pub(super) async fn fast_tool(
        &self,
        r: &Request,
        context: &ContextId,
        name: &str,
        arguments: &Value,
    ) -> Option<Value> {
        let reads = self.local.as_ref()?.fast.clone()?;
        if r.params.get("requestState").is_some() || r.params.get("inputResponses").is_some() {
            return None;
        }
        match fast::serve(
            &self.daemon,
            reads.as_ref(),
            &r.reader,
            context,
            name,
            arguments,
        )
        .await
        {
            Fast::Declined => None,
            Fast::Answered(answer) => {
                let output = Value::Object(answer.output);
                // Render workspace reads as plain text across all profiles. Under Profile::Coding,
                // omit structuredContent so harnesses present the compact plain text directly
                // without JSON-escaping token overhead; keep structuredContent intact under
                // Profile::All and Profile::Ops.
                let text = workspace_text::render(name, &answer.summary, &output)
                    .unwrap_or(answer.summary);
                let mut out = json!({
                    "resultType": "complete",
                    "isError": false,
                    "content": [text_block(text)],
                    "_meta": self.meta(Map::from_iter([(META_FAST.to_owned(), json!(true))])),
                });
                if !workspace_text::omits_structured(r.profile, name) {
                    out["structuredContent"] = output;
                }
                if name.starts_with("workspace.") {
                    super::results::enforce_workspace_inline_budget(&mut out);
                }
                Some(out)
            }
            Fast::Refused(refusal) => {
                let mut out = tool_error(
                    text_of(&refusal),
                    serde_json::to_value(&refusal).ok(),
                    "",
                    None,
                );
                out["_meta"][META_FAST] = json!(true);
                Some(out)
            }
        }
    }
}
