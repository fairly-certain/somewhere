//! Wire conversion helpers for proxied Intents (`daemon/federation/src/proxy.rs`).

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_contract as wire;
use sw_core::Daemon;
use sw_kernel::{
    CapabilityName, Code, ContextId, Intent, IntentKey, OperationId, Principal, Refusal,
};

/// The Intent a peer carried here, as the kernel admits it, before its proxy's checks.
pub(crate) fn kernel_intent(
    daemon: &Daemon,
    body: &wire::Intent,
    parent: Option<OperationId>,
    context: ContextId,
) -> Result<Intent, Refusal> {
    let bad =
        |why: String| Refusal::new(Code::Failed, sw_kernel::Reason::new("SW_REQUEST_BODY"), why);
    let v = serde_json::to_value(body).map_err(|e| bad(e.to_string()))?;
    let text = |name: &str| v.get(name).and_then(Value::as_str).unwrap_or_default();
    let capability = CapabilityName::new(text("capability")).map_err(|e| bad(e.to_string()))?;
    if let Some(schema) = daemon.schema_digest(&capability)
        && schema != text("schema")
    {
        return Err(Refusal::stale(sw_kernel::GenerationMismatch {
            subject: sw_kernel::Subject::SchemaIn,
            id: Some(capability.to_string()),
            expected: sw_kernel::GenerationValue::Content(text("schema").to_owned()),
            current: Some(sw_kernel::GenerationValue::Content(schema)),
        }));
    }
    let principal: Principal = text("principal").parse().map_err(|e| bad(format!("{e}")))?;
    let expires = v
        .get("expires")
        .and_then(Value::as_str)
        .map(str::parse::<Timestamp>)
        .transpose()
        .map_err(|e| bad(e.to_string()))?;
    Ok(Intent {
        principal,
        delegation: None,
        parent,
        key: IntentKey::new(text("key")).map_err(|e| bad(e.to_string()))?,
        capability,
        arguments: v.get("arguments").cloned().unwrap_or_else(|| json!({})),
        expires,
        preconditions: Vec::new(),
        context,
    })
}
