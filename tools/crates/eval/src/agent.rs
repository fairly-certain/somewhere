//! Scripted agent execution, MCP HTTP client surface, and re-exported skills surface.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};
use sw_client_core::http;
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};

use crate::EvalError;
use crate::task::{NextAction, SURFACE_MCP, Step};

pub use crate::skills_surface::{SkillDoc, SkillsSurface, default_skills_dir, load_skills};

/// MCP `_meta` key holding the Operation identifier.
pub const META_OPERATION: &str = "dev.fairlycertain.somewhere/operation";
/// MCP `_meta` key holding the pending decision identifier.
pub const META_DECISION: &str = "dev.fairlycertain.somewhere/decision";
/// MCP tool name that reads Views and evidence by URI.
pub const VIEW_TOOL: &str = "view.read";

/// MCP protocol revision and header names matching `daemon/transport/src/mcp/mod.rs`.
pub(crate) const MCP_REVISION: &str = "2026-07-28";
pub(crate) const MCP_TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";
pub(crate) const MCP_META_KEY: &str = "dev.fairlycertain.somewhere/key";
pub(crate) const MCP_HEADER_METHOD: &str = "Mcp-Method";
pub(crate) const MCP_HEADER_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";
pub(crate) const MCP_HEADER_NAME: &str = "Mcp-Name";
pub(crate) const DELEGATION_HEADER: &str = "Sw-Delegation";

/// Error classification for unreachable daemons or steps absent from a surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceError {
    /// Daemon did not answer; scripted agent retries with the same key.
    Unreachable(String),
    /// Surface does not expose the requested capability or resource.
    NotOnSurface(String),
    /// Any other invocation or decode error.
    Other(String),
}

impl std::fmt::Display for SurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(m) => write!(f, "the daemon did not answer: {m}"),
            Self::NotOnSurface(m) => write!(f, "the surface offers no tool for this step: {m}"),
            Self::Other(m) => f.write_str(m),
        }
    }
}

/// Tool surface driven by the scripted agent.
pub trait Surface {
    /// Surface name (`"mcp"` or `"skills"`).
    fn name(&self) -> &'static str;
    /// Invokes a capability with JSON arguments and an idempotency key.
    fn call(
        &mut self,
        capability: &str,
        arguments: &Value,
        key: &str,
    ) -> Result<Value, SurfaceError>;
    /// Reads a `sw://` View or evidence resource URI.
    fn read(&self, uri: &str) -> Result<Vec<u8>, SurfaceError>;
}

/// Encodes a value for the `Mcp-Name` header matching Go's `contract.EncodeMCPHeader`:
/// verbatim when non-empty printable ASCII with no surrounding whitespace and no
/// `=?base64?` prefix, otherwise standard base64 wrapped in `=?base64?...?=`.
pub(crate) fn encode_mcp_header(value: &str) -> String {
    let plain = !value.is_empty()
        && value.trim() == value
        && !value.starts_with("=?base64?")
        && value.chars().all(|c| ('\x20'..='\x7e').contains(&c));
    if plain {
        value.to_owned()
    } else {
        format!("=?base64?{}?=", base64_encode(value.as_bytes()))
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// HTTP client talking to `swd`'s `/v1/mcp` endpoint over a Unix socket.
#[derive(Debug, Clone)]
pub struct McpClient {
    /// Unix socket path to `swd`.
    pub socket: PathBuf,
    /// HTTP request target (`"/v1/mcp"`).
    pub target: String,
    /// Optional delegation grant decision presented in [`DELEGATION_HEADER`].
    pub delegation: String,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl McpClient {
    /// Sends one JSON-RPC request to the MCP endpoint.
    pub fn rpc(
        &self,
        method: &str,
        params: &mut Map<String, Value>,
        key: &str,
    ) -> Result<Value, SurfaceError> {
        let mut meta = Map::new();
        meta.insert(
            "io.modelcontextprotocol/protocolVersion".to_owned(),
            Value::String(MCP_REVISION.to_owned()),
        );
        meta.insert(
            "io.modelcontextprotocol/clientInfo".to_owned(),
            json!({"name": "forge-eval", "version": "scripted"}),
        );
        meta.insert(
            "io.modelcontextprotocol/clientCapabilities".to_owned(),
            json!({"extensions": {MCP_TASKS_EXTENSION: {}}}),
        );
        if !key.is_empty() {
            meta.insert(MCP_META_KEY.to_owned(), Value::String(key.to_owned()));
        }
        params.insert("_meta".to_owned(), Value::Object(meta));
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": Value::Object(params.clone()),
        }))
        .map_err(|e| SurfaceError::Other(e.to_string()))?;

        let mut headers = vec![
            ("Accept", "application/json, text/event-stream"),
            (MCP_HEADER_METHOD, method),
            (MCP_HEADER_PROTOCOL_VERSION, MCP_REVISION),
        ];
        let encoded_name;
        if method == "tools/call" {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            encoded_name = encode_mcp_header(name);
            headers.push((MCP_HEADER_NAME, &encoded_name));
        } else if method == "resources/read" {
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            encoded_name = encode_mcp_header(uri);
            headers.push((MCP_HEADER_NAME, &encoded_name));
        }
        if !self.delegation.is_empty() {
            headers.push((DELEGATION_HEADER, &self.delegation));
        }
        let resp = http::request_with_headers(
            &self.socket,
            "POST",
            &self.target,
            Some(&body),
            &headers,
            self.timeout,
        )
        .map_err(|e| SurfaceError::Unreachable(e.to_string()))?;

        let decoded: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            let text = String::from_utf8_lossy(&resp.body[..resp.body.len().min(512)]);
            SurfaceError::Other(format!(
                "{method} answered {} with {text:?}: {e}",
                resp.status
            ))
        })?;
        if let Some(err) = decoded.get("error").filter(|v| !v.is_null()) {
            let msg = err.get("message").and_then(Value::as_str).unwrap_or("");
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            return Err(SurfaceError::Other(format!("{method}: {msg} ({code})")));
        }
        Ok(decoded.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Reads the `server/discover` instructions string.
    pub fn instructions(&self) -> Result<String, EvalError> {
        let mut params = Map::new();
        let res = self
            .rpc("server/discover", &mut params, "")
            .map_err(|e| EvalError::Message(e.to_string()))?;
        Ok(res
            .get("instructions")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    }
}

/// MCP export surface backed by [`McpClient`].
#[derive(Debug)]
pub struct McpSurface<'a> {
    /// Underlying MCP client.
    pub client: McpClient,
    tools: Option<BTreeMap<String, bool>>,
    cancel: Option<&'a AtomicBool>,
}

impl<'a> McpSurface<'a> {
    /// Creates a new MCP surface around `client`.
    pub fn new(client: McpClient) -> Self {
        Self {
            client,
            tools: None,
            cancel: None,
        }
    }

    /// Attaches a cooperative cancellation flag checked while polling tasks.
    pub fn with_cancel(mut self, cancel: &'a AtomicBool) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn ensure_tools(&mut self) -> Result<&BTreeMap<String, bool>, SurfaceError> {
        if self.tools.is_none() {
            let mut map = BTreeMap::new();
            let mut cursor = String::new();
            loop {
                let mut params = Map::new();
                if !cursor.is_empty() {
                    params.insert("cursor".to_owned(), Value::String(cursor.clone()));
                }
                let res = self.client.rpc("tools/list", &mut params, "")?;
                if let Some(list) = res.get("tools").and_then(Value::as_array) {
                    for tool in list {
                        if let Some(name) = tool.get("name").and_then(Value::as_str) {
                            map.insert(name.to_owned(), true);
                        }
                    }
                }
                match res.get("nextCursor").and_then(Value::as_str) {
                    Some(next) if !next.is_empty() => cursor = next.to_owned(),
                    _ => break,
                }
            }
            self.tools = Some(map);
        }
        self.tools
            .as_ref()
            .ok_or_else(|| SurfaceError::Other("tools cache empty".to_owned()))
    }
}

impl Surface for McpSurface<'_> {
    fn name(&self) -> &'static str {
        SURFACE_MCP
    }

    fn call(
        &mut self,
        capability: &str,
        arguments: &Value,
        key: &str,
    ) -> Result<Value, SurfaceError> {
        if !self.ensure_tools()?.contains_key(capability) {
            return Err(SurfaceError::NotOnSurface(format!(
                "tools/list offers no {capability}"
            )));
        }
        let mut params = Map::new();
        params.insert("name".to_owned(), Value::String(capability.to_owned()));
        params.insert("arguments".to_owned(), arguments.clone());
        let mut result = self.client.rpc("tools/call", &mut params, key)?;
        while following(&result) {
            if self.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(SurfaceError::Other("cancelled".to_owned()));
            }
            sleep_blocking(Duration::from_millis(100));
            let task_id = result.get("taskId").cloned().unwrap_or(Value::Null);
            let mut poll = Map::new();
            poll.insert("taskId".to_owned(), task_id);
            result = self.client.rpc("tasks/get", &mut poll, "")?;
            if result.get("status").and_then(Value::as_str) == Some("completed") {
                result = result.get("result").cloned().unwrap_or(Value::Null);
            }
        }
        Ok(result)
    }

    fn read(&self, uri: &str) -> Result<Vec<u8>, SurfaceError> {
        let mut params = Map::new();
        params.insert("name".to_owned(), Value::String(VIEW_TOOL.to_owned()));
        params.insert("arguments".to_owned(), json!({"view": uri}));
        let result = self.client.rpc("tools/call", &mut params, "")?;
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(SurfaceError::Other(format!(
                "{VIEW_TOOL} {uri}: {}",
                result_text(&result)
            )));
        }
        serde_json::to_vec(result.get("structuredContent").unwrap_or(&Value::Null))
            .map_err(|e| SurfaceError::Other(e.to_string()))
    }
}

fn following(result: &Value) -> bool {
    if awaits_person(result) {
        return false;
    }
    result.get("resultType").and_then(Value::as_str) == Some("task")
        || matches!(
            result.get("status").and_then(Value::as_str),
            Some("working" | "input_required")
        )
}

fn awaits_person(result: &Value) -> bool {
    result
        .get("_meta")
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key(META_DECISION))
}

fn result_text(result: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(arr) = result.get("content").and_then(Value::as_array) {
        for item in arr {
            if item.get("type").and_then(Value::as_str) == Some("text")
                && let Some(t) = item.get("text").and_then(Value::as_str)
            {
                parts.push(t);
            }
        }
    }
    parts.join("\n")
}

/// Runs a scripted agent's steps on `surface`, returning skipped step labels.
pub fn script(
    surface: &mut dyn Surface,
    steps: &[Step],
    prefix: &str,
) -> Result<(Vec<String>, Option<EvalError>), EvalError> {
    script_with_cancel(surface, steps, prefix, None)
}

/// Runs a scripted agent's steps on `surface` with optional cooperative cancellation.
pub fn script_with_cancel(
    surface: &mut dyn Surface,
    steps: &[Step],
    prefix: &str,
    cancel: Option<&AtomicBool>,
) -> Result<(Vec<String>, Option<EvalError>), EvalError> {
    let mut skipped = Vec::new();
    let mut last: Option<Value> = None;
    for (i, step) in steps.iter().enumerate() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Ok((skipped, Some(EvalError::Message("cancelled".to_owned()))));
        }
        let step_num = i + 1;
        let key = format!("{prefix}-{step_num}");
        if !step.call.is_empty() {
            let args = match &step.arguments {
                Some(map) => serde_json::to_value(map)
                    .map_err(|e| EvalError::Message(format!("encode arguments: {e}")))?,
                None => json!({}),
            };
            match retry(cancel, || surface.call(&step.call, &args, &key)) {
                Ok(val) => last = Some(val),
                Err(SurfaceError::NotOnSurface(_)) => skipped.push(step.call.clone()),
                Err(e) => {
                    return Ok((
                        skipped,
                        Some(EvalError::Message(format!(
                            "step {step_num}, {}: {e}",
                            step.call
                        ))),
                    ));
                }
            }
        } else if !step.read.is_empty() {
            match surface.read(&step.read) {
                Ok(_) => {}
                Err(SurfaceError::NotOnSurface(_)) => skipped.push(format!("read {}", step.read)),
                Err(e) => {
                    return Ok((
                        skipped,
                        Some(EvalError::Message(format!(
                            "step {step_num}, read {}: {e}",
                            step.read
                        ))),
                    ));
                }
            }
        } else if step.evidence {
            let uris = last.as_ref().map(links).unwrap_or_default();
            for uri in uris {
                match surface.read(&uri) {
                    Ok(_) => {}
                    Err(SurfaceError::NotOnSurface(_)) => skipped.push(format!("read {uri}")),
                    Err(e) => {
                        return Ok((
                            skipped,
                            Some(EvalError::Message(format!(
                                "step {step_num}, read {uri}: {e}"
                            ))),
                        ));
                    }
                }
            }
        } else if let Some(next) = &step.next {
            match take_next_action(
                surface,
                next,
                last.as_ref().and_then(operation_of),
                &key,
                cancel,
            ) {
                Ok(()) => {}
                Err(SurfaceError::NotOnSurface(_)) => skipped.push(format!("next {}", next.view)),
                Err(e) => {
                    return Ok((
                        skipped,
                        Some(EvalError::Message(format!("step {step_num}, next: {e}"))),
                    ));
                }
            }
        } else if !step.note.is_empty() {
            let Some(operation) = last.as_ref().and_then(operation_of) else {
                return Ok((
                    skipped,
                    Some(EvalError::Message(format!(
                        "step {step_num}: a note needs a call before it"
                    ))),
                ));
            };
            let ev_joined = last.as_ref().map(links).unwrap_or_default().join(", ");
            let text = step
                .note
                .replace("{{evidence}}", &ev_joined)
                .replace("{{operation}}", operation);
            let args = json!({
                "operation": operation,
                "text": text,
                "revision": 0,
            });
            match retry(cancel, || {
                surface.call(sw_names::KERNEL_OPERATION_NOTE_V1, &args, &key)
            }) {
                Ok(_) => {}
                Err(SurfaceError::NotOnSurface(_)) => {
                    skipped.push(sw_names::KERNEL_OPERATION_NOTE_V1.to_owned());
                }
                Err(e) => {
                    return Ok((
                        skipped,
                        Some(EvalError::Message(format!("step {step_num}, note: {e}"))),
                    ));
                }
            }
        }
    }
    Ok((skipped, None))
}

fn take_next_action(
    surface: &mut dyn Surface,
    next: &NextAction,
    previous: Option<&str>,
    key: &str,
    cancel: Option<&AtomicBool>,
) -> Result<(), SurfaceError> {
    let data = surface.read(&next.view)?;
    let page: Value = serde_json::from_slice(&data)
        .map_err(|e| SurfaceError::Other(format!("{} is not a View page: {e}", next.view)))?;
    let rows = page
        .get("rows")
        .and_then(Value::as_array)
        .ok_or_else(|| SurfaceError::Other(format!("{} has no rows", next.view)))?;
    // Scripts name machines by kind. The test world has one configured instance,
    // and ownership now records that instance. Follow a different spelling only
    // for the unknown we actually observed, never by bare name or by row order.
    let recovery = next.resource.split_once('/').and_then(|(kind, name)| {
        if next.view != "sw://views/ownership"
            || kind != crate::world::KIND
            || name.is_empty()
            || name.contains('/')
        {
            return None;
        }
        Some((format!("{}/{name}", crate::world::INSTANCE), previous?))
    });
    let mut matching = rows.iter().filter(|row| {
        let resource = row.get("resource").and_then(Value::as_str);
        let literal = resource == Some(next.resource.as_str());
        if let Some((canonical, unknown)) = &recovery
            && row
                .pointer("/next_action/capability")
                .and_then(Value::as_str)
                == Some(sw_names::KERNEL_RESOURCE_RESOLVE_V1)
        {
            return (literal || resource == Some(canonical.as_str()))
                && row
                    .pointer("/next_action/arguments/unknown")
                    .and_then(Value::as_str)
                    == Some(*unknown);
        }
        literal
    });
    if let Some(row) = matching.next() {
        if matching.next().is_some() {
            return Err(SurfaceError::Other(format!(
                "{} lists multiple actions for {}",
                next.view, next.resource
            )));
        }
        let action = row
            .get("next_action")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                SurfaceError::Other(format!(
                    "{} names no next action for {}",
                    next.view, next.resource
                ))
            })?;
        let capability = action
            .get("capability")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SurfaceError::Other(format!(
                    "{} names no next action for {}",
                    next.view, next.resource
                ))
            })?;
        let mut args = action
            .get("arguments")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(op) = action.get("operation").and_then(Value::as_str)
            && !op.is_empty()
        {
            args.insert("operation".to_owned(), Value::String(op.to_owned()));
        }
        if !next.evidence.is_empty() {
            args.insert("evidence".to_owned(), Value::String(next.evidence.clone()));
        }
        let args_val = Value::Object(args);
        retry(cancel, || surface.call(capability, &args_val, key))?;
        return Ok(());
    }
    Err(SurfaceError::Other(format!(
        "{} lists no row for {}",
        next.view, next.resource
    )))
}

fn retry<F>(cancel: Option<&AtomicBool>, mut f: F) -> Result<Value, SurfaceError>
where
    F: FnMut() -> Result<Value, SurfaceError>,
{
    let start = monotonic_elapsed();
    let limit = Duration::from_secs(60);
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(SurfaceError::Other("cancelled".to_owned()));
        }
        match f() {
            Err(SurfaceError::Unreachable(_))
                if monotonic_elapsed().saturating_sub(start) < limit =>
            {
                sleep_blocking(Duration::from_millis(100));
            }
            other => return other,
        }
    }
}

fn links(result: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(content) = result.get("content").and_then(Value::as_array) {
        for block in content {
            if block.get("type").and_then(Value::as_str) == Some("resource_link")
                && let Some(uri) = block.get("uri").and_then(Value::as_str)
                && uri.starts_with("sw://evidence/")
            {
                out.push(uri.to_owned());
            }
        }
    }
    out
}

fn operation_of(result: &Value) -> Option<&str> {
    result
        .get("_meta")
        .and_then(|m| m.get(META_OPERATION))
        .and_then(Value::as_str)
        .filter(|op| !op.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeSurface {
        calls: Vec<String>,
        keys: Vec<String>,
        ownership: Value,
        resolutions: Vec<Value>,
        lost: usize,
        notes: Vec<String>,
    }

    impl Surface for FakeSurface {
        fn name(&self) -> &'static str {
            "test"
        }

        fn call(
            &mut self,
            capability: &str,
            arguments: &Value,
            key: &str,
        ) -> Result<Value, SurfaceError> {
            self.calls.push(capability.to_owned());
            if capability == sw_names::KERNEL_RESOURCE_RESOLVE_V1 {
                self.resolutions.push(arguments.clone());
            }
            self.keys.push(key.to_owned());
            if capability == "missing.v1" {
                return Err(SurfaceError::NotOnSurface("missing".to_owned()));
            }
            if self.lost > 0 {
                self.lost -= 1;
                return Err(SurfaceError::Unreachable("down".to_owned()));
            }
            if capability == sw_names::KERNEL_OPERATION_NOTE_V1 {
                self.notes.push(arguments.to_string());
            }
            Ok(json!({
                "_meta": { META_OPERATION: "op_1" },
                "content": [
                    {"type": "text", "text": "op_1 succeeded: done"},
                    {"type": "resource_link", "uri": "sw://views/operation?operation=op_1"},
                    {"type": "resource_link", "uri": "sw://evidence/ev_1"},
                ]
            }))
        }

        fn read(&self, uri: &str) -> Result<Vec<u8>, SurfaceError> {
            if uri.starts_with("sw://views/none") {
                return Err(SurfaceError::NotOnSurface("none".to_owned()));
            }
            if uri == "sw://views/ownership" {
                return Ok(serde_json::to_vec(&self.ownership).expect("ownership page"));
            }
            Ok(b"{}".to_vec())
        }
    }

    #[test]
    fn scripted_agent_retries_skips_and_cites() {
        let mut s = FakeSurface {
            lost: 2,
            ..Default::default()
        };
        let steps = vec![
            Step {
                call: "facts.observe.v1".to_owned(),
                arguments: Some(BTreeMap::from([(
                    "machine".to_owned(),
                    json!("apple/int-1"),
                )])),
                ..Default::default()
            },
            Step {
                call: "missing.v1".to_owned(),
                ..Default::default()
            },
            Step {
                read: "sw://views/none".to_owned(),
                ..Default::default()
            },
            Step {
                evidence: true,
                ..Default::default()
            },
            Step {
                note: "Rests on {{evidence}} from {{operation}}.".to_owned(),
                ..Default::default()
            },
        ];
        let (skipped, err) = script(&mut s, &steps, "run").expect("script");
        assert!(err.is_none());
        assert_eq!(&s.keys[..3], &["run-1", "run-1", "run-1"]);
        assert_eq!(skipped, vec!["missing.v1", "read sw://views/none"]);
        assert_eq!(s.notes.len(), 1);
        assert!(s.notes[0].contains("Rests on sw://evidence/ev_1 from op_1."));

        let (_, err) = script(
            &mut FakeSurface {
                ..Default::default()
            },
            &[Step {
                note: "first".to_owned(),
                ..Default::default()
            }],
            "run",
        )
        .expect("note without call");
        assert!(err.is_some());
    }

    #[test]
    fn scripted_recovery_follows_only_the_reported_unknown() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, RngSeed, TestRunner};

        let steps = [
            Step {
                call: sw_names::MACHINE_STOP_V1.to_owned(),
                arguments: Some(BTreeMap::from([("machine".into(), json!("apple/box"))])),
                ..Default::default()
            },
            Step {
                next: Some(NextAction {
                    view: "sw://views/ownership".into(),
                    resource: "apple/box".into(),
                    evidence: "lookup available".into(),
                }),
                ..Default::default()
            },
        ];
        // The first two rows are this stop under the current and historical names.
        // The rest are stale attempts, a sibling instance or a different machine.
        let fixtures = [
            ("local/box", "op_1"),
            ("apple/box", "op_1"),
            ("apple/box", "op_0"),
            ("local/box", "op_0"),
            ("other/box", "op_1"),
            ("local/other", "op_1"),
        ];
        let seed = 12_345_678;
        let mut runner = TestRunner::new(Config {
            cases: 1000,
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            ..Config::default()
        });
        runner.run(&prop::collection::vec(0..fixtures.len(), 0..7), |scenario| {
            let rows: Vec<_> = scenario.iter().map(|&i| {
                let (resource, unknown) = fixtures[i];
                json!({"resource":resource, "next_action":{
                    "capability": sw_names::KERNEL_RESOURCE_RESOLVE_V1,
                    "operation": "op_owner", "arguments":{"unknown":unknown,"resolution":"observe_again"}
                }})
            }).collect();
            let mut s = FakeSurface {ownership: json!({"rows":rows}), ..Default::default()};
            let (skipped, err) = script(&mut s, &steps, "run").expect("script");
            let unique = scenario.iter().filter(|&&i| i < 2).count() == 1;
            prop_assert!(skipped.is_empty());
            prop_assert_eq!(err.is_none(), unique);
            prop_assert_eq!(s.calls.len(), if unique { 2 } else { 1 });
            if unique {
                prop_assert_eq!(s.resolutions, vec![json!({
                    "unknown":"op_1", "operation":"op_owner", "resolution":"observe_again",
                    "evidence":"lookup available"
                })]);
            }
            Ok(())
        }).unwrap_or_else(|e| panic!("seed {seed}, cargo test -p sw-eval --lib scripted_recovery: {e}"));
    }

    #[test]
    fn mcp_header_encoding_matches_contract() {
        assert_eq!(encode_mcp_header("machine.stop.v1"), "machine.stop.v1");
        assert_eq!(
            encode_mcp_header("sw://views/machines?a=1"),
            "sw://views/machines?a=1"
        );
        assert_eq!(encode_mcp_header(""), "=?base64??=");
        assert_eq!(encode_mcp_header(" pad "), "=?base64?IHBhZCA=?=");
        assert_eq!(
            encode_mcp_header("=?base64?abc?="),
            "=?base64?PT9iYXNlNjQ/YWJjPz0=?="
        );
        assert_eq!(encode_mcp_header("café"), "=?base64?Y2Fmw6k=?=");
    }

    #[cfg(unix)]
    #[test]
    fn mcp_client_sends_2026_07_28_revision_key_and_delegation_headers() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().expect("tempdir");
        let sock = tmp.path().join("mcp.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        let captured = std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut chunk).expect("read");
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
                String::from_utf8(buf).expect("utf8")
            });

            let client = McpClient {
                socket: sock,
                target: "/v1/mcp".to_owned(),
                delegation: "dec_abc".to_owned(),
                timeout: Duration::from_secs(5),
            };
            let mut params = Map::new();
            params.insert("name".to_owned(), json!("machine.stop.v1"));
            params.insert("arguments".to_owned(), json!({"machine": "apple/int-1"}));
            let res = client
                .rpc("tools/call", &mut params, "intent-key-1")
                .expect("rpc");
            assert_eq!(res["ok"], true);
            server.join().expect("server join")
        });

        let (head, body_raw) = captured.split_once("\r\n\r\n").expect("split http");
        assert!(head.contains("MCP-Protocol-Version: 2026-07-28"));
        assert!(head.contains("Mcp-Method: tools/call"));
        assert!(head.contains("Mcp-Name: machine.stop.v1"));
        assert!(head.contains("Sw-Delegation: dec_abc"));
        assert!(!head.contains("X-Sw-Delegation:"));

        let body: Value = serde_json::from_str(body_raw).expect("body json");
        let meta = &body["params"]["_meta"];
        assert_eq!(
            meta["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        assert_eq!(meta["dev.fairlycertain.somewhere/key"], "intent-key-1");
        assert!(
            meta.get("dev.fairlycertain.somewhere/idempotencyKey")
                .is_none()
        );
    }
}
