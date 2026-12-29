//! MCP tool-name validation, `antigravity`/`gemini` auto-detection, and bijective `.` <-> `__`
//! message rewriting.

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Map, Value};
use sw_client_cli_core::error::{CliError, CliResult};

const MCP_PROFILES: &[&str] = &["all", "coding", "ops"];
const MCP_TOOL_NAME_MODES: &[&str] = &["auto", "dots", "safe"];

/// Validates an MCP `--profile` flag value.
pub fn validate_mcp_profile(name: &str) -> CliResult<&str> {
    if MCP_PROFILES.contains(&name) {
        return Ok(name);
    }
    Err(CliError::new(
        "SW_MCP_PROFILE",
        format!("--profile {name:?} is not a profile"),
    )
    .with_hint(format!("Name one of {}.", MCP_PROFILES.join(", "))))
}

/// Validates an MCP `--tool-names` flag value.
pub fn validate_tool_name_mode(mode: &str) -> CliResult<&str> {
    if MCP_TOOL_NAME_MODES.contains(&mode) {
        return Ok(mode);
    }
    Err(CliError::new(
        "SW_MCP_TOOL_NAMES",
        format!("--tool-names {mode:?} is not a tool-name mode"),
    )
    .with_hint(format!("Name one of {}.", MCP_TOOL_NAME_MODES.join(", "))))
}

/// Bijectively maps canonical dotted capability names to safe `^[a-zA-Z0-9_-]{1,64}$` names.
pub fn encode_safe_tool_name(name: &str) -> String {
    name.replace('.', "__")
}

/// Reverses [`encode_safe_tool_name`] back to canonical dotted capability names.
pub fn decode_safe_tool_name(name: &str) -> String {
    name.replace("__", ".")
}

/// Returns true when the MCP client name requires safe tool names (`antigravity` or `gemini`).
pub fn needs_safe_tool_names(client_name: &str) -> bool {
    let lower = client_name.to_ascii_lowercase();
    lower.contains("antigravity") || lower.contains("gemini")
}

/// Rewrites `params.name` in a JSON-RPC `tools/call` message using `decode`.
pub fn rewrite_tool_call_name(body: &[u8], decode: impl Fn(&str) -> String) -> Vec<u8> {
    let Ok(mut msg) = serde_json::from_slice::<Map<String, Value>>(body) else {
        return body.to_vec();
    };
    let Some(params) = msg.get_mut("params").and_then(Value::as_object_mut) else {
        return body.to_vec();
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return body.to_vec();
    };
    let rewritten = decode(name);
    if rewritten == name {
        return body.to_vec();
    }
    params.insert("name".to_owned(), Value::String(rewritten));
    serde_json::to_vec(&msg).unwrap_or_else(|_| body.to_vec())
}

/// Rewrites `result.tools[i].name` in a JSON-RPC `tools/list` response using `encode`.
pub fn rewrite_tools_list_response(msg: &[u8], encode_fn: impl Fn(&str) -> String) -> Vec<u8> {
    let Ok(mut envelope) = serde_json::from_slice::<Map<String, Value>>(msg) else {
        return msg.to_vec();
    };
    let Some(tools) = envelope
        .get_mut("result")
        .and_then(Value::as_object_mut)
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return msg.to_vec();
    };
    let mut changed = false;
    for tool in tools.iter_mut() {
        if let Some(obj) = tool.as_object_mut()
            && let Some(name) = obj.get("name").and_then(Value::as_str)
        {
            let rewritten = encode_fn(name);
            if rewritten != name {
                obj.insert("name".to_owned(), Value::String(rewritten));
                changed = true;
            }
        }
    }
    if !changed {
        return msg.to_vec();
    }
    serde_json::to_vec(&envelope).unwrap_or_else(|_| msg.to_vec())
}

/// Processes one inbound MCP JSON-RPC line for tool-name mode detection & decoding.
/// Returns `(updated_body, should_encode_response)`.
pub fn prepare_inbound_message(
    line: &[u8],
    tool_names_mode: &str,
    safe_names: &AtomicBool,
) -> (Vec<u8>, bool) {
    let Ok(parsed) = serde_json::from_slice::<Value>(line) else {
        return (line.to_vec(), false);
    };
    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
    if (tool_names_mode.is_empty() || tool_names_mode == "auto")
        && (method == "initialize" || method == "server/discover")
    {
        let client_name = parsed
            .pointer("/params/clientInfo/name")
            .or_else(|| parsed.pointer("/params/_meta/io.modelcontextprotocol~1clientInfo/name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if needs_safe_tool_names(client_name) {
            safe_names.store(true, Ordering::Release);
        }
    }
    if method == "tools/call" {
        let name = parsed
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if safe_names.load(Ordering::Acquire) || (tool_names_mode != "dots" && name.contains("__"))
        {
            return (rewrite_tool_call_name(line, decode_safe_tool_name), false);
        }
    }
    (line.to_vec(), method == "tools/list")
}
