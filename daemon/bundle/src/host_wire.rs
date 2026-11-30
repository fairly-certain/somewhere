//! Typed Bundle Protocol 2 host-callback wire envelopes: `host.view`, `host.invoke`,
//! `host.cursor.read`, and `host.cursor.ack`.
//!
//! Subprocesses run inside `bwrap` / `sandbox-exec` with the daemon's Unix socket hidden
//! (`/dev/null`). They reach host Views, child capability invocations, and durable
//! monotonic consumer cursors exclusively over their confined stdio JSON-RPC pipe using
//! these request/response shapes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel_types::OperationId;

use crate::frame::Detail;

/// Protocol 2 host-callback method names (subprocess -> host).
pub mod method {
    pub const HOST_VIEW: &str = "host.view";
    pub const HOST_INVOKE: &str = "host.invoke";
    pub const HOST_CURSOR_READ: &str = "host.cursor.read";
    pub const HOST_CURSOR_ACK: &str = "host.cursor.ack";
}

fn default_true() -> bool {
    true
}

/// Request sent by a bundle subprocess over stdio to read a host View (`host.view`).
///
/// Authority (`context` and `principal`) is ALWAYS bound from `call_token` (or the
/// supervised `ProcessKey` for background observers). Optional `context` / `principal`
/// fields are parsed solely to detect and refuse spoofing attempts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostViewRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_token: Option<String>,
    pub view: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<OperationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<usize>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
}

/// Request sent by a bundle subprocess over stdio to invoke a host capability
/// (`host.invoke`) as a child Operation with durable `(parent_op, key)` deduplication.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInvokeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_token: Option<String>,
    pub capability: String,
    pub key: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default = "default_true")]
    pub wait: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
}

/// Answer returned by the host for `host.invoke`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInvokeResponse {
    pub operation: OperationId,
    pub state: String,
    pub existing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Detail>,
}

/// Request sent by a bundle subprocess over stdio to read its durable monotonic consumer
/// cursor for `(bound_context, bound_bundle, stream)` (`host.cursor.read`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCursorReadRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_token: Option<String>,
    pub stream: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Answer returned by the host for `host.cursor.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCursorReadResponse {
    pub context: String,
    pub bundle: String,
    pub stream: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Request sent by a bundle subprocess over stdio to advance its durable monotonic consumer
/// cursor (`host.cursor.ack`). Backward regressions are refused unless `reset` is `true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCursorAckRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_token: Option<String>,
    pub stream: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub reset: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Answer returned by the host for `host.cursor.ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCursorAckResponse {
    pub context: String,
    pub bundle: String,
    pub stream: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub updated_at: String,
}
