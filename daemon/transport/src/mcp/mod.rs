//! The MCP export (capabilities.md, "The protocol edge"): swd's capabilities, Views and
//! evidence over the stateless 2026-07-28 revision of the Model Context Protocol, generated
//! from the registry View and the schemas it names, so a harness that speaks MCP reaches the
//! same registry, Intents, Operations and Views the apps do. It is pinned to that revision as
//! the protocol Generation `mcp@2026-07-28` and is replaced whole when the revision changes.
//! It keeps no state of its own: every request is answered from the daemon's log, and what a
//! later request needs travels in that request.
//!
//! It is served at `POST /v1/mcp` beside the contract's routes, behind the same peer guard,
//! as Go serves it: one JSON-RPC message per request, answered with one JSON object (or an
//! SSE stream of `notifications/progress` followed by the JSON-RPC response when the caller
//! requests `text/event-stream` with a `progressToken`). The
//! official Rust SDK, `rmcp`, was checked first (3.7.0, the newest release at least two
//! weeks old, through 3.9.0): it speaks this revision without sessions, but its tasks are
//! held in an in-memory task manager, where Somewhere's task is the Operation read from the log
//! after any restart, and its model types alone would add `chrono`, `indexmap`, `tokio-util`
//! and `futures` for the few messages the export writes. The export is therefore written
//! over `serde_json`, as rust-r2.md's open question 5 recommended.
//!
//! What it serves, by the revision's sections:
//!
//! - `server/discover`: the version, the capabilities `tools`, `resources` and the tasks
//!   extension, and instructions that state the two steps in two sentences: read the View
//!   that names the target with the View tool, then call the capability with the target as
//!   the View shows it; then note the conclusion on the Operation the result names. A legacy
//!   `initialize` is refused with the version this server speaks.
//! - The View tool, `view.read`, listed first: any View the composition serves, read as its
//!   resource is, or described with its arguments and row shape, for a harness that reaches
//!   tools but not resources.
//! - `tools/list` and `tools/call`: one tool per registry row the caller may see, the first
//!   page small and each later page within the agent budget, every page but the last with a
//!   `nextCursor`, and `_meta` saying how many tools there are. A tool's description is its
//!   summary, its one "use when", a destructive tool's "avoid when", a meaning several
//!   arguments share and one example; its input schema is the registered schema with each
//!   other argument's description; only a kernel tool and a read declare an output schema;
//!   its annotations follow what it does to the person's work, stating only what differs
//!   from the defaults. A call is an Intent; its result names its Operation in the text, as
//!   a resource link to its operation View and in `_meta`, and says what to do next.
//! - Input requests, retried with `inputResponses` and `requestState`: a short ask addressed
//!   to the caller, for a client that declares elicitation.
//! - Tasks (`io.modelcontextprotocol/tasks`): a long Operation is a task whose ID is the
//!   Operation's, polled with `tasks/get`; an ask the caller cannot answer within the call is
//!   a working task that points at the decisions queue.
//! - Resources: each View as `sw://views/<name>` and evidence as
//!   `sw://evidence/<ref>`. A read that names no View, or a View that does not exist, is
//!   answered with the Views that do and the arguments each takes.
//!
//! The readings picked where the revision is open, as Go's are: the Intent key is the
//! client's, named in `_meta` under `dev.fairlycertain.somewhere/key` or as the reserved argument
//! `intent_key`, else derived so a retry of a call whose answer was lost reaches the same
//! Operation, and returned in the result's `_meta`; `requestState` carries the key and
//! nothing else; an Operation Intent that records on its Operation answers with its own
//! outcome; an ask is short when its deadline is at most an hour away.

mod asks;
mod fast;
mod progress;
mod read;
mod resources;
mod results;
mod schema;
mod tasks;
mod tools;
mod workspace_text;

pub use tools::OPERATION_ARGUMENT;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_core::Daemon;
use sw_kernel::{Code, ContextId, Refusal};

use crate::context::{AllowedContexts, ExplicitContext};
use crate::errors;
use crate::guard::Caller;
use crate::views::{self, Reader};

/// The revision this export speaks.
pub const REVISION: &str = "2026-07-28";
/// The protocol Generation's name it is pinned under: `mcp@2026-07-28`.
pub const GENERATION: &str = "mcp";
/// The tasks extension's identifier.
pub const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// The `_meta` keys the export reads and writes.
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
/// A `tools/call`'s Intent key.
pub const META_KEY: &str = "dev.fairlycertain.somewhere/key";
const META_OPERATION: &str = "dev.fairlycertain.somewhere/operation";
const META_ERROR: &str = "dev.fairlycertain.somewhere/error";
const META_DECISION: &str = "dev.fairlycertain.somewhere/decision";
const META_PAGE: &str = "dev.fairlycertain.somewhere/page";
const DECISIONS_QUEUE: &str = "sw://views/decisions";

/// The Streamable HTTP request headers.
pub const HEADER_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";
pub const HEADER_METHOD: &str = "Mcp-Method";
pub const HEADER_NAME: &str = "Mcp-Name";
/// The header a delegated run's requests name its grant in.
pub const HEADER_DELEGATION: &str = "Sw-Delegation";
/// The header naming the tool profile a harness asked for (`sw mcp serve --profile`).
pub const HEADER_PROFILE: &str = "X-Sw-MCP-Profile";

/// Which tools a harness sees and how their results read. A profile narrows discovery and the
/// shape of the text a model pays for; it grants nothing: every tool stays callable as the
/// caller's policy allows, whatever the profile lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Profile {
    /// Every tool the caller may see, paged, with the export's own instructions.
    #[default]
    All,
    /// The workspace verbs and the View tool alone, coding instructions, and workspace
    /// results as plain text.
    Coding,
    /// Every tool but the workspace's authoring verbs, for machine, QA, VPN, account and
    /// kernel work.
    Ops,
}

/// The workspace verbs the coding profile lists, beside the View tool.
const CODING_TOOLS: [&str; 9] = [
    sw_names::WORKSPACE_CAPSULE_V1,
    sw_names::WORKSPACE_OUTLINE_V1,
    sw_names::WORKSPACE_SEARCH_V1,
    sw_names::WORKSPACE_READ_V1,
    sw_names::WORKSPACE_LIST_V1,
    sw_names::WORKSPACE_EVAL_V1,
    sw_names::WORKSPACE_PATCH_V1,
    sw_names::WORKSPACE_RUN_V1,
    sw_names::WORKSPACE_REVERT_V1,
];

/// The workspace verbs the ops profile leaves out: authoring a checkout is coding work.
const OPS_OMITS: [&str; 8] = [
    sw_names::WORKSPACE_CAPSULE_V1,
    sw_names::WORKSPACE_OUTLINE_V1,
    sw_names::WORKSPACE_EVAL_V1,
    sw_names::WORKSPACE_PATCH_V1,
    sw_names::WORKSPACE_RUN_V1,
    sw_names::WORKSPACE_REVERT_V1,
    sw_names::WORKSPACE_EDIT_V1,
    sw_names::WORKSPACE_COMBINE_V1,
];

impl Profile {
    /// The profiles a header may name.
    pub const NAMES: [&str; 3] = ["all", "coding", "ops"];

    /// The profile `name` names, or none for a name that is not one.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "all" => Some(Self::All),
            "coding" => Some(Self::Coding),
            "ops" => Some(Self::Ops),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Coding => "coding",
            Self::Ops => "ops",
        }
    }

    /// Whether `tool` is listed under this profile.
    #[must_use]
    pub fn lists(self, tool: &str) -> bool {
        match self {
            Self::All => true,
            Self::Coding => tool == read::VIEW_TOOL || CODING_TOOLS.contains(&tool),
            Self::Ops => !OPS_OMITS.contains(&tool),
        }
    }

    fn instructions(self) -> &'static str {
        match self {
            Self::Coding => CODING_INSTRUCTIONS,
            Self::All | Self::Ops => INSTRUCTIONS,
        }
    }
}

/// The JSON-RPC error codes: JSON-RPC's own, the revision's reserved ones, and -32000 for a
/// kernel refusal outside a tool result.
const CODE_PARSE: i64 = -32700;
const CODE_INVALID_REQUEST: i64 = -32600;
const CODE_METHOD_NOT_FOUND: i64 = -32601;
const CODE_INVALID_PARAMS: i64 = -32602;
const CODE_INTERNAL: i64 = -32603;
const CODE_REFUSED: i64 = -32000;
const CODE_HEADER_MISMATCH: i64 = -32020;
const CODE_UNSUPPORTED_VERSION: i64 = -32022;

/// The largest message a POST carries.
const MAX_BODY: usize = 8 << 20;
/// The longest a call or a current read waits, a hypothesis Go shares.
pub const MAX_WAIT: Duration = Duration::from_secs(30);
/// How long a call waits for its Operation before it answers a task, for a client that
/// declares the tasks extension.
pub const CALL_WAIT: Duration = Duration::from_secs(10);

/// The export over one daemon.
#[derive(Debug)]
pub struct Mcp {
    daemon: Daemon,
    name: String,
    version: String,
    wait: Duration,
    keys: AtomicU64,
    /// The routes this export is served beside, which serve the `daemon` View.
    local: Option<crate::server::Transport>,
    /// Configured Context allow-list shared with HTTP and ACP routes.
    allowed_contexts: AllowedContexts,
}

impl Mcp {
    /// The export over `daemon`, naming itself `name` at `version` in `serverInfo`.
    pub fn new(daemon: Daemon, name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            daemon,
            name: name.into(),
            version: version.into(),
            wait: CALL_WAIT,
            keys: AtomicU64::new(0),
            local: None,
            allowed_contexts: AllowedContexts::default(),
        }
    }

    /// The export served beside `transport`'s routes, reading the `daemon` View as they do
    /// and enforcing the same configured Context allow-list.
    #[must_use]
    pub fn beside(mut self, transport: crate::server::Transport) -> Self {
        self.allowed_contexts = transport.allowed_contexts.clone();
        self.local = Some(transport);
        self
    }

    /// Restricts MCP Context selectors (`_meta`, `_context`, URI `context`) to `allowed`.
    #[must_use]
    pub fn with_allowed_contexts(mut self, allowed: AllowedContexts) -> Self {
        self.allowed_contexts = allowed;
        self
    }

    pub(super) fn allowed_contexts(&self) -> Option<Arc<std::collections::BTreeSet<ContextId>>> {
        self.allowed_contexts.snapshot()
    }

    /// A key for a call that names none: unique within this daemon's epoch.
    fn new_key(&self) -> String {
        let n = self.keys.fetch_add(1, Ordering::Relaxed);
        let info = self.daemon.info();
        format!(
            "mcp-{}-{}-{n}",
            info.epoch.get(),
            self.daemon.now().as_millisecond()
        )
    }

    /// `_meta` of a result: `serverInfo` and what the result adds.
    fn meta(&self, extra: Map<String, Value>) -> Value {
        let mut out = Map::new();
        out.insert(
            META_SERVER_INFO.into(),
            json!({"name": self.name, "version": self.version}),
        );
        out.extend(extra);
        Value::Object(out)
    }
}

/// A JSON-RPC error.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(CODE_INVALID_PARAMS, message)
    }

    fn with(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    fn unsupported(requested: &str) -> Self {
        Self::new(
            CODE_UNSUPPORTED_VERSION,
            format!("Unsupported protocol version: swd speaks MCP {REVISION}"),
        )
        .with(json!({"supported": [REVISION], "requested": requested}))
    }

    /// A kernel refusal outside a tool result: its typed error as the data.
    pub(crate) fn refused(refusal: &Refusal) -> Self {
        let refusal = &*errors::complete(refusal);
        let data = serde_json::to_value(refusal).unwrap_or(Value::Null);
        Self::new(CODE_REFUSED, text_of(refusal)).with(data)
    }

    /// A refusal surfaced as JSON-RPC invalid params (`-32602`) with its typed error in `data`.
    pub(crate) fn invalid_refusal(refusal: &Refusal) -> Self {
        let refusal = &*errors::complete(refusal);
        let data = serde_json::to_value(refusal).unwrap_or(Value::Null);
        Self::invalid(text_of(refusal)).with(data)
    }

    fn body(&self) -> Value {
        let mut out = json!({"code": self.code, "message": self.message});
        if let Some(data) = &self.data {
            out["data"] = data.clone();
        }
        out
    }
}

/// A refusal as a model reads it: its reason once, its message, its hint.
pub(crate) fn text_of(refusal: &Refusal) -> String {
    let refusal = &*errors::complete(refusal);
    let reason = refusal.reason.as_str();
    let mut text = if refusal.message.starts_with(reason) {
        refusal.message.clone()
    } else {
        format!("{reason}: {}", refusal.message)
    };
    if let Some(hint) = &refusal.hint {
        text.push(' ');
        text.push_str(hint);
    }
    text
}

/// What a client declares per request.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct ClientCapabilities {
    #[serde(default)]
    elicitation: Option<Value>,
    #[serde(default)]
    extensions: Map<String, Value>,
}

impl ClientCapabilities {
    fn tasks(&self) -> bool {
        self.extensions.contains_key(TASKS_EXTENSION)
    }
}

/// A request's `_meta`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Meta {
    #[serde(default, rename = "io.modelcontextprotocol/protocolVersion")]
    protocol_version: Option<String>,
    #[serde(default, rename = "io.modelcontextprotocol/clientCapabilities")]
    client: ClientCapabilities,
    #[serde(default, rename = "dev.fairlycertain.somewhere/key")]
    key: Option<String>,
    #[serde(default, rename = "dev.fairlycertain.somewhere/context")]
    context: Option<String>,
    #[serde(default, rename = "progressToken")]
    progress_token: Option<Value>,
}

/// One request as a method sees it: who calls, its `_meta`, its params and its session context.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    reader: Reader,
    meta: Meta,
    params: Value,
    profile: Profile,
    context: ContextId,
    explicit_context: ExplicitContext,
    progress_tx: Option<tokio::sync::mpsc::Sender<Value>>,
}

/// One JSON-RPC message.
#[derive(Debug, Deserialize)]
struct Message {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Value,
}

impl Mcp {
    /// Answers one JSON-RPC message from `reader`: the response, none for a notification,
    /// and the error code it carries, zero for a result.
    pub async fn handle(&self, reader: Reader, raw: &[u8]) -> (Option<Value>, i64) {
        self.handle_as(reader, Profile::All, raw).await
    }

    /// Answers one JSON-RPC message from `reader` under `profile`, as [`Mcp::handle`] does.
    pub async fn handle_as(
        &self,
        reader: Reader,
        profile: Profile,
        raw: &[u8],
    ) -> (Option<Value>, i64) {
        self.handle_as_in_context(reader, profile, ContextId::default(), raw)
            .await
    }

    /// Answers one JSON-RPC message from `reader` under `profile` in session `context`.
    pub async fn handle_as_in_context(
        &self,
        reader: Reader,
        profile: Profile,
        context: ContextId,
        raw: &[u8],
    ) -> (Option<Value>, i64) {
        self.handle_with_progress(reader, profile, context, raw, None)
            .await
    }

    /// Answers one JSON-RPC message from `reader` under `profile` in session `context`,
    /// forwarding `notifications/progress` messages to `progress_tx` when the request supplies
    /// a `progressToken`.
    pub async fn handle_with_progress(
        &self,
        reader: Reader,
        profile: Profile,
        context: ContextId,
        raw: &[u8],
        progress_tx: Option<tokio::sync::mpsc::Sender<Value>>,
    ) -> (Option<Value>, i64) {
        let explicit = ExplicitContext((!context.is_default()).then_some(context));
        self.handle_with_explicit_context(reader, profile, explicit, raw, progress_tx)
            .await
    }

    pub(super) async fn handle_with_explicit_context(
        &self,
        reader: Reader,
        profile: Profile,
        explicit_context: ExplicitContext,
        raw: &[u8],
        progress_tx: Option<tokio::sync::mpsc::Sender<Value>>,
    ) -> (Option<Value>, i64) {
        let message: Message = match serde_json::from_slice(raw) {
            Ok(m) => m,
            Err(e) => {
                let error = RpcError::new(CODE_PARSE, format!("the message is not JSON: {e}"));
                return (Some(respond(None, Err(&error))), error.code);
            }
        };
        if message.jsonrpc != "2.0" || message.method.is_empty() {
            let error = RpcError::new(
                CODE_INVALID_REQUEST,
                "the message is not a JSON-RPC 2.0 request",
            );
            return (Some(respond(message.id, Err(&error))), error.code);
        }
        if message.id.as_ref().is_none_or(Value::is_null) {
            // notifications/cancelled is the only client notification the revision
            // defines; a request ends with its connection, so nothing is held to cancel.
            return (None, 0);
        }
        match self
            .dispatch(reader, profile, explicit_context, &message, progress_tx)
            .await
        {
            Ok(result) => (Some(respond(message.id, Ok(&result))), 0),
            Err(error) => (Some(respond(message.id, Err(&error))), error.code),
        }
    }

    async fn dispatch(
        &self,
        reader: Reader,
        profile: Profile,
        explicit_context: ExplicitContext,
        message: &Message,
        progress_tx: Option<tokio::sync::mpsc::Sender<Value>>,
    ) -> Result<Value, RpcError> {
        if message.method == "initialize" {
            // A legacy client opens with the handshake this revision removed; the error
            // names the version this server speaks, the only thing such a client can show.
            let requested = message
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(RpcError::unsupported(requested));
        }
        let meta: Meta = match message.params.get("_meta") {
            None => Meta::default(),
            Some(meta) => serde_json::from_value(meta.clone())
                .map_err(|e| RpcError::invalid(format!("_meta does not read: {e}")))?,
        };
        if meta.protocol_version.as_deref() != Some(REVISION) {
            return Err(RpcError::unsupported(
                meta.protocol_version.as_deref().unwrap_or_default(),
            ));
        }
        if !message.params.is_object() && !message.params.is_null() {
            return Err(RpcError::invalid("the params are not an object"));
        }
        let allowed = self.allowed_contexts();
        let (context, explicit_context) = crate::context::resolve_and_validate_context(
            &explicit_context,
            meta.context.as_deref(),
            None,
            allowed.as_deref(),
        )
        .map_err(|refusal| RpcError::invalid_refusal(&refusal))?;
        let request = Request {
            reader,
            meta,
            params: message.params.clone(),
            profile,
            context,
            explicit_context,
            progress_tx,
        };
        match message.method.as_str() {
            "server/discover" => Ok(self.discover(profile)),
            "tools/list" => self.list_tools(&request).await,
            "tools/call" => self.call_tool(&request).await,
            "tasks/get" => self.get_task(&request).await,
            "tasks/update" => self.update_task(&request).await,
            "tasks/cancel" => self.cancel_task(&request).await,
            "resources/list" => self.list_resources().await,
            "resources/templates/list" => self.list_templates().await,
            "resources/read" => self.read_resource(&request).await,
            other => Err(RpcError::new(
                CODE_METHOD_NOT_FOUND,
                format!(
                    "Method not found: {other}. swd serves server/discover, tools/list, tools/call, tasks/get, tasks/update, tasks/cancel, resources/list, resources/templates/list and resources/read."
                ),
            )),
        }
    }

    /// `server/discover`: the version, the capabilities, and instructions that state what an
    /// agent does first.
    fn discover(&self, profile: Profile) -> Value {
        json!({
            "resultType": "complete",
            "supportedVersions": [REVISION],
            "capabilities": {
                "tools": {}, "resources": {},
                "extensions": {TASKS_EXTENSION: {}},
            },
            "instructions": profile.instructions(),
            "_meta": self.meta(Map::new()),
            "ttlMs": 0,
            "cacheScope": "private",
        })
    }
}

/// What `server/discover` tells a model before its first call: the two steps in two
/// sentences, then the note, the retry, tasks and asks. The View tool and each result say the
/// rest where it is needed.
const INSTRUCTIONS: &str = "Somewhere runs work on machines and services as Operations. Work in two steps. \
First read the View that names your target with the view.read tool: {\"view\": \"machines\"} for a machine, \
{\"view\": \"providers\"} for compute providers, or {\"view\": \"<name>\", \"describe\": true} for a View's arguments. \
Then call the capability with the target exactly as the View shows it, such as machine.start.v1 {\"machine\": \"apple/int-9313\"}. \
Each result's text begins with the op_ ID of the Operation it ran: record your conclusion on it with \
kernel.operation.note.v1 {\"operation\": \"<op_ID>\", \"text\": \"...\", \"revision\": 0}, naming the Operations and evidence it rests on. \
After a lost or unclear answer, call the same tool again with the same arguments: it returns the same Operation if you made no other write since. \
A long Operation returns as a task whose taskId is the Operation; an ask you cannot answer waits in the decisions View.";

/// What `server/discover` tells a model under the coding profile: where the code is, and a
/// cheat sheet for the verbs that save it round trips.
const CODING_INSTRUCTIONS: &str = "Somewhere coding tools work in a running machine's checkout. \
Name the machine as the machines View shows it (view.read {\"view\": \"machines\"}) and the repository by its path under ~/stack, such as services/api. \
Orient with workspace.capsule.v1: the repository's ecosystems, recommended commands, scripts, hints and top entries. \
Navigate with workspace.outline.v1 (symbols with line ranges, one per line) and workspace.search.v1, then read only the lines you need with workspace.read.v1 (start_line, end_line); its sha256 guards your edits. \
Batch exploration into one workspace.eval.v1 script with the ws SDK: ws.list, ws.search, ws.read, ws.readMany, ws.outline, ws.json, ws.run; return a small value. With write: true, ws.write and ws.replace roll back together if the script throws. \
Edit with workspace.patch.v1: edits carry expected_sha256; verify: [{\"command\": [\"eslint\", \"{touched}\"]}] checks the patched files under the same Lease, revert_on_verify_failure rolls back a failed check, and best_effort applies each file's edits on their own, listing refused files in failed_edits. \
Build and test with workspace.run.v1 steps; parallel: true runs independent steps at once. workspace.revert.v1 undoes a patch by the operation its result names. \
For host pressure and active compute pools before heavy runs, read view.read {\"view\": \"compute-brief\"} (or call compute.advise.v1). \
For credentials or OTP codes, never ask for raw secrets in chat: read view.read {\"view\": \"secrets_bindings\"} and pass binding names in workspace.run.v1 secrets (resolved on the host and scrubbed from output). \
Results are plain text: file contents verbatim, one match or symbol per line, each step's output under its own header.";

fn respond(id: Option<Value>, answer: Result<&Value, &RpcError>) -> Value {
    let mut out = json!({"jsonrpc": "2.0"});
    if let Some(id) = id {
        out["id"] = id;
    }
    match answer {
        Ok(result) => out["result"] = result.clone(),
        Err(error) => out["error"] = error.body(),
    }
    out
}

/// The HTTP status a JSON-RPC error code takes on this transport.
fn status_of(code: i64) -> StatusCode {
    match code {
        CODE_METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
        CODE_PARSE | CODE_INVALID_REQUEST | CODE_HEADER_MISMATCH | CODE_UNSUPPORTED_VERSION => {
            StatusCode::BAD_REQUEST
        }
        _ => StatusCode::OK,
    }
}

/// A header's value, decoding the `=?base64?…?=` sentinel form.
fn decode_header(value: &str) -> Option<String> {
    use base64::Engine as _;
    let Some(inner) = value.strip_prefix("=?base64?") else {
        return (!value.is_empty()).then(|| value.to_owned());
    };
    let raw = base64::engine::general_purpose::STANDARD
        .decode(inner.strip_suffix("?=")?)
        .ok()?;
    String::from_utf8(raw).ok()
}

/// The transport's validation of the Streamable HTTP headers: the protocol version, the
/// method and, for `tools/call` and `resources/read`, the name must match the body. A
/// legacy `initialize` carries none and is answered by the version this server speaks.
fn check_headers(headers: &HeaderMap, body: &Value) -> Result<(), RpcError> {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if method == "initialize" {
        return Ok(());
    }
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let mismatch =
        |text: String| RpcError::new(CODE_HEADER_MISMATCH, format!("Header mismatch: {text}"));
    let params = body.get("params").cloned().unwrap_or(Value::Null);
    let version = params
        .pointer("/_meta/io.modelcontextprotocol~1protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match header(HEADER_PROTOCOL_VERSION) {
        None => {
            return Err(mismatch(format!(
                "the {HEADER_PROTOCOL_VERSION} header is missing"
            )));
        }
        Some(v) if v != version => {
            return Err(mismatch(format!(
                "{HEADER_PROTOCOL_VERSION} {v} does not match the body's {version}"
            )));
        }
        Some(_) => {}
    }
    if header(HEADER_METHOD) != Some(method) {
        return Err(mismatch(format!(
            "{HEADER_METHOD} does not match the body's method {method}"
        )));
    }
    let name = match method {
        "tools/call" | "prompts/get" => params.get("name").and_then(Value::as_str),
        "resources/read" => params.get("uri").and_then(Value::as_str),
        _ => return Ok(()),
    }
    .unwrap_or_default();
    if header(HEADER_NAME).and_then(decode_header).as_deref() != Some(name) {
        return Err(mismatch(format!(
            "{HEADER_NAME} does not match the body's {name}"
        )));
    }
    Ok(())
}

/// The profile the request's header names, `all` when it names none.
fn profile_of(headers: &HeaderMap) -> Result<Profile, RpcError> {
    let Some(value) = headers.get(HEADER_PROFILE) else {
        return Ok(Profile::All);
    };
    let name = value.to_str().unwrap_or_default();
    Profile::parse(name).ok_or_else(|| {
        RpcError::invalid(format!(
            "{HEADER_PROFILE} {name:?} is not a profile: name one of {}",
            Profile::NAMES.join(", ")
        ))
        .with(json!({"profiles": Profile::NAMES, "requested": name}))
    })
}

fn answer(status: StatusCode, body: &Value) -> Response {
    (status, axum::Json(body.clone())).into_response()
}

/// `POST /v1/mcp`: one JSON-RPC message, answered with one JSON object (or an SSE stream of
/// `notifications/progress` followed by the response when the request names a `progressToken`
/// and accepts `text/event-stream`), read as the caller the delegation header names.
async fn post_mcp(
    State(mcp): State<Arc<Mcp>>,
    Extension(caller): Extension<Caller>,
    explicit: Option<Extension<ExplicitContext>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(bytes) => bytes,
        Err(_) => {
            let error = RpcError::new(CODE_INVALID_REQUEST, "a message is at most 8 MiB");
            return answer(StatusCode::PAYLOAD_TOO_LARGE, &respond(None, Err(&error)));
        }
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(e) => {
            let error = RpcError::new(CODE_PARSE, format!("the message is not JSON: {e}"));
            return answer(StatusCode::BAD_REQUEST, &respond(None, Err(&error)));
        }
    };
    let id = parsed.get("id").cloned().filter(|i| !i.is_null());
    if id.is_none() && parsed.get("method").is_some() {
        return StatusCode::ACCEPTED.into_response();
    }
    if let Err(error) = check_headers(&headers, &parsed) {
        return answer(StatusCode::BAD_REQUEST, &respond(id, Err(&error)));
    }
    let profile = match profile_of(&headers) {
        Ok(profile) => profile,
        Err(error) => return answer(StatusCode::BAD_REQUEST, &respond(id, Err(&error))),
    };
    let delegation = headers.get(HEADER_DELEGATION).and_then(|v| v.to_str().ok());
    let reader = match views::reader(&mcp.daemon, &caller, delegation).await {
        Ok(reader) => reader,
        Err(refusal) => {
            return answer(
                errors::status_of(&refusal),
                &respond(id, Err(&RpcError::refused(&refusal))),
            );
        }
    };
    let http_ctx = explicit.map(|Extension(c)| c).unwrap_or_else(|| {
        ExplicitContext((!caller.context.is_default()).then(|| caller.context.clone()))
    });
    if progress::wants_stream(&headers, &parsed) {
        return progress::stream_response(mcp, reader, profile, http_ctx, body);
    }
    match mcp
        .handle_with_explicit_context(reader, profile, http_ctx, &body, None)
        .await
    {
        (Some(out), code) => answer(status_of(code), &out),
        (None, _) => StatusCode::ACCEPTED.into_response(),
    }
}

/// The export's route, which the transport serves beside the contract's.
pub fn router(mcp: Arc<Mcp>) -> Router {
    Router::new()
        .route("/v1/mcp", post(post_mcp))
        .layer(DefaultBodyLimit::disable())
        .with_state(mcp)
}

/// Whether a capability is an Operation Intent, which takes the Operation it is for as its
/// `operation` argument: a resolution is one too, delivered to a resource's owner.
fn operation_intent(capability: &str) -> bool {
    capability.starts_with("kernel.operation.")
        || capability.starts_with("kernel.agent.")
        || capability == sw_kernel::RESOLVE
}

/// A refusal of the daemon's own failure, outside the kernel's codes.
fn internal(message: impl Into<String>) -> RpcError {
    RpcError::new(CODE_INTERNAL, message)
}

/// The refusal a core error carries, as a JSON-RPC error.
fn core_error(error: &sw_core::CoreError) -> RpcError {
    RpcError::refused(&errors::refusal_of(error))
}

/// A refusal of the kernel's unknown kind, such as an unknown Operation, as invalid params
/// the revision asks for, naming what to do.
fn not_found(refusal: &Refusal) -> RpcError {
    if refusal.code == Code::UnknownCapability || refusal.reason.as_str().ends_with("_UNKNOWN") {
        let refusal = &*errors::complete(refusal);
        RpcError::invalid(text_of(refusal))
            .with(json!({"error": serde_json::to_value(refusal).unwrap_or(Value::Null)}))
    } else {
        RpcError::refused(refusal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_reads_plain_or_in_its_base64_form() {
        assert_eq!(
            decode_header("machine.start.v1").as_deref(),
            Some("machine.start.v1")
        );
        // "sw://views/machines" in the sentinel form.
        assert_eq!(
            decode_header("=?base64?c3c6Ly92aWV3cy9tYWNoaW5lcw==?=").as_deref(),
            Some("sw://views/machines")
        );
        assert_eq!(decode_header("=?base64?***?="), None);
        assert_eq!(decode_header(""), None);
    }

    #[test]
    fn the_instructions_state_the_two_step_shape_within_claude_codes_limit() {
        assert!(INSTRUCTIONS.starts_with("Somewhere runs work"));
        assert!(INSTRUCTIONS.contains("Work in two steps"));
        assert!(!INSTRUCTIONS.contains("Forge"));
        assert!(!INSTRUCTIONS.contains("qa-namespaces"));
        assert!(!CODING_INSTRUCTIONS.contains("Forge"));
        assert!(INSTRUCTIONS.len() < 4096, "{}", INSTRUCTIONS.len());
    }

    #[test]
    fn the_coding_instructions_carry_the_cheat_sheet_within_claude_codes_limit() {
        for needle in [
            "workspace.capsule.v1",
            "workspace.outline.v1",
            "workspace.eval.v1",
            "ws.readMany",
            "workspace.patch.v1",
            "verify",
            "{touched}",
            "best_effort",
            "workspace.run.v1",
            "parallel: true",
        ] {
            assert!(CODING_INSTRUCTIONS.contains(needle), "{needle}");
        }
        assert!(
            CODING_INSTRUCTIONS.len() < 2048,
            "{}",
            CODING_INSTRUCTIONS.len()
        );
        assert_eq!(Profile::Coding.instructions(), CODING_INSTRUCTIONS);
        assert_eq!(Profile::All.instructions(), INSTRUCTIONS);
        assert_eq!(Profile::Ops.instructions(), INSTRUCTIONS);
    }

    #[test]
    fn a_profile_header_names_all_coding_or_ops_and_nothing_else() {
        let mut headers = HeaderMap::new();
        assert_eq!(profile_of(&headers), Ok(Profile::All));
        for name in Profile::NAMES {
            headers.insert(HEADER_PROFILE, name.parse().expect("a header"));
            let profile = profile_of(&headers).expect("a profile");
            assert_eq!(profile.as_str(), name);
        }
        headers.insert(HEADER_PROFILE, "everything".parse().expect("a header"));
        let error = profile_of(&headers).expect_err("an unknown profile");
        assert_eq!(error.code, CODE_INVALID_PARAMS);
        assert!(
            error.message.contains("all, coding, ops"),
            "{}",
            error.message
        );
    }

    #[test]
    fn the_coding_profile_lists_the_workspace_verbs_and_the_view_tool_alone() {
        for tool in CODING_TOOLS.iter().chain(&[read::VIEW_TOOL]) {
            assert!(Profile::Coding.lists(tool), "{tool}");
            assert!(Profile::All.lists(tool), "{tool}");
        }
        for tool in [
            "machine.start.v1",
            "kernel.operation.note.v1",
            "qa.deploy.v1",
            "workspace.edit.v1",
        ] {
            assert!(!Profile::Coding.lists(tool), "{tool}");
            assert!(
                Profile::Ops.lists(tool) || tool == "workspace.edit.v1",
                "{tool}"
            );
        }
        for tool in [
            "workspace.eval.v1",
            "workspace.outline.v1",
            "workspace.patch.v1",
        ] {
            assert!(!Profile::Ops.lists(tool), "{tool}");
        }
        assert!(Profile::Ops.lists("workspace.read.v1"));
        assert!(Profile::Ops.lists(read::VIEW_TOOL));
    }

    #[test]
    fn a_refusals_text_names_its_reason_once() {
        let refusal = Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_X"),
            "SW_X: the thing",
        );
        assert_eq!(text_of(&refusal), "SW_X: the thing");
        let refusal = Refusal::new(Code::Failed, sw_kernel::Reason::new("SW_X"), "the thing")
            .with_hint("Do this.");
        assert_eq!(text_of(&refusal), "SW_X: the thing Do this.");
    }
}
