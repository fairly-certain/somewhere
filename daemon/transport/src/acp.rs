//! The Editor Protocol Adapter: Agent Client Protocol (ACP) over `POST /v1/acp`
//! (capabilities.md, "The protocol edge"; delivery.md, Slice 8 / M8).
//!
//! Generated directly from the daemon's live registry View and capability descriptors —
//! the same source of truth as MCP and Agent Skills — pinned to the dated protocol
//! Generation `acp@2026-07-28`. Stateless: every session action translates directly into
//! kernel Intents, Operations, and Views behind the peer credential guard.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_core::{CoreError, Daemon};
use sw_kernel::{
    CapabilityName, ContextId, Intent, IntentKey, OperationId, OperationIntent, OperationState,
    Principal, Submitted, TerminalKind, ViewRequest,
};

use crate::context::{AllowedContexts, ExplicitContext, resolve_and_validate_context};
use crate::guard::Caller;

/// The ACP revision this adapter speaks.
pub const REVISION: &str = "2026-07-28";
/// The protocol Generation name (`acp@2026-07-28`).
pub const GENERATION: &str = "acp";

const CODE_PARSE: i64 = -32700;
const CODE_INVALID_REQUEST: i64 = -32600;
const CODE_METHOD_NOT_FOUND: i64 = -32601;
const CODE_INVALID_PARAMS: i64 = -32602;
const CODE_REFUSED: i64 = -32000;
const MAX_BODY: usize = 1 << 20;

/// ACP adapter over one [`Daemon`], binding each ACP session to its [`ContextId`].
#[derive(Debug)]
pub struct Acp {
    daemon: Daemon,
    name: String,
    version: String,
    keys: AtomicU64,
    sessions: Mutex<BTreeMap<String, ContextId>>,
    allowed_contexts: AllowedContexts,
}

impl Acp {
    pub fn new(daemon: Daemon, name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            daemon,
            name: name.into(),
            version: version.into(),
            keys: AtomicU64::new(0),
            sessions: Mutex::default(),
            allowed_contexts: AllowedContexts::default(),
        }
    }

    #[must_use]
    pub fn with_allowed_contexts(mut self, allowed: AllowedContexts) -> Self {
        self.allowed_contexts = allowed;
        self
    }

    fn bind_session(&self, session_id: &str, context: ContextId) {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(session_id.to_owned(), context);
    }

    fn session_context(&self, session_id: Option<&str>) -> Option<ContextId> {
        let id = session_id?;
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    fn next_key(&self, prefix: &str) -> String {
        let n = self.keys.fetch_add(1, Ordering::Relaxed);
        let info = self.daemon.info();
        format!("{prefix}-{}-{n}", info.epoch.get())
    }
}

/// Mounts `POST /v1/acp` on an axum [`Router`].
pub fn router(acp: Arc<Acp>) -> Router {
    Router::new()
        .route("/v1/acp", post(post_acp))
        .with_state(acp)
}

#[derive(Debug, Deserialize)]
struct RpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Response {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Response {
    let mut err = Map::new();
    err.insert("code".into(), json!(code));
    err.insert("message".into(), json!(message.into()));
    if let Some(d) = data {
        err.insert("data".into(), d);
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": Value::Object(err),
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

fn refusal_response(id: Value, error: &CoreError) -> Response {
    let refusal = crate::errors::refusal_of(error);
    let code = serde_json::to_value(refusal.code).unwrap_or(Value::Null);
    rpc_err(
        id,
        CODE_REFUSED,
        refusal.message,
        Some(json!({
            "code": code,
            "reason": refusal.reason.as_str(),
            "hint": refusal.hint,
        })),
    )
}

async fn post_acp(
    State(acp): State<Arc<Acp>>,
    Extension(caller): Extension<Caller>,
    explicit: Option<Extension<ExplicitContext>>,
    body: Bytes,
) -> Response {
    if body.len() > MAX_BODY {
        return rpc_err(
            Value::Null,
            CODE_INVALID_REQUEST,
            "ACP body too large",
            None,
        );
    }
    let req: RpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return rpc_err(Value::Null, CODE_PARSE, format!("invalid JSON: {e}"), None),
    };
    if req.jsonrpc != "2.0" {
        return rpc_err(
            req.id,
            CODE_INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
            None,
        );
    }
    let http_ctx = explicit.map(|Extension(c)| c).unwrap_or_else(|| {
        ExplicitContext((!caller.context.is_default()).then(|| caller.context.clone()))
    });
    let principal = caller.principal;
    match req.method.as_str() {
        "initialize" => handle_initialize(&acp, req.id),
        "session/new" => handle_session_new(&acp, req.id, principal, &http_ctx, req.params).await,
        "session/prompt" => {
            handle_session_prompt(&acp, req.id, principal, &http_ctx, req.params).await
        }
        "session/cancel" => {
            handle_session_cancel(&acp, req.id, principal, &http_ctx, req.params).await
        }
        other => rpc_err(
            req.id,
            CODE_METHOD_NOT_FOUND,
            format!("unknown ACP method {other:?}"),
            None,
        ),
    }
}

fn handle_initialize(acp: &Acp, id: Value) -> Response {
    let info = acp.daemon.info();
    rpc_ok(
        id,
        json!({
            "protocolVersion": REVISION,
            "protocolGeneration": format!("{GENERATION}@{REVISION}"),
            "agentInfo": {
                "name": acp.name,
                "version": acp.version,
                "daemon": info.id.to_string(),
                "epoch": info.epoch.get(),
            },
            "agentCapabilities": {
                "loadSession": false,
                "promptCapabilities": {
                    "embeddedContext": true,
                },
                "tools": {
                    "discoverable": true,
                },
            },
        }),
    )
}

async fn handle_session_new(
    acp: &Acp,
    id: Value,
    principal: Principal,
    http_ctx: &ExplicitContext,
    params: Value,
) -> Response {
    let payload_ctx = match params.get("context") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return crate::errors::raw(
                StatusCode::BAD_REQUEST,
                &sw_kernel::Refusal::new(
                    sw_kernel::Code::Failed,
                    crate::context::SW_REQUEST_CONTEXT,
                    "ACP session context must be a string",
                ),
            );
        }
    };
    let allowed = acp.allowed_contexts.snapshot();
    let (context, _) =
        match resolve_and_validate_context(http_ctx, payload_ctx, None, allowed.as_deref()) {
            Ok(ctx) => ctx,
            Err(refusal) => return crate::errors::raw(StatusCode::BAD_REQUEST, &refusal),
        };
    let cwd = params
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or(".")
        .to_owned();
    let page = match acp
        .daemon
        .view(ViewRequest {
            view: "registry".into(),
            principal: Some(principal),
            context: context.clone(),
            ..ViewRequest::default()
        })
        .await
    {
        Ok(p) => p,
        Err(refusal) => return refusal_response(id, &refusal),
    };
    let mut commands = Vec::with_capacity(page.rows.len());
    for row in &page.rows {
        let Some(capability) = row.get("capability").and_then(Value::as_str) else {
            continue;
        };
        let description = row
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let effect = row
            .get("effect")
            .and_then(Value::as_str)
            .unwrap_or("repeatable_read");
        commands.push(json!({
            "name": capability,
            "description": description,
            "effect": effect,
            "schema_in": row.get("schema_in").cloned().unwrap_or(Value::Null),
        }));
    }
    let session_id = acp.next_key("acp-sess");
    acp.bind_session(&session_id, context.clone());
    rpc_ok(
        id,
        json!({
            "sessionId": session_id,
            "context": context.as_str(),
            "cwd": cwd,
            "protocolGeneration": format!("{GENERATION}@{REVISION}"),
            "availableCommands": commands,
            "registryCursor": page.cursor.to_string(),
        }),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PromptParams {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    capability: Option<String>,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    intent_key: Option<String>,
}

async fn handle_session_prompt(
    acp: &Acp,
    id: Value,
    principal: Principal,
    http_ctx: &ExplicitContext,
    params: Value,
) -> Response {
    let parsed: PromptParams = match serde_json::from_value(params) {
        Ok(p) => p,
        Err(e) => {
            return rpc_err(
                id,
                CODE_INVALID_PARAMS,
                format!("invalid session/prompt params: {e}"),
                None,
            );
        }
    };
    let bound = acp.session_context(parsed.session_id.as_deref());
    let allowed = acp.allowed_contexts.snapshot();
    let (context, _) = match resolve_and_validate_context(
        http_ctx,
        parsed.context.as_deref(),
        bound.as_ref(),
        allowed.as_deref(),
    ) {
        Ok(ctx) => ctx,
        Err(refusal) => return crate::errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    if let Some(view_name) = parsed.view {
        let mut args = BTreeMap::new();
        if let Some(obj) = parsed.arguments.as_object() {
            for (k, v) in obj {
                let s = v
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string());
                args.insert(k.clone(), s);
            }
        }
        if let Err(refusal) =
            crate::views::validate_query_arguments(&acp.daemon, &view_name, &args).await
        {
            return crate::errors::raw(StatusCode::BAD_REQUEST, &refusal);
        }
        args.remove("refresh");
        return match acp
            .daemon
            .view(ViewRequest {
                view: view_name,
                principal: Some(principal),
                arguments: args,
                context,
                ..ViewRequest::default()
            })
            .await
        {
            Ok(page) => rpc_ok(
                id,
                json!({
                    "sessionId": parsed.session_id,
                    "stopReason": "end_turn",
                    "view": page.view,
                    "cursor": page.cursor.to_string(),
                    "rows": page.rows,
                }),
            ),
            Err(refusal) => refusal_response(id, &refusal),
        };
    }

    let Some(cap_str) = parsed.capability else {
        return rpc_err(
            id,
            CODE_INVALID_PARAMS,
            "session/prompt requires either `capability` or `view`",
            None,
        );
    };
    let capability = match CapabilityName::new(&cap_str) {
        Ok(c) => c,
        Err(e) => {
            return rpc_err(
                id,
                CODE_INVALID_PARAMS,
                format!("invalid capability {cap_str:?}: {e}"),
                None,
            );
        }
    };
    let key_str = parsed
        .intent_key
        .unwrap_or_else(|| acp.next_key("acp-call"));
    let key = match IntentKey::new(&key_str) {
        Ok(k) => k,
        Err(e) => {
            return rpc_err(
                id,
                CODE_INVALID_PARAMS,
                format!("invalid intentKey {key_str:?}: {e}"),
                None,
            );
        }
    };
    let arguments = if parsed.arguments.is_null() {
        json!({})
    } else {
        parsed.arguments
    };
    let submitted = match acp
        .daemon
        .submit(Intent {
            principal,
            delegation: None,
            parent: None,
            key,
            capability,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context,
        })
        .await
    {
        Ok(s) => s,
        Err(refusal) => return refusal_response(id, &refusal),
    };
    let op_id = submitted.operation();
    if let Submitted::Asked { ask, .. } = submitted {
        return rpc_ok(
            id,
            json!({
                "sessionId": parsed.session_id,
                "stopReason": "waiting_decision",
                "operationId": op_id.to_string(),
                "ask": ask,
            }),
        );
    }
    // Wait briefly for quick operations to settle so editors see immediate answers.
    for _ in 0..400 {
        if let Ok(Some(op)) = acp.daemon.operation(op_id).await
            && let OperationState::Settled(terminal) = &op.record.state
        {
            let stop_reason = match terminal.kind() {
                TerminalKind::Succeeded => "end_turn",
                TerminalKind::Cancelled => "cancelled",
                TerminalKind::Failed | TerminalKind::Faulted | TerminalKind::OutcomeUnknown => {
                    "failed"
                }
            };
            return rpc_ok(
                id,
                json!({
                    "sessionId": parsed.session_id,
                    "stopReason": stop_reason,
                    "operationId": op_id.to_string(),
                    "state": terminal.kind().as_str(),
                    "result": op.record.result.map(|r| Value::Object(r.output)),
                }),
            );
        }
        tokio::task::yield_now().await;
    }
    rpc_ok(
        id,
        json!({
            "sessionId": parsed.session_id,
            "stopReason": "in_progress",
            "operationId": op_id.to_string(),
        }),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancelParams {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    context: Option<String>,
    operation_id: String,
    #[serde(default)]
    intent_key: Option<String>,
}

async fn handle_session_cancel(
    acp: &Acp,
    id: Value,
    principal: Principal,
    http_ctx: &ExplicitContext,
    params: Value,
) -> Response {
    let parsed: CancelParams = match serde_json::from_value(params) {
        Ok(p) => p,
        Err(e) => {
            return rpc_err(
                id,
                CODE_INVALID_PARAMS,
                format!("invalid session/cancel params: {e}"),
                None,
            );
        }
    };
    let bound = acp.session_context(parsed.session_id.as_deref());
    let allowed = acp.allowed_contexts.snapshot();
    let (context, _) = match resolve_and_validate_context(
        http_ctx,
        parsed.context.as_deref(),
        bound.as_ref(),
        allowed.as_deref(),
    ) {
        Ok(ctx) => ctx,
        Err(refusal) => return crate::errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    let op_id: OperationId = match parsed.operation_id.parse() {
        Ok(op) => op,
        Err(e) => {
            return rpc_err(
                id,
                CODE_INVALID_PARAMS,
                format!("invalid operationId: {e}"),
                None,
            );
        }
    };
    if let Ok(Some(existing)) = acp.daemon.operation(op_id).await
        && !matches!(existing.record.principal, Principal::Daemon(_))
        && existing.record.context != context
    {
        return rpc_err(
            id,
            CODE_REFUSED,
            format!("no Operation {op_id}"),
            Some(json!({
                "reason": sw_kernel::reason::SW_OPERATION_UNKNOWN.as_str(),
            })),
        );
    }
    let key_str = parsed
        .intent_key
        .unwrap_or_else(|| acp.next_key("acp-cancel"));
    let key = match IntentKey::new(&key_str) {
        Ok(k) => k,
        Err(e) => {
            return rpc_err(
                id,
                CODE_INVALID_PARAMS,
                format!("invalid intentKey: {e}"),
                None,
            );
        }
    };
    match acp
        .daemon
        .deliver(op_id, OperationIntent::Cancel { key }, principal)
        .await
    {
        Ok(_) => rpc_ok(
            id,
            json!({
                "operationId": op_id.to_string(),
                "cancelled": true,
            }),
        ),
        Err(refusal) => refusal_response(id, &refusal),
    }
}
