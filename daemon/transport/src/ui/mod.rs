//! Thin `swd`-served Web UI (`Swiss-timetable` HTML/JS) and secure loopback HTTP API.
//!
//! - [`socket_router`] serves read-only `GET /ui` and `GET /ui/snapshot` behind the local
//!   Unix socket's `X-Sw-API` + peer-credential guard.
//! - [`ui_app`] serves the standalone loopback HTTP UI enforcing `X-Sw-UI-Token`,
//!   same-origin `Origin` validation, and strict CSP / `X-Frame-Options: DENY` /
//!   `X-Content-Type-Options: nosniff` headers.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_core::Daemon;
use sw_kernel::{
    Budget, CapabilityName, Code, Intent, IntentKey, OperationIntent, Principal, Reason, Refusal,
    Reply, ViewRequest,
};

use crate::errors::{self, parse_operation, unmapped};
use crate::guard::Owner;
use crate::server::Transport;
use crate::stream::{self, Subject};

/// Header carrying the per-session UI bearer token on `ui_app` API routes.
pub const UI_TOKEN_HEADER: &str = "X-Sw-UI-Token";

const PAGE_HTML: &str = include_str!("../../../../clients/web/page.html");
const CSP_VALUE: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

static UI_KEY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct UiState {
    transport: Transport,
    owner: Owner,
    session_token: String,
}

/// Read-only UI routes mounted inside `sw_transport::app` behind the socket guard.
pub fn socket_router(daemon: Daemon) -> Router {
    Router::new()
        .route("/ui", get(serve_html))
        .route("/ui/snapshot", get(socket_snapshot))
        .route("/ui/api/snapshot", get(socket_snapshot))
        .with_state(daemon)
}

/// Standalone loopback HTTP Web UI router with token auth, CSRF Origin checks, and CSP.
pub fn ui_app(transport: Transport, owner: Owner, session_token: impl Into<String>) -> Router {
    let state = Arc::new(UiState {
        transport,
        owner,
        session_token: session_token.into(),
    });
    Router::new()
        .route("/", get(serve_html))
        .route("/ui", get(serve_html))
        .route("/ui/snapshot", get(api_snapshot))
        .route("/ui/api/snapshot", get(api_snapshot))
        .route("/ui/api/events", get(api_events))
        .route("/ui/api/decisions/{id}/answer", post(api_decision_answer))
        .route("/ui/api/converge", post(api_converge))
        .route("/ui/api/quarantine", post(api_quarantine))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(state, ui_security))
}

async fn serve_html() -> Html<&'static str> {
    Html(PAGE_HTML)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_allowed_origin(origin: &str, host: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    let Some(origin_host) = rest else {
        return false;
    };
    let hostname = origin_host.split(':').next().unwrap_or_default();
    let is_loopback = matches!(hostname, "127.0.0.1" | "localhost" | "[::1]");
    is_loopback && origin_host == host
}

fn ui_refusal(
    status: StatusCode,
    code: Code,
    reason: &'static str,
    message: impl Into<String>,
) -> Response {
    errors::raw(status, &Refusal::new(code, Reason::new(reason), message))
}

async fn ui_security(State(state): State<Arc<UiState>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        if !is_allowed_origin(origin, host) {
            return with_security_headers(ui_refusal(
                StatusCode::FORBIDDEN,
                Code::DecisionDenied,
                "SW_REQUEST_HEADER",
                format!("cross-origin Origin {origin:?} is rejected by Somewhere UI"),
            ));
        }
    }
    let path = request.uri().path();
    let needs_token = path.starts_with("/ui/api/") || path == "/ui/snapshot";
    if needs_token {
        let supplied = headers
            .get(UI_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if state.session_token.is_empty()
            || !constant_time_eq(supplied.as_bytes(), state.session_token.as_bytes())
        {
            return with_security_headers(ui_refusal(
                StatusCode::UNAUTHORIZED,
                Code::AuthenticationFailed,
                "SW_REQUEST_HEADER",
                "missing or invalid X-Sw-UI-Token",
            ));
        }
    }
    let response = next.run(request).await;
    with_security_headers(response)
}

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_VALUE),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn read_view_rows(daemon: &Daemon, view: &str, principal: Option<Principal>) -> Vec<Value> {
    let Ok(page) = daemon
        .catalogue_view(ViewRequest {
            view: view.to_owned(),
            operation: None,
            budget: Budget {
                rows: Some(200),
                bytes: Some(65_536),
            },
            offset: 0,
            principal,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
    else {
        return Vec::new();
    };
    page.rows
        .into_iter()
        .map(|row| row.get("current").cloned().unwrap_or(row))
        .collect()
}

async fn build_snapshot(
    daemon: &Daemon,
    principal: Option<Principal>,
    live_readiness: Option<&dyn crate::server::Readiness>,
) -> Value {
    let info = daemon.info();
    let reader = crate::views::Reader {
        principal: principal.clone().unwrap_or(Principal::Daemon(info.id)),
        delegation: None,
    };
    let issues_query = crate::views::Query {
        name: crate::issues::VIEW.into(),
        operation: None,
        arguments: BTreeMap::new(),
        budget: Budget {
            rows: Some(200),
            bytes: Some(65_536),
        },
        offset: 0,
        context: Default::default(),
    };
    let (peers, updates, decisions, notifications, issues_res) = tokio::join!(
        read_view_rows(daemon, "peers", principal.clone()),
        read_view_rows(daemon, "updates", principal.clone()),
        read_view_rows(daemon, "decisions", principal.clone()),
        read_view_rows(daemon, "notifications", principal),
        crate::issues::issues_page(daemon, &reader, &issues_query, live_readiness, true),
    );
    let issues = issues_res.map(|p| p.rows).unwrap_or_default();
    json!({
        "daemon": {
            "id": info.id.to_string(),
            "epoch": info.epoch.get(),
            "build": info.build,
            "contract_version": sw_contract::CONTRACT_VERSION,
        },
        "peers": peers,
        "updates": updates,
        "decisions": decisions,
        "notifications": notifications,
        "issues": issues,
    })
}

async fn socket_snapshot(State(daemon): State<Daemon>) -> impl IntoResponse {
    axum::Json(build_snapshot(&daemon, None, None).await)
}

async fn api_snapshot(State(state): State<Arc<UiState>>) -> impl IntoResponse {
    let snap = build_snapshot(
        &state.transport.daemon,
        Some(state.owner.principal.clone()),
        state.transport.readiness(),
    )
    .await;
    axum::Json(snap)
}

async fn api_events(State(state): State<Arc<UiState>>) -> Response {
    let daemon = &state.transport.daemon;
    let start = stream::start(daemon, None, "updates").await;
    let s = &state.transport.streams;
    let body = stream::body(
        daemon.clone(),
        s.frames.clone(),
        s.registry.clone(),
        s.config,
        Subject::All,
        None,
        "updates".into(),
        start,
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

fn next_ui_key(prefix: &str, epoch: u64, provided: Option<&str>) -> Result<IntentKey, Refusal> {
    let raw = match provided.map(str::trim).filter(|s| !s.is_empty()) {
        Some(key) => key.to_owned(),
        None => {
            let seq = UI_KEY_SEQ.fetch_add(1, Ordering::Relaxed);
            format!("ui-{prefix}-{epoch}-{seq}")
        }
    };
    IntentKey::new(raw).map_err(|e| {
        Refusal::new(
            Code::Failed,
            sw_kernel::reason::SW_INTENT_KEY,
            e.to_string(),
        )
    })
}

async fn submit_ui_capability(
    state: &UiState,
    capability: &str,
    prefix: &str,
    key: Option<&str>,
    arguments: Value,
) -> Response {
    let cap = match CapabilityName::new(capability) {
        Ok(c) => c,
        Err(e) => {
            return ui_refusal(
                StatusCode::BAD_REQUEST,
                Code::Failed,
                "SW_INTENT_ARGUMENTS",
                e.to_string(),
            );
        }
    };
    let epoch = state.transport.daemon.info().epoch.get();
    let intent_key = match next_ui_key(prefix, epoch, key) {
        Ok(k) => k,
        Err(r) => return errors::raw(errors::status_of(&r), &r),
    };
    let intent = Intent {
        principal: state.owner.principal.clone(),
        delegation: None,
        parent: None,
        key: intent_key,
        capability: cap,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    match state.transport.daemon.submit_read(intent).await {
        Ok(ans) => match ans.read {
            Some(read) => match state.transport.wire(&read) {
                Ok(op) => (StatusCode::ACCEPTED, axum::Json(op)).into_response(),
                Err(e) => unmapped(e),
            },
            None => ui_refusal(
                StatusCode::ACCEPTED,
                Code::Failed,
                "SW_OPERATION_UNKNOWN",
                "operation accepted",
            ),
        },
        Err(err) => {
            let r = errors::refusal_of(&err);
            errors::raw(errors::status_of(&r), &r)
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct AnswerRequest {
    #[serde(default)]
    reply: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    duration_seconds: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

async fn resolve_answer_key(
    daemon: &Daemon,
    op_id: sw_kernel::OperationId,
    principal: &Principal,
    provided: Option<&str>,
) -> Result<IntentKey, Refusal> {
    if let Some(key) = provided.map(str::trim).filter(|s| !s.is_empty()) {
        return IntentKey::new(key).map_err(|e| {
            Refusal::new(
                Code::Failed,
                sw_kernel::reason::SW_INTENT_KEY,
                e.to_string(),
            )
        });
    }
    let op_str = op_id.to_string();
    let from_view = daemon
        .catalogue_view(ViewRequest {
            view: "decisions".into(),
            operation: Some(op_id),
            budget: Budget {
                rows: Some(16),
                bytes: Some(16_384),
            },
            offset: 0,
            principal: Some(principal.clone()),
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .ok()
        .and_then(|page| {
            page.rows.into_iter().find_map(|row| {
                let r = row.get("current").unwrap_or(&row);
                let matches_op =
                    r.get("operation").and_then(Value::as_str) == Some(op_str.as_str());
                if matches_op {
                    r.get("answer_key")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| "attempt-1".to_owned());
    IntentKey::new(from_view).map_err(|e| {
        Refusal::new(
            Code::Failed,
            sw_kernel::reason::SW_INTENT_KEY,
            e.to_string(),
        )
    })
}

async fn api_decision_answer(
    State(state): State<Arc<UiState>>,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<AnswerRequest>,
) -> Response {
    if body.action.as_deref() == Some("snooze") {
        let mut args = Map::new();
        args.insert("operation".into(), json!(id));
        if let Some(secs) = body.duration_seconds {
            args.insert("duration_seconds".into(), json!(secs));
        }
        if let Some(why) = &body.reason {
            args.insert("reason".into(), json!(why));
        }
        return submit_ui_capability(
            &state,
            sw_names::UPDATES_DECISION_SNOOZE_V1,
            "snooze",
            body.key.as_deref(),
            Value::Object(args),
        )
        .await;
    }

    let op_id = match parse_operation(&id) {
        Ok(op_id) => op_id,
        Err(r) => return errors::raw(errors::status_of(&r), &r),
    };
    let reply_str = body
        .reply
        .as_deref()
        .or(body.action.as_deref())
        .unwrap_or("once");
    let reply = match reply_str {
        "once" | "approve" => Reply::Once,
        "always" => Reply::Always,
        "reject" | "deny" => Reply::Reject,
        other => {
            return ui_refusal(
                StatusCode::BAD_REQUEST,
                Code::Failed,
                "SW_INTENT_ARGUMENTS",
                format!(
                    "unknown decision reply {other:?}: expected once, always, reject, or snooze"
                ),
            );
        }
    };
    let daemon = &state.transport.daemon;
    let intent_key = match resolve_answer_key(
        daemon,
        op_id,
        &state.owner.principal,
        body.key.as_deref(),
    )
    .await
    {
        Ok(k) => k,
        Err(r) => return errors::raw(errors::status_of(&r), &r),
    };
    if matches!(daemon.operation(op_id).await, Ok(None))
        && let Some(remote) = daemon.remote(op_id).await
    {
        let Ok(capability) = CapabilityName::new(sw_names::KERNEL_OPERATION_ANSWER_V1) else {
            return ui_refusal(
                StatusCode::INTERNAL_SERVER_ERROR,
                Code::Failed,
                "SW_DAEMON_ERROR",
                "invalid answer capability",
            );
        };
        let carried = Intent {
            principal: state.owner.principal.clone(),
            delegation: None,
            parent: Some(op_id),
            key: intent_key,
            capability,
            arguments: json!({"reply": reply}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let owner = remote.authority().to_string();
        return match daemon.carry(&owner, carried).await {
            Ok(ans) => (StatusCode::ACCEPTED, axum::Json(ans.operation)).into_response(),
            Err(err) => {
                let r = errors::refusal_of(&err);
                errors::raw(errors::status_of(&r), &r)
            }
        };
    }

    let op_intent = OperationIntent::Answer {
        key: intent_key,
        reply: Some(reply),
        code: None,
    };
    match daemon
        .deliver_read(op_id, op_intent, state.owner.principal.clone())
        .await
    {
        Ok(ans) => match ans.read {
            Some(read) => match state.transport.wire(&read) {
                Ok(op) => (StatusCode::ACCEPTED, axum::Json(op)).into_response(),
                Err(e) => unmapped(e),
            },
            None => ui_refusal(
                StatusCode::INTERNAL_SERVER_ERROR,
                Code::Failed,
                "SW_OPERATION_UNKNOWN",
                format!("no Operation {op_id}"),
            ),
        },
        Err(err) => {
            let r = errors::refusal_of(&err);
            errors::raw(errors::status_of(&r), &r)
        }
    }
}

async fn api_converge(
    State(state): State<Arc<UiState>>,
    axum::Json(mut body): axum::Json<Value>,
) -> Response {
    let key = body
        .as_object_mut()
        .and_then(|m| m.remove("key"))
        .and_then(|v| v.as_str().map(str::to_owned));
    submit_ui_capability(
        &state,
        sw_names::FLEET_CONVERGE_V1,
        "converge",
        key.as_deref(),
        body,
    )
    .await
}

async fn api_quarantine(
    State(state): State<Arc<UiState>>,
    axum::Json(mut body): axum::Json<Value>,
) -> Response {
    let key = body
        .as_object_mut()
        .and_then(|m| m.remove("key"))
        .and_then(|v| v.as_str().map(str::to_owned));
    submit_ui_capability(
        &state,
        sw_names::RELEASE_QUARANTINE_V1,
        "quarantine",
        key.as_deref(),
        body,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn root_serves_somewhere_web_ui_page() {
        let Html(body) = serve_html().await;
        assert!(
            body.contains("<title>Somewhere</title>"),
            "clients/web/page.html must have <title>Somewhere</title>"
        );
        assert!(
            !body.contains("Forge"),
            "clients/web/page.html must not contain legacy Forge branding"
        );
        assert!(
            !body.contains("forged"),
            "clients/web/page.html must not contain legacy forged labels"
        );
    }
}
