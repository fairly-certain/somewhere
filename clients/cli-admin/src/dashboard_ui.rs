//! `/ui/api/*` handlers for `sw dashboard` (snapshot, SSE events, and decision/converge/quarantine proxies).

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_client_cli_core::context::DaemonPaths;
use sw_client_cli_core::daemon::{DaemonClient, submission_outcome_error};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_core::{Outcome, Submission};

use super::DashboardState;

fn json_error_response(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "code": code,
                "message": message.into(),
            }
        })),
    )
        .into_response()
}

fn demo_readonly_response() -> Response {
    json_error_response(
        StatusCode::FORBIDDEN,
        "SW_DASHBOARD_DEMO_READONLY",
        "dashboard is running in read-only demo mode",
    )
}

fn read_view_rows(client: &DaemonClient, view: &str) -> Vec<Value> {
    let Ok(page) = client.view(view, None, Some(200), Some(65_536)) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&page.body) else {
        return Vec::new();
    };
    parsed
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|row| row.get("current").cloned().unwrap_or_else(|| row.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn build_live_snapshot(client: &DaemonClient, version: &str) -> Value {
    if let Ok(resp) = client.raw_get("/ui/api/snapshot", &[])
        && resp.status == 200
        && let Ok(parsed) = serde_json::from_slice::<Value>(&resp.body)
        && parsed.is_object()
    {
        return parsed;
    }
    let daemon = client
        .raw_get("/v1/daemon", &[])
        .ok()
        .filter(|r| r.status == 200)
        .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok())
        .and_then(|doc| {
            doc.get("rows")
                .and_then(Value::as_array)
                .and_then(|rows| rows.first())
                .and_then(|r| r.get("current").cloned())
        })
        .map(|cur| {
            json!({
                "id": cur.get("daemon").and_then(Value::as_str).unwrap_or("unknown"),
                "epoch": cur.get("epoch").and_then(Value::as_u64).unwrap_or(0),
                "build": cur.get("build").and_then(Value::as_str).unwrap_or(version),
                "contract_version": cur
                    .get("contract_version")
                    .and_then(Value::as_u64)
                    .unwrap_or(sw_contract::CONTRACT_VERSION as u64),
            })
        })
        .unwrap_or_else(|| {
            json!({
                "id": "unknown",
                "epoch": 0,
                "build": version,
                "contract_version": sw_contract::CONTRACT_VERSION,
            })
        });
    json!({
        "daemon": daemon,
        "peers": read_view_rows(client, "peers"),
        "updates": read_view_rows(client, "updates"),
        "decisions": read_view_rows(client, "decisions"),
        "notifications": read_view_rows(client, "notifications"),
        "issues": read_view_rows(client, "issues"),
    })
}

async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> CliResult<T> + Send + 'static,
) -> CliResult<T> {
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn_blocking(f);
    match tasks.join_next().await {
        Some(Ok(res)) => res,
        Some(Err(e)) => Err(CliError::new(
            "SW_DASHBOARD_INTERNAL",
            format!("blocking task failed: {e}"),
        )),
        None => Err(CliError::new(
            "SW_DASHBOARD_INTERNAL",
            "blocking task exited without result",
        )),
    }
}

pub(super) async fn ui_snapshot_handler(State(state): State<Arc<DashboardState>>) -> Response {
    if state.demo {
        return (
            StatusCode::OK,
            Json(json!({
                "daemon": {
                    "id": "demo",
                    "epoch": 0,
                    "build": state.version,
                    "contract_version": sw_contract::CONTRACT_VERSION,
                },
                "peers": [],
                "updates": [],
                "decisions": [],
                "notifications": [],
                "issues": [],
            })),
        )
            .into_response();
    }
    let paths = state.daemon_paths.clone();
    let version = state.version.clone();
    let res = run_blocking(move || {
        let client = DaemonClient::open(&paths)?;
        Ok(build_live_snapshot(&client, &version))
    })
    .await;
    match res {
        Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
        Err(err) => {
            json_error_response(StatusCode::SERVICE_UNAVAILABLE, &err.code, err.to_string())
        }
    }
}

pub(super) async fn ui_events_handler(State(state): State<Arc<DashboardState>>) -> Response {
    let source = if state.demo { "demo" } else { "live" };
    let body = format!("retry: 5000\ndata: {{\"source\":\"{source}\"}}\n\n");
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(body))
        .unwrap_or_else(|e| {
            json_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "SW_DASHBOARD_INTERNAL",
                e.to_string(),
            )
        })
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AnswerRequest {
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

fn submission_response(key: &str, res: CliResult<Submission>) -> Response {
    let sub = match res {
        Ok(s) => s,
        Err(err) => {
            return json_error_response(StatusCode::BAD_GATEWAY, &err.code, err.to_string());
        }
    };
    if sub.outcome != Outcome::Accepted {
        let err = submission_outcome_error(
            key,
            sub.outcome,
            sub.reason,
            sub.operation.as_ref(),
            sub.refusal.as_ref(),
        );
        return json_error_response(StatusCode::BAD_REQUEST, &err.code, err.to_string());
    }
    let body = sub
        .operation
        .and_then(|op| serde_json::from_str::<Value>(&op.body).ok())
        .unwrap_or_else(|| json!({ "status": "accepted" }));
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

fn submit_ui_intent(
    paths: &DaemonPaths,
    capability: &str,
    key: Option<&str>,
    arguments: &Value,
) -> CliResult<Submission> {
    let client = DaemonClient::open(paths)?;
    let args_json = serde_json::to_string(arguments)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?;
    client.submit_intent(capability, &args_json, key, None)
}

pub(super) async fn ui_decision_answer_handler(
    State(state): State<Arc<DashboardState>>,
    Path(id): Path<String>,
    Json(body): Json<AnswerRequest>,
) -> Response {
    if state.demo {
        return demo_readonly_response();
    }
    let paths = state.daemon_paths.clone();
    if body.action.as_deref() == Some("snooze") {
        let mut args = Map::new();
        args.insert("operation".into(), json!(id));
        if let Some(secs) = body.duration_seconds {
            args.insert("duration_seconds".into(), json!(secs));
        }
        if let Some(why) = &body.reason {
            args.insert("reason".into(), json!(why));
        }
        let key = body.key.clone();
        let payload = Value::Object(args);
        let key_ref = key.clone().unwrap_or_default();
        let res = run_blocking(move || {
            submit_ui_intent(
                &paths,
                sw_names::UPDATES_DECISION_SNOOZE_V1,
                key.as_deref(),
                &payload,
            )
        })
        .await;
        return submission_response(&key_ref, res);
    }

    let reply_str = body
        .reply
        .as_deref()
        .or(body.action.as_deref())
        .unwrap_or("once");
    let reply = match reply_str {
        "once" | "approve" => "once",
        "always" => "always",
        "reject" | "deny" => "reject",
        other => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                "SW_INTENT_ARGUMENTS",
                format!(
                    "unknown decision reply {other:?}: expected once, always, reject, or snooze"
                ),
            );
        }
    };
    let explicit_key = body.key.clone();
    let res = run_blocking(move || {
        let client = DaemonClient::open(&paths)?;
        let attempt = explicit_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                read_view_rows(&client, "decisions")
                    .into_iter()
                    .find(|r| r.get("operation").and_then(Value::as_str) == Some(id.as_str()))
                    .and_then(|r| {
                        r.get("answer_key")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| "attempt-1".to_owned())
            });
        let answer_args = json!({ "reply": reply }).to_string();
        client.answer_operation(&id, &attempt, &answer_args)
    })
    .await;
    submission_response("", res)
}

pub(super) async fn ui_converge_handler(
    State(state): State<Arc<DashboardState>>,
    Json(mut body): Json<Value>,
) -> Response {
    if state.demo {
        return demo_readonly_response();
    }
    let key = body
        .as_object_mut()
        .and_then(|m| m.remove("key"))
        .and_then(|v| v.as_str().map(str::to_owned));
    let key_ref = key.clone().unwrap_or_default();
    let paths = state.daemon_paths.clone();
    let res = run_blocking(move || {
        submit_ui_intent(&paths, sw_names::FLEET_CONVERGE_V1, key.as_deref(), &body)
    })
    .await;
    submission_response(&key_ref, res)
}

pub(super) async fn ui_quarantine_handler(
    State(state): State<Arc<DashboardState>>,
    Json(mut body): Json<Value>,
) -> Response {
    if state.demo {
        return demo_readonly_response();
    }
    let key = body
        .as_object_mut()
        .and_then(|m| m.remove("key"))
        .and_then(|v| v.as_str().map(str::to_owned));
    let key_ref = key.clone().unwrap_or_default();
    let paths = state.daemon_paths.clone();
    let res = run_blocking(move || {
        submit_ui_intent(
            &paths,
            sw_names::RELEASE_QUARANTINE_V1,
            key.as_deref(),
            &body,
        )
    })
    .await;
    submission_response(&key_ref, res)
}
