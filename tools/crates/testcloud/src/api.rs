//! Axum HTTP router, bearer auth, idempotency wrapper, and read handlers for `sw-testcloud`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path as AxumPath, Request, State as AxumState};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::sha256::{ct_eq, sha256_hex};
use crate::state::{Capture, Cloud, Failure, Machine, Operation, matches_labels};
use crate::writes::{
    create_capture, create_machine, remove_machine, restore_capture, retire_capture, run_command,
    start_machine, stop_machine,
};

const MAX_BODY_BYTES: usize = 1 << 20;

/// Shared application state for the router.
#[derive(Clone, Debug)]
pub struct AppState {
    pub(crate) cloud: Arc<Mutex<Cloud>>,
    pub(crate) token: Arc<str>,
    pub(crate) shutdown_cancel: Arc<AtomicBool>,
}

impl AppState {
    /// Wraps a [`Cloud`] instance into shared router state.
    pub fn new(cloud: Cloud) -> Self {
        Self::with_cancel(cloud, Arc::new(AtomicBool::new(false)))
    }

    /// Wraps a [`Cloud`] instance with a shared shutdown cancellation flag.
    pub fn with_cancel(cloud: Cloud, shutdown_cancel: Arc<AtomicBool>) -> Self {
        let token: Arc<str> = Arc::from(cloud.token.as_str());
        Self {
            cloud: Arc::new(Mutex::new(cloud)),
            token,
            shutdown_cancel,
        }
    }
}

/// Builds the complete `sw-testcloud` router with bearer authentication.
pub fn router(cloud: Cloud) -> Router {
    router_with_cancel(cloud, Arc::new(AtomicBool::new(false)))
}

/// Builds the `sw-testcloud` router sharing `shutdown_cancel` with the server listener.
pub fn router_with_cancel(cloud: Cloud, shutdown_cancel: Arc<AtomicBool>) -> Router {
    let state = AppState::with_cancel(cloud, shutdown_cancel);
    Router::new()
        .route("/v1/machines", get(list_machines).post(create_machine))
        .route(
            "/v1/machines/{name}",
            get(get_machine).delete(remove_machine),
        )
        .route("/v1/machines/{name}/start", post(start_machine))
        .route("/v1/machines/{name}/stop", post(stop_machine))
        .route("/v1/machines/{name}/run", post(run_command))
        .route("/v1/machines/{name}/captures", post(create_capture))
        .route("/v1/captures", get(list_captures))
        .route("/v1/captures/{id}", delete(retire_capture))
        .route("/v1/captures/{id}/restore", post(restore_capture))
        .route("/v1/operations/{key}", get(get_operation))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ))
        .with_state(state)
}

async fn require_bearer(
    AxumState(state): AxumState<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|given| ct_eq(given.as_bytes(), state.token.as_bytes()));
    if !ok {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &Failure::new("unauthorized", "a bearer token is required"),
            false,
        );
    }
    next.run(req).await
}

pub(crate) fn json_response(
    status: StatusCode,
    body: &impl serde::Serialize,
    replayed: bool,
) -> Response {
    let mut bytes = match serde_json::to_vec(body) {
        Ok(b) => b,
        Err(e) => {
            let fallback = serde_json::to_vec(&Failure::new("internal", e.to_string()))
                .unwrap_or_else(|_| {
                    b"{\"error\":\"internal\",\"message\":\"encode error\"}".to_vec()
                });
            let mut resp = Response::new(Body::from(fallback));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            return resp;
        }
    };
    if !replayed {
        bytes.push(b'\n');
    }
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if replayed {
        resp.headers_mut().insert(
            header::HeaderName::from_static("idempotent-replayed"),
            HeaderValue::from_static("true"),
        );
    }
    resp
}

pub(crate) fn fail_val(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Value) {
    (
        status,
        serde_json::to_value(Failure::new(code, message)).unwrap_or(Value::Null),
    )
}

pub(crate) fn fail_state(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    state: &str,
) -> (StatusCode, Value) {
    (
        status,
        serde_json::to_value(Failure::with_state(code, message, state)).unwrap_or(Value::Null),
    )
}

fn parse_query_pairs(uri: &Uri) -> Vec<(String, String)> {
    let Some(query) = uri.query() else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (decode_query_component(k), decode_query_component(v)),
            None => (decode_query_component(part), String::new()),
        })
        .collect()
}

pub(crate) fn query_values(uri: &Uri, key: &str) -> Vec<String> {
    parse_query_pairs(uri)
        .into_iter()
        .filter_map(|(k, v)| (k == key).then_some(v))
        .collect()
}

pub(crate) fn query_first(uri: &Uri, key: &str) -> Option<String> {
    query_values(uri, key).into_iter().next()
}

fn decode_query_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn request_uri(uri: &Uri) -> String {
    uri.path_and_query()
        .map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned())
}

pub(crate) struct WriteRequest {
    pub(crate) key: String,
    pub(crate) req_path: String,
    pub(crate) fingerprint: String,
    pub(crate) body: bytes::Bytes,
}

pub(crate) async fn prepare_write(
    method: &'static str,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Result<WriteRequest, Box<Response>> {
    let key = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key.is_empty() || key.len() > 255 {
        return Err(Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &Failure::new(
                "key_required",
                "every write takes an Idempotency-Key header of 1 to 255 characters",
            ),
            false,
        )));
    }
    let body_bytes = match to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return Err(Box::new(json_response(
                StatusCode::BAD_REQUEST,
                &Failure::new("bad_request", e.to_string()),
                false,
            )));
        }
    };
    let req_path = request_uri(&uri);
    let fingerprint = format!("{method} {req_path} {}", sha256_hex(&body_bytes));
    Ok(WriteRequest {
        key: key.to_owned(),
        req_path,
        fingerprint,
        body: body_bytes,
    })
}

pub(crate) fn check_existing_op(cloud: &mut Cloud, req: &WriteRequest) -> Option<Response> {
    cloud.expire();
    let existing = cloud.state.operations.get(&req.key)?;
    if existing.fingerprint != req.fingerprint {
        return Some(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &Failure::new(
                "key_conflict",
                format!(
                    "this Idempotency-Key was used for another request: {} {}",
                    existing.method, existing.path
                ),
            ),
            false,
        ));
    }
    let status = StatusCode::from_u16(existing.status).unwrap_or(StatusCode::OK);
    Some(json_response(status, &existing.response, true))
}

pub(crate) fn record_and_save_op(
    cloud: &mut Cloud,
    method: &'static str,
    req: WriteRequest,
    status: StatusCode,
    answer: Value,
) -> Response {
    let at = (cloud.now)();
    cloud.state.operations.insert(
        req.key.clone(),
        Operation {
            key: req.key,
            method: method.to_owned(),
            path: req.req_path,
            fingerprint: req.fingerprint,
            status: status.as_u16(),
            response: answer.clone(),
            at,
        },
    );
    if let Err(e) = cloud.save() {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &Failure::new("internal", format!("the state was not saved: {e}")),
            false,
        );
    }
    json_response(status, &answer, false)
}

pub(crate) async fn handle_write<F>(
    state: AppState,
    method: &'static str,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
    op_fn: F,
) -> Response
where
    F: FnOnce(&mut Cloud, &[u8]) -> (StatusCode, Value),
{
    let req = match prepare_write(method, uri, headers, body).await {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let mut cloud = state.cloud.lock().await;
    if let Some(resp) = check_existing_op(&mut cloud, &req) {
        return resp;
    }
    let (status, answer) = op_fn(&mut cloud, &req.body);
    record_and_save_op(&mut cloud, method, req, status, answer)
}

async fn list_machines(AxumState(state): AxumState<AppState>, uri: Uri) -> Response {
    let filters = query_values(&uri, "label");
    let cloud = state.cloud.lock().await;
    let machines: Vec<&Machine> = cloud
        .state
        .machines
        .values()
        .filter(|m| matches_labels(&m.labels, &filters))
        .collect();
    json_response(
        StatusCode::OK,
        &json!({ "revision": cloud.state.revision, "machines": machines }),
        false,
    )
}

async fn get_machine(
    AxumState(state): AxumState<AppState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let cloud = state.cloud.lock().await;
    match cloud.state.machines.get(&name) {
        Some(m) => json_response(StatusCode::OK, m, false),
        None => json_response(
            StatusCode::NOT_FOUND,
            &Failure::new("machine_absent", format!("no machine is named {name}")),
            false,
        ),
    }
}

async fn list_captures(AxumState(state): AxumState<AppState>, uri: Uri) -> Response {
    let filters = query_values(&uri, "label");
    let cloud = state.cloud.lock().await;
    let mut captures: Vec<&Capture> = cloud
        .state
        .captures
        .values()
        .filter(|k| matches_labels(&k.labels, &filters))
        .collect();
    captures.sort_by(|a, b| a.id.cmp(&b.id));
    json_response(
        StatusCode::OK,
        &json!({ "revision": cloud.state.revision, "captures": captures }),
        false,
    )
}

async fn get_operation(
    AxumState(state): AxumState<AppState>,
    AxumPath(key): AxumPath<String>,
) -> Response {
    let mut cloud = state.cloud.lock().await;
    cloud.expire();
    match cloud.state.operations.get(&key) {
        Some(op) => json_response(StatusCode::OK, op, false),
        None => json_response(
            StatusCode::NOT_FOUND,
            &Failure::with_revision(
                "operation_absent",
                "no write was made under this key; the cloud keeps every key 24 hours",
                cloud.state.revision,
            ),
            false,
        ),
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        json_response(StatusCode::INTERNAL_SERVER_ERROR, &self, false)
    }
}
