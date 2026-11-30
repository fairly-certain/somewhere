//! Task-local [`ContextId`] extraction middleware for peer HTTP routes (`daemon/federation`).

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;
use sw_kernel::{Code, ContextId, Refusal};
use sw_transport::errors;

tokio::task_local! {
    static PEER_CONTEXT: ContextId;
}

/// The validated [`ContextId`] resolved for the active peer HTTP request.
pub(crate) fn current_peer_context() -> ContextId {
    PEER_CONTEXT.try_with(Clone::clone).unwrap_or_default()
}

/// Middleware for peer routes that validates `X-Sw-Context`, optional `?context=`, and
/// optional `"context"` in `POST /v1/peers/intents` JSON bodies before binding `PEER_CONTEXT`.
pub(crate) async fn with_peer_context(mut request: Request, next: Next) -> Response {
    let header_ctx = match request.headers().get(sw_transport::CONTEXT_HEADER) {
        None => None,
        Some(value) => match value.to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(_) => {
                return errors::raw(
                    StatusCode::BAD_REQUEST,
                    &Refusal::new(
                        Code::Failed,
                        sw_transport::context::SW_REQUEST_CONTEXT,
                        format!("{} must be valid ASCII/UTF-8", sw_transport::CONTEXT_HEADER),
                    ),
                );
            }
        },
    };
    let (query_ctx, new_uri) = match sw_transport::context::strip_query_context(request.uri()) {
        Ok(res) => res,
        Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    if let Some(uri) = new_uri {
        *request.uri_mut() = uri;
    }
    let mut body_ctx: Option<String> = None;
    if *request.method() == Method::POST && request.uri().path() == "/v1/peers/intents" {
        let (parts, body) = request.into_parts();
        let bytes = match axum::body::to_bytes(body, 8 << 20).await {
            Ok(bytes) => bytes,
            Err(e) => {
                return errors::raw(
                    StatusCode::BAD_REQUEST,
                    &Refusal::new(
                        Code::Failed,
                        sw_kernel::Reason::new("SW_REQUEST_BODY"),
                        e.to_string(),
                    ),
                );
            }
        };
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&bytes)
            && let Some(raw) = map.get("context")
            && !raw.is_null()
        {
            match raw.as_str() {
                Some(s) => body_ctx = Some(s.to_owned()),
                None => {
                    return errors::raw(
                        StatusCode::BAD_REQUEST,
                        &Refusal::new(
                            Code::Failed,
                            sw_transport::context::SW_REQUEST_CONTEXT,
                            "Intent context must be a string",
                        ),
                    );
                }
            }
        }
        request = Request::from_parts(parts, Body::from(bytes));
    }
    let explicit = match sw_transport::context::resolve_context(
        header_ctx.as_deref(),
        query_ctx.as_deref(),
        body_ctx.as_deref(),
    ) {
        Ok(explicit) => explicit,
        Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    let resolved = explicit.0.unwrap_or_default();
    PEER_CONTEXT.scope(resolved, next.run(request)).await
}
