//! Streamable HTTP SSE progress notifications (`notifications/progress`) for MCP `tools/call`.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::{Mcp, Message, Profile};
use crate::context::ExplicitContext;
use crate::views::Reader;

type HandleFuture = Pin<Box<dyn Future<Output = (Option<Value>, i64)> + Send>>;

/// Sends a `notifications/progress` update if `progress` is enabled and `current` changed.
pub(super) fn forward(
    progress: Option<(&Value, &tokio::sync::mpsc::Sender<Value>)>,
    last: &mut Option<sw_kernel::Progress>,
    current: Option<&sw_kernel::Progress>,
) {
    if let (Some((token, tx)), Some(current)) = (progress, current)
        && last.as_ref() != Some(current)
    {
        *last = Some(current.clone());
        let _ = tx.try_send(notification(token, current));
    }
}

/// Formats a `sw_kernel::Progress` update as an MCP `notifications/progress` JSON-RPC notification.
pub(super) fn notification(token: &Value, progress: &sw_kernel::Progress) -> Value {
    let mut params = json!({
        "progressToken": token,
        "progress": progress.completed,
    });
    if progress.total > 0 {
        params["total"] = json!(progress.total);
    }
    if !progress.stage.is_empty() {
        params["message"] = json!(progress.stage);
    }
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": params,
    })
}

fn accepts_sse(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/event-stream"))
}

fn sse_message(value: &Value) -> Bytes {
    let mut frame = String::from("event: message\ndata: ");
    frame.push_str(&value.to_string());
    frame.push_str("\n\n");
    Bytes::from(frame)
}

/// Whether `POST /v1/mcp` should stream `notifications/progress` over SSE for this request.
pub(super) fn wants_stream(headers: &HeaderMap, message: &Message) -> bool {
    accepts_sse(headers)
        && message.method == "tools/call"
        && message
            .params
            .pointer("/_meta/progressToken")
            .is_some_and(|t| t.is_string() || t.is_number())
}

struct SseCall {
    handle: Option<HandleFuture>,
    rx: tokio::sync::mpsc::Receiver<Value>,
    ready: VecDeque<Bytes>,
}

impl SseCall {
    async fn next(&mut self) -> Option<Bytes> {
        loop {
            if let Some(frame) = self.ready.pop_front() {
                return Some(frame);
            }
            let handle = self.handle.as_mut()?;
            tokio::select! {
                biased;
                Some(note) = self.rx.recv() => {
                    return Some(sse_message(&note));
                }
                (resp, _code) = handle => {
                    self.handle = None;
                    while let Ok(note) = self.rx.try_recv() {
                        self.ready.push_back(sse_message(&note));
                    }
                    if let Some(out) = resp {
                        self.ready.push_back(sse_message(&out));
                    }
                }
            }
        }
    }
}

/// Serves a `tools/call` as a Streamable HTTP SSE response emitting `notifications/progress`
/// frames followed by the final JSON-RPC response.
pub(super) fn stream_response(
    mcp: Arc<Mcp>,
    reader: Reader,
    profile: Profile,
    explicit_context: ExplicitContext,
    message: Message,
) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let handle = Box::pin(async move {
        mcp.handle_message_with_explicit_context(
            reader,
            profile,
            explicit_context,
            message,
            Some(tx),
        )
        .await
    });
    let stream = futures_util::stream::unfold(
        SseCall {
            handle: Some(handle),
            rx,
            ready: VecDeque::new(),
        },
        |mut call| async move {
            let frame = call.next().await?;
            Some((Ok::<_, Infallible>(frame), call))
        },
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_notification_formats_mcp_progress_payload() {
        let note = notification(
            &json!("tok-7"),
            &sw_kernel::Progress {
                stage: "building".into(),
                completed: 2,
                total: 5,
            },
        );
        assert_eq!(
            note,
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": "tok-7",
                    "progress": 2,
                    "total": 5,
                    "message": "building",
                },
            })
        );
    }
}
