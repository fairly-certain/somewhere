//! The raw-output channel (core-and-federation.md, "Transport and storage"): `GET
//! /v1/output/{machine}` streams a machine's stack and build logs as newline-delimited
//! `OutputFrame`s, never as event frames or View rows. It is a kernel path, decided by the
//! daemon as a read like a View's, so it is a call of the core's own.
//!
//! The stream runs on a thread of its own and calls the host's listener:
//!
//! - an empty line is the daemon's keep-alive and is skipped; a read silent past the core's
//!   liveness ends the stream as unreachable;
//! - `line` and `cursor` frames go to the listener as their JSON, which the host decodes with
//!   its generated `OutputFrame`; the newest cursors are kept, so the host can read again
//!   from them after any end;
//! - a `behind` frame goes to the listener too, and the core reads again at once from the
//!   cursors it carries: the daemon dropped nothing, it ended the stream for a slow client;
//! - an `error` frame ends the stream with its `ErrorDetail`, and a refusal before the stream
//!   started ends it with the daemon's `ErrorResponse`;
//! - `cancel` shuts the connection, which the daemon answers by ending its read.
//!
//! A delegated run's read carries its Decision in `Sw-Delegation`, as a View read does, so
//! the daemon decides it under the delegation and records it on the grant.

use std::io::{BufRead, BufReader, Read};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use sw_contract::ErrorResponse;

use crate::core::{Inner, Refusal, StreamShared};
use crate::error::{CoreError, Result};
use crate::http::{self, HttpError};

/// The largest refusal body read, and the longest frame: a log line is bounded far below.
const MAX_BODY: u64 = 1 << 20;

/// The stack log names a read takes at most, as the daemon bounds them.
const MAX_COMPONENTS: usize = 12;

/// What to read of a machine's raw output.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutputQuery {
    /// Stack log names such as `mis` and `fe`, and `build-<name>`; empty for the daemon's
    /// default, `mis,fe`.
    pub components: Vec<String>,
    /// A JSON object of `OutputCursor` by component, from a cursor or behind frame; without
    /// one each component starts at its last 64 KiB.
    pub cursor: Option<String>,
    /// A case-insensitive substring a line must contain.
    pub filter: Option<String>,
    /// An RFC 3339 instant: lines before it are left out.
    pub since: Option<String>,
    /// Keep reading after the first batch until cancelled.
    pub follow: bool,
    /// The Decision that granted the delegation the client acts under, sent as
    /// `Sw-Delegation`.
    pub delegation: Option<String>,
}

/// How a raw-output stream ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum OutputEnd {
    /// The daemon ended it: a read without follow after its first batch.
    Finished,
    /// The host cancelled it.
    Cancelled,
    /// The daemon refused the read before the stream started, such as 429 when every
    /// raw-output stream is in use or `authority-unavailable` for an owner it cannot reach.
    Refused { refusal: Refusal },
    /// An error frame: the stream failed after it started. `error` is its `ErrorDetail`.
    Failed { error: String },
    /// Nothing answered, the connection was lost, or it went silent past the liveness.
    Unreachable { detail: String },
    /// The daemon sent something that is not an `OutputFrame`.
    Malformed { detail: String },
}

/// What a raw-output stream calls, from its own thread.
#[uniffi::export(with_foreign)]
pub trait OutputListener: Send + Sync {
    /// One `line`, `cursor` or `behind` frame: its kind and its JSON.
    fn on_frame(&self, kind: String, frame: String);
    /// The stream ended; nothing is called after this.
    fn on_end(&self, end: OutputEnd);
}

/// A running raw-output stream.
#[derive(Debug, uniffi::Object)]
pub struct RawOutput {
    shared: Arc<StreamShared>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[uniffi::export]
impl RawOutput {
    /// Stops the stream and waits for its thread.
    pub fn cancel(&self) {
        self.shared.cancel();
        if let Some(thread) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = thread.join();
        }
    }

    /// The newest cursors the stream carried, as a JSON object of `OutputCursor` by
    /// component: where to read again from.
    pub fn cursor(&self) -> Option<String> {
        self.shared
            .cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_active(&self) -> bool {
        !self.shared.is_cancelled()
            && self
                .thread
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|t| !t.is_finished())
    }
}

impl Drop for RawOutput {
    fn drop(&mut self) {
        self.shared.cancel();
    }
}

/// The request target for one read of the stream.
fn target(machine: &str, query: &OutputQuery, cursor: Option<&str>) -> String {
    let mut parts = Vec::new();
    if !query.components.is_empty() {
        let names: Vec<String> = query.components.iter().map(|c| http::escape(c)).collect();
        parts.push(format!("components={}", names.join(",")));
    }
    if let Some(cursor) = cursor {
        parts.push(format!("cursor={}", http::escape(cursor)));
    }
    if let Some(filter) = query.filter.as_deref().filter(|f| !f.is_empty()) {
        parts.push(format!("filter={}", http::escape(filter)));
    }
    if let Some(since) = query.since.as_deref().filter(|s| !s.is_empty()) {
        parts.push(format!("since={}", http::escape(since)));
    }
    if query.follow {
        parts.push("follow=true".into());
    }
    let mut path = format!("/v1/output/{}", http::escape(machine));
    if !parts.is_empty() {
        path.push('?');
        path.push_str(&parts.join("&"));
    }
    path
}

/// Refuses a machine or query the daemon would refuse, before anything is sent.
fn check(machine: &str, query: &OutputQuery) -> Result<()> {
    let invalid = |detail: String| Err(CoreError::Invalid { detail });
    if machine.is_empty() || machine.len() > 256 {
        return invalid("a machine is 1 to 256 characters".into());
    }
    if query.components.len() > MAX_COMPONENTS
        || query
            .components
            .iter()
            .any(|c| c.is_empty() || c.contains(','))
    {
        return invalid(format!(
            "components are 1 to {MAX_COMPONENTS} names without commas"
        ));
    }
    if let Some(delegation) = &query.delegation
        && (delegation.is_empty() || !delegation.bytes().all(|b| b.is_ascii_graphic()))
    {
        return invalid("a delegation is a Decision ID".into());
    }
    Ok(())
}

/// The refusal an `ErrorResponse` body states.
fn refusal(status: u16, body: String) -> Refusal {
    let error = serde_json::from_str::<ErrorResponse>(&body)
        .ok()
        .map(|r| r.error);
    let hint = crate::session::extract_refusal_hint(body.as_bytes(), error.as_ref());
    Refusal {
        status,
        code: error
            .as_ref()
            .map_or_else(|| "failed".into(), |e| e.code.to_string()),
        reason: error.as_ref().and_then(|e| e.reason.clone()),
        message: error.map_or_else(|| format!("swd answered {status}"), |e| e.message),
        hint,
        body,
    }
}

/// What one read of the stream came to.
enum Read1 {
    /// The daemon ended the stream behind: read again from the kept cursors.
    Again,
    End(OutputEnd),
}

/// Starts a raw-output stream on its own thread.
pub fn spawn(
    inner: Arc<Inner>,
    machine: String,
    query: OutputQuery,
    listener: Arc<dyn OutputListener>,
) -> Result<Arc<RawOutput>> {
    check(&machine, &query)?;
    let shared = Arc::new(StreamShared::default());
    *shared.cursor.lock().unwrap_or_else(|e| e.into_inner()) = query.cursor.clone();
    let thread_shared = shared.clone();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): the output follow's thread, held by its handle"
    )]
    let thread = std::thread::Builder::new()
        .name("forge-output".into())
        .spawn(move || {
            let end = loop {
                if thread_shared.is_cancelled() {
                    break OutputEnd::Cancelled;
                }
                match read_once(&inner, &thread_shared, &machine, &query, listener.as_ref()) {
                    Read1::Again => continue,
                    Read1::End(end) => break end,
                }
            };
            let end = if thread_shared.is_cancelled() {
                OutputEnd::Cancelled
            } else {
                end
            };
            *thread_shared
                .socket
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            listener.on_end(end);
        })
        .map_err(|e| CoreError::Invalid {
            detail: format!("cannot start the stream's thread: {e}"),
        })?;
    Ok(Arc::new(RawOutput {
        shared,
        thread: Mutex::new(Some(thread)),
    }))
}

/// One request of the stream, read to its end.
fn read_once(
    inner: &Inner,
    shared: &StreamShared,
    machine: &str,
    query: &OutputQuery,
    listener: &dyn OutputListener,
) -> Read1 {
    let unreachable = |e: HttpError| {
        Read1::End(OutputEnd::Unreachable {
            detail: e.to_string(),
        })
    };
    let cursor = shared
        .cursor
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut stream = match http::connect(inner.session.socket(), inner.session.timeout()) {
        Ok(s) => s,
        Err(e) => return unreachable(e),
    };
    if let Ok(clone) = stream.try_clone() {
        *shared.socket.lock().unwrap_or_else(|e| e.into_inner()) = Some(clone);
    }
    if shared.is_cancelled() {
        return Read1::End(OutputEnd::Cancelled);
    }
    let active_ctx = inner.active_context();
    let mut headers = vec![("Accept", "application/x-ndjson")];
    if let Some(ctx) = active_ctx.as_deref() {
        headers.push((http::CONTEXT_HEADER, ctx));
    }
    if let Some(delegation) = query.delegation.as_deref() {
        headers.push(("Sw-Delegation", delegation));
    }
    let path = target(machine, query, cursor.as_deref());
    if let Err(e) = http::write_request(&mut stream, "GET", &path, None, &headers) {
        return unreachable(HttpError::Lost(e));
    }
    let mut reader = BufReader::new(stream);
    let (status, head) = match http::read_response_head(&mut reader) {
        Ok(head) => head,
        Err(e) => return unreachable(e),
    };
    inner.answered();
    let mut body = BufReader::new(http::body_reader(reader, &head));
    if status != 200 {
        let mut text = Vec::new();
        let _ = body.by_ref().take(MAX_BODY).read_to_end(&mut text);
        let body = String::from_utf8_lossy(&text).into_owned();
        return Read1::End(OutputEnd::Refused {
            refusal: refusal(status, body),
        });
    }
    // The daemon sends a keep-alive every 15 seconds, so a read silent past the liveness
    // means it is gone.
    let idle = Duration::from_millis(inner.cfg.liveness_ms.max(1));
    if let Some(socket) = shared
        .socket
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
    {
        let _ = socket.set_read_timeout(Some(idle));
    }
    let mut line = Vec::new();
    loop {
        line.clear();
        match body.by_ref().take(MAX_BODY).read_until(b'\n', &mut line) {
            Ok(0) => return Read1::End(OutputEnd::Finished),
            Ok(_) => {}
            Err(e) => {
                if shared.is_cancelled() {
                    return Read1::End(OutputEnd::Cancelled);
                }
                let detail = if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    format!("the raw-output stream was silent for {} s", idle.as_secs())
                } else {
                    HttpError::Lost(e).to_string()
                };
                return Read1::End(OutputEnd::Unreachable { detail });
            }
        }
        if line.last() != Some(&b'\n') && line.len() as u64 >= MAX_BODY {
            return Read1::End(OutputEnd::Malformed {
                detail: "a raw-output frame longer than 1 MiB".into(),
            });
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            continue;
        }
        let frame: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(e) => {
                return Read1::End(OutputEnd::Malformed {
                    detail: format!("a raw-output line is not an OutputFrame: {e}"),
                });
            }
        };
        let kind = frame["kind"].as_str().unwrap_or_default().to_string();
        match kind.as_str() {
            "line" => listener.on_frame(kind, text.to_string()),
            "cursor" | "behind" => {
                if let Some(cursors) = frame.get("cursors").filter(|c| c.is_object()) {
                    *shared.cursor.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(cursors.to_string());
                }
                listener.on_frame(kind.clone(), text.to_string());
                if kind == "behind" {
                    // The daemon ends a stream behind; read again from its cursors.
                    return Read1::Again;
                }
            }
            "error" => {
                return Read1::End(OutputEnd::Failed {
                    error: frame
                        .get("error")
                        .map(Value::to_string)
                        .unwrap_or_else(|| "{}".into()),
                });
            }
            // A kind a later contract adds is skipped, never misread.
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> OutputQuery {
        OutputQuery {
            components: vec!["mis".into(), "build-stack".into()],
            cursor: None,
            filter: Some("ERROR x".into()),
            since: None,
            follow: true,
            delegation: None,
        }
    }

    #[test]
    fn the_target_names_the_selection() {
        let q = query();
        assert_eq!(
            target(
                "apple/int-9313",
                &q,
                Some(r#"{"mis":{"id":"a","offset":3}}"#)
            ),
            "/v1/output/apple%2Fint-9313?components=mis,build-stack&cursor=%7B%22mis%22%3A%7B%22id%22%3A%22a%22%2C%22offset%22%3A3%7D%7D&filter=ERROR%20x&follow=true"
        );
        let plain = OutputQuery {
            components: vec![],
            filter: None,
            follow: false,
            ..q
        };
        assert_eq!(target("int-9313", &plain, None), "/v1/output/int-9313");
    }

    #[test]
    fn a_bad_selection_is_refused_before_sending() {
        let mut q = query();
        assert!(check("", &q).is_err());
        q.components = vec!["a,b".into()];
        assert!(check("m", &q).is_err());
        q.components = (0..13).map(|i| format!("c{i}")).collect();
        assert!(check("m", &q).is_err());
        q.components = vec!["mis".into()];
        q.delegation = Some("dec 1\r\nX: y".into());
        assert!(check("m", &q).is_err());
        q.delegation = Some("dec_01".into());
        assert!(check("m", &q).is_ok());
    }

    #[test]
    fn a_refusal_keeps_its_response() {
        let body = r#"{"contract_version":9,"error":{"code":"budget-exceeded","reason":"SW_BUDGET_EMPTY","message":"every raw-output stream of this daemon is in use (16)"}}"#;
        let r = refusal(429, body.into());
        assert_eq!(r.code, "budget-exceeded");
        assert_eq!(r.reason.as_deref(), Some("SW_BUDGET_EMPTY"));
        assert!(r.message.contains("(16)"));
        assert_eq!(refusal(500, "not json".into()).code, "failed");
    }
}
