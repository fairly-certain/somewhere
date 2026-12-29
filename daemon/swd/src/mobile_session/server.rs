//! Peer-UID-verified Unix domain socket listener and accurate in-flight dispatch tracker for
//! managed mobile sessions.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sw_compute::Clock;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;

use super::SessionRuntime;
use super::backend::DispatchTracker;
use super::policy::{
    self, MANAGED_SESSION_MAX_REPLY_BYTES, MAX_REQUEST_LINE_BYTES, WireRequest, error_reply,
    session_info_reply_with_v5,
};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

struct InFlightGuard(Arc<AtomicU64>);

impl InFlightGuard {
    fn enter(counter: &Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts Unix socket connections until `runtime.accept_stop_rx` signals stop, then drains
/// in-flight handlers with a bounded timeout before aborting stragglers.
pub(crate) async fn run_listener(
    listener: UnixListener,
    owner_uid: u32,
    runtime: Arc<SessionRuntime>,
) {
    let mut conns = JoinSet::new();
    let mut accept_stop = runtime.accept_stop_rx.clone();
    loop {
        while conns.try_join_next().is_some() {}
        if *accept_stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = accept_stop.wait_for(|&stopped| stopped) => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _addr)) => {
                    let rt = Arc::clone(&runtime);
                    conns.spawn(handle_connection(stream, owner_uid, rt));
                }
                Err(err) => {
                    tracing::debug!(
                        session_id = %runtime.session_id,
                        error = %err,
                        "mobile session listener accept error"
                    );
                    if err.kind() == std::io::ErrorKind::InvalidInput
                        || err.kind() == std::io::ErrorKind::BrokenPipe
                    {
                        break;
                    }
                }
            },
        }
    }
    let drain_res = tokio::time::timeout(DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    if drain_res.is_err() {
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }
}

async fn handle_connection(mut stream: UnixStream, owner_uid: u32, runtime: Arc<SessionRuntime>) {
    let peer_ok = stream.peer_cred().is_ok_and(|cred| cred.uid() == owner_uid);
    if !peer_ok {
        return;
    }

    let line = match read_bounded_line(&mut stream, MAX_REQUEST_LINE_BYTES).await {
        Ok(Some(line)) => line,
        Ok(None) => return,
        Err(reply) => {
            let _ = write_reply(&mut stream, &reply).await;
            return;
        }
    };

    let reply = dispatch_request(&runtime, &line).await;
    let _ = write_reply(&mut stream, &reply).await;
}

async fn read_bounded_line(
    stream: &mut UnixStream,
    max_bytes: usize,
) -> Result<Option<String>, Value> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut reader = BufReader::new(stream.take(limit));
    let mut buf = Vec::new();
    let read_res = tokio::time::timeout(IO_TIMEOUT, reader.read_until(b'\n', &mut buf)).await;
    match read_res {
        Err(_) => Err(error_reply(
            "SessionProtocol",
            "timed out reading managed session request",
            Some(false),
        )),
        Ok(Err(err)) => Err(error_reply(
            "SessionProtocol",
            &format!("failed reading managed session request: {err}"),
            Some(false),
        )),
        Ok(Ok(0)) => Ok(None),
        Ok(Ok(_)) if buf.len() > max_bytes => Err(error_reply(
            "SessionProtocol",
            "managed session request exceeded maximum line size",
            Some(false),
        )),
        Ok(Ok(_)) if !buf.ends_with(b"\n") => Err(error_reply(
            "SessionProtocol",
            "managed session request missing trailing newline",
            Some(false),
        )),
        Ok(Ok(_)) => String::from_utf8(buf).map(Some).map_err(|_| {
            error_reply(
                "SessionProtocol",
                "managed session request was not valid UTF-8",
                Some(false),
            )
        }),
    }
}

async fn dispatch_request(runtime: &Arc<SessionRuntime>, line: &str) -> Value {
    let req = match policy::parse_wire_request(line) {
        Ok(req) => req,
        Err(err) => return error_reply(err.error_kind, &err.message, Some(false)),
    };

    match req {
        WireRequest::SessionInfo => match runtime.check_live() {
            Ok(()) => {
                let v5_tools = runtime.backend.supported_v5_tools();
                session_info_reply_with_v5(&runtime.grant, runtime.fence, &v5_tools)
            }
            Err(msg) => error_reply("SessionRevoked", &msg, Some(false)),
        },
        WireRequest::ToolCall(tc) => dispatch_tool_call(runtime, tc).await,
    }
}

async fn dispatch_tool_call(runtime: &Arc<SessionRuntime>, tc: policy::ToolCallRequest) -> Value {
    if let Err(msg) = runtime.check_live() {
        return error_reply("SessionRevoked", &msg, Some(false));
    }

    if let Err((kind, msg)) = policy::authorize_tool_call(
        &runtime.grant,
        runtime.fence,
        &tc.tool,
        &tc.device_id,
        &tc.serial,
        &tc.boot_id,
        tc.fence,
        &tc.request,
    ) {
        return error_reply(kind, &msg, Some(false));
    }

    if runtime.remaining_ttl() <= SignedDuration::ZERO {
        return error_reply("SessionRevoked", "managed session expired", Some(false));
    }

    let mut cancel_rx = runtime.cancel_rx.clone();
    if *cancel_rx.borrow() {
        return error_reply(
            "SessionRevoked",
            "managed session revoked before dispatch",
            Some(false),
        );
    }

    let _in_flight = InFlightGuard::enter(&runtime.in_flight);
    if let Err(msg) = runtime.check_live() {
        return error_reply("SessionRevoked", &msg, Some(false));
    }
    if runtime.remaining_ttl() <= SignedDuration::ZERO {
        return error_reply("SessionRevoked", "managed session expired", Some(false));
    }

    let live_rt = Arc::clone(runtime);
    let tracker = Arc::new(DispatchTracker::with_live_check(Arc::new(move || {
        live_rt.check_live()
    })));
    let outcome = tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&cancelled| cancelled) => {
            return revoked_during_call(&tracker, "managed session revoked during execution");
        }
        _ = wait_for_expiry(&runtime.clock, runtime.expires_at) => {
            return revoked_during_call(&tracker, "managed session expired during execution");
        }
        res = runtime.backend.execute(
            &runtime.grant,
            &tc.tool,
            &tc.request,
            Arc::clone(&tracker),
        ) => res,
    };

    if let Err(msg) = runtime.check_live() {
        return revoked_during_call(&tracker, &msg);
    }

    match outcome {
        Ok(val) => ensure_ok_object(val),
        Err(err) => {
            let dispatched = if tracker.is_dispatched() {
                err.dispatched_override().unwrap_or(true)
            } else {
                false
            };
            error_reply(err.error_kind(), &err.message(), Some(dispatched))
        }
    }
}

async fn wait_for_expiry(clock: &Arc<dyn Clock>, expires_at: Timestamp) {
    loop {
        let remaining = expires_at.duration_since(clock.now());
        if remaining <= SignedDuration::ZERO {
            return;
        }
        if clock.manual() {
            clock.sleep(remaining).await;
        } else {
            let Ok(dur) = Duration::try_from(remaining) else {
                return;
            };
            let _ = tokio::time::timeout(dur, std::future::pending::<()>()).await;
        }
    }
}

fn revoked_during_call(tracker: &DispatchTracker, reason: &str) -> Value {
    if tracker.is_dispatched() {
        error_reply(
            "AmbiguousDispatch",
            "session revoked or expired during in-flight mutation; outcome unknown",
            Some(true),
        )
    } else {
        error_reply("SessionRevoked", reason, Some(false))
    }
}

fn ensure_ok_object(val: Value) -> Value {
    match val {
        Value::Object(mut map) => {
            if map.get("ok").and_then(Value::as_bool) != Some(true) {
                if !map.contains_key("ok") {
                    map.insert("ok".into(), Value::Bool(true));
                    return Value::Object(map);
                }
                return serde_json::json!({
                    "ok": true,
                    "result": Value::Object(map),
                });
            }
            Value::Object(map)
        }
        other => serde_json::json!({
            "ok": true,
            "result": other,
        }),
    }
}

async fn write_reply(stream: &mut UnixStream, reply: &Value) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(reply).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error_kind\":\"SessionUnavailable\",\"message\":\"failed encoding reply\"}"
            .to_vec()
    });
    if bytes.len() > MANAGED_SESSION_MAX_REPLY_BYTES {
        let too_large = error_reply(
            "SessionReplyTooLarge",
            "managed session reply exceeded maximum allowed size",
            None,
        );
        bytes = serde_json::to_vec(&too_large).unwrap_or_else(|_| {
            b"{\"ok\":false,\"error_kind\":\"SessionReplyTooLarge\",\"message\":\"reply too large\"}"
                .to_vec()
        });
    }
    bytes.push(b'\n');
    let write_res = tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await;
    match write_res {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out writing managed session reply",
        )),
    }
}
