//! Stdin collection and streaming `executor.run` execution for [`super::serve`].

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Value, json};
use sw_compute::{ExecChunk, ProviderError, RunReply, RunRequest, reason};

use crate::frame::{CallError, Conn, StreamTracker};
use crate::serve::{StdinQueue, lock};
use crate::wire::{self, Bytes, Method, PART, Part, WireRan};

/// Marks `stream` cancelled in `stdin_map` while keeping the terminal entry so a concurrent
/// or not-yet-started [`collect_stdin`] observes cancellation instead of waiting forever.
pub(crate) fn cancel_stdin(stdin_map: &Mutex<HashMap<String, StdinQueue>>, stream: &str) {
    let mut stdin = lock(stdin_map);
    let queue = stdin.entry(stream.to_owned()).or_default();
    queue.cancelled = true;
    queue.chunks.clear();
    queue.bytes = 0;
    queue.notify.notify_waiters();
}

/// RAII guard that removes `stream` from `stdin_map` on return, error, or task abort/drop.
struct StdinGuard<'a> {
    stdin_map: &'a Mutex<HashMap<String, StdinQueue>>,
    stream: &'a str,
}

impl Drop for StdinGuard<'_> {
    fn drop(&mut self) {
        lock(self.stdin_map).remove(self.stream);
    }
}

/// Collects `stream.chunk` frames for `stream` until `eof: true`, checking sequence order
/// (including on `eof`), delivering payload on `eof`, rejecting duplicate/late chunks after
/// `eof`, and enforcing the 64 MiB per-stream ceiling.
pub(crate) async fn collect_stdin(
    stdin_map: &Mutex<HashMap<String, StdinQueue>>,
    stream: &str,
) -> Result<Vec<u8>, ProviderError> {
    let _guard = StdinGuard { stdin_map, stream };
    let notify = {
        let mut stdin = lock(stdin_map);
        stdin.entry(stream.to_owned()).or_default().notify.clone()
    };
    let mut whole = Vec::new();
    let mut tracker = StreamTracker::default();
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let next = {
            let mut stdin = lock(stdin_map);
            let queue = stdin.entry(stream.to_owned()).or_default();
            if queue.cancelled {
                Err(wire::protocol_error(format!(
                    "the input stream {stream} was cancelled"
                )))
            } else if queue.overflowed {
                Err(wire::protocol_error(format!(
                    "the input stream {stream} exceeded the {} MiB limit",
                    crate::remote_stdin::MAX_STREAMED_STDIN_BYTES >> 20
                )))
            } else {
                Ok(queue.chunks.pop_front())
            }
        };
        match next {
            Err(err) => return Err(err),
            Ok(Some(part)) => {
                let is_eof = tracker.accept(&part).map_err(|msg| {
                    wire::protocol_error(format!("the input stream {stream}: {msg}"))
                })?;
                if !part.bytes.0.is_empty() {
                    whole.extend_from_slice(&part.bytes.0);
                }
                if is_eof {
                    let trailing = lock(stdin_map)
                        .get_mut(stream)
                        .and_then(|q| q.chunks.pop_front());
                    if let Some(extra) = trailing
                        && let Err(msg) = tracker.accept(&extra)
                    {
                        return Err(wire::protocol_error(format!(
                            "the input stream {stream}: {msg}"
                        )));
                    }
                    return Ok(whole);
                }
            }
            Ok(None) => notified.await,
        }
    }
}

/// Runs a command and streams its output as `stream.chunk` parts, then answers its exit.
pub(crate) async fn run_command(
    conn: &Conn,
    id: i64,
    op: &sw_compute::OperationContext,
    executor: &dyn sw_compute::Executor,
    request: RunRequest,
) -> Result<Value, ProviderError> {
    let encoded = |ran: WireRan| {
        serde_json::to_value(ran)
            .map_err(|e| wire::protocol_error(format!("the answer does not encode: {e}")))
    };
    let mut session = match executor.run(op, request).await? {
        RunReply::NotRunning { state } => return encoded(WireRan::NotRunning { state }),
        RunReply::Ran(session) => session,
    };
    if let Some(attach) = session.attach {
        return encoded(WireRan::Attach(attach));
    }
    let mut seq = 0u64;
    let mut truncated = false;
    loop {
        let (out, bytes) = match session.stream.next().await {
            Some(Ok(ExecChunk::Stdout(bytes))) => ("stdout", bytes),
            Some(Ok(ExecChunk::Stderr(bytes))) => ("stderr", bytes),
            Some(Ok(ExecChunk::Truncated)) => {
                truncated = true;
                continue;
            }
            Some(Ok(ExecChunk::Exit(exit))) => {
                return encoded(WireRan::Ran { exit, truncated });
            }
            Some(Err(error)) => return Err(error),
            None => {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: "the command's output ended with no exit status".into(),
                });
            }
        };
        for chunk in bytes.chunks(PART) {
            let part = Part {
                call: Some(id),
                stream: None,
                seq,
                out: Some(out.into()),
                bytes: Bytes(chunk.to_vec()),
                eof: false,
            };
            seq += 1;
            conn.notify_waiting(Method::StreamChunk.name(), json!(part))
                .await
                .map_err(|e: CallError| {
                    wire::protocol_error(format!("the output was not sent: {e}"))
                })?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    fn push_part(map: &Mutex<HashMap<String, StdinQueue>>, stream: &str, part: Part) {
        let mut stdin = lock(map);
        let queue = stdin.entry(stream.to_owned()).or_default();
        queue.bytes = queue.bytes.saturating_add(part.bytes.0.len());
        queue.chunks.push_back(part);
        queue.notify.notify_waiters();
    }

    #[tokio::test]
    async fn cancel_before_collect_stdin_starts_errors_and_cleans_up() {
        let map: Arc<Mutex<HashMap<String, StdinQueue>>> = Arc::default();
        cancel_stdin(&map, "s-pre");
        assert!(lock(&map).contains_key("s-pre"));

        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): bounds immediate cancel-before-collect error
        let err = tokio::time::timeout(Duration::from_secs(1), collect_stdin(&map, "s-pre"))
            .await
            .expect("collect_stdin must not hang after pre-cancel")
            .expect_err("cancelled stdin must fail");
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(!lock(&map).contains_key("s-pre"));
    }

    #[tokio::test]
    async fn cancel_while_collect_stdin_awaits_wakes_and_cleans_up() {
        let map: Arc<Mutex<HashMap<String, StdinQueue>>> = Arc::default();
        let collector_map = map.clone();
        let handle = tokio::spawn(async move { collect_stdin(&collector_map, "s-mid").await });
        tokio::task::yield_now().await;
        push_part(
            &map,
            "s-mid",
            Part {
                call: None,
                stream: Some("s-mid".into()),
                seq: 0,
                out: None,
                bytes: Bytes(b"he".to_vec()),
                eof: false,
            },
        );
        tokio::task::yield_now().await;
        cancel_stdin(&map, "s-mid");

        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): bounds wake on cancel-during-collect
        let err = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("collect_stdin must not hang on cancel")
            .expect("join")
            .expect_err("cancelled stdin must fail");
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(!lock(&map).contains_key("s-mid"));
    }

    #[tokio::test]
    async fn aborting_collect_stdin_removes_entry_from_map() {
        let map: Arc<Mutex<HashMap<String, StdinQueue>>> = Arc::default();
        let collector_map = map.clone();
        let handle = tokio::spawn(async move { collect_stdin(&collector_map, "s-abort").await });
        tokio::task::yield_now().await;
        assert!(lock(&map).contains_key("s-abort"));
        handle.abort();
        let _ = handle.await;
        assert!(!lock(&map).contains_key("s-abort"));
    }

    #[tokio::test]
    async fn stdin_eof_delivers_payload_and_rejects_gap_or_trailing_chunk() {
        let map: Arc<Mutex<HashMap<String, StdinQueue>>> = Arc::default();
        push_part(
            &map,
            "s-eof-ok",
            Part {
                call: None,
                stream: Some("s-eof-ok".into()),
                seq: 0,
                out: None,
                bytes: Bytes(b"hi".to_vec()),
                eof: false,
            },
        );
        push_part(
            &map,
            "s-eof-ok",
            Part {
                call: None,
                stream: Some("s-eof-ok".into()),
                seq: 1,
                out: None,
                bytes: Bytes(b"!".to_vec()),
                eof: true,
            },
        );
        let data = collect_stdin(&map, "s-eof-ok").await.expect("eof ok");
        assert_eq!(data, b"hi!");

        // Sequence gap on EOF.
        push_part(
            &map,
            "s-eof-gap",
            Part {
                call: None,
                stream: Some("s-eof-gap".into()),
                seq: 1,
                out: None,
                bytes: Bytes::default(),
                eof: true,
            },
        );
        assert!(collect_stdin(&map, "s-eof-gap").await.is_err());

        // Trailing / duplicate EOF after EOF.
        push_part(
            &map,
            "s-eof-dup",
            Part {
                call: None,
                stream: Some("s-eof-dup".into()),
                seq: 0,
                out: None,
                bytes: Bytes(b"a".to_vec()),
                eof: true,
            },
        );
        push_part(
            &map,
            "s-eof-dup",
            Part {
                call: None,
                stream: Some("s-eof-dup".into()),
                seq: 1,
                out: None,
                bytes: Bytes::default(),
                eof: true,
            },
        );
        let err = collect_stdin(&map, "s-eof-dup")
            .await
            .expect_err("duplicate eof must fail");
        assert!(err.to_string().contains("after EOF"), "{err}");
    }
}
