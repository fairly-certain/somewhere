//! Streaming command output ([`RunOutput`]) for remote bundle `executor.run` calls.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{Action, Clock, ExecChunk, ExecStream, MachineState, ProviderError, reason};
use sw_kernel_types::EffectFuture;

use super::{Class, Written, bounded, decode};
use crate::frame::{CallError, StreamItem, StreamReceiver, StreamTracker};
use crate::wire::{self, Method, Part, WireRan, method};

/// What a run's first message said.
pub(crate) enum First {
    NotRunning(MachineState),
    Attach(sw_compute::TtyAttach),
    Output,
}

/// A run's output as it comes: its parts, then its exit with the answer.
pub(crate) struct RunOutput {
    output: Option<StreamReceiver>,
    pending: Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>>,
    /// The call, its place held until its exit arrives.
    written: Option<Written>,
    class: Class,
    bundle: String,
    clock: Arc<dyn Clock>,
    attempt: Option<Arc<sw_kernel_types::AttemptBudget>>,
    buffered: VecDeque<ExecChunk>,
    tracker: StreamTracker,
    truncated: bool,
    done: bool,
    /// Whether its failures pass the text rule: a third party's run (K4).
    pub(super) third_party: bool,
}

impl RunOutput {
    pub(crate) fn new(
        output: StreamReceiver,
        pending: Pin<Box<dyn Future<Output = Result<Value, CallError>> + Send>>,
        written: Written,
        class: Class,
        bundle: String,
        clock: Arc<dyn Clock>,
        attempt: Option<Arc<sw_kernel_types::AttemptBudget>>,
    ) -> Self {
        Self {
            output: Some(output),
            pending,
            written: Some(written),
            class,
            bundle,
            clock,
            attempt,
            buffered: VecDeque::new(),
            tracker: StreamTracker::default(),
            truncated: false,
            done: false,
            third_party: false,
        }
    }

    fn remaining_budget(&self) -> Option<SignedDuration> {
        let explicit = match self.class.deadline() {
            Some(deadline) if !self.clock.manual() => {
                Some(deadline.duration_since(self.clock.now()))
            }
            _ => None,
        };
        let attempt = self.attempt.as_ref().map(|budget| {
            let now = budget.now().unwrap_or_else(|| self.clock.now());
            budget.remaining(now)
        });
        match (explicit, attempt) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn timeout_error(&mut self) -> ProviderError {
        self.done = true;
        self.output = None;
        // Dropping `written` unanswered notifies the bundle subprocess to cancel the call.
        self.written = None;
        match self.class.operation() {
            Some(operation) => ProviderError::OutcomeUnknown {
                action: self.class.action(),
                operation,
                cause: format!(
                    "the {} command exceeded its execution deadline after dispatch",
                    self.bundle
                ),
            },
            None => ProviderError::Failed {
                reason: reason::SW_PROVIDER_TIMEOUT,
                message: format!(
                    "the {} command exceeded its execution deadline",
                    self.bundle
                ),
            },
        }
    }

    fn chunk(&mut self, part: Value) -> Result<bool, ProviderError> {
        let part: Part = decode(Method::StreamChunk.name(), part)?;
        let is_eof = self
            .tracker
            .accept(&part)
            .map_err(|msg| wire::protocol_error(format!("output stream: {msg}")))?;
        let had_bytes = !part.bytes.0.is_empty();
        if had_bytes {
            self.buffered.push_back(match part.out.as_deref() {
                Some("stderr") => ExecChunk::Stderr(part.bytes.0),
                _ => ExecChunk::Stdout(part.bytes.0),
            });
        }
        // Keep `self.output` open until `answered_as_sent` drains it (or the peer closes it)
        // so duplicate EOF or late chunks arriving before the RPC answer are rejected.
        Ok(had_bytes || !is_eof)
    }

    fn stream_item(&mut self, item: Option<StreamItem>) -> Result<(), ProviderError> {
        match item {
            Some(StreamItem::Item(part)) => {
                self.chunk(part)?;
                Ok(())
            }
            Some(StreamItem::Overflowed) => {
                self.truncated = true;
                self.output = None;
                Ok(())
            }
            None => {
                self.output = None;
                Ok(())
            }
        }
    }

    fn answered(
        &mut self,
        answer: Result<Value, CallError>,
    ) -> Result<Option<First>, ProviderError> {
        let reported = matches!(answer, Err(CallError::Answered(_)));
        let answered = self.answered_as_sent(answer);
        match answered {
            // A failure the process reported is its text: a third party's passes the rule.
            Err(error) if self.third_party && reported => {
                Err(crate::text::error(&self.bundle, error))
            }
            other => other,
        }
    }

    fn answered_as_sent(
        &mut self,
        answer: Result<Value, CallError>,
    ) -> Result<Option<First>, ProviderError> {
        self.done = true;
        if let Some(mut output) = self.output.take() {
            loop {
                match output.try_recv() {
                    Ok(StreamItem::Item(part)) => {
                        self.chunk(part)?;
                    }
                    Ok(StreamItem::Overflowed) => {
                        self.truncated = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if let Some(written) = self.written.take() {
            written.done();
        }
        let action = Action::EXEC;
        match answer {
            Ok(value) => match decode::<WireRan>(method::RUN, value)? {
                WireRan::NotRunning { state } => Ok(Some(First::NotRunning(state))),
                WireRan::Attach(attach) => Ok(Some(First::Attach(attach))),
                WireRan::Ran { exit, truncated } => {
                    if truncated || self.truncated {
                        self.buffered.push_back(ExecChunk::Truncated);
                    }
                    self.buffered.push_back(ExecChunk::Exit(exit));
                    Ok(None)
                }
            },
            Err(CallError::Answered(error)) => {
                Err(wire::read_failure(&error, self.class.operation(), &action))
            }
            Err(CallError::Ended(ended)) => Err(match self.class.operation() {
                Some(operation) => ProviderError::OutcomeUnknown {
                    action,
                    operation,
                    cause: format!(
                        "the {} process ended while the command ran: {ended}",
                        self.bundle
                    ),
                },
                None => ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!(
                        "the {} process ended while the command ran: {ended}",
                        self.bundle
                    ),
                },
            }),
            Err(error) => Err(wire::protocol_error(error.to_string())),
        }
    }

    /// Waits for the first part or the answer.
    pub(crate) async fn first(&mut self) -> Result<First, ProviderError> {
        loop {
            let clock = Arc::clone(&self.clock);
            let budget = self.remaining_budget();
            if let Some(remaining) = budget
                && !remaining.is_positive()
            {
                return Err(self.timeout_error());
            }
            let step = async {
                if let Some(output) = self.output.as_mut() {
                    tokio::select! {
                        biased;
                        item = output.recv() => match item {
                            Some(StreamItem::Item(part)) => match self.chunk(part) {
                                Ok(true) => Some(Ok(First::Output)),
                                Ok(false) => None,
                                Err(err) => Some(Err(err)),
                            },
                            Some(StreamItem::Overflowed) => {
                                self.truncated = true;
                                self.output = None;
                                Some(Ok(First::Output))
                            }
                            None => {
                                self.output = None;
                                None
                            }
                        },
                        answer = &mut self.pending => {
                            Some(self.answered(answer).map(|f| f.unwrap_or(First::Output)))
                        }
                    }
                } else {
                    let answer = (&mut self.pending).await;
                    Some(self.answered(answer).map(|f| f.unwrap_or(First::Output)))
                }
            };
            let result = match budget {
                Some(remaining) => match bounded(clock.as_ref(), remaining, step).await {
                    Some(res) => res,
                    None => return Err(self.timeout_error()),
                },
                None => step.await,
            };
            if let Some(res) = result {
                return res;
            }
        }
    }

    pub(crate) async fn next_chunk(&mut self) -> Option<Result<ExecChunk, ProviderError>> {
        loop {
            if let Some(chunk) = self.buffered.pop_front() {
                return Some(Ok(chunk));
            }
            if self.done {
                return None;
            }
            let clock = Arc::clone(&self.clock);
            let budget = self.remaining_budget();
            if let Some(remaining) = budget
                && !remaining.is_positive()
            {
                return Some(Err(self.timeout_error()));
            }
            let step_fut = async {
                if let Some(output) = self.output.as_mut() {
                    tokio::select! {
                        biased;
                        item = output.recv() => self.stream_item(item),
                        answer = &mut self.pending => self.answered(answer).map(|_| ()),
                    }
                } else {
                    let answer = (&mut self.pending).await;
                    self.answered(answer).map(|_| ())
                }
            };
            let step = match budget {
                Some(remaining) => match bounded(clock.as_ref(), remaining, step_fut).await {
                    Some(res) => res,
                    None => return Some(Err(self.timeout_error())),
                },
                None => step_fut.await,
            };
            if let Err(error) = step {
                self.done = true;
                return Some(Err(error));
            }
        }
    }
}

impl ExecStream for RunOutput {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(self.next_chunk())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Conn;
    use serde_json::json;
    use tokio::io::{AsyncWriteExt, BufReader};

    async fn run_with_frames(frames: &[&str]) -> Result<Vec<ExecChunk>, ProviderError> {
        let (host_side, peer_side) = tokio::io::duplex(1 << 16);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, _inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (peer_read, mut peer_write) = tokio::io::split(peer_side);
        let mut peer_read = BufReader::new(peer_read);

        let id = conn.reserve();
        let receiver = conn.listen(&crate::frame::Listen::Call(id));
        let pending = conn
            .call_as(id, Method::ExecutorRun.name(), json!({}))
            .expect("call");

        let mut raw = String::new();
        for f in frames {
            raw.push_str(f);
            raw.push('\n');
        }
        raw.push_str(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"ran\":{{\"exit\":0,\"truncated\":false}}}}}}\n"
        ));
        let _req = tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut line = String::new();
            let _ = peer_read.read_line(&mut line).await;
            peer_write.write_all(raw.as_bytes()).await.unwrap();
            peer_write
        });

        let mut output = RunOutput {
            output: Some(receiver),
            pending: Box::pin(pending),
            written: None,
            class: Class::Read,
            bundle: "test".into(),
            clock: Arc::new(sw_compute::SystemClock),
            attempt: None,
            buffered: VecDeque::new(),
            tracker: StreamTracker::default(),
            truncated: false,
            done: false,
            third_party: false,
        };
        let mut chunks = Vec::new();
        while let Some(item) = output.next_chunk().await {
            chunks.push(item?);
        }
        Ok(chunks)
    }

    #[tokio::test]
    async fn output_eof_delivers_payload_and_rejects_gap_or_late_chunk() {
        let ok = run_with_frames(&[
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":0,"out":"stdout","bytes":"aGk="}}"#,
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":1,"out":"stdout","bytes":"IQ==","eof":true}}"#,
        ])
        .await
        .expect("payload on eof");
        assert_eq!(
            ok,
            vec![
                ExecChunk::Stdout(b"hi".to_vec()),
                ExecChunk::Stdout(b"!".to_vec()),
                ExecChunk::Exit(0),
            ]
        );

        let gap = run_with_frames(&[
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":2,"eof":true}}"#,
        ])
        .await
        .expect_err("gap on eof must fail");
        assert!(gap.to_string().contains("where 0 was due"), "{gap}");

        let dup = run_with_frames(&[
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":0,"out":"stdout","bytes":"YQ==","eof":true}}"#,
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":1,"eof":true}}"#,
        ])
        .await
        .expect_err("duplicate eof must fail");
        assert!(dup.to_string().contains("after EOF"), "{dup}");

        let late = run_with_frames(&[
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":0,"eof":true}}"#,
            r#"{"jsonrpc":"2.0","method":"stream.chunk","params":{"call":1,"seq":1,"out":"stdout","bytes":"bGF0ZQ=="}}"#,
        ])
        .await
        .expect_err("late chunk after eof must fail");
        assert!(late.to_string().contains("after EOF"), "{late}");
    }
}
