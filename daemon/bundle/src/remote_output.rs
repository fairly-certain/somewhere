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
use crate::frame::{CallError, StreamItem, StreamReceiver};
use crate::wire::{self, Part, WireRan, method};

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
    seq: u64,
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
            seq: 0,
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

    fn chunk(&mut self, part: Value) -> Result<(), ProviderError> {
        let part: Part = decode(method::OUTPUT, part)?;
        if part.seq != self.seq {
            return Err(wire::protocol_error(format!(
                "output part {} came where part {} was due",
                part.seq, self.seq
            )));
        }
        self.seq += 1;
        self.buffered.push_back(match part.out.as_deref() {
            Some("stderr") => ExecChunk::Stderr(part.bytes.0),
            _ => ExecChunk::Stdout(part.bytes.0),
        });
        Ok(())
    }

    fn stream_item(&mut self, item: Option<StreamItem>) -> Result<(), ProviderError> {
        match item {
            Some(StreamItem::Item(part)) => self.chunk(part),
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
                    Ok(StreamItem::Item(part)) => self.chunk(part)?,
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
                            Some(StreamItem::Item(part)) => {
                                Some(self.chunk(part).map(|()| First::Output))
                            }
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
