//! Contiguous `Input::Submit` batching and group-commit helpers for [`Driver`].

use sw_kernel::Submitted;

use super::{Driver, Exit, Input, MAX_INPUT_DRAIN};
use crate::daemon::Answered;
use crate::error::CoreError;

pub(super) struct PendingSubmit {
    pub(super) intent: sw_kernel::Intent,
    pub(super) cause: Option<sw_kernel::CausalLineage>,
    pub(super) reply: tokio::sync::oneshot::Sender<Result<Answered, CoreError>>,
}

fn clone_core_error(error: &CoreError) -> CoreError {
    match error {
        CoreError::Refused(refusal) => CoreError::Refused(refusal.clone()),
        CoreError::Failed { reason, message } => CoreError::Failed {
            reason: reason.clone(),
            message: message.clone(),
        },
    }
}

impl Driver {
    /// Takes `first` and up to [`MAX_INPUT_DRAIN`] more queued inputs, batching contiguous
    /// `Input::Submit` items. Returns `(Some(Exit::Stopped), _)` when `Input::Stop` arrives,
    /// otherwise `(None, need_advance)`.
    pub(super) fn drain_batch(&mut self, first: Input) -> (Option<Exit>, bool) {
        let mut pending_submits = Vec::new();
        let mut need_advance = false;
        if let Some(exit) = self.take_input(first, &mut pending_submits, &mut need_advance) {
            return (Some(exit), need_advance);
        }
        for _ in 0..MAX_INPUT_DRAIN {
            let Ok(input) = self.rx.try_recv() else {
                break;
            };
            if let Some(exit) = self.take_input(input, &mut pending_submits, &mut need_advance) {
                return (Some(exit), need_advance);
            }
        }
        need_advance |= self.flush_submits(&mut pending_submits);
        (None, need_advance)
    }

    /// Buffers contiguous `Input::Submit` items and flushes them in FIFO order before any
    /// non-Submit input executes. Returns `Some(Exit::Stopped)` when `Input::Stop` arrives.
    fn take_input(
        &mut self,
        input: Input,
        pending_submits: &mut Vec<PendingSubmit>,
        need_advance: &mut bool,
    ) -> Option<Exit> {
        match input {
            Input::Submit {
                intent,
                cause,
                reply,
            } => {
                self.shared
                    .queued
                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                pending_submits.push(PendingSubmit {
                    intent: *intent,
                    cause,
                    reply,
                });
                None
            }
            other @ (Input::Deliver { .. }
            | Input::ByKey { .. }
            | Input::Operation { .. }
            | Input::View { .. }
            | Input::Call(_)
            | Input::ReadCall(_)
            | Input::Effect(_)
            | Input::Lost(_)
            | Input::Tick
            | Input::Stop) => {
                *need_advance |= self.flush_submits(pending_submits);
                let (keep_going, mutated) = self.handle(other);
                *need_advance |= mutated;
                (!keep_going).then_some(Exit::Stopped)
            }
        }
    }

    /// Commits any contiguous queued `Input::Submit` burst in one group-commit transaction,
    /// answering callers only after SQLite commits durably. Returns whether any accepted item
    /// requires `advance()`.
    pub(super) fn flush_submits(&mut self, batch: &mut Vec<PendingSubmit>) -> bool {
        if batch.is_empty() {
            return false;
        }
        let drained = std::mem::take(batch);
        let now = self.now();
        let (intents, replies): (Vec<_>, Vec<_>) = drained
            .into_iter()
            .map(|p| ((p.intent, p.cause), p.reply))
            .unzip();
        match self.kernel.submit_batch(intents, now) {
            Ok(results) => {
                let mut mutated = false;
                for (reply, res) in replies.into_iter().zip(results) {
                    if matches!(
                        res,
                        Ok(Submitted::Accepted { .. }
                            | Submitted::Asked { .. }
                            | Submitted::Delivered { .. })
                    ) {
                        mutated = true;
                    }
                    let answered = res.map(|s| self.answered(s)).map_err(|e| self.refused(e));
                    let _ = reply.send(answered);
                }
                mutated
            }
            Err(error) => {
                let failed = crate::error::from_kernel(error);
                for reply in replies {
                    let _ = reply.send(Err(clone_core_error(&failed)));
                }
                false
            }
        }
    }
}
