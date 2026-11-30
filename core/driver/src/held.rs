//! Effect answers the store could not commit (F159). The driver hands each worker's answer
//! to the kernel. When the store fails that commit, as on a full volume, the kernel keeps
//! the attempt running and the driver keeps the answer here, to offer it again each round
//! until the store commits it. Nothing runs the effect again meanwhile. The answers live in
//! memory only: a process that stops with one held loses it, and the next open recovers the
//! Operation by its effect class, as after any process loss.

use std::collections::BTreeMap;

use jiff::Timestamp;
use sw_kernel::{Attempt, EffectDone, Kernel, KernelError, OperationId, reason as kernel_reason};

/// An effect's answer for the kernel: the effect's own, or the driver's loss of its worker.
#[derive(Debug, Clone)]
pub(crate) enum Answer {
    Done(EffectDone),
    Lost(Attempt),
}

impl Answer {
    fn operation(&self) -> OperationId {
        match self {
            Answer::Done(done) => done.attempt.operation,
            Answer::Lost(attempt) => attempt.operation,
        }
    }
}

/// What became of one offer of an answer to the kernel.
#[derive(Debug)]
enum Offered {
    /// Committed, or refused by the kernel for good, such as a stale attempt.
    Settled(Result<(), KernelError>),
    /// The store failed the commit, as on a full volume: offered again.
    Held(KernelError),
}

/// The answers held, at most one per Operation, so no more than the effects in flight.
#[derive(Debug, Default)]
pub(crate) struct Held(BTreeMap<OperationId, Answer>);

impl Held {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Offers `answer` to `kernel` once. A commit the store fails is held to offer again.
    /// Any other answer is the kernel's last word on it.
    pub(crate) fn offer(&mut self, kernel: &mut Kernel, answer: Answer, now: Timestamp) {
        let operation = answer.operation();
        let offered = match &answer {
            Answer::Done(done) => kernel.effect_done(done.clone(), now),
            Answer::Lost(attempt) => kernel.effect_lost(*attempt),
        };
        let offered = match offered {
            Err(KernelError::Store(error)) => Offered::Held(KernelError::Store(error)),
            other => Offered::Settled(other),
        };
        match offered {
            Offered::Held(error) => {
                if self.0.insert(operation, answer).is_none() {
                    tracing::warn!(%operation, %error, "daemon.answer_held: the store did not commit an effect's answer; the driver keeps it and offers it again until the store commits it");
                }
            }
            Offered::Settled(result) => {
                if self.0.remove(&operation).is_some() {
                    tracing::info!(%operation, "daemon.answer_committed: an effect's answer held while the store refused it is committed");
                }
                forget(result);
            }
        }
    }

    /// Offers every held answer again, in Operation order.
    pub(crate) fn offer_all(&mut self, kernel: &mut Kernel, now: Timestamp) {
        let answers: Vec<Answer> = self.0.values().cloned().collect();
        for answer in answers {
            self.offer(kernel, answer, now);
        }
    }
}

/// An answer for an attempt the kernel no longer runs is the kernel's refusal to give;
/// anything else is logged.
fn forget(answer: Result<(), KernelError>) {
    match answer {
        Ok(()) => {}
        Err(KernelError::Refused(refusal)) if refusal.reason == kernel_reason::SW_EFFECT_STALE => {}
        Err(error) => tracing::error!(%error, "the kernel refused an effect's answer"),
    }
}
