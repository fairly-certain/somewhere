//! Effect answers the store could not commit (F159). The driver hands each worker's answer
//! to the kernel. When the store fails that commit, as on a full volume, the kernel keeps
//! the attempt running and the driver keeps the answer here, to offer it again each round
//! until the store commits it. Nothing runs the effect again meanwhile. The answers live in
//! memory only: a process that stops with one held loses it, and the next open recovers the
//! Operation by its effect class, as after any process loss.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use sw_kernel::{
    Attempt, EffectDone, Kernel, KernelError, OperationId, WaitEvidence, reason as kernel_reason,
};

/// Full identity key for a held attempt answer so a stale attempt never overwrites or
/// removes a newer attempt's held answer.
type HeldKey = (OperationId, u32, u64);

/// An effect's answer for the kernel: the effect's own, worker loss, or attempt timeout.
#[derive(Debug, Clone)]
pub(crate) enum Answer {
    Done(EffectDone),
    Lost(Attempt),
    TimedOut {
        attempt: Attempt,
        waited: SignedDuration,
        wait_evidence: Option<WaitEvidence>,
    },
}

impl Answer {
    fn attempt(&self) -> Attempt {
        match self {
            Answer::Done(done) => done.attempt,
            Answer::Lost(attempt) => *attempt,
            Answer::TimedOut { attempt, .. } => *attempt,
        }
    }

    fn key(&self) -> HeldKey {
        let a = self.attempt();
        (a.operation, a.restart.get(), a.fence.get())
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

/// The answers held, keyed by full [`Attempt`], so no racing answer for the same or an
/// older attempt can overwrite or clear another attempt's held answer.
#[derive(Debug, Default)]
pub(crate) struct Held(BTreeMap<HeldKey, Answer>);

impl Held {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Offers `answer` to `kernel` once. If an earlier answer for the exact same [`Attempt`]
    /// is already held waiting on the store, the later racing answer is ignored so the first
    /// winner settles deterministically once the store recovers.
    pub(crate) fn offer(&mut self, kernel: &mut Kernel, answer: Answer, now: Timestamp) {
        if self.0.contains_key(&answer.key()) {
            return;
        }
        self.deliver(kernel, answer, now);
    }

    /// Offers every held answer again, in `(OperationId, restart, fence)` order.
    pub(crate) fn offer_all(&mut self, kernel: &mut Kernel, now: Timestamp) {
        let answers: Vec<Answer> = self.0.values().cloned().collect();
        for answer in answers {
            self.deliver(kernel, answer, now);
        }
    }

    fn deliver(&mut self, kernel: &mut Kernel, answer: Answer, now: Timestamp) {
        let key = answer.key();
        let operation = key.0;
        let offered = match &answer {
            Answer::Done(done) => kernel.effect_done(done.clone(), now),
            Answer::Lost(attempt) => kernel.effect_lost(*attempt),
            Answer::TimedOut {
                attempt,
                waited,
                wait_evidence,
            } => kernel.effect_timed_out(*attempt, *waited, wait_evidence.clone(), now),
        };
        let offered = match offered {
            Err(KernelError::Store(error)) => Offered::Held(KernelError::Store(error)),
            other => Offered::Settled(other),
        };
        match offered {
            Offered::Held(error) => {
                if self.0.insert(key, answer).is_none() {
                    tracing::warn!(%operation, %error, "daemon.answer_held: the store did not commit an effect's answer; the driver keeps it and offers it again until the store commits it");
                }
            }
            Offered::Settled(result) => {
                if self.0.remove(&key).is_some() {
                    tracing::info!(%operation, "daemon.answer_committed: an effect's answer held while the store refused it is committed");
                }
                forget(result);
            }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde_json::json;
    use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use sw_kernel::{
        CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture,
        EffectOutcome, Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationState,
        Principal, Receipt, RngIds, SchemaDoc, Submitted, Terminal,
    };

    use super::*;

    struct Noop;
    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(std::future::pending())
        }
    }

    struct ToggleFull(Arc<AtomicBool>);
    impl sw_kernel::faults::FaultHook for ToggleFull {
        fn at(&mut self, _: &sw_kernel::faults::Boundary) -> sw_kernel::faults::FaultAction {
            sw_kernel::faults::FaultAction::Continue
        }
        fn full(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }

    fn test_policy() -> Policy {
        Policy {
            layers: vec![
                Layer::parse(
                    "user",
                    "layer: user\nversion: 1\nstatements:\n  - id: allow-all\n    when:\n      action: \"*\"\n      principal: \"*\"\n    effect: allow\n    reason: \"test\"\n",
                )
                .expect("layer"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new(
                "approvals",
                vec![SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .expect("saved"),
            evaluator: FoldSpec {
                view: "evaluator".into(),
                key: "/k".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .expect("digest"),
        }
    }

    fn open_kernel(path: &std::path::Path, full: Arc<AtomicBool>, now: Timestamp) -> Kernel {
        let mut composer = crate::Composer::new();
        composer.adapter("t");
        let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new("t.read.v1").expect("cap"),
            any.clone(),
            any.clone(),
            Effect::RepeatableRead(Arc::new(Noop)),
            "t",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new("t.write.v1").expect("cap"),
            any.clone(),
            any,
            Effect::IdempotentWrite(Arc::new(Noop)),
            "t",
        ));
        let registry = composer.compose(1).expect("compose").registry;
        let mut cfg = KernelConfig::default();
        cfg.faults.hook = Some(Box::new(ToggleFull(full)));
        let (kernel, _) = Kernel::open(
            path,
            registry,
            test_policy(),
            cfg,
            Box::new(RngIds::seeded(99)),
            now,
        )
        .expect("open");
        kernel
    }

    fn ok_done(attempt: Attempt) -> Answer {
        Answer::Done(EffectDone {
            attempt,
            outcome: EffectOutcome::Ran(Ok(Receipt {
                provider: "t".into(),
                native: json!({"ok": true}),
                output: serde_json::Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })),
        })
    }

    fn req(key: &str, cap: &str) -> Intent {
        Intent {
            principal: "p3@host".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        }
    }

    #[test]
    fn held_fences_same_attempt_and_cross_attempt_races_under_store_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now: Timestamp = "2026-12-08T10:00:00Z".parse().expect("ts");
        let full = Arc::new(AtomicBool::new(false));
        let mut kernel = open_kernel(&dir.path().join("held.db"), Arc::clone(&full), now);
        let mut held = Held::default();

        // Case 1 (Timeout wins under store failure): TimedOut(attempt 0) is held while volume is
        // full; racing late Done(attempt 0) must NOT overwrite it; once freed, SW_EFFECT_TIMEOUT
        // commits deterministically with restarts == 0.
        let op1 = match kernel.submit(req("r1", "t.read.v1"), now).expect("sub") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("unexpected {other:?}"),
        };
        let step1 = kernel.step(now).expect("step");
        let a1 = step1.effects[0].attempt;
        full.store(true, Ordering::Release);
        held.offer(
            &mut kernel,
            Answer::TimedOut {
                attempt: a1,
                waited: SignedDuration::from_secs(10),
                wait_evidence: None,
            },
            now,
        );
        assert!(!held.is_empty());
        held.offer(&mut kernel, ok_done(a1), now);
        full.store(false, Ordering::Release);
        held.offer_all(&mut kernel, now);
        assert!(held.is_empty());
        let rec1 = kernel.operation(op1).expect("rec1");
        assert_eq!(rec1.restarts.get(), 0);
        assert!(matches!(
            rec1.state,
            OperationState::Settled(Terminal::Failed(_))
        ));
        assert_eq!(
            rec1.result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| e.reason.as_str()),
            Some("SW_EFFECT_TIMEOUT")
        );

        // Case 2 (Completion wins under store failure): Done(attempt 0) is held while volume is
        // full; racing TimedOut(attempt 0) must NOT overwrite it; once freed, Succeeded commits.
        let op2 = match kernel.submit(req("r2", "t.read.v1"), now).expect("sub") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("unexpected {other:?}"),
        };
        let step2 = kernel.step(now).expect("step");
        let a2 = step2.effects[0].attempt;
        full.store(true, Ordering::Release);
        held.offer(&mut kernel, ok_done(a2), now);
        held.offer(
            &mut kernel,
            Answer::TimedOut {
                attempt: a2,
                waited: SignedDuration::from_secs(10),
                wait_evidence: None,
            },
            now,
        );
        full.store(false, Ordering::Release);
        held.offer_all(&mut kernel, now);
        assert!(held.is_empty());
        assert!(matches!(
            kernel.operation(op2).expect("rec2").state,
            OperationState::Settled(Terminal::Succeeded)
        ));

        // Case 3 (Cross-attempt fencing): Write attempt 0 times out -> restarts as attempt 1.
        // Attempt 1's Done is held while volume is full; stale Done(attempt 0) arrives and is
        // refused with SW_EFFECT_STALE, which MUST NOT erase attempt 1 from Held.
        let op3 = match kernel.submit(req("w1", "t.write.v1"), now).expect("sub") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("unexpected {other:?}"),
        };
        let a3_0 = kernel.step(now).expect("step").effects[0].attempt;
        held.offer(
            &mut kernel,
            Answer::TimedOut {
                attempt: a3_0,
                waited: SignedDuration::from_secs(10),
                wait_evidence: None,
            },
            now,
        );
        let a3_1 = kernel.step(now).expect("step restart").effects[0].attempt;
        assert_ne!(a3_0, a3_1);
        full.store(true, Ordering::Release);
        held.offer(&mut kernel, ok_done(a3_1), now);
        assert!(!held.is_empty());
        // Stale attempt 0 arrives while attempt 1 is held: must NOT evict attempt 1!
        held.offer(&mut kernel, ok_done(a3_0), now);
        assert!(
            !held.is_empty(),
            "stale attempt 0 must not erase held attempt 1"
        );
        full.store(false, Ordering::Release);
        held.offer_all(&mut kernel, now);
        assert!(held.is_empty());
        assert!(matches!(
            kernel.operation(op3).expect("rec3").state,
            OperationState::Settled(Terminal::Succeeded)
        ));
    }
}
