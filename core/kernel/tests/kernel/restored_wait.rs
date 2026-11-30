//! F199: a reconcilable write whose handler was waiting when a copy of the store was taken.
//! The restore's establishment owes it a lookup; when its lookup answers pending and the
//! retry's time wait ends, the kernel must ask the provider again before it runs the effect.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, Disposition, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Interacted, InteractionReply, Kernel, KernelConfig, Observation, OperationIntent,
    ProviderClass, Receipt, Reconcilable, Registry, RegistryBuilder, RngIds, SchemaDoc,
    WaitSubject,
};

use super::support::*;

const ANY: &str = r#"{"type":"object"}"#;
const WRITE: &str = "probe.write.v1";

/// What the provider was asked to do, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    /// The effect ran (a begin).
    Run,
    /// The provider was asked about the attempt (a lookup).
    Lookup,
}

/// `probe.write.v1`: a reconcilable write whose first run waits on the time its arguments
/// name, and whose later runs answer done. Lookups answer what the test queued.
#[derive(Debug)]
struct Write {
    calls: Mutex<Vec<Call>>,
    answers: Mutex<VecDeque<Disposition>>,
}

impl Write {
    fn receipt() -> Receipt {
        Receipt {
            provider: "probe".into(),
            native: json!({}),
            output: Map::new(),
            summary: "Written.".into(),
            resource_generation: None,
        }
    }

    fn observation() -> Observation {
        Observation {
            provider: "probe".into(),
            native: json!({"seen": true}),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("calls").clone()
    }
}

impl Execute for Write {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.calls.lock().expect("calls").push(Call::Run);
        Box::pin(async { Ok(Write::receipt()) })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let mut calls = self.calls.lock().expect("calls");
        let first = !calls.contains(&Call::Run);
        calls.push(Call::Run);
        let until: Timestamp = call.arguments["until"]
            .as_str()
            .expect("an instant")
            .parse()
            .expect("an instant");
        Box::pin(async move {
            if first {
                Ok(Interacted::Await(sw_kernel::Await {
                    on: WaitSubject::Time(until),
                    until,
                    purpose: None,
                }))
            } else {
                Ok(Interacted::Done(Write::receipt()))
            }
        })
    }
}

impl Reconcilable for Write {
    fn reconcile<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        self.calls.lock().expect("calls").push(Call::Lookup);
        let answer =
            self.answers
                .lock()
                .expect("answers")
                .pop_front()
                .unwrap_or(Disposition::Unknown {
                    observation: Write::observation(),
                });
        Box::pin(async move { Ok(answer) })
    }

    fn class(&self, _arguments: &Value) -> ProviderClass {
        ProviderClass::EvidenceOnly
    }
}

fn registry(write: &Arc<Write>) -> Registry {
    let mut builder = RegistryBuilder::new(1);
    let mut decl = CapabilityDecl::new(
        name(WRITE),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::ReconcilableWrite(write.clone()),
        "probe",
    );
    decl.recovery_budget = SignedDuration::from_mins(10);
    builder.register(interrupted(decl)).expect("register");
    builder.build().expect("registry")
}

fn probe_policy() -> Policy {
    Policy {
        layers: vec![
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - {id: probes, when: {action: 'probe.*'}, effect: allow}\n",
            )
            .expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("fold"),
    }
}

/// Copies the store's files into `to`, as a checkpoint's copy arrives on a replacement host.
fn copy(from: &Path, to: &Path) -> PathBuf {
    let store = to.join("swd.db");
    for suffix in ["", "-wal", "-shm"] {
        let source = PathBuf::from(format!("{}{suffix}", from.display()));
        if source.exists() {
            std::fs::copy(&source, format!("{}{suffix}", store.display())).expect("copy");
        }
    }
    store
}

/// Steps until a step hands out effects, at most four times, and runs and answers each.
fn answer_next(kernel: &mut Kernel, now: Timestamp) -> usize {
    for _ in 0..4 {
        let step = checked_step(kernel, now);
        if step.effects.is_empty() {
            continue;
        }
        let handed = step.effects.len();
        for request in step.effects {
            let done = block_on(request.run());
            kernel.effect_done(done, now).expect("the answer");
        }
        return handed;
    }
    0
}

/// Steps until a step hands out nothing, at most four times, running and answering each
/// effect.
fn drive(kernel: &mut Kernel, now: Timestamp) {
    for _ in 0..4 {
        let step = checked_step(kernel, now);
        if step.effects.is_empty() {
            return;
        }
        for request in step.effects {
            let done = block_on(request.run());
            kernel.effect_done(done, now).expect("the answer");
        }
    }
}

/// A restored copy of a store whose reconcilable write waited in its handler, after its
/// establishment, the end of the handler's wait and recovery's lookup.
struct Restored {
    kernel: Kernel,
    op: sw_kernel::OperationId,
    write: Arc<Write>,
    /// When the handler's wait ended and the lookup answered.
    woken: Timestamp,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

impl Restored {
    /// The copy is taken while the handler waits; the lookup recovery hands out once the
    /// wait ends answers `answer`.
    fn looked_up(answer: Disposition) -> Restored {
        let dir = tempfile::tempdir().expect("a directory");
        let t0: Timestamp = "2026-11-19T09:00:00Z".parse().expect("an instant");
        let woken = t0 + SignedDuration::from_mins(1);
        let write = Arc::new(Write {
            calls: Mutex::new(Vec::new()),
            answers: Mutex::new(VecDeque::new()),
        });
        let path = dir.path().join("swd.db");
        let (mut original, _) = Kernel::open(
            &path,
            registry(&write),
            probe_policy(),
            KernelConfig::default(),
            Box::new(RngIds::seeded(7)),
            t0,
        )
        .expect("open");
        let op = operation_of(
            &original
                .submit(
                    person(WRITE, "write-1", json!({"until": woken.to_string()})),
                    t0,
                )
                .expect("admitted"),
        );
        drive(&mut original, t0);
        let record = original.operation(op).expect("the write");
        assert_eq!(write.calls(), [Call::Run], "the handler ran once and waits");
        assert!(
            record.awaiting && record.waiting.is_some(),
            "the handler's wait holds it: {record:?}"
        );

        drop(original);
        let replacement = tempfile::tempdir().expect("a directory");
        let store = copy(&path, replacement.path());
        let (mut kernel, recovery) = Kernel::restore(
            &store,
            registry(&write),
            probe_policy(),
            KernelConfig::default(),
            Box::new(RngIds::seeded(8)),
            t0,
        )
        .expect("restored");
        let transfer = recovery.transfer.expect("the transfer waits");
        kernel
            .deliver(
                transfer,
                OperationIntent::Establish {
                    key: key("establish-1"),
                    evidence: "The original host is powered off.".into(),
                },
                &"example@mac".parse().expect("principal"),
                t0,
            )
            .expect("established");
        drive(&mut kernel, t0);
        assert_eq!(
            kernel.operation(transfer).expect("transfer").state.as_str(),
            "succeeded"
        );
        assert_eq!(
            write.calls(),
            [Call::Run],
            "nothing runs while the wait holds"
        );

        // The handler's wait ends: recovery asks first.
        write.answers.lock().expect("answers").push_back(answer);
        assert_eq!(
            answer_next(&mut kernel, woken),
            1,
            "one call: {:?}",
            kernel.journal(op)
        );
        assert_eq!(write.calls(), [Call::Run, Call::Lookup], "asked first");
        Restored {
            kernel,
            op,
            write,
            woken,
            _dirs: (dir, replacement),
        }
    }

    /// The restart count of each `effect_begun` in the write's journal.
    fn begins(&self) -> Vec<u32> {
        self.kernel
            .journal(self.op)
            .iter()
            .filter_map(|e| match &e.body {
                sw_kernel::Body::EffectBegun(begun) => Some(begun.restart.get()),
                _ => None,
            })
            .collect()
    }

    fn state(&self) -> String {
        self.kernel
            .operation(self.op)
            .expect("the write")
            .state
            .as_str()
            .to_owned()
    }
}

/// F199. The copy holds a reconcilable write whose handler waits on a time. After the
/// restore's establishment, the wait ends and recovery asks the provider, which answers
/// pending; when the retry's time wait ends, the provider is asked again before the effect
/// runs again. Before the fix the fold left `awaiting` set through the lookup's receipt, so
/// the step took "A handler's wait woke" (kernel.rs) and began the effect at restart 1 with
/// no lookup between.
#[test]
fn a_restored_write_whose_handler_waited_is_looked_up_again_after_a_pending_answer() {
    let mut r = Restored::looked_up(Disposition::Pending {
        observation: Write::observation(),
        retry: SignedDuration::from_secs(30),
    });
    let record = r.kernel.operation(r.op).expect("the write");
    assert!(
        record.waiting.is_some() && !record.awaiting,
        "the pending answer waits to ask again, and no handler's wait holds it: {record:?}"
    );
    let retry = r.woken + SignedDuration::from_secs(30);
    assert_eq!(
        answer_next(&mut r.kernel, retry),
        1,
        "one call: {:?}",
        r.kernel.journal(r.op)
    );
    assert_eq!(
        r.write.calls(),
        [Call::Run, Call::Lookup, Call::Lookup],
        "after a pending answer the provider is asked again before the effect runs (F199): {:?}",
        r.kernel.journal(r.op)
    );
    assert_eq!(r.begins(), [0], "no second begin");
}

/// A lookup that proves the write absent after a handler's wait: the write runs again, as a
/// restart, at the count recovery's `resume` raised for the loss.
#[test]
fn a_restored_write_whose_handler_waited_runs_again_as_a_restart_after_an_absent_answer() {
    let mut r = Restored::looked_up(Disposition::Absent {
        observation: Write::observation(),
        proof: sw_kernel::ProviderRevision::new("journal@41").expect("a revision"),
        basis: sw_kernel::AbsenceBasis::AttemptRecord,
    });
    let woken = r.woken;
    drive(&mut r.kernel, woken);
    assert_eq!(
        r.write.calls(),
        [Call::Run, Call::Lookup, Call::Run],
        "{:?}",
        r.kernel.journal(r.op)
    );
    assert_eq!(r.begins(), [0, 1], "the rerun is a restart");
    assert_eq!(r.state(), "succeeded");
}

/// A lookup that finds the write completed after a handler's wait: it settles with the
/// provider's receipt, and the effect never runs again.
#[test]
fn a_restored_write_whose_handler_waited_never_runs_again_after_a_completed_answer() {
    let mut r = Restored::looked_up(Disposition::Completed {
        outcome: Write::receipt(),
        observation: Write::observation(),
    });
    let later = r.woken + SignedDuration::from_mins(5);
    drive(&mut r.kernel, later);
    assert_eq!(r.write.calls(), [Call::Run, Call::Lookup]);
    assert_eq!(r.begins(), [0], "no second begin");
    assert_eq!(r.state(), "succeeded");
}
