//! `Kernel::owed` and `Kernel::restless` through the kernel itself (built with the `faults`
//! feature): the wakes a step owes, and what keeps a world from rest. Every step of the
//! kernel's test worlds also checks them (support::checked_step); these tests reach the
//! states those worlds do not: a read's next result owed to its waiter, and a Lease fence.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, Checked, Code, Effect, EffectCall, EffectError, EffectFuture, EffectRequest,
    Execute, Interacted, InteractionReply, Kernel, KernelConfig, OperationId, Receipt,
    RegistryBuilder, Restless, RngIds, SchemaDoc, WaitSubject, Wake,
};

use super::support::*;

const ANY: &str = r#"{"type":"object"}"#;

/// `probe.read.v1`: a read that answers at once.
#[derive(Debug)]
struct Read;

impl Execute for Read {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "probe".into(),
                native: json!({}),
                output: Map::new(),
                summary: "Read.".into(),
                resource_generation: None,
            })
        })
    }
}

/// `probe.watch.v1`: waits once on the subject its arguments name, then answers.
#[derive(Debug, Default)]
struct Watch {
    runs: Mutex<BTreeMap<OperationId, u32>>,
}

impl Execute for Watch {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: sw_kernel::reason::SW_EFFECT_FAILED,
                message: "a watch runs only as an interaction".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        Box::pin(async move {
            let mut runs = self.runs.lock().expect("runs");
            let n = runs.entry(call.attempt.operation).or_default();
            *n += 1;
            if *n > 1 {
                return Ok(Interacted::Checked(Checked {
                    output: Map::new(),
                    summary: "Seen.".into(),
                }));
            }
            let on: WaitSubject = call.arguments["on"]
                .as_str()
                .expect("a subject")
                .parse()
                .expect("a subject");
            Ok(Interacted::Await(sw_kernel::Await {
                on,
                until: "2027-01-01T00:00:00Z".parse().expect("an instant"),
                purpose: None,
            }))
        })
    }
}

fn kernel(dir: &std::path::Path, now: Timestamp) -> Kernel {
    let mut builder = RegistryBuilder::new(1);
    for (capability, effect) in [
        ("probe.read.v1", Effect::RepeatableRead(Arc::new(Read))),
        (
            "probe.watch.v1",
            Effect::IdempotentWrite(Arc::new(Watch::default())),
        ),
    ] {
        builder
            .register(CapabilityDecl::new(
                name(capability),
                SchemaDoc::parse(ANY).expect("schema"),
                SchemaDoc::parse(ANY).expect("schema"),
                effect,
                "probe",
            ))
            .expect("register");
    }
    let policy = Policy {
        layers: vec![Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - {id: probes, when: {action: 'probe.*'}, effect: allow}\n",
            )
            .expect("user")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("fold"),
    };
    Kernel::open(
        &dir.join("swd.db"),
        builder.build().expect("registry"),
        policy,
        KernelConfig::default(),
        Box::new(RngIds::seeded(7)),
        now,
    )
    .expect("open")
    .0
}

fn effects(kernel: &mut Kernel, now: Timestamp) -> Vec<EffectRequest> {
    checked_step(kernel, now).effects
}

/// A waiter on a read's next result is owed its wake once the read records one, and not
/// before; the step that appends it leaves nothing owed, and the waiter runs again.
#[test]
fn the_kernel_owes_a_waiter_the_next_result_of_the_read_it_waits_on() {
    let dir = tempfile::tempdir().expect("a directory");
    let now: Timestamp = "2026-11-08T09:00:00Z".parse().expect("an instant");
    let mut k = kernel(dir.path(), now);
    let read = operation_of(
        &k.submit(person("probe.read.v1", "read-1", json!({})), now)
            .expect("read"),
    );
    let held = effects(&mut k, now);
    assert_eq!(held.len(), 1, "the read's effect, held");
    let watch = operation_of(
        &k.submit(
            person(
                "probe.watch.v1",
                "watch-1",
                json!({"on": format!("operation:{read}:read")}),
            ),
            now,
        )
        .expect("watch"),
    );
    for request in effects(&mut k, now) {
        let done = block_on(request.run());
        k.effect_done(done, now).expect("the watch waits");
    }
    effects(&mut k, now);
    assert!(k.owed(now).is_empty(), "nothing happened yet");
    assert!(
        matches!(k.restless(now)[..], [Restless::Moving { operation, .. }] if operation == read),
        "{:?}",
        k.restless(now)
    );
    let done = block_on(held[0].run());
    k.effect_done(done, now).expect("the read answers");
    let subject = WaitSubject::OperationRead(read);
    let owed: Vec<Wake> = k.owed(now).into_iter().collect();
    assert!(
        owed.iter()
            .any(|w| w.operation == watch && w.subject == subject),
        "{owed:?}"
    );
    assert!(
        k.restless(now)
            .iter()
            .any(|r| matches!(r, Restless::Owed(w) if w.operation == watch)),
        "{:?}",
        k.restless(now)
    );
    for _ in 0..8 {
        for request in effects(&mut k, now) {
            let done = block_on(request.run());
            k.effect_done(done, now).expect("done");
        }
    }
    assert!(k.owed(now).is_empty());
    assert_eq!(
        k.operation(watch).expect("watch").state.as_str(),
        "succeeded"
    );
    assert!(k.restless(now).is_empty(), "{:?}", k.restless(now));
}

/// Kernel::owed names the fence the expiry sweep owes: once the held sub-Lease is past its
/// expiry while the sleep waits for it, and not before; the step that appends the fence
/// leaves nothing owed (World::drive checks that every step's first wakes are the owed ones).
#[test]
fn the_kernel_owes_the_fence_of_a_sub_lease_past_its_expiry_that_something_waits_for() {
    let mut w = World::new();
    w.hold = vec!["machine.wake.v1".into()];
    let wake = operation_of(
        &w.submit(person(
            "machine.wake.v1",
            "wake-1",
            json!({"machine": "apple/int-9"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    w.submit(person(
        "machine.sleep.v1",
        "sleep-1",
        json!({"machine": "apple/int-9"}),
    ))
    .expect("accepted, waiting");
    w.drive();
    let now = w.now;
    assert!(w.kernel().owed(now).is_empty(), "the sub-Lease is current");
    w.advance(11 * 60);
    let now = w.now;
    let owed = w.kernel().owed(now);
    assert!(
        owed.iter()
            .any(|o| o.operation == wake && matches!(o.subject, WaitSubject::LeaseFenced(_))),
        "{owed:?}"
    );
    w.drive();
    assert!(w.kernel().owed(now).is_empty());
}
