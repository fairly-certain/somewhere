//! Steering a composite (scenario S12; Go's `TestASteerAppliesAtTheNextSafeBoundaryAndAQueueAtIdle`):
//! a steer applies at the boundary the waiting composite is at, a queue only once its child
//! has settled and before it dispatches the next, both recorded as admitted before they
//! apply; a stage already running keeps what it started with; a steer of a member the
//! capability does not let it change is refused; and a composite reports its stages.

use serde_json::{Value, json};
use sw_kernel::{Admitted, Applied, Body, Code, OperationId, OperationIntent, reason};

use crate::support::{DeliverAsOwner, World, key, operation_of, person};

/// The composite's steer and queue entries, as (intent, key, applied).
fn steers(w: &mut World, id: OperationId) -> Vec<(&'static str, String, Option<Applied>)> {
    w.kernel()
        .journal(id)
        .iter()
        .filter_map(|e| match &e.body {
            Body::Admitted(Admitted::Steer { key, applied, .. }) => {
                Some(("steer", key.to_string(), *applied))
            }
            Body::Admitted(Admitted::Queue { key, applied, .. }) => {
                Some(("queue", key.to_string(), *applied))
            }
            _ => None,
        })
        .collect()
}

fn child(w: &mut World, parent: OperationId, k: &str) -> OperationId {
    w.operation(parent)
        .children
        .iter()
        .find(|c| c.key.as_str() == k)
        .and_then(|c| c.id)
        .expect("a dispatched child")
}

fn deliver(w: &mut World, to: OperationId, intent: OperationIntent) -> sw_kernel::KernelError {
    let now = w.now;
    w.kernel()
        .deliver_as_owner(to, intent, now)
        .expect_err("a refusal")
}

#[test]
fn a_steer_applies_at_the_next_safe_boundary_and_a_queue_at_idle() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let suite = operation_of(
        &w.submit(person(
            "suite.run.v1",
            "suite",
            json!({"machine": "apple/int-12", "selection": "all"}),
        ))
        .expect("accepted"),
    );
    w.drive();
    let compile = child(&mut w, suite, "compile");
    assert_eq!(w.state(suite), "waiting");
    assert_eq!(w.held.len(), 1, "the compile step runs");

    let now = w.now;
    let steer = OperationIntent::Steer {
        key: key("steer-unit"),
        arguments: json!({"selection": "unit"}),
    };
    w.kernel()
        .deliver_as_owner(suite, steer, now)
        .expect("steered");
    w.drive();
    let queue = OperationIntent::Queue {
        key: key("queue-smoke"),
        arguments: json!({"selection": "smoke"}),
    };
    w.kernel()
        .deliver_as_owner(suite, queue, now)
        .expect("queued");
    w.drive();
    assert_eq!(
        steers(&mut w, suite),
        [
            ("steer", "steer-unit".into(), None),
            ("steer", "steer-unit".into(), Some(Applied::Boundary)),
            ("queue", "queue-smoke".into(), None),
        ],
        "the steer applied while compile runs; the queue waits for idle"
    );
    assert_eq!(w.operation(suite).arguments["selection"], "unit");

    // A member the suite does not let a steer change is refused, and so is a steer of the
    // running step, which declares when_busy reject.
    let refused = deliver(
        &mut w,
        suite,
        OperationIntent::Steer {
            key: key("steer-machine"),
            arguments: json!({"machine": "apple/other"}),
        },
    );
    assert!(
        matches!(&refused, sw_kernel::KernelError::Refused(r) if r.reason == reason::SW_STEER_ARGUMENTS),
        "{refused}"
    );
    let refused = deliver(
        &mut w,
        compile,
        OperationIntent::Steer {
            key: key("steer-step"),
            arguments: json!({"selection": "unit"}),
        },
    );
    assert!(
        matches!(&refused, sw_kernel::KernelError::Refused(r) if r.code == Code::WhenBusyRejected),
        "{refused}"
    );

    w.release(0).expect("compile done");
    w.drive();
    assert_eq!(
        steers(&mut w, suite).last(),
        Some(&("queue", "queue-smoke".into(), Some(Applied::Idle)))
    );
    let test = child(&mut w, suite, "test");
    assert_eq!(
        w.operation(compile).arguments["selection"],
        "all",
        "a running step keeps what it started with"
    );
    assert_eq!(
        w.operation(test).arguments["selection"],
        "smoke",
        "the next step reads the queued selection"
    );
    let journal = w.kernel().journal(suite).to_vec();
    let at = |find: &dyn Fn(&Body) -> bool| journal.iter().position(|e| find(&e.body));
    let applied = at(&|b| {
        matches!(
            b,
            Body::Admitted(Admitted::Queue {
                applied: Some(_),
                ..
            })
        )
    });
    let dispatched = at(
        &|b| matches!(b, Body::Admitted(Admitted::Child { child }) if child.key.as_str() == "test"),
    );
    assert!(
        applied < dispatched,
        "the queue applies before test is dispatched"
    );

    w.release(0).expect("test done");
    w.drive();
    assert_eq!(w.state(suite), "succeeded");
    let stages: Vec<(String, u32, u32)> = journal_progress(&mut w, suite);
    assert_eq!(
        stages,
        [
            ("compile".into(), 0, 2),
            ("test".into(), 1, 2),
            ("done".into(), 2, 2)
        ]
    );
    let late = deliver(
        &mut w,
        suite,
        OperationIntent::Steer {
            key: key("steer-late"),
            arguments: json!({"selection": "unit"}),
        },
    );
    assert!(
        matches!(&late, sw_kernel::KernelError::Refused(r) if r.reason == reason::SW_OPERATION_FINISHED),
        "{late}"
    );
    assert_eq!(
        w.operation(suite).arguments["selection"],
        Value::from("smoke")
    );
}

fn journal_progress(w: &mut World, id: OperationId) -> Vec<(String, u32, u32)> {
    w.kernel()
        .journal(id)
        .iter()
        .filter_map(|e| match &e.body {
            Body::Admitted(Admitted::Progress {
                stage,
                completed,
                total,
            }) => Some((stage.clone(), *completed, *total)),
            _ => None,
        })
        .collect()
}
