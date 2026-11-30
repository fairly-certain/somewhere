//! Tests for hydrating spilled, `keeps_evidence`, and F202-evicted child outputs in
//! `composite::outcomes()`, `composite::cancelled_at()`, and `UndoAt::of()`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, Value, json};

use crate::EffectError;
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::error::Code;
use crate::id::RngIds;
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig};
use crate::policy::{Layer, Policy, Saved};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, ChildSpec, Cleanup, Composite, RegistryBuilder};
use crate::schema::SchemaDoc;
use crate::state::WaitPolicy;
use crate::undo::Reverse;
use crate::{Compensation, ContextId, Planned};

fn t(secs: i64) -> Timestamp {
    Timestamp::from_second(1_760_000_000 + secs).unwrap()
}

#[derive(Debug)]
struct NoopExecute;

impl Execute for NoopExecute {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn allow_all() -> Policy {
    let allow = Layer::parse(
        "test-allow",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, effect: allow}\n",
    )
    .unwrap();
    Policy {
        layers: vec![allow],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).unwrap(),
        evaluator: sw_digest::digest("{}").unwrap(),
    }
}

#[test]
fn composite_outcomes_hydrates_spilled_keeps_evidence_and_evicted_child_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("composite-hydrate.sqlite");
    let now = t(0);
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();

    let big_blob = "Z".repeat(3500);
    let big_evidence_blob = "E".repeat(3500);

    let child_spilled = CapabilityName::new("test.child.spilled.v1").unwrap();
    let child_evidence = CapabilityName::new("test.child.evidence.v1").unwrap();
    let child_slow = CapabilityName::new("test.child.slow.v1").unwrap();
    let comp_cap = CapabilityName::new("test.comp.parent.v1").unwrap();
    let comp_cancel_cap = CapabilityName::new("test.comp.cancel.v1").unwrap();
    let undo_cap = CapabilityName::new("test.comp.undo.v1").unwrap();

    let seen_compose = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_undo = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_cleanup = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));

    let mut reg = RegistryBuilder::new(1);
    reg.register(CapabilityDecl::new(
        child_spilled.clone(),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "test",
    ))
    .unwrap();
    let mut ev_decl = CapabilityDecl::new(
        child_evidence.clone(),
        schema.clone(),
        schema.clone(),
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    ev_decl.evidence = true;
    reg.register(ev_decl).unwrap();
    let mut slow_decl = CapabilityDecl::new(
        child_slow.clone(),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "test",
    );
    slow_decl.interruptible = true;
    reg.register(slow_decl).unwrap();
    reg.register(CapabilityDecl::new(
        undo_cap.clone(),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "test",
    ))
    .unwrap();

    let make_child = |cap: CapabilityName, key: &str| ChildSpec {
        key: Some(IntentKey::new(key).unwrap()),
        capability: cap,
        arguments: json!({}),
        background: false,
        after: Vec::new(),
        authority: None,
    };

    let c1 = child_spilled.clone();
    let c2 = child_evidence.clone();
    let seen_undo_c = seen_undo.clone();
    let mut parent_decl = CapabilityDecl::new(
        comp_cap.clone(),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "test",
    );
    parent_decl.composite = Some(Composite {
        plan: Arc::new(move |_, _| {
            Planned::from(vec![
                make_child(c1.clone(), "spilled"),
                make_child(c2.clone(), "evidence"),
            ])
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    parent_decl.compensation = Some(Compensation {
        capability: undo_cap.clone(),
        reverse: Arc::new(move |undone| {
            let mut recorded = seen_undo_c.lock().unwrap();
            for ch in undone.children {
                if let Some(val) = ch.output.get("payload").and_then(Value::as_str) {
                    recorded.push((ch.key.as_str().to_owned(), val.to_owned()));
                }
            }
            Ok(Reverse::With(json!({"undone": undone.children.len()})))
        }),
    });
    reg.register(parent_decl).unwrap();

    let c1_cancel = child_spilled.clone();
    let c_slow = child_slow.clone();
    let seen_cleanup_c = seen_cleanup.clone();
    let mut cancel_decl = CapabilityDecl::new(
        comp_cancel_cap.clone(),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "test",
    );
    cancel_decl.composite = Some(Composite {
        plan: Arc::new(move |_, dispatched| {
            let mut specs = vec![make_child(c1_cancel.clone(), "spilled")];
            if dispatched
                .iter()
                .any(|d| d.key.as_str() == "spilled" && d.settled.is_some())
            {
                specs.push(make_child(c_slow.clone(), "slow"));
            }
            Planned::from(specs)
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: Some(Arc::new(move |cancelled| {
            let mut recorded = seen_cleanup_c.lock().unwrap();
            for ch in cancelled.children {
                if let Some(val) = ch.output.get("payload").and_then(Value::as_str) {
                    recorded.push((ch.key.as_str().to_owned(), val.to_owned()));
                }
            }
            Cleanup::Nothing
        })),
    });
    reg.register(cancel_decl).unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        reg.build().unwrap(),
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(91)),
        now,
    )
    .unwrap();

    // 1. Run composite with both a >3KiB spilled child and a >3KiB keeps_evidence child.
    let parent_op = kernel
        .submit(
            Intent {
                principal: "example@mac".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("comp-1").unwrap(),
                capability: comp_cap,
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            t(1),
        )
        .unwrap()
        .operation();

    let step = kernel.step(t(2)).unwrap();
    assert_eq!(step.effects.len(), 2);
    for req in step.effects {
        let mut out = Map::new();
        if req.capability == child_spilled {
            out.insert("payload".into(), json!(big_blob));
        } else {
            out.insert("brief_tag".into(), json!("short"));
            out.insert("payload".into(), json!(big_evidence_blob));
        }
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output: out,
                        summary: "child ok".into(),
                        resource_generation: None,
                    })),
                },
                t(3),
            )
            .unwrap();
    }

    let mut compose_req = None;
    for tick in 4..8 {
        let step = kernel.step(t(tick)).unwrap();
        if let Some(req) = step
            .effects
            .into_iter()
            .find(|e| e.attempt.operation == parent_op)
        {
            compose_req = Some(req);
            break;
        }
    }
    let compose_req = compose_req.expect("compose effect");
    for ch in &compose_req.children {
        if let Some(val) = ch.output.get("payload").and_then(Value::as_str) {
            seen_compose
                .lock()
                .unwrap()
                .push((ch.key.as_str().to_owned(), val.to_owned()));
        }
    }
    kernel
        .effect_done(
            EffectDone {
                attempt: compose_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "parent ok".into(),
                    resource_generation: None,
                })),
            },
            t(5),
        )
        .unwrap();
    kernel.step(t(6)).unwrap();

    let composed = seen_compose.lock().unwrap().clone();
    assert!(
        composed
            .iter()
            .any(|(k, v)| k == "spilled" && v == &big_blob),
        "compose must hydrate >3KiB spilled child output: {composed:?}"
    );
    assert!(
        composed
            .iter()
            .any(|(k, v)| k == "evidence" && v == &big_evidence_blob),
        "compose must hydrate non-brief field from keeps_evidence child: {composed:?}"
    );

    // 2. Evict ALL settled records from memory (`F202` shed_settled_caches(0)), then undo!
    let evicted = kernel.shed_settled_caches(0);
    assert!(evicted >= 2, "expected settled records evicted: {evicted}");
    assert_eq!(kernel.settled_in_memory(), 0);

    let who: Principal = "example@mac".parse().unwrap();
    kernel
        .deliver(
            parent_op,
            crate::OperationIntent::Undo {
                key: IntentKey::new("undo-1").unwrap(),
            },
            &who,
            t(7),
        )
        .unwrap();
    let undone = seen_undo.lock().unwrap().clone();
    assert!(
        undone.iter().any(|(k, v)| k == "spilled" && v == &big_blob),
        "undo after F202 eviction must hydrate spilled child output: {undone:?}"
    );
    assert!(
        undone
            .iter()
            .any(|(k, v)| k == "evidence" && v == &big_evidence_blob),
        "undo after F202 eviction must hydrate keeps_evidence child output: {undone:?}"
    );

    // 3. Cancel a composite during its second stage -> cleanup sees hydrated >3KiB first child.
    let cancel_op = kernel
        .submit(
            Intent {
                principal: "example@mac".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("comp-cancel-1").unwrap(),
                capability: comp_cancel_cap,
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            t(10),
        )
        .unwrap()
        .operation();
    let step = kernel.step(t(11)).unwrap();
    let first_child = step
        .effects
        .into_iter()
        .find(|e| e.capability == child_spilled)
        .expect("spilled child");
    let mut out = Map::new();
    out.insert("payload".into(), json!(big_blob));
    kernel
        .effect_done(
            EffectDone {
                attempt: first_child.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: out,
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            t(12),
        )
        .unwrap();
    let mut slow_req = None;
    for tick in 13..18 {
        let step = kernel.step(t(tick)).unwrap();
        if let Some(req) = step
            .effects
            .into_iter()
            .find(|e| e.capability == child_slow)
        {
            slow_req = Some(req);
            break;
        }
    }
    let slow_req = slow_req.expect("slow child");
    kernel
        .deliver(
            cancel_op,
            crate::OperationIntent::Cancel {
                key: IntentKey::new("cancel-1").unwrap(),
            },
            &who,
            t(18),
        )
        .unwrap();
    kernel
        .effect_done(
            EffectDone {
                attempt: slow_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_CANCELLED,
                    message: "cancelled".into(),
                    chain: Vec::new(),
                    retryable: false,
                })),
            },
            t(19),
        )
        .unwrap();
    for tick in 20..25 {
        kernel.step(t(tick)).unwrap();
    }

    let cleaned = seen_cleanup.lock().unwrap().clone();
    assert!(
        cleaned
            .iter()
            .any(|(k, v)| k == "spilled" && v == &big_blob),
        "cleanup must hydrate >3KiB spilled child output: {cleaned:?}"
    );
}
