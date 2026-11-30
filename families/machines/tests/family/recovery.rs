//! The machines family's recovery proofs (durability design, "Preserve meaning through an
//! upgrade"), as its reconcilable writes answer today: for each one its recovery declaration,
//! the revision each interrupted history pins, the provider class for representative
//! arguments, and what its hook answers for each history in each world state the provider
//! can be in: the effect done, absent, unknown, pending, or a lookup that fails, and the
//! effect run first under the same attempt. Every revision an Operation in flight pinned must
//! stay the one this build resumes, so a change here refuses work in flight.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-machines --test recovery` rewrites
//! tests/recovery.json; a conversion never does.
use crate::golden;

use std::time::Duration;

use golden::{Answer, Worlds};
use jiff::Timestamp;
use serde_json::{Value, json};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Disposition, Effect, EffectError, HistoryOf, Interruption,
    OperationId, Reconcilable,
};
use sw_verb::snapshot::DirectCall;

/// The reconcilable writes, by name.
const WRITES: [&str; 12] = [
    "machine.checkpoint.v1",
    "machine.delete.v1",
    "machine.service.ensure.v1",
    "machine.service.stop.v1",
    "machine.stage.machine.v1",
    "machine.stage.repositories.v1",
    "machine.stage.retire.v1",
    "machine.stage.revert.v1",
    "machine.stage.services.v1",
    "machine.stage.stack.v1",
    "machine.start.v1",
    "machine.stop.v1",
];

fn op() -> OperationId {
    OperationId::from_parts(Timestamp::UNIX_EPOCH, 9)
}

fn handler(decl: &CapabilityDecl) -> std::sync::Arc<dyn Reconcilable> {
    match &decl.effect {
        Effect::ReconcilableWrite(h) => h.clone(),
        Effect::RepeatableRead(_) | Effect::IdempotentWrite(_) | Effect::NonReplayable(_) => {
            panic!("{} is not a reconcilable write", decl.name)
        }
    }
}

fn decl_of(worlds: &Worlds, capability: &str) -> (sw_core::Composition, CapabilityDecl) {
    let composition = worlds.compose();
    let decl = (**composition
        .registry
        .get(&CapabilityName::new(capability).expect("a name"))
        .expect("registered"))
    .clone();
    (composition, decl)
}

/// A disposition whole, as a lookup answers it.
fn disposition(answer: Result<Disposition, EffectError>) -> Value {
    match answer {
        Err(error) => json!({"error": error}),
        Ok(Disposition::Completed {
            outcome,
            observation,
        }) => json!({"completed": {
            "receipt": {"provider": outcome.provider, "output": outcome.output, "native": outcome.native,
                "summary": outcome.summary, "resource_generation": outcome.resource_generation},
            "observation": {"provider": observation.provider, "native": observation.native},
        }}),
        Ok(Disposition::Pending { observation, retry }) => json!({"pending": {
            "observation": {"provider": observation.provider, "native": observation.native},
            "retry": retry.to_string(),
        }}),
        Ok(Disposition::Absent {
            observation,
            proof,
            basis,
        }) => json!({"absent": {
            "observation": {"provider": observation.provider, "native": observation.native},
            "proof": format!("{proof:?}"), "basis": format!("{basis:?}"),
        }}),
        Ok(Disposition::Unknown { observation }) => json!({"unknown": {
            "observation": {"provider": observation.provider, "native": observation.native},
        }}),
    }
}

async fn reconcile(decl: &CapabilityDecl, arguments: &Value) -> Value {
    let direct = DirectCall::new(decl, op(), arguments.clone()).expect("a call");
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the lookup's answer
    let answer = tokio::time::timeout(
        Duration::from_secs(60),
        handler(decl).reconcile(direct.call()),
    )
    .await
    .expect("the lookup answers within a minute");
    disposition(answer)
}

async fn execute(decl: &CapabilityDecl, arguments: &Value) -> Value {
    let direct = DirectCall::new(decl, op(), arguments.clone()).expect("a call");
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the effect's answer
    match tokio::time::timeout(
        Duration::from_secs(60),
        handler(decl).execute(direct.call()),
    )
    .await
    .expect("the effect answers within a minute")
    {
        Ok(receipt) => {
            json!({"receipt": {"provider": receipt.provider, "summary": receipt.summary}})
        }
        Err(error) => json!({"error": error}),
    }
}

/// What the hook answers for `arguments` in each world state, each in a world of its own.
async fn answers(capability: &str, arguments: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for (state, answer) in [
        ("nothing done, kept", Answer::Kept),
        ("done", Answer::Done),
        ("absent", Answer::Absent),
        ("unknown", Answer::Unknown),
        ("pending", Answer::Pending),
        ("lookup fails", Answer::Fails),
    ] {
        let worlds = Worlds::new();
        for world in [&worlds.local, &worlds.fc, &worlds.plain] {
            world.held().answer = answer;
        }
        let (_composition, decl) = decl_of(&worlds, capability);
        out.insert(state.into(), reconcile(&decl, arguments).await);
    }
    // The effect runs first under the same attempt, then the lookup reads what it left.
    let worlds = Worlds::new();
    let (_composition, decl) = decl_of(&worlds, capability);
    let ran = execute(&decl, arguments).await;
    let after = reconcile(&decl, arguments).await;
    out.insert("effect ran".into(), json!({"effect": ran, "lookup": after}));
    Value::Object(out)
}

/// Arguments a class is read from: none, a bare machine, one on each instance, by its kind
/// and by its ID, an unknown one, and members of the wrong type.
fn classed() -> Vec<Value> {
    vec![
        json!({}),
        json!({"machine": "int-1"}),
        json!({"machine": "fc/int-7"}),
        json!({"machine": "firecracker/int-7"}),
        json!({"machine": "int-7", "instance": "fc"}),
        json!({"machine": "bare/int-1"}),
        json!({"machine": "plain/int-20"}),
        json!({"machine": "nokind/int-1"}),
        json!({"machine": "int-1", "instance": "nowhere"}),
        json!({"machine": "int 1"}),
        json!({"machine": 7}),
        json!({"machine": "int-1", "instance": 7}),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_reconcilable_write_recovers_as_the_table_committed() {
    let worlds = Worlds::new();
    let composition = worlds.compose();
    let reconcilable: Vec<&str> = golden::family(&composition)
        .into_iter()
        .filter(|d| matches!(d.effect, Effect::ReconcilableWrite(_)))
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(reconcilable, WRITES, "every reconcilable write");
    let mut rows = Vec::new();
    for capability in WRITES {
        let (_, decl) = decl_of(&worlds, capability);
        let mut histories = Vec::new();
        for history in &decl.recovery.histories {
            let pinned = match history.of {
                HistoryOf::Own { semantic } => json!({"own": semantic,
                    "revision": sw_kernel::revision::revision(&decl, &history.arguments)
                        .map(|d| d.to_string()).map_err(|e| e.to_string())}),
                HistoryOf::Earlier(revision) => json!({"earlier": revision.to_string()}),
            };
            let at = match history.at {
                Interruption::NothingDone { answers } => {
                    json!({"nothing_done": format!("{answers:?}")})
                }
                Interruption::EffectRan => json!("effect_ran"),
            };
            // Each proof in a world of its own, as the install check replays it.
            let fresh = Worlds::new();
            let (_fresh, proved) = decl_of(&fresh, capability);
            let proof = sw_kernel::revision::prove(&proved, history)
                .await
                .map_err(|e| e.to_string());
            // The same history on fc, whose lifecycle a program runs.
            let mut on_fc = history.arguments.clone();
            if let Some(members) = on_fc.as_object_mut() {
                members.insert("instance".into(), json!("fc"));
            }
            histories.push(json!({
                "of": pinned,
                "arguments": history.arguments,
                "at": at,
                "proof": proof,
                "class": handler(&decl).class(&history.arguments).name(),
                "answers": answers(capability, &history.arguments).await,
                "on fc": {
                    "revision": sw_kernel::revision::revision(&decl, &on_fc)
                        .map(|d| d.to_string()).map_err(|e| e.to_string()),
                    "answers": answers(capability, &on_fc).await,
                },
            }));
        }
        let classes: Vec<Value> = classed()
            .into_iter()
            .map(|arguments| {
                let class = handler(&decl).class(&arguments);
                json!({
                    "arguments": arguments,
                    "class": format!("{class:?}"),
                    "revision": sw_kernel::revision::revision(&decl, &arguments)
                        .map(|d| d.to_string()).map_err(|e| e.to_string()),
                })
            })
            .collect();
        rows.push(json!({
            "name": capability,
            "semantic": decl.recovery.semantic,
            "cannot_perform": format!("{:?}", decl.recovery.cannot_perform),
            "histories": histories,
            "classes": classes,
        }));
    }
    golden::golden("recovery.json", &Value::Array(rows), "recovery proofs");
}
