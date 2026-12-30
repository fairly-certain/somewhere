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

const EARLIER_REVISIONS: [&str; 2] = [
    "sha256:24ce28cbdbf199dbf9a47ff578169046bd7be9564aeb4c6f1ac642a8968dec38",
    "sha256:1c4b8f5691f5bf6199353dd12d8670f1d680b4bdbee0d89c4cf585810ade6936",
];

fn compact_answers(raw: &Value) -> Value {
    let absent = &raw["absent"];
    let done = &raw["done"];
    let kept = if &raw["nothing done, kept"] == absent {
        json!("same_as:absent")
    } else {
        raw["nothing done, kept"].clone()
    };
    let ran_lookup = if &raw["effect ran"]["lookup"] == done {
        json!("same_as:done")
    } else {
        raw["effect ran"]["lookup"].clone()
    };
    json!({
        "nothing_done_kept": kept,
        "done": done,
        "absent": absent,
        "unknown": raw["unknown"],
        "pending": raw["pending"],
        "lookup_fails": raw["lookup fails"],
        "effect_ran": {
            "effect": raw["effect ran"]["effect"],
            "lookup": ran_lookup,
        },
    })
}

fn compact_class_groups(classes: &[Value]) -> Vec<Value> {
    let mut order: Vec<(String, String)> = Vec::new();
    let mut groups: std::collections::BTreeMap<(String, String), (Value, Vec<usize>)> =
        std::collections::BTreeMap::new();
    for (idx, item) in classes.iter().enumerate() {
        let class = item["class"].as_str().expect("class string").to_owned();
        let rev_key = golden::compact_line(&item["revision"]);
        let key = (class, rev_key);
        if let Some((_, indices)) = groups.get_mut(&key) {
            indices.push(idx);
        } else {
            order.push(key.clone());
            groups.insert(key, (item["revision"].clone(), vec![idx]));
        }
    }
    order
        .into_iter()
        .map(|key| {
            let (rev, indices) = groups.remove(&key).expect("group exists");
            json!({
                "class": key.0,
                "revision": rev,
                "indices": indices,
            })
        })
        .collect()
}

fn format_compact_recovery(doc: &Value) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"format\": \"compact-recovery-v1\",\n");

    out.push_str("  \"class_probes\": [\n");
    let probes = doc["class_probes"].as_array().expect("class_probes");
    for (i, p) in probes.iter().enumerate() {
        let comma = if i + 1 == probes.len() { "" } else { "," };
        out.push_str(&format!("    {}{comma}\n", golden::compact_line(p)));
    }
    out.push_str("  ],\n");

    out.push_str("  \"capabilities\": [\n");
    let caps = doc["capabilities"].as_array().expect("capabilities");
    for (i, cap) in caps.iter().enumerate() {
        let cap_comma = if i + 1 == caps.len() { "" } else { "," };
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"name\": {}, \"semantic\": {}, \"cannot_perform\": {},\n",
            golden::compact_line(&cap["name"]),
            golden::compact_line(&cap["semantic"]),
            golden::compact_line(&cap["cannot_perform"])
        ));
        out.push_str("      \"class_groups\": [\n");
        let groups = cap["class_groups"].as_array().expect("class_groups");
        for (g, grp) in groups.iter().enumerate() {
            let g_comma = if g + 1 == groups.len() { "" } else { "," };
            out.push_str(&format!("        {}{g_comma}\n", golden::compact_line(grp)));
        }
        out.push_str("      ],\n");
        out.push_str("      \"histories\": [\n");
        let hists = cap["histories"].as_array().expect("histories");
        for (h, hist) in hists.iter().enumerate() {
            let h_comma = if h + 1 == hists.len() { "" } else { "," };
            out.push_str("        {\n");
            out.push_str(&format!(
                "          \"of\": {},\n",
                golden::compact_line(&hist["of"])
            ));
            out.push_str(&format!(
                "          \"arguments\": {}, \"at\": {}, \"proof\": {}, \"class\": {},\n",
                golden::compact_line(&hist["arguments"]),
                golden::compact_line(&hist["at"]),
                golden::compact_line(&hist["proof"]),
                golden::compact_line(&hist["class"])
            ));
            out.push_str("          \"answers\": {\n");
            let ans = &hist["answers"];
            out.push_str(&format!(
                "            \"nothing_done_kept\": {}, \"absent\": {},\n",
                golden::compact_line(&ans["nothing_done_kept"]),
                golden::compact_line(&ans["absent"])
            ));
            out.push_str(&format!(
                "            \"done\": {},\n",
                golden::compact_line(&ans["done"])
            ));
            out.push_str(&format!(
                "            \"unknown\": {}, \"pending\": {}, \"lookup_fails\": {},\n",
                golden::compact_line(&ans["unknown"]),
                golden::compact_line(&ans["pending"]),
                golden::compact_line(&ans["lookup_fails"])
            ));
            out.push_str(&format!(
                "            \"effect_ran\": {}\n          }},\n",
                golden::compact_line(&ans["effect_ran"])
            ));
            out.push_str(&format!(
                "          \"on_fc\": {}\n",
                golden::compact_line(&hist["on_fc"])
            ));
            out.push_str(&format!("        }}{h_comma}\n"));
        }
        out.push_str("      ]\n");
        out.push_str(&format!("    }}{cap_comma}\n"));
    }
    out.push_str("  ]\n}\n");
    out
}

fn verify_recovery_invariants(doc: &Value) {
    assert_eq!(doc["format"].as_str(), Some("compact-recovery-v1"));
    let probes = doc["class_probes"].as_array().expect("class_probes");
    assert_eq!(probes.len(), 12, "expected 12 class probes");

    let caps = doc["capabilities"].as_array().expect("capabilities");
    assert_eq!(
        caps.len(),
        WRITES.len(),
        "expected all 12 reconcilable writes"
    );

    let mut total_probes = 0usize;
    let mut found_earlier: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for cap in caps {
        let name = cap["name"].as_str().expect("cap name");
        let groups = cap["class_groups"].as_array().expect("class_groups");
        let mut seen_indices = std::collections::BTreeSet::new();
        for grp in groups {
            assert!(grp["class"].is_string(), "{name}: missing probe class");
            assert!(
                grp["revision"].is_object(),
                "{name}: missing probe revision"
            );
            for idx in grp["indices"].as_array().expect("indices") {
                let i = idx.as_u64().expect("probe index") as usize;
                assert!(i < 12, "{name}: out-of-range probe index {i}");
                assert!(seen_indices.insert(i), "{name}: duplicate probe index {i}");
                total_probes += 1;
            }
        }
        assert_eq!(
            seen_indices.len(),
            12,
            "{name}: class_groups must cover all 12 probes"
        );

        let histories = cap["histories"].as_array().expect("histories");
        assert!(
            !histories.is_empty(),
            "{name}: must have at least one history"
        );
        for hist in histories {
            if name == "machine.stage.machine.v1"
                && let Some(rev) = hist.pointer("/of/earlier").and_then(Value::as_str)
            {
                found_earlier.insert(rev.to_owned());
            }
            if name == "machine.stage.services.v1" || name == "machine.stage.stack.v1" {
                let reason = hist
                    .pointer("/answers/effect_ran/effect/error/reason")
                    .and_then(Value::as_str);
                assert_eq!(
                    reason,
                    Some("SW_PROVIDER_ACTION_UNSUPPORTED"),
                    "{name}: local effect_ran must preserve Err(SW_PROVIDER_ACTION_UNSUPPORTED)"
                );
            }
        }
    }

    assert_eq!(
        total_probes, 144,
        "expected 144 total class probes (12 * 12)"
    );
    for rev in EARLIER_REVISIONS {
        assert!(
            found_earlier.contains(rev),
            "machine.stage.machine.v1 must preserve history-only Earlier revision {rev}"
        );
    }
}

async fn collect_recovery_doc() -> (Value, String) {
    let worlds = Worlds::new();
    let composition = worlds.compose();
    let reconcilable: Vec<&str> = golden::family(&composition)
        .into_iter()
        .filter(|d| matches!(d.effect, Effect::ReconcilableWrite(_)))
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(reconcilable, WRITES, "every reconcilable write");
    let probes = classed();
    let mut capabilities = Vec::new();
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
            let local_raw = answers(capability, &history.arguments).await;
            let fc_raw = answers(capability, &on_fc).await;
            let fc_answers = if fc_raw == local_raw {
                json!("same_as:local")
            } else {
                compact_answers(&fc_raw)
            };
            histories.push(json!({
                "of": pinned,
                "arguments": history.arguments,
                "at": at,
                "proof": proof,
                "class": handler(&decl).class(&history.arguments).name(),
                "answers": compact_answers(&local_raw),
                "on_fc": {
                    "revision": sw_kernel::revision::revision(&decl, &on_fc)
                        .map(|d| d.to_string()).map_err(|e| e.to_string()),
                    "answers": fc_answers,
                },
            }));
        }
        let classes: Vec<Value> = probes
            .iter()
            .map(|arguments| {
                let class = handler(&decl).class(arguments);
                json!({
                    "class": format!("{class:?}"),
                    "revision": sw_kernel::revision::revision(&decl, arguments)
                        .map(|d| d.to_string()).map_err(|e| e.to_string()),
                })
            })
            .collect();
        capabilities.push(json!({
            "name": capability,
            "semantic": decl.recovery.semantic,
            "cannot_perform": format!("{:?}", decl.recovery.cannot_perform),
            "class_groups": compact_class_groups(&classes),
            "histories": histories,
        }));
    }
    let doc = json!({
        "format": "compact-recovery-v1",
        "class_probes": probes,
        "capabilities": capabilities,
    });
    verify_recovery_invariants(&doc);
    let formatted = format_compact_recovery(&doc);
    (doc, formatted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_reconcilable_write_recovers_as_the_table_committed() {
    let (_doc, text) = collect_recovery_doc().await;
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/recovery.json",
        &text,
        "the machines family's recovery proofs",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planted_recovery_mutations_fail_loudly() {
    let (doc, _committed) = collect_recovery_doc().await;
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/recovery.json");

    // Mutation 1: dropping or altering either Earlier revision of machine.stage.machine.v1 fails loudly.
    for rev in EARLIER_REVISIONS {
        let mut dropped = doc.clone();
        let stage_machine = dropped["capabilities"]
            .as_array_mut()
            .expect("capabilities")
            .iter_mut()
            .find(|c| c["name"] == "machine.stage.machine.v1")
            .expect("machine.stage.machine.v1");
        stage_machine["histories"]
            .as_array_mut()
            .expect("histories")
            .retain(|h| h.pointer("/of/earlier").and_then(Value::as_str) != Some(rev));
        assert!(
            std::panic::catch_unwind(|| verify_recovery_invariants(&dropped)).is_err(),
            "dropping Earlier revision {rev} must fail invariant check"
        );
        let text = format_compact_recovery(&dropped);
        assert!(
            std::panic::catch_unwind(|| {
                sw_golden::compare_with_flags(
                    &fixture,
                    sw_golden::DEFAULT_BLESS_ENV,
                    false,
                    false,
                    &text,
                    "dropped earlier revision",
                );
            })
            .is_err(),
            "dropping Earlier revision {rev} must fail snapshot comparison"
        );
    }

    // Mutation 2: changing a disposition fails loudly.
    let mut bad_disp = doc.clone();
    bad_disp["capabilities"][0]["histories"][0]["answers"]["done"] = json!({"mutated": true});
    let text = format_compact_recovery(&bad_disp);
    assert!(
        std::panic::catch_unwind(|| {
            sw_golden::compare_with_flags(
                &fixture,
                sw_golden::DEFAULT_BLESS_ENV,
                false,
                false,
                &text,
                "mutated disposition",
            );
        })
        .is_err(),
        "changing a disposition must fail loudly"
    );

    // Mutation 3: breaking a class probe (dropping an index) fails loudly.
    let mut bad_probe = doc.clone();
    bad_probe["capabilities"][0]["class_groups"][0]["indices"]
        .as_array_mut()
        .expect("indices")
        .pop();
    assert!(
        std::panic::catch_unwind(|| verify_recovery_invariants(&bad_probe)).is_err(),
        "breaking a class probe must fail invariant check"
    );
    let text = format_compact_recovery(&bad_probe);
    assert!(
        std::panic::catch_unwind(|| {
            sw_golden::compare_with_flags(
                &fixture,
                sw_golden::DEFAULT_BLESS_ENV,
                false,
                false,
                &text,
                "broken class probe",
            );
        })
        .is_err(),
        "breaking a class probe must fail snapshot comparison"
    );
}
