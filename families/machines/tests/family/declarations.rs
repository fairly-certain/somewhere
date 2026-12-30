//! The machines family's declaration snapshot, beside its schema snapshot: every member of
//! each capability's declaration in forge-verb's stable printed form, so a changed timeout,
//! Lease, flag, compensation, composite, resource, pin, schedule, restart limit or recovery
//! is a reviewed diff; and what each derived Lease and resource answers for fixed arguments.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-machines --test declarations` rewrites
//! it; a conversion never does.
use crate::golden;

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sw_kernel::MachineNames;

/// The machines View as a derivation reads it: it lists `int-1` as `test/int-1`, and every
/// other name as written.
struct Viewed;

impl MachineNames for Viewed {
    fn machine(&self, named: &str) -> String {
        match named {
            "int-1" => "test/int-1".into(),
            other => other.to_owned(),
        }
    }
}

/// The arguments each derivation is asked about: a member missing, a member of the wrong
/// type, every member, none, odd strings, mixed case, spaces around, and the qualified forms
/// `<instance>/<name>` and `<kind>/<name>`.
fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("missing", json!({"instance": "local"})),
        ("wrong type", json!({"machine": 7, "checkpoint": 7})),
        (
            "every member",
            json!({"machine": "int-1", "instance": "local", "checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "capture": "capture-1"}),
        ),
        ("none", json!({})),
        ("empty", json!({"machine": "", "checkpoint": ""})),
        ("slash", json!({"machine": "a/b/c", "checkpoint": "a/b"})),
        ("spaces", json!({"machine": "int 1", "checkpoint": "op 1"})),
        (
            "mixed case",
            json!({"machine": "Test/Int-1", "checkpoint": "OP_X"}),
        ),
        (
            "padded",
            json!({"machine": " int-1 ", "checkpoint": " op_x "}),
        ),
        ("bare on the host", json!({"machine": "int-2"})),
        ("listed elsewhere", json!({"machine": "int-1"})),
        ("instance qualified", json!({"machine": "fc/int-7"})),
        ("kind qualified", json!({"machine": "firecracker/int-7"})),
        (
            "instance named",
            json!({"machine": "int-7", "instance": "fc"}),
        ),
        (
            "unknown instance",
            json!({"machine": "int-7", "instance": "nowhere"}),
        ),
        ("unknown kind", json!({"machine": "nokind/int-7"})),
        (
            "another kind",
            json!({"machine": "test/int-7", "instance": "fc"}),
        ),
    ]
}

fn build_compact_declarations(rows: Vec<Value>) -> Value {
    let mut all_keys = std::collections::BTreeSet::new();
    for row in &rows {
        if let Some(obj) = row.as_object() {
            for k in obj.keys() {
                all_keys.insert(k.clone());
            }
        }
    }

    // Only promote a field into `defaults` when every capability has it with the exact same value.
    let mut defaults = Map::new();
    for k in &all_keys {
        if k == "name" || k == "derivations" {
            continue;
        }
        let mut counts: BTreeMap<String, (usize, Value)> = BTreeMap::new();
        for row in &rows {
            if let Some(val) = row.get(k) {
                let key = golden::compact_line(val);
                counts
                    .entry(key)
                    .and_modify(|(n, _)| *n += 1)
                    .or_insert_with(|| (1, val.clone()));
            }
        }
        if counts.len() == 1
            && let Some((_, (count, val))) = counts.into_iter().next()
            && count == rows.len()
        {
            defaults.insert(k.clone(), val);
        }
    }

    // Deduplicate identical `derivations` tables into a top-level map keyed `d0`, `d1`, ...
    let mut deriv_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut derivations = Map::new();
    let mut capabilities = Vec::with_capacity(rows.len());

    for row in rows {
        let obj = row.as_object().expect("declaration row is an object");
        let deriv_val = obj.get("derivations").cloned().unwrap_or(Value::Null);
        let deriv_key = golden::compact_line(&deriv_val);
        let deriv_ref = if let Some(existing) = deriv_ids.get(&deriv_key) {
            existing.clone()
        } else {
            let id = format!("d{}", derivations.len());
            derivations.insert(id.clone(), deriv_val);
            deriv_ids.insert(deriv_key, id.clone());
            id
        };

        let mut cap = Map::new();
        for (k, v) in obj {
            if k == "derivations" {
                cap.insert("derivations_ref".into(), Value::String(deriv_ref.clone()));
            } else if defaults.get(k) == Some(v) {
                continue;
            } else {
                cap.insert(k.clone(), v.clone());
            }
        }
        capabilities.push(Value::Object(cap));
    }

    json!({
        "format": "compact-declarations-v1",
        "defaults": Value::Object(defaults),
        "derivations": Value::Object(derivations),
        "capabilities": Value::Array(capabilities),
    })
}

fn format_compact_declarations(doc: &Value) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"format\": \"compact-declarations-v1\",\n");

    out.push_str("  \"defaults\": {\n");
    let defaults = doc["defaults"].as_object().expect("defaults object");
    for (i, (k, v)) in defaults.iter().enumerate() {
        let comma = if i + 1 == defaults.len() { "" } else { "," };
        out.push_str(&format!(
            "    {}: {}{comma}\n",
            golden::compact_line(&json!(k)),
            golden::compact_line(v)
        ));
    }
    out.push_str("  },\n");

    out.push_str("  \"derivations\": {\n");
    let derivs = doc["derivations"].as_object().expect("derivations object");
    for (i, (id, tbl)) in derivs.iter().enumerate() {
        let outer_comma = if i + 1 == derivs.len() { "" } else { "," };
        let tbl_obj = tbl.as_object().expect("derivation table object");
        out.push_str(&format!("    {}: {{\n", golden::compact_line(&json!(id))));
        for (j, (view_name, view_val)) in tbl_obj.iter().enumerate() {
            let view_comma = if j + 1 == tbl_obj.len() { "" } else { "," };
            if let Some(sub) = view_val.as_object() {
                out.push_str(&format!(
                    "      {}: {{\n",
                    golden::compact_line(&json!(view_name))
                ));
                for (m, (slot, answers)) in sub.iter().enumerate() {
                    let slot_comma = if m + 1 == sub.len() { "" } else { "," };
                    out.push_str(&format!(
                        "        {}: {}{slot_comma}\n",
                        golden::compact_line(&json!(slot)),
                        golden::compact_line(answers)
                    ));
                }
                out.push_str(&format!("      }}{view_comma}\n"));
            } else {
                out.push_str(&format!(
                    "      {}: {}{view_comma}\n",
                    golden::compact_line(&json!(view_name)),
                    golden::compact_line(view_val)
                ));
            }
        }
        out.push_str(&format!("    }}{outer_comma}\n"));
    }
    out.push_str("  },\n");

    out.push_str("  \"capabilities\": [\n");
    let caps = doc["capabilities"].as_array().expect("capabilities array");
    for (i, cap) in caps.iter().enumerate() {
        let comma = if i + 1 == caps.len() { "" } else { "," };
        let obj = cap.as_object().expect("capability object");
        out.push_str("    {\n");
        for (j, (k, v)) in obj.iter().enumerate() {
            let field_comma = if j + 1 == obj.len() { "" } else { "," };
            out.push_str(&format!(
                "      {}: {}{field_comma}\n",
                golden::compact_line(&json!(k)),
                golden::compact_line(v)
            ));
        }
        out.push_str(&format!("    }}{comma}\n"));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn verify_declarations_invariants(doc: &Value, expected_caps: &[&str]) {
    assert_eq!(doc["format"].as_str(), Some("compact-declarations-v1"));
    let derivs = doc["derivations"]
        .as_object()
        .expect("derivations table map");
    assert!(
        derivs.len() <= 10,
        "expected deduplicated derivation tables, got {}",
        derivs.len()
    );
    let caps = doc["capabilities"].as_array().expect("capabilities array");
    assert_eq!(
        caps.len(),
        expected_caps.len(),
        "expected all {} capabilities",
        expected_caps.len()
    );
    let mut names = Vec::with_capacity(caps.len());
    for cap in caps {
        let name = cap["name"].as_str().expect("capability name");
        let deriv_ref = cap["derivations_ref"].as_str().expect("derivations_ref");
        assert!(
            derivs.contains_key(deriv_ref),
            "capability {name} references missing derivation table {deriv_ref}"
        );
        names.push(name);
    }
    assert_eq!(names, expected_caps, "capability names must match exactly");
}

fn current_declaration_rows() -> Vec<Value> {
    let composition = golden::Worlds::new().compose();
    let cases = cases();
    let rows: Vec<Value> = golden::family(&composition)
        .into_iter()
        .map(|d| {
            let mut row = sw_verb::snapshot::declaration(d);
            let as_written = sw_verb::snapshot::derivations(d, &cases, &sw_kernel::AsWritten);
            let viewed = sw_verb::snapshot::derivations(d, &cases, &Viewed);
            if let Some(members) = row.as_object_mut() {
                let mut derived = Map::new();
                derived.insert("as_written".into(), as_written.unwrap_or(Value::Null));
                derived.insert("viewed".into(), viewed.unwrap_or(Value::Null));
                members.insert("derivations".into(), Value::Object(derived));
            }
            row
        })
        .collect();
    assert_eq!(rows.len(), golden::CAPABILITIES.len());
    rows
}

fn current_compact_declarations() -> (Value, String) {
    let doc = build_compact_declarations(current_declaration_rows());
    verify_declarations_invariants(&doc, &golden::CAPABILITIES);
    let text = format_compact_declarations(&doc);
    (doc, text)
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let (_doc, text) = current_compact_declarations();
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/declarations.json",
        &text,
        "the machines family's declarations",
    );
}

#[test]
fn planted_declaration_mutations_fail_loudly() {
    let (doc, committed) = current_compact_declarations();

    // Mutation 1: removing a capability fails invariant check and snapshot comparison.
    let mut missing_cap = doc.clone();
    missing_cap["capabilities"]
        .as_array_mut()
        .expect("capabilities")
        .pop();
    let err = std::panic::catch_unwind(|| {
        verify_declarations_invariants(&missing_cap, &golden::CAPABILITIES);
    });
    assert!(err.is_err(), "dropping a capability must fail loudly");
    let missing_text = format_compact_declarations(&missing_cap);
    assert_ne!(missing_text, committed);

    // Mutation 2: altering a derivation table fails snapshot comparison.
    let mut altered_deriv = doc.clone();
    let first_non_null = altered_deriv["derivations"]
        .as_object_mut()
        .expect("derivations")
        .iter_mut()
        .find(|(_, v)| v.is_object() && v["as_written"].is_object())
        .expect("at least one non-null derivation table");
    first_non_null.1["as_written"] = json!({"mutated": true});
    let altered_text = format_compact_declarations(&altered_deriv);
    let cmp = std::panic::catch_unwind(|| {
        sw_golden::compare_with_flags(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/declarations.json")
                .as_path(),
            sw_golden::DEFAULT_BLESS_ENV,
            false,
            false,
            &altered_text,
            "mutated declarations",
        );
    });
    assert!(cmp.is_err(), "altering a derivation table must fail loudly");

    // Mutation 3: a non-universal field (e.g. `trigger_scope: "same_context"` on only one
    // capability) must NOT be promoted into `defaults`, and moving it to another capability
    // must produce a different compact snapshot and fail comparison.
    let base_rows = current_declaration_rows();
    let mut rows_a = base_rows.clone();
    rows_a[0]
        .as_object_mut()
        .expect("row 0 object")
        .insert("trigger_scope".into(), json!("same_context"));
    let mut rows_b = base_rows;
    rows_b[1]
        .as_object_mut()
        .expect("row 1 object")
        .insert("trigger_scope".into(), json!("same_context"));
    let doc_a = build_compact_declarations(rows_a);
    let doc_b = build_compact_declarations(rows_b);
    assert!(
        !doc_a["defaults"]
            .as_object()
            .expect("defaults")
            .contains_key("trigger_scope"),
        "non-universal trigger_scope must not be promoted to defaults"
    );
    assert!(
        !doc_b["defaults"]
            .as_object()
            .expect("defaults")
            .contains_key("trigger_scope"),
        "non-universal trigger_scope must not be promoted to defaults"
    );
    assert_eq!(
        doc_a["capabilities"][0]["trigger_scope"],
        json!("same_context")
    );
    assert_eq!(
        doc_b["capabilities"][1]["trigger_scope"],
        json!("same_context")
    );
    let text_a = format_compact_declarations(&doc_a);
    let text_b = format_compact_declarations(&doc_b);
    assert_ne!(
        text_a, text_b,
        "moving trigger_scope between capabilities must change the compact snapshot"
    );
    let cmp_scope = std::panic::catch_unwind(|| {
        sw_golden::compare_with_flags(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/declarations.json")
                .as_path(),
            sw_golden::DEFAULT_BLESS_ENV,
            false,
            false,
            &text_b,
            "moved trigger_scope declarations",
        );
    });
    assert!(
        cmp_scope.is_err(),
        "moving trigger_scope onto a capability must fail snapshot comparison"
    );
}
