//! The machines family's declaration snapshot, beside its schema snapshot: every member of
//! each capability's declaration in forge-verb's stable printed form, so a changed timeout,
//! Lease, flag, compensation, composite, resource, pin, schedule, restart limit or recovery
//! is a reviewed diff; and what each derived Lease and resource answers for fixed arguments.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-machines --test declarations` rewrites
//! it; a conversion never does.
use crate::golden;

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

#[test]
fn every_declaration_is_the_snapshot_committed() {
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
    golden::golden("declarations.json", &Value::Array(rows), "declarations");
}
