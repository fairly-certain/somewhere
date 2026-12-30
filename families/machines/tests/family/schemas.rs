//! The machines family's schema snapshot (development-loop-plan.md, "Phase 5"): for each of
//! its capabilities the name, effect class, both schema digests and both documents in
//! canonical form, as the registry holds them. Admission pins the digests, a store with an
//! Operation in flight refuses a build whose digest differs, and a federation peer refuses a
//! mismatched input digest, so a change here is a change of the wire. `SOMEWHERE_SCHEMA_BLESS=1
//! cargo test -p forge-family-machines --test schemas` rewrites the snapshot; a conversion
//! never does.
use crate::golden;

use serde_json::Value;

#[test]
fn every_schema_digest_is_the_snapshot_committed() {
    let composition = golden::Worlds::new().compose();
    let decls = golden::family(&composition);
    let names: Vec<&str> = decls.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, golden::CAPABILITIES, "every capability, once");
    let rows: Vec<Value> = decls
        .iter()
        .map(|d| sw_verb::snapshot::schema(d).expect("a document"))
        .collect();
    let mut text = serde_json::to_string_pretty(&Value::Array(rows)).expect("schemas snapshot");
    text.push('\n');
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/schemas.json",
        &text,
        "the machines family's schemas",
    );
}
