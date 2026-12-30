//! The accounts family's schema snapshot (development-loop-plan.md, "Phase 5"): for each
//! capability its name, effect class, both schema digests and both documents in canonical
//! form, as the registry holds them. Admission pins the digests, a store with an Operation in
//! flight refuses a build whose digest differs, and a federation peer refuses a mismatched
//! input digest, so a change here is a change of the wire. `SOMEWHERE_SCHEMA_BLESS=1 cargo test
//! -p forge-family-accounts --test schemas` rewrites the snapshot; a conversion never does.
use crate::idle;

use serde_json::Value;

/// The family's capabilities as the registry holds them, sorted by name.
fn listed() -> Value {
    let composition = idle::composition();
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| idle::ours(d.name.as_str()))
        .map(|d| sw_verb::snapshot::schema(d).expect("a schema row"))
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

#[test]
fn every_schema_digest_is_the_snapshot_committed() {
    let mut text = serde_json::to_string_pretty(&listed()).expect("the snapshot");
    text.push('\n');
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/schemas.json",
        &text,
        "the accounts family's schemas",
    );
}
