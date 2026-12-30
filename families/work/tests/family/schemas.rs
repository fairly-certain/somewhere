//! The work family's schema snapshot: for each capability its name, effect class, both schema
//! digests and both documents in canonical form, as the registry holds them.

use serde_json::Value;
use sw_core::Composer;
use sw_family_work::{ADAPTER, Settings, register};

fn listed() -> Value {
    let mut composer = Composer::new();
    register(&mut composer, &Settings::default()).expect("the work family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.provider == ADAPTER)
        .map(|d| sw_verb::snapshot::schema(d).expect("a document"))
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

#[test]
fn every_schema_digest_is_the_snapshot_committed() {
    let listed = listed();
    assert_eq!(
        listed.as_array().map(Vec::len),
        Some(8),
        "the work family's eight capabilities"
    );
    let mut text = serde_json::to_string_pretty(&listed).expect("the snapshot");
    text.push('\n');
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/schemas.json",
        &text,
        "the work family's schemas",
    );
}
