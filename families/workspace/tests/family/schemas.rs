//! The workspace family's schema snapshot (development-loop-plan.md, "Phase 5"): for each
//! capability its name, effect class, both schema digests and both documents in canonical
//! form, as the registry holds them. Admission pins the digests, a store with an Operation in
//! flight refuses a build whose digest differs, and a federation peer refuses a mismatched
//! input digest, so a change here is a change of the wire. `SOMEWHERE_SCHEMA_BLESS=1 cargo test
//! -p forge-family-workspace --test schemas` rewrites the snapshot; a conversion never does.
use crate::common;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// The family's capabilities as the registry holds them, sorted by name.
fn listed() -> Value {
    let composition = common::composition(Arc::default());
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.name.as_str().starts_with("workspace."))
        .map(|d| sw_verb::snapshot::schema(d).expect("a schema row"))
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

#[test]
fn every_schema_digest_is_the_snapshot_committed() {
    let mut text = serde_json::to_string_pretty(&listed()).expect("the snapshot");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/schemas.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the workspace family's schemas differ from tests/schemas.json: a digest that changes \
         refuses every Operation in flight that pinned the old one. Keep the schema as it was; \
         a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-workspace --test schemas` rewrites the snapshot.\nnow:\n{text}"
    );
}
