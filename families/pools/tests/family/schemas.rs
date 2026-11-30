//! The pools family's schema snapshot (development-loop-plan.md, "Phase 5"): for each
//! capability its name, effect class, both schema digests and both documents in canonical
//! form, as the registry holds them. Admission pins the digests, a store with an Operation in
//! flight refuses a build whose digest differs, and a federation peer refuses a mismatched
//! input digest, so a change here is a change of the wire. `SOMEWHERE_SCHEMA_BLESS=1 cargo test
//! -p forge-family-pools --test schemas` rewrites the snapshot; a conversion never does.
use std::path::PathBuf;

use serde_json::Value;
use sw_core::Composer;
use sw_family_pools::{Pool, Pools, Settings, register};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn snapshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/schemas.json")
}

/// The family's capabilities as the registry holds them, sorted by name.
fn listed() -> Value {
    let mut composer = Composer::new();
    register(
        &mut composer,
        Settings {
            pools: Pools::new(
                vec![Pool {
                    name: "eval".into(),
                    instance: "docker".into(),
                    source: "seed".into(),
                    checkpoint: None,
                    size: 2,
                }],
                &|_| true,
            )
            .expect("the pools"),
            follow: true,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.name.as_str().starts_with("pool."))
        .map(|d| sw_verb::snapshot::schema(d).expect("a document"))
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

#[test]
fn every_schema_digest_is_the_snapshot_committed() {
    let mut text = serde_json::to_string_pretty(&listed()).expect("the snapshot");
    text.push('\n');
    let path = snapshot_path();
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the pools family's schemas differ from tests/schemas.json: a digest that changes \
         refuses every Operation in flight that pinned the old one. Keep the schema as it was; \
         a meant change is the owner's, after which `{BLESS}=1 cargo test -p forge-family-pools \
         --test schemas` rewrites the snapshot.\nnow:\n{text}"
    );
}
