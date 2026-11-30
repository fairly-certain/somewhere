//! The work family's schema snapshot: for each capability its name, effect class, both schema
//! digests and both documents in canonical form, as the registry holds them.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-work --test schemas` rewrites the snapshot.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::PathBuf;

use serde_json::Value;
use sw_core::Composer;
use sw_family_work::{ADAPTER, Settings, register};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn snapshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/schemas.json")
}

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
    let path = snapshot_path();
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the work family's schemas differ from tests/schemas.json: run `{BLESS}=1 cargo test -p \
         forge-family-work --test schemas` to bless an intended wire change.\nnow:\n{text}"
    );
}
