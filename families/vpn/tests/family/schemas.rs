//! The VPN family's schema snapshot: for each capability its name, effect class, both schema
//! digests, and both documents in canonical form.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p sw-family-vpn` rewrites it.
use crate::world;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn listed() -> Value {
    let mut rows: BTreeMap<String, Value> = BTreeMap::new();
    let world = Arc::new(world::World::default());
    let composition = world::composition(&world);
    for decl in composition
        .registry
        .decls()
        .filter(|d| world::ours(d.name.as_str()))
    {
        let row = sw_verb::snapshot::schema(decl).expect("a schema row");
        rows.insert(decl.name.to_string(), row);
    }
    Value::Array(rows.into_values().collect())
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
        "the VPN family's schemas differ from tests/schemas.json. Re-bless with \
         `{BLESS}=1 cargo test -p sw-family-vpn`.\nnow:\n{text}"
    );
}
