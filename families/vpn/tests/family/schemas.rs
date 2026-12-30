//! The VPN family's schema snapshot: for each capability its name, effect class, both schema
//! digests, and both documents in canonical form.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p sw-family-vpn` rewrites it.
use crate::world;

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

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
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/schemas.json",
        &text,
        "the VPN family's schemas",
    );
}
