//! The VPN family's declaration snapshot, beside its schema snapshot: every member of each
//! capability's declaration in sw-verb's stable printed form, so a changed timeout, Lease,
//! flag, trigger, schedule, or recovery is a reviewed diff.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p sw-family-vpn` rewrites it.
use crate::world;

use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel::AsWritten;

fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("profile", json!({"id": "work"})),
        ("reconcile", json!({"placement": "local-linux"})),
        ("empty", json!({})),
        ("null", json!(null)),
        ("array", json!(["work"])),
    ]
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let world = Arc::new(world::World::default());
    let composition = world::composition(&world);
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| world::ours(d.name.as_str()))
        .map(|d| {
            let mut row = sw_verb::snapshot::declaration(d);
            if let Some(derived) = sw_verb::snapshot::derivations(d, &cases(), &AsWritten) {
                row["derivations"] = derived;
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let mut text = serde_json::to_string_pretty(&rows).expect("the snapshot");
    text.push('\n');
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/declarations.json",
        &text,
        "the VPN family's declarations",
    );
}
