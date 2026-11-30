//! The VPN family's declaration snapshot, beside its schema snapshot: every member of each
//! capability's declaration under each placement, in forge-verb's stable printed form, so a
//! changed timeout, Lease, flag, trigger, schedule or recovery is a reviewed diff.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-vpn --test declarations` rewrites it; a
//! conversion never does.
use crate::world;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel::AsWritten;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// The arguments a derived resource or Lease would be asked about. The family derives none
/// today, each Lease a fixed workflow, so no row prints a derivation; one added later prints
/// its answers here.
fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("rule", json!({"action": "add", "name": "example.com"})),
        ("binary", json!({"binary": "/Users/m/sw-vpnd-linux-amd64"})),
        ("subject", json!({"subject": "vpn"})),
        ("neither", json!({})),
        ("name a number", json!({"action": "add", "name": 7})),
        ("name null", json!({"action": "add", "name": null})),
        ("name empty", json!({"action": "add", "name": ""})),
        ("name odd", json!({"action": "add", "name": "a/b c#:%20"})),
        (
            "name mixed case",
            json!({"action": "add", "name": "Example.com"}),
        ),
        (
            "name spaced",
            json!({"action": "add", "name": "  example.com\t"}),
        ),
        ("null", json!(null)),
        ("array", json!(["example.com"])),
    ]
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let mut rows = Vec::new();
    for (label, placement, guards) in world::placements() {
        let world = Arc::new(world::World::default());
        let composition = world::composition(placement, guards, true, &world);
        let mut ours: Vec<Value> = composition
            .registry
            .decls()
            .filter(|d| world::ours(d.name.as_str()))
            .map(|d| {
                let mut row = sw_verb::snapshot::declaration(d);
                row["placement"] = json!(label);
                if let Some(derived) = sw_verb::snapshot::derivations(d, &cases(), &AsWritten) {
                    row["derivations"] = derived;
                }
                row
            })
            .collect();
        ours.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        rows.extend(ours);
    }
    let mut text = serde_json::to_string_pretty(&rows).expect("the snapshot");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/declarations.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the VPN family's declarations differ from tests/declarations.json. Keep them as they \
         were; a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-vpn --test declarations` rewrites the snapshot.\nnow:\n{text}"
    );
}
