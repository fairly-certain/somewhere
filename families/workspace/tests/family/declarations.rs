//! The workspace family's declaration snapshot, beside its schema snapshot: every member of
//! each capability's declaration in forge-verb's stable printed form, so a changed timeout,
//! Lease, flag or resource is a reviewed diff. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p
//! forge-family-workspace --test declarations` rewrites it; a conversion never does.
use crate::common;

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel::AsWritten;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// The arguments each derivation is asked about: every member, a bare machine with an
/// instance, members missing or of the wrong type, odd, mixed-case and padded strings, and
/// arguments that are not an object.
fn cases() -> Vec<(&'static str, Value)> {
    vec![
        (
            "every member",
            json!({"machine": "apple/int-9313", "instance": "apple", "repository": "app",
                "repositories": ["web", "api", "app"], "command": ["true"], "step": "s",
                "operation": "op", "from": ["x"]}),
        ),
        (
            "a bare machine",
            json!({"machine": "int-9313", "repository": "app"}),
        ),
        (
            "a bare machine and its instance",
            json!({"machine": "int-9313", "instance": "apple", "repository": "app"}),
        ),
        ("no machine", json!({"repository": "app"})),
        ("no repository", json!({"machine": "int-9313"})),
        ("neither", json!({})),
        (
            "a machine that is a number",
            json!({"machine": 7, "repository": "app"}),
        ),
        (
            "a blank machine",
            json!({"machine": "  ", "repository": "app"}),
        ),
        (
            "an empty machine",
            json!({"machine": "", "repository": "app"}),
        ),
        (
            "a repository outside the stack",
            json!({"machine": "int-9313", "repository": "../etc"}),
        ),
        (
            "odd names",
            json!({"machine": "a/b c#:%20", "repository": "x y/z#1"}),
        ),
        (
            "mixed case",
            json!({"machine": "Apple/INT-9313", "repository": "Services/API"}),
        ),
        (
            "padded",
            json!({"machine": "  int-9313\t", "repository": " app "}),
        ),
        (
            "an unknown member",
            json!({"machine": "int-9313", "repository": "app", "colour": "red"}),
        ),
        (
            "a padded machine",
            json!({"machine": "  int-9313\t", "repository": "app"}),
        ),
        (
            "an odd machine",
            json!({"machine": "a/b c#:%20", "repository": "app"}),
        ),
        ("null", json!(null)),
        ("array", json!(["int-9313", "app"])),
    ]
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let composition = common::composition(Arc::default());
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.name.as_str().starts_with("workspace."))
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
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/declarations.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the workspace family's declarations differ from tests/declarations.json. Keep them \
         as they were; a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-workspace --test declarations` rewrites the snapshot.\nnow:\n{text}"
    );
}
