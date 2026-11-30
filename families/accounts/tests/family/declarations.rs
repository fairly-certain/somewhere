//! The accounts family's declaration snapshot, beside its schema snapshot: every member of
//! each capability's declaration in forge-verb's stable printed form, so a changed timeout,
//! Lease, flag, resource or schedule is a reviewed diff. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p
//! forge-family-accounts --test declarations` rewrites it; a conversion never does.
use crate::idle;

use std::path::PathBuf;

use serde_json::{Value, json};
use sw_kernel::AsWritten;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// The arguments a derived resource or Lease would be asked about: each member a
/// declaration reads, missing, of the wrong type, empty, odd, in mixed case or with spaces
/// around it, and arguments that are not an object. The family derives none today, every
/// resource and Lease read from a pointer, so no row prints a derivation; one added later
/// prints its answers here.
fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("account", json!({"account": "gitlab", "secret": "token"})),
        ("machine", json!({"machine": "int-9313"})),
        ("all", json!({"all": true})),
        ("neither", json!({})),
        ("account a number", json!({"account": 7})),
        ("account null", json!({"account": null})),
        ("account empty", json!({"account": ""})),
        ("account odd", json!({"account": "a/b c#:%20"})),
        ("account mixed case", json!({"account": "GitLab"})),
        ("account spaced", json!({"account": "  gitlab\t"})),
        ("machine mixed case", json!({"machine": "INT-9313"})),
        ("machine spaced", json!({"machine": " int-9313 "})),
        ("null", json!(null)),
        ("array", json!(["gitlab"])),
    ]
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let composition = idle::composition();
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| idle::ours(d.name.as_str()))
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
        "the accounts family's declarations differ from tests/declarations.json. Keep them as \
         they were; a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-accounts --test declarations` rewrites the snapshot.\nnow:\n{text}"
    );
}
