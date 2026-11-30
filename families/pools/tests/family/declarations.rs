//! The pools family's declaration snapshot, beside its schema snapshot: every member of each
//! capability's declaration in forge-verb's stable printed form, so a changed timeout, Lease,
//! flag, resource or schedule is a reviewed diff, and what each derived Lease answers for the
//! fixed [`cases`], so a changed derivation is one too. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p
//! forge-family-pools --test declarations` rewrites it; a conversion never does.
use std::path::PathBuf;

use serde_json::{Value, json};
use sw_core::Composer;
use sw_family_pools::{Pool, Pools, Settings, register};
use sw_kernel::AsWritten;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// The arguments each derivation is asked about: the pool named, with a member and without,
/// missing, of the wrong type, empty, odd, in mixed case or with spaces around it, and
/// arguments that are not an object.
fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("pool", json!({"pool": "eval"})),
        (
            "pool and member",
            json!({"pool": "eval", "member": "docker/eval-1"}),
        ),
        ("member only", json!({"member": "docker/eval-1"})),
        ("neither", json!({})),
        ("pool a number", json!({"pool": 7})),
        ("pool null", json!({"pool": null})),
        ("pool empty", json!({"pool": ""})),
        ("pool odd", json!({"pool": "a/b c#:%20"})),
        ("pool mixed case", json!({"pool": "Eval-POOL"})),
        ("pool spaced", json!({"pool": "  eval\t"})),
        ("null", json!(null)),
        ("array", json!(["eval"])),
    ]
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let mut composer = Composer::new();
    let pool = Pool {
        name: "eval".into(),
        instance: "docker".into(),
        source: "seed".into(),
        checkpoint: None,
        size: 2,
    };
    let settings = Settings {
        pools: Pools::new(vec![pool], &|_| true).expect("the pools"),
        follow: true,
    };
    register(&mut composer, settings).expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.name.as_str().starts_with("pool."))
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
        "the pools family's declarations differ from tests/declarations.json. Keep them as \
         they were; a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-pools --test declarations` rewrites the snapshot.\nnow:\n{text}"
    );
}
