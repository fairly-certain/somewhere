//! The compute family's schema snapshot (development-loop-plan.md, "Phase 5"): for each
//! capability its name, effect class, both schema digests and both documents in canonical
//! form, as the registry holds them. Admission pins the digests, a store with an Operation in
//! flight refuses a build whose digest differs, and a federation peer refuses a mismatched
//! input digest, so a change here is a change of the wire. `SOMEWHERE_SCHEMA_BLESS=1 cargo test
//! -p forge-family-compute --test schemas` rewrites the snapshot; a conversion never does.
use std::path::PathBuf;

use serde_json::Value;
use sw_compute::{
    Allocation, Constraints, Factory, Instance, InstanceId, Isolation, Persistence, ProviderKind,
};
use sw_core::Composer;
use sw_family_compute::{Settings, register};
use sw_kernel::SchemaDoc;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn snapshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/schemas.json")
}

fn instance(id: &str) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: std::sync::Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    Instance::new(InstanceId::new(id).expect("an ID"), &factory)
}

/// The family's capabilities as the registry holds them, sorted by name.
fn listed() -> Value {
    let mut composer = Composer::new();
    composer.instance(instance("local"));
    register(
        &mut composer,
        Settings {
            primary: Some(InstanceId::new("local").expect("an ID")),
            contract_version: 8,
            follow: true,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.provider == sw_family_compute::ADAPTER)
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
        Some(11),
        "the family's eleven capabilities"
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
        "the compute family's schemas differ from tests/schemas.json: a digest that changes \
         refuses every Operation in flight that pinned the old one. Keep the schema as it was; \
         a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-compute --test schemas` rewrites the snapshot.\nnow:\n{text}"
    );
}
