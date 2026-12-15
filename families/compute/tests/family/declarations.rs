//! The compute family's declaration snapshot, beside its schema snapshot: every member of
//! each capability's declaration in forge-verb's stable printed form, so a changed timeout,
//! Lease, flag, compensation, resource or schedule is a reviewed diff. `SOMEWHERE_SCHEMA_BLESS=1
//! cargo test -p forge-family-compute --test declarations` rewrites it; a conversion never
//! does.
use std::path::PathBuf;

use serde_json::{Value, json};
use sw_compute::{
    Allocation, Constraints, Factory, Instance, InstanceId, Isolation, Persistence, ProviderKind,
};
use sw_core::Composer;
use sw_family_compute::{Settings, register};
use sw_kernel::SchemaDoc;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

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

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let mut composer = Composer::new();
    composer.instance(instance("local"));
    let settings = Settings {
        primary: Some(InstanceId::new("local").expect("an ID")),
        contract_version: 8,
        follow: true,
    };
    register(&mut composer, settings).expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    // The family's Leases are on the `/instance` member. Its one derived member is the
    // resource `offload.cleanup.v1`'s ask names, printed for these cases: what it answers
    // for a machine that is not the placement's own sandbox is `null`, as admission refuses.
    let placement = "op_01JBQB3C4D5E6F7G8H9J0K1M2N";
    let sandbox = "local/offload-01jbqb3c4d5e6f7g8h9j0k1m2n";
    let cleanup = |machines: Value| json!({"instance": "local", "placement": placement, "machines": machines});
    let cases = [
        ("missing", json!({"placement": "op_x"})),
        ("wrong type", json!({"instance": 7, "placement": "op_x"})),
        (
            "every member",
            json!({
                "owner": "dmn_x",
                "instance": "local",
                "placement": placement,
                "machines": [sandbox],
            }),
        ),
        ("none", json!({})),
        ("empty", json!({"instance": ""})),
        ("slash", json!({"instance": "a/b"})),
        ("spaces", json!({"instance": "a b"})),
        ("mixed case", json!({"instance": "Local"})),
        ("padded", json!({"instance": " local "})),
        (
            "shards",
            cleanup(json!([format!("{sandbox}-0"), format!("{sandbox}-1")])),
        ),
        ("no machine", cleanup(json!([]))),
        (
            "a person's machine",
            cleanup(json!(["firecracker/int-1234"])),
        ),
        (
            "a person's machine among sandboxes",
            cleanup(json!([sandbox, "boat/ml-lab-base"])),
        ),
        (
            "another placement's sandbox",
            cleanup(json!(["local/offload-01m6x65km0e1m3gkf9erynrnt9"])),
        ),
        (
            "another instance's sandbox",
            cleanup(json!(["exe-eu/offload-01jbqb3c4d5e6f7g8h9j0k1m2n"])),
        ),
        (
            "a placement that is no Operation ID",
            json!({"instance": "local", "placement": "run", "machines": ["local/offload-run"]}),
        ),
    ];
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.provider == sw_family_compute::ADAPTER)
        .map(|d| {
            let mut row = sw_verb::snapshot::declaration(d);
            let derived = sw_verb::snapshot::derivations(d, &cases, &sw_kernel::AsWritten);
            assert_eq!(
                derived.is_some(),
                d.name.as_str() == sw_family_compute::OFFLOAD_CLEANUP,
                "{} derives a member",
                d.name
            );
            if let Some(derived) = derived {
                row["derivations"] = derived;
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    assert_eq!(rows.len(), 11, "the family's eleven capabilities");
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
        "the compute family's declarations differ from tests/declarations.json. Keep them as \
         they were; a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-compute --test declarations` rewrites the snapshot.\nnow:\n{text}"
    );
}
