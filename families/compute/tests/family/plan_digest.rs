//! A placement plan's digest, and the plan whole, for representative inputs, as today's code
//! computes them (development-loop-plan.md, "Phase 5"). A later `placement.apply.v1` names the
//! digest as its precondition, so a plan read under one build must digest the same under the
//! next: a member serialised in another order, or a null where a member was absent, would
//! change it. The table is tests/plan_digest.json; `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p
//! forge-family-compute --test plan_digest` rewrites it, and a conversion never does.
use std::collections::BTreeMap;
use std::path::PathBuf;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{Allocation, Constraints, Cost, Isolation, Persistence};
use sw_family_compute::placement::{
    Ledger, Owned, PoolMember, Reservation, compose, holding, prefer,
};
use sw_family_compute::providers::{Health, ProviderCapacity, ProviderRow};
use sw_family_compute::requirements::Requirements;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";
const HERE: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";

fn row(instance: &str, total: Option<u64>) -> ProviderRow {
    ProviderRow {
        instance: instance.into(),
        kind: "fake".into(),
        primary: instance == "local",
        configuration: Some(format!("sha256:{instance}")),
        capabilities: vec!["machine.start.v1".into()],
        constraints: Some(Constraints {
            architectures: vec!["arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: Some(16384),
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        }),
        health: Health::Ok,
        detail: None,
        resources: 1,
        capacity: ProviderCapacity {
            memory_mib: total.unwrap_or(0),
            known: total.is_some(),
            reserved_mib: 0,
            generation: 0,
        },
        cost: None,
        economics: None,
        data_locality: None,
        host_pressure: None,
        tags: Vec::new(),
        catalog_only: false,
        active: true,
    }
}

fn rows() -> Vec<ProviderRow> {
    let mut sick = row("sick", Some(8192));
    sick.health = Health::Stale;
    sick.detail = Some("The listing timed out.".into());
    let mut priced = row("priced", Some(8192));
    priced.cost = Some(Cost {
        per_hour: 0.25,
        currency: "EUR".into(),
    });
    let mut bare = row("bare", Some(8192));
    bare.constraints = None;
    bare.configuration = None;
    vec![
        row("unknown", None),
        sick,
        row("small", Some(1024)),
        row("local", Some(4096)),
        priced,
        bare,
    ]
}

fn now() -> Timestamp {
    "2026-11-08T12:00:00Z".parse().expect("an instant")
}

fn requirements(value: Value) -> Requirements {
    Requirements::read(value).expect("requirements")
}

/// A case's name, its requirements, the ledgers and what owners hold.
type Case<'a> = (
    &'static str,
    Value,
    &'a BTreeMap<String, Ledger>,
    &'a BTreeMap<String, Owned>,
);

#[test]
fn every_plan_digest_is_the_snapshot_committed() {
    let ledgers = BTreeMap::from([(
        "local".to_owned(),
        Ledger {
            instance: "local".into(),
            generation: 3,
            reserved_mib: 1024,
            placements: vec![Reservation::new("op_01JBQ8M7A4C6E8G0J274N6Q8S0", 1024)],
            daily_spend_micro_usd: BTreeMap::new(),
        },
    )]);
    let ownership = [
        json!({"resource": "fake/int-1", "owner": {"operation": "op_01M6GYS6C0M7YS9YKMV4BFD8MA"}}),
        json!({"resource": "fake/int-2", "owner": {"operation": "op_01M6GYS6C0M7YS9YKMV4BFD8MB"}}),
    ];
    let machines = [
        json!({"current": {"machine": "fake/int-1", "provider_instance": "priced", "memory_mib": 2048}}),
        json!({"current": {"machine": "fake/int-2", "provider_instance": "priced"}}),
    ];
    let owned = holding(&ownership, &machines);
    let no_ledgers = BTreeMap::new();
    let no_owners = BTreeMap::new();
    let cases: Vec<Case<'_>> = vec![
        (
            "memory only",
            json!({"memory_mib": 2048}),
            &no_ledgers,
            &no_owners,
        ),
        (
            "every member",
            json!({
                "memory_mib": 2048, "architecture": "arm64", "persistence": "persistent",
                "isolation": "microvm", "capabilities": ["machine.start.v1"],
                "providers": ["local", "fake", "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9/priced"],
                "locality": "local", "budget_per_hour": 0.5
            }),
            &no_ledgers,
            &no_owners,
        ),
        (
            "rejected by every requirement",
            json!({
                "memory_mib": 32768, "architecture": "amd64", "persistence": "ephemeral",
                "isolation": "vm", "capabilities": ["placement.plan.v1"], "providers": ["other"],
                "locality": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0", "budget_per_hour": 0.1
            }),
            &no_ledgers,
            &no_owners,
        ),
        (
            "a ledger and owned machines",
            json!({"memory_mib": 3072, "locality": "fleet"}),
            &ledgers,
            &owned,
        ),
        (
            "nothing fits",
            json!({"memory_mib": 65536}),
            &no_ledgers,
            &no_owners,
        ),
    ];
    let rows = rows();
    let mut table = Vec::new();
    for (case, asked, ledgers, owned) in cases {
        let plan = compose(
            requirements(asked.clone()),
            &rows,
            HERE,
            ledgers,
            owned,
            now(),
            7,
        )
        .expect("a plan");
        table.push(json!({
            "case": case,
            "plan_digest": plan.plan_digest,
            "plan": serde_json::to_string(&plan).expect("a plan's text"),
        }));
        let member = |instance: &str| PoolMember {
            pool: "eval".into(),
            machine: format!("fake/eval-{instance}"),
            instance: instance.into(),
        };
        let preferred = prefer(plan, &[member("small"), member("priced")]).expect("a plan");
        table.push(json!({
            "case": format!("{case}, with free pool members"),
            "plan_digest": preferred.plan_digest,
            "plan": serde_json::to_string(&preferred).expect("a plan's text"),
        }));
    }
    let mut text = serde_json::to_string_pretty(&table).expect("the table");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/plan_digest.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the table is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "a placement plan's digest or text differs from tests/plan_digest.json: an apply of a \
         plan read under the last build names the old digest. Keep the plan as it was.\nnow:\n{text}"
    );
}
