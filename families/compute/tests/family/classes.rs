//! The compute family's class laws (development-loop-plan.md, "Phase 6", item F): every
//! registered verb is checked against the effect class its type declares, in the world the
//! family's failures table builds: core's real driver loop on the manual clock with two
//! instances, an in-test inventory read and pool read. The handlers are called directly, as
//! the driver calls them.
//!
//! The world is observed as the daemon's `placements`, `providers`, `machines` and `pool`
//! Views. A placement is the receipt of `placement.apply.v1`, which the kernel folds into the
//! `placements` View, so a direct run changes no View: the apply's row runs again under the
//! Operation that admitted it, as the kernel runs it again, and the law compares what the two
//! runs answer, the receipt being the effect; so for the release.

use crate::world;

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::{DriverConfig, Open, Started, driver};
use sw_kernel::{KernelConfig, RngIds};
use sw_verb::laws::{self, Case, Row, Table};
use world::{Driver, accepted, composition, intent, policy, rows, settled, until};

/// The daemon as the laws step it, observed at rest.
struct World(Driver);

impl laws::World for World {
    async fn observe(&self) -> Value {
        laws::come_to_rest(&self.0).await;
        let mut views = Map::new();
        for view in ["placements", "providers", "machines", "pool"] {
            views.insert(view.into(), json!(rows(&self.0.daemon, view).await));
        }
        Value::Object(views)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_verb_keeps_its_class() {
    let composition = composition();
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(43)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let d = &daemon;
    for instance in ["local", "spare"] {
        let key = format!("inventory-{instance}");
        let args = json!({"instance": instance});
        let read = accepted(d, intent(&key, "inventory.observe.v1", args)).await;
        settled(d, read).await;
    }
    // The providers read recurs, so it never settles: its first read is what is waited for.
    accepted(d, intent("providers", "providers.observe.v1", json!({}))).await;
    until(d, "the providers View fills", || async {
        rows(d, "providers").await.len() == 2
    })
    .await;
    let planned = d
        .plan_placement(json!({"memory_mib": 2048}))
        .await
        .expect("a plan");
    let fresh = planned["apply"].clone();
    let admitted = accepted(d, intent("apply", "placement.apply.v1", fresh.clone())).await;
    settled(d, admitted).await;
    let held = json!({"instance": "local", "placement": admitted.to_string()});

    let rows = [
        (
            "providers.observe.v1",
            Row::Read(vec![
                Case::new(json!({}))
                    .varies(
                        "/done/output/_unchanged",
                        "zero-churn canonical hash skip marks the second identical read unchanged",
                    )
                    .varies(
                        "/done/native/_unchanged",
                        "native receipt echoes the zero-churn unchanged flag",
                    ),
            ]),
        ),
        (
            "placement.plan.v1",
            Row::Read(vec![
                Case::new(json!({"memory_mib": 2048})),
                Case::new(json!({"memory_mib": 65536})),
            ]),
        ),
        (
            "compute.advise.v1",
            Row::Read(vec![
                Case::new(json!({"workload": "rust-check", "memory_mib": 2048})),
                Case::new(json!({"memory_mib": 65536})),
            ]),
        ),
        (
            "placement.apply.v1",
            Row::Write(vec![Case::new(fresh).operation(admitted).in_receipt(
                "a placement is the receipt the kernel folds into the placements View: what \
                 the apply answers under its own Operation is its effect",
            )]),
        ),
        (
            "placement.release.v1",
            Row::Write(vec![Case::new(held).in_receipt(
                "a release is the receipt the kernel folds into the placements View: what it \
                 answers is its effect",
            )]),
        ),
        (
            "offload.run.v1",
            Row::Write(vec![
                Case::new(json!({
                    "workload": "rust-check",
                    "command": ["cargo", "check"],
                    "mode": "local"
                }))
                .in_receipt(
                    "a composite's own effect composes its result from its settled children",
                ),
            ]),
        ),
        (
            "offload.cleanup.v1",
            Row::Write(vec![
                Case::new(json!({
                    "instance": "local",
                    "placement": admitted.to_string(),
                    "machines": [format!(
                        "local/offload-{}",
                        admitted
                            .to_string()
                            .trim_start_matches("op_")
                            .to_ascii_lowercase()
                    )]
                }))
                .in_receipt(
                    "a composite's own effect composes its result from its settled children",
                ),
            ]),
        ),
        (
            "offload.capture-artifacts.v1",
            Row::Write(vec![
                Case::new(json!({
                    "instance": "local",
                    "machine": "local/offload-01jbqb3c4d5e6f7g8h9j0k1m2n",
                    "artifacts": [{
                        "path": "dist/output.bin",
                        "sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    }]
                }))
                .refuses("child-only capture requires a bound parent offload.run.v1")
                .in_receipt(
                    "child-only capture returns the same refusal receipt when invoked without a bound parent offload.run.v1",
                ),
            ]),
        ),
        (
            "artifacts.publish.v1",
            Row::Write(vec![
                Case::new(json!({
                    "instance": "local",
                    "machine": "vm-1",
                    "path": "dist/output.bin"
                }))
                .refuses("durable artifact store is not configured in the bare compute test world")
                .in_receipt("refusal is deterministic when no artifact store is configured"),
            ]),
        ),
        (
            "artifacts.materialize.v1",
            Row::Write(vec![
                Case::new(json!({
                    "artifact_id": "art_00000000000000000000000000000000",
                    "instance": "local",
                    "machine": "vm-1",
                    "path": "dist/output.bin"
                }))
                .refuses("durable artifact store is not configured in the bare compute test world")
                .in_receipt("refusal is deterministic when no artifact store is configured"),
            ]),
        ),
        (
            "artifacts.retire.v1",
            Row::Write(vec![
                Case::new(json!({
                    "artifact_id": "art_00000000000000000000000000000000"
                }))
                .refuses("durable artifact store is not configured in the bare compute test world")
                .in_receipt("refusal is deterministic when no artifact store is configured"),
            ]),
        ),
    ];
    let decls: Vec<_> = composition
        .registry
        .decls()
        // The verbs the golden declarations test reads: those on the family's adapter.
        .filter(|d| d.provider == sw_family_compute::ADAPTER)
        .collect();
    let mut table = Table::new(
        "family-compute",
        decls.iter().map(|d| d.name.as_str()),
        rows.iter().map(|(n, _)| *n),
    );
    let world = World(Driver {
        daemon: daemon.clone(),
    });
    for (name, row) in &rows {
        if let Some(decl) = decls.iter().find(|d| d.name.as_str() == *name) {
            table.check(&world, decl, row).await;
        }
    }
    daemon.stop();
    thread.join().expect("the driver ends");
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}
