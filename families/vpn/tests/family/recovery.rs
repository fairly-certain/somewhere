//! The VPN family's reconcilable-write recovery snapshot. All active Multi-VPN and
//! Split-Tunnel Gateway verbs are `RepeatableRead` or `IdempotentWrite`; if a reconcilable
//! write is added in the future, its histories are captured here.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p sw-family-vpn` rewrites `tests/recovery.json`.
use crate::world;

use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel::Effect;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_recovery_revision_history_and_lookup_is_the_snapshot_committed() {
    let world = Arc::new(world::World::default());
    let composition = world::composition(&world);
    let mut rows: Vec<Value> = Vec::new();
    for decl in composition
        .registry
        .decls()
        .filter(|d| world::ours(d.name.as_str()))
        .filter(|d| matches!(d.effect, Effect::ReconcilableWrite(_)))
    {
        rows.push(json!({
            "capability": decl.name.as_str(),
            "histories": decl.recovery.histories.len(),
        }));
    }
    let mut text = serde_json::to_string_pretty(&rows).expect("the snapshot");
    text.push('\n');
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/recovery.json",
        &text,
        "the VPN family's recovery",
    );
}
