//! The VPN family's recovery, as today's code declares and answers it: for each reconcilable
//! write under each placement with a gateway, its semantic revision, every interrupted
//! history with the recovery revision its arguments pin and the provider class that enters
//! it, what replaying each history answers, and what the lookup answers for an attempt whose
//! effect did not happen, one whose effect did, and one it cannot read. A recovery revision is
//! persisted with every Operation in flight, so a change here strands them.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p forge-family-vpn --test recovery` rewrites
//! tests/recovery.json; a conversion never does.
use crate::world;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_family_vpn::Placement;
use sw_kernel::{CapabilityDecl, Effect, OperationId};
use sw_verb::snapshot::DirectCall;
use world::{Socket, World, locked};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// A lookup's case: its name, the arguments, and how the world stands before it.
type LookupCase = (&'static str, Value, fn(&World));

/// What `decl`'s lookup answers for `arguments` over `world`, in full.
async fn lookup(decl: &CapabilityDecl, arguments: Value) -> Value {
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        panic!("{} is not a reconcilable write", decl.name);
    };
    let direct = DirectCall::new(
        decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 7),
        arguments.clone(),
    )
    .expect("a call");
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the lookup's answer
    let answer = tokio::time::timeout(Duration::from_secs(30), handler.reconcile(direct.call()))
        .await
        .unwrap_or_else(|_| panic!("{} did not answer a lookup", decl.name));
    match answer {
        Ok(disposition) => json!({
            "arguments": arguments,
            "kind": format!("{:?}", disposition.kind()),
            "disposition": format!("{disposition:?}"),
        }),
        Err(error) => json!({"arguments": arguments, "error": error}),
    }
}

/// The family's reconcilable writes under `placement`, over a world set by `set`.
fn writes(placement: Placement, set: impl Fn(&World)) -> Vec<Arc<CapabilityDecl>> {
    let world = Arc::new(World::default());
    set(&world);
    let composition = world::composition(placement, false, true, &world);
    composition
        .registry
        .decls()
        .filter(|d| world::ours(d.name.as_str()))
        .filter(|d| matches!(d.effect, Effect::ReconcilableWrite(_)))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_recovery_revision_history_and_lookup_is_the_snapshot_committed() {
    let mut rows = Vec::new();
    for (label, placement) in [("native", Placement::Native), ("remote", Placement::Remote)] {
        for decl in writes(placement, |_| {}) {
            let Effect::ReconcilableWrite(handler) = &decl.effect else {
                unreachable!("filtered");
            };
            let mut histories = Vec::new();
            for history in &decl.recovery.histories {
                // Each replay over a world of its own, since a history whose effect ran
                // applies it first.
                let fresh = writes(placement, |_| {});
                let fresh = fresh
                    .iter()
                    .find(|d| d.name == decl.name)
                    .expect("the same write");
                let proved = sw_kernel::revision::replay(fresh, history).await;
                histories.push(json!({
                    "of": format!("{:?}", history.of),
                    "at": format!("{:?}", history.at),
                    "arguments": history.arguments,
                    "pins": sw_kernel::revision::revision(&decl, &history.arguments)
                        .expect("a revision")
                        .to_string(),
                    "provider_class": handler.class(&history.arguments).name(),
                    "replay_answers": format!("{proved:?}"),
                }));
            }
            let mut lookups = Vec::new();
            let cases: [LookupCase; 9] = [
                (
                    "add, not done",
                    json!({"action": "add", "name": "issues.example.test"}),
                    |_| {},
                ),
                (
                    "add, done",
                    json!({"action": "add", "name": "corp.example.com"}),
                    |_| {},
                ),
                (
                    "remove, not done",
                    json!({"action": "remove", "name": "corp.example.com"}),
                    |_| {},
                ),
                (
                    "remove, done",
                    json!({"action": "remove", "name": "example.com"}),
                    |_| {},
                ),
                (
                    "exclude, not done",
                    json!({"action": "exclude", "name": "example.com"}),
                    |_| {},
                ),
                (
                    "unexclude, done",
                    json!({"action": "unexclude", "name": "example.com"}),
                    |_| {},
                ),
                (
                    "arguments that do not read",
                    json!({"action": "drop", "name": "example.com"}),
                    |_| {},
                ),
                (
                    "the gateway does not answer",
                    json!({"action": "add", "name": "example.com"}),
                    |w| {
                        *locked(&w.socket) = Socket::Down;
                        *locked(&w.ssh) =
                            world::Ssh::Fails("ssh: connect to host: timed out".into());
                    },
                ),
                (
                    "the rules do not read",
                    json!({"action": "add", "name": "example.com"}),
                    |w| {
                        *locked(&w.rules_unreadable) = true;
                    },
                ),
            ];
            for (case, arguments, set) in cases {
                let decls = writes(placement, set);
                let decl = decls
                    .iter()
                    .find(|d| d.name == decl.name)
                    .expect("the same write");
                let mut answer = lookup(decl, arguments).await;
                answer["case"] = json!(case);
                lookups.push(answer);
            }
            rows.push(json!({
                "placement": label,
                "name": decl.name.as_str(),
                "semantic": decl.recovery.semantic,
                "cannot_perform": format!("{:?}", decl.recovery.cannot_perform),
                "own_revision_of_no_arguments": sw_kernel::revision::revision(&decl, &json!({}))
                    .expect("a revision")
                    .to_string(),
                "histories": histories,
                "lookups": lookups,
            }));
        }
    }
    let mut text = serde_json::to_string_pretty(&rows).expect("the snapshot");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/recovery.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the VPN family's recovery differs from tests/recovery.json: a recovery revision is \
         pinned by every Operation in flight, and a lookup's answer decides whether recovery \
         runs an effect again. Keep them as they were.\nnow:\n{text}"
    );
}
