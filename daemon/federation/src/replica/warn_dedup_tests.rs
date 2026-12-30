use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use sw_kernel::{CapabilityName, Entry, FoldSpec, RegistryBuilder, ViewDecl};
use tracing::Level;

use super::*;

const ME: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
const B: &str = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW";
const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1";
const READ: &str = "inventory.observe.v1";

fn decls() -> ReplicaFold {
    ReplicaFold::new([ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(READ).unwrap(),
        "/machines",
    )])
}

fn entry(seq: u64, op: &str, kind: &str, members: Value) -> Entry {
    let mut value = json!({"seq": seq, "operation": op, "kind": kind, "at": format!("2026-11-08T10:00:{:02}Z", seq % 60)});
    if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
        out.extend(add.clone());
    }
    Entry::from_json(value).unwrap()
}

fn frame(epoch: u64, capability: &str, entry: Entry) -> ReplicationFrame {
    wire::frame_from_entry(
        B,
        epoch,
        &CapabilityName::new(capability).unwrap(),
        None,
        None,
        &entry,
    )
    .unwrap()
}

fn page(after: u64, through: u64, last: u64, frames: Vec<ReplicationFrame>) -> ReplicationPage {
    ReplicationPage {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
        build: "dev".into(),
        after: wire::i64_of(after),
        through: wire::i64_of(through),
        last: wire::i64_of(last),
        frames,
        artifacts: Vec::new(),
    }
}

struct CountWarnings {
    warns: Arc<AtomicUsize>,
    debugs: Arc<AtomicUsize>,
}

impl tracing::Subscriber for CountWarnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().contains("federation") || metadata.level() <= &Level::DEBUG
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Msg(String);
        impl tracing::field::Visit for Msg {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.0 = value.to_owned();
                }
            }
        }
        let mut msg = Msg(String::new());
        event.record(&mut msg);
        if msg.0.contains("an Operation this build cannot fold") {
            match *event.metadata().level() {
                Level::WARN => {
                    self.warns.fetch_add(1, Ordering::SeqCst);
                }
                Level::DEBUG => {
                    self.debugs.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn unreadable_operation_warns_once_per_origin_and_operation_then_logs_debug() {
    let warns = Arc::new(AtomicUsize::new(0));
    let debugs = Arc::new(AtomicUsize::new(0));
    let subscriber = CountWarnings {
        warns: Arc::clone(&warns),
        debugs: Arc::clone(&debugs),
    };
    let registry = RegistryBuilder::new(1).build().unwrap();

    tracing::subscriber::with_default(subscriber, || {
        let mut r = Replica::new(B, decls());
        let empty = ReplicationSnapshot {
            origin: wire::parse_contract_id(B, "origin").unwrap(),
            epoch: wire::nonzero_u64(2, "epoch").unwrap(),
            build: "dev".into(),
            seq: 1,
            offset: 0,
            next: 0,
            total: 0,
            generations: Vec::new(),
            views: Vec::new(),
            frames: Vec::new(),
            artifacts: Vec::new(),
        };
        assert!(r.snapshot(empty, &decls(), ME, HEARTBEAT).unwrap());

        let op_bad_1 = "op_01M6G4SN3EDVQ0Q013B4DMDY11";
        let op_bad_2 = "op_01M6G4SN3EDVQ0Q013B4DMDY22";
        let p1 = page(
            1,
            2,
            2,
            vec![frame(
                2,
                READ,
                entry(
                    2,
                    op_bad_1,
                    "result",
                    json!({"state": "succeeded", "artifacts": []}),
                ),
            )],
        );
        r.receive(&p1, &registry, ME, HEARTBEAT).unwrap();
        assert_eq!(
            warns.load(Ordering::SeqCst),
            1,
            "first unreadable logs WARN"
        );
        assert_eq!(debugs.load(Ordering::SeqCst), 0);

        let p2 = page(
            2,
            3,
            3,
            vec![frame(
                2,
                READ,
                entry(
                    3,
                    op_bad_1,
                    "result",
                    json!({"state": "succeeded", "artifacts": []}),
                ),
            )],
        );
        r.receive(&p2, &registry, ME, HEARTBEAT).unwrap();
        assert_eq!(
            warns.load(Ordering::SeqCst),
            1,
            "same (origin, operation) must not re-warn on subsequent sync polls"
        );
        assert_eq!(debugs.load(Ordering::SeqCst), 1);

        let p3 = page(
            3,
            4,
            4,
            vec![frame(
                2,
                READ,
                entry(
                    4,
                    op_bad_2,
                    "result",
                    json!({"state": "succeeded", "artifacts": []}),
                ),
            )],
        );
        r.receive(&p3, &registry, ME, HEARTBEAT).unwrap();
        assert_eq!(
            warns.load(Ordering::SeqCst),
            2,
            "distinct unreadable operation must emit its own WARN once"
        );
    });
}
