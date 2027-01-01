//! Tests for federation proxy context isolation:
//! - `carried_by_key` rejects mismatched `context` for BOTH root and `Scope::Child` lookups.
//! - `remote_operation` fails closed (`None`) when the carrier operation is absent.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_core::{Clock, Composer, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, DaemonId, DecisionId, Delegation, Effect,
    EffectCall, EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig,
    OperationId, Principal, Proxied, ProxyScope, Receipt, RngIds, SchemaDoc,
};

use crate::Federation;
use crate::listener::Listener;
use crate::peers::Peer;

#[derive(Debug)]
struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }

    fn sleep(
        &self,
        _for_duration: jiff::SignedDuration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(std::future::ready(()))
    }
}

#[derive(Debug)]
struct Hold(Arc<tokio::sync::Notify>);

impl Execute for Hold {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let gate = self.0.clone();
        Box::pin(async move {
            gate.notified().await;
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let evaluator = FoldSpec {
        view: "eval".into(),
        key: "/k".into(),
        replace: false,
        stale_seconds: None,
        unavailable_seconds: None,
    }
    .digest()
    .expect("digest");
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carried_by_key_enforces_context_for_root_and_child_and_remote_operation_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ts: Timestamp = "2026-11-28T03:00:00Z".parse().expect("ts");
    let clock = Arc::new(FixedClock(ts));

    let gate = Arc::new(tokio::sync::Notify::new());
    let mut composer = Composer::new();
    composer.adapter("test");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.noop.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(Hold(gate.clone()))),
        "test",
    ));
    let fed = Federation::new(composer.daemon(), None, Listener::off(), None, Vec::new());
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("fed.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(707)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();

    let peer_daemon = DaemonId::from_parts(ts, 42);
    let peer: Peer = serde_json::from_value(json!({
        "daemon": peer_daemon.to_string(),
        "epoch": 1,
        "node": "node-42",
        "login": "example@mac",
        "roles": ["authority"],
        "address": "100.64.0.42:9443",
        "enrolled_at": "2026-11-28T03:00:00Z"
    }))
    .expect("peer");

    let acme: ContextId = "acme".parse().expect("acme");
    let personal: ContextId = "personal".parse().expect("personal");
    let person: Principal = "example@mac".parse().expect("principal");
    let cap = CapabilityName::new("test.noop.v1").expect("cap");
    let digest = format!("sha256:{}", "0".repeat(64))
        .parse()
        .expect("digest");

    let mk_proxy_delegation = |k: &str, parent: Option<OperationId>| Delegation {
        for_person: person.clone(),
        granted_by: DecisionId::from_parts(ts, 1),
        ceiling: "proxy".into(),
        expires: "2026-11-28T05:00:00Z".parse().expect("exp"),
        proxy: Some(Box::new(Proxied {
            audience: daemon.info().id,
            via: peer_daemon,
            record: OperationId::from_parts(ts, 900),
            login: Some("example@mac".into()),
            scope: ProxyScope {
                action: cap.to_string(),
                key: Some(IntentKey::new(k).expect("key")),
                parent,
                destination: None,
                resources: Vec::new(),
                payload_digest: Some(digest),
            },
        })),
        compute_allowance: None,
    };

    // 1. Root proxied op in `acme`: found in `acme`, NEVER found in `personal` or default.
    let root_op = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: Some(mk_proxy_delegation("shared-root-key", None)),
            parent: None,
            key: IntentKey::new("shared-root-key").expect("key"),
            capability: cap.clone(),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: acme.clone(),
        })
        .await
        .expect("submit root")
        .operation();

    assert!(
        fed.carried_by_key(
            &peer,
            "shared-root-key",
            None,
            Some("example@mac"),
            acme.clone(),
            None,
        )
        .await
        .expect("acme root lookup")
        .is_some()
    );
    assert!(
        fed.carried_by_key(
            &peer,
            "shared-root-key",
            None,
            Some("example@mac"),
            personal.clone(),
            None,
        )
        .await
        .expect("personal root lookup")
        .is_none()
    );

    // 2. Child proxied op under `root_op` in `acme`: found in `acme`, NEVER found in `personal`!
    let _child_op = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: Some(mk_proxy_delegation("child-key", Some(root_op))),
            parent: Some(root_op),
            key: IntentKey::new("child-key").expect("key"),
            capability: cap,
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: acme.clone(),
        })
        .await
        .expect("submit child")
        .operation();

    assert!(
        fed.carried_by_key(&peer, "child-key", Some(root_op), None, acme, None)
            .await
            .expect("acme child lookup")
            .is_some(),
        "matching context must find Scope::Child carried op"
    );
    assert!(
        fed.carried_by_key(&peer, "child-key", Some(root_op), None, personal, None)
            .await
            .expect("personal child lookup")
            .is_none(),
        "mismatched context MUST NOT return Scope::Child carried op"
    );
    assert!(
        fed.carried_by_key(
            &peer,
            "child-key",
            Some(root_op),
            None,
            ContextId::default(),
            None,
        )
        .await
        .expect("default child lookup")
        .is_none(),
        "default context MUST NOT return acme Scope::Child carried op"
    );

    // 3. `remote_operation` returns `None` (fails closed) for unknown/unreplicated operation ID.
    let missing_id = OperationId::from_parts(ts, 999_999);
    assert!(
        fed.remote_operation(&daemon, missing_id, None)
            .await
            .is_none()
    );

    gate.notify_waiters();
    daemon.stop();
    let _ = started.thread.join();
}
