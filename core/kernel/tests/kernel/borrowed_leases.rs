//! Integration tests for unfenced ancestor Lease borrowing and durable consumer cursors
//! (Wave 3 — Slice W3-B).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::workspace::WorkspaceStep;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectDone, EffectError,
    EffectFuture, EffectOutcome, Execute, Intent, IntentKey, Kernel, KernelConfig, KernelError,
    LeaseDecl, LeaseOn, Mode, OperationId, Principal, Receipt, Registry, RegistryBuilder,
    ResourceKind, RngIds, SchemaDoc, Submitted, reason,
};

#[derive(Debug)]
struct StepHandler {
    steps_run: Mutex<Vec<String>>,
    advance_resource_gen: Option<u64>,
}

impl StepHandler {
    fn new(advance_resource_gen: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            steps_run: Mutex::new(Vec::new()),
            advance_resource_gen,
        })
    }
}

impl Execute for StepHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let key = call.key.to_string();
        self.steps_run.lock().expect("steps").push(key);
        let next_gen = self.advance_resource_gen;
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({"ok": true}),
                output: Map::new(),
                summary: "done".into(),
                resource_generation: next_gen,
            })
        })
    }
}

fn allow_all_policy() -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn schema_requiring(field: &str) -> SchemaDoc {
    let doc = json!({
        "type": "object",
        "properties": { field: { "type": "string" } },
        "required": [field],
        "additionalProperties": true
    });
    SchemaDoc::parse(&doc.to_string()).expect("valid schema")
}

fn any_schema() -> SchemaDoc {
    SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).expect("valid schema")
}

fn make_workspace_decl(
    name: &str,
    handler: Arc<StepHandler>,
    ttl: SignedDuration,
    waits: bool,
) -> CapabilityDecl {
    let mut lease = LeaseDecl::on(
        ResourceKind::Workspace,
        Mode::ExclusiveWrite,
        LeaseOn::Member("/workspace".into()),
        ttl,
    );
    if waits {
        lease = lease.waiting();
    }
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(name).expect("test"),
        schema_requiring("workspace"),
        any_schema(),
        Effect::IdempotentWrite(handler),
        "test",
    );
    decl.leases = vec![lease];
    decl
}

fn make_resource_decl(
    name: &str,
    handler: Arc<StepHandler>,
    ttl: SignedDuration,
) -> CapabilityDecl {
    let lease = LeaseDecl::on(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        LeaseOn::Member("/resource".into()),
        ttl,
    );
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(name).expect("test"),
        schema_requiring("resource"),
        any_schema(),
        Effect::IdempotentWrite(handler),
        "test",
    );
    decl.leases = vec![lease];
    decl
}

fn build_registry(decls: Vec<CapabilityDecl>) -> Registry {
    let mut builder = RegistryBuilder::new(1);
    for decl in decls {
        builder.register(decl).expect("register decl");
    }
    builder.build().expect("build registry")
}

fn open_kernel(path: &std::path::Path, decls: Vec<CapabilityDecl>, now: Timestamp) -> Kernel {
    let (kernel, _) = Kernel::open(
        path,
        build_registry(decls),
        allow_all_policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(42)),
        now,
    )
    .expect("open kernel");
    kernel
}

fn intent(capability: &str, key: &str, parent: Option<OperationId>, arguments: Value) -> Intent {
    Intent {
        principal: Principal::Person("example@mac".into()),
        delegation: None,
        parent,
        key: IntentKey::new(key).expect("test"),
        capability: CapabilityName::new(capability).expect("test"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: ContextId::default(),
    }
}

fn refused(res: Result<Submitted, KernelError>) -> sw_kernel::Refusal {
    match res {
        Err(KernelError::Refused(r)) => r,
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[path = "workspace_upgrade.rs"]
mod workspace_upgrade;

/// Parent holds an exclusive write Lease on workspace `ws-alpha`; child and grandchild borrow
/// it without deadlocking, child commits a workspace step advancing the borrowed Lease's
/// generation, child settlement never releases parent's Lease, and parent completes cleanly.
#[test]
fn unfenced_ancestor_lease_borrowing_advances_generation_and_preserves_parent_lease() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let parent_handler = StepHandler::new(None);
    let child_handler = StepHandler::new(None);
    let grandchild_handler = StepHandler::new(None);
    let ttl = SignedDuration::from_mins(5);

    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![
            make_workspace_decl("work.parent.v1", parent_handler, ttl, false),
            make_workspace_decl("work.child.v1", child_handler, ttl, false),
            make_workspace_decl("work.grandchild.v1", grandchild_handler, ttl, false),
        ],
        now,
    );

    // 1. Parent acquires the exclusive write Lease on ws-alpha.
    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-1",
                None,
                json!({"workspace": "ws-alpha"}),
            ),
            now,
        )
        .expect("parent admitted")
    else {
        panic!("expected parent accepted");
    };
    let parent_rec = kernel.operation(parent_op).expect("parent record");
    assert_eq!(parent_rec.leases.len(), 1);
    assert!(parent_rec.borrowed_leases.is_empty());
    let parent_lease = parent_rec.leases[0];

    // Step parent so its effect is running (EffectRequest in flight).
    let parent_step = kernel.step(now).expect("step parent");
    assert_eq!(parent_step.effects.len(), 1);
    let parent_req = parent_step.effects.into_iter().next().expect("test");
    assert_eq!(parent_req.attempt.operation, parent_op);

    // 2. Unrelated root Operation requesting ws-alpha MUST still be refused SW_LEASE_HELD.
    let refusal = refused(kernel.submit(
        intent(
            "work.child.v1",
            "unrelated-1",
            None,
            json!({"workspace": "ws-alpha"}),
        ),
        now,
    ));
    assert_eq!(refusal.reason, reason::SW_LEASE_HELD);

    // 3. Direct child borrows parent's unfenced Lease cleanly with zero deadlock.
    let Submitted::Accepted {
        operation: child_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.child.v1",
                "c-1",
                Some(parent_op),
                json!({"workspace": "ws-alpha"}),
            ),
            now,
        )
        .expect("child borrows parent lease")
    else {
        panic!("expected child accepted");
    };
    let child_rec = kernel.operation(child_op).expect("child record");
    assert!(
        child_rec.leases.is_empty(),
        "child must not own parent's lease"
    );
    assert_eq!(child_rec.borrowed_leases, vec![parent_lease]);

    // 4. Grandchild walks grandchild -> child -> parent and borrows the same Lease.
    let Submitted::Accepted {
        operation: grandchild_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.grandchild.v1",
                "g-1",
                Some(child_op),
                json!({"workspace": "ws-alpha"}),
            ),
            now,
        )
        .expect("grandchild borrows grandparent lease")
    else {
        panic!("expected grandchild accepted");
    };
    let gc_rec = kernel.operation(grandchild_op).expect("gc record");
    assert!(gc_rec.leases.is_empty());
    assert_eq!(gc_rec.borrowed_leases, vec![parent_lease]);

    // Step child and grandchild so both begin execution.
    let step = kernel.step(now).expect("step child & gc");
    assert_eq!(step.effects.len(), 2);
    let child_req = step
        .effects
        .iter()
        .find(|r| r.attempt.operation == child_op)
        .expect("child req")
        .clone();
    let gc_req = step
        .effects
        .iter()
        .find(|r| r.attempt.operation == grandchild_op)
        .expect("gc req")
        .clone();

    // Grandchild finishes first.
    kernel
        .effect_done(
            EffectDone {
                attempt: gc_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"gc": true}),
                    output: Map::new(),
                    summary: "gc done".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("gc done");
    assert!(kernel.operation(grandchild_op).expect("test").settled());
    // Parent's Lease MUST still be held!
    let still_held = kernel
        .leases()
        .find(parent_lease)
        .expect("parent lease kept after gc settles");
    assert_eq!(still_held.holder, parent_op);
    assert_eq!(still_held.resource.generation, 0);

    // Child commits a workspace step advancing ws-alpha generation 0 -> 1 via the borrowed Lease.
    let step = WorkspaceStep {
        key: "step-1".into(),
        workspace: "ws-alpha".into(),
        generation: 1,
        touched: vec!["src/main.rs".into()],
        snapshot: json!({"files": {"src/main.rs": "fn main() {}"}}),
    };
    kernel
        .effect_done(
            EffectDone {
                attempt: child_req.attempt,
                outcome: EffectOutcome::Stepped(Box::new((
                    Receipt {
                        provider: "test".into(),
                        native: json!({"step": 1}),
                        output: Map::new(),
                        summary: "stepped".into(),
                        resource_generation: Some(1),
                    },
                    step,
                ))),
            },
            now,
        )
        .expect("child stepped done");
    let child_after = kernel.operation(child_op).expect("test");
    assert_eq!(child_after.state.as_str(), "succeeded");
    assert!(child_after.borrowed_leases.is_empty());

    // Parent's Lease MUST STILL be held by parent AND advanced to generation 1!
    let advanced = kernel
        .leases()
        .find(parent_lease)
        .expect("parent lease kept after child settles");
    assert_eq!(advanced.holder, parent_op);
    assert_eq!(advanced.resource.generation, 1);

    // Parent completes cleanly (NOT spuriously fenced by child's generation advance) and releases.
    kernel
        .effect_done(
            EffectDone {
                attempt: parent_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"parent": true}),
                    output: Map::new(),
                    summary: "parent done".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("parent done");
    assert_eq!(
        kernel.operation(parent_op).expect("test").state.as_str(),
        "succeeded"
    );
    assert!(
        kernel.leases().find(parent_lease).is_none(),
        "parent lease released once parent settles"
    );
}

/// Fencing an ancestor's Lease immediately fences a borrowing child before `effect_begun`,
/// and refuses new children from borrowing the fenced ancestor Lease.
#[test]
fn ancestor_fencing_immediately_fences_borrowing_child() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let parent_handler = StepHandler::new(None);
    let child_handler = StepHandler::new(None);
    let waiter_handler = StepHandler::new(None);
    let ttl = SignedDuration::from_secs(30);

    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![
            make_workspace_decl("work.parent.v1", parent_handler, ttl, false),
            make_workspace_decl("work.child.v1", child_handler.clone(), ttl, false),
            make_workspace_decl("work.waiter.v1", waiter_handler, ttl, true),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-fence",
                None,
                json!({"workspace": "ws-beta"}),
            ),
            now,
        )
        .expect("test")
    else {
        panic!("expected parent accepted");
    };
    let parent_lease = kernel.operation(parent_op).expect("test").leases[0];

    // Child borrows parent's unfenced Lease, BEFORE stepping child into effect_begun.
    let Submitted::Accepted {
        operation: child_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.child.v1",
                "c-fence",
                Some(parent_op),
                json!({"workspace": "ws-beta"}),
            ),
            now,
        )
        .expect("test")
    else {
        panic!("expected child accepted");
    };
    assert_eq!(
        kernel.operation(child_op).expect("test").borrowed_leases,
        vec![parent_lease]
    );

    // An unrelated waiter waits on ws-beta so expiry sweep will fence parent_lease.
    let _waiter = kernel
        .submit(
            intent(
                "work.waiter.v1",
                "w-1",
                None,
                json!({"workspace": "ws-beta"}),
            ),
            now,
        )
        .expect("test");

    // Advance past TTL and step: expiry sweep fences parent_lease, so child fails SW_LEASE_FENCED
    // at pre-effect_begun check without ever invoking child_handler!
    now += SignedDuration::from_secs(60);
    let _ = kernel.step(now).expect("step after expiry");

    let lease_after = kernel
        .leases()
        .find(parent_lease)
        .expect("fenced lease still present");
    assert!(lease_after.fenced, "parent lease should be fenced by sweep");

    let child_after = kernel.operation(child_op).expect("test");
    assert_eq!(child_after.state.as_str(), "failed");
    assert_eq!(
        child_after
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| &e.reason),
        Some(&reason::SW_LEASE_FENCED)
    );
    assert!(
        child_handler.steps_run.lock().expect("test").is_empty(),
        "fenced borrowing child must never execute"
    );

    // A new child submitted after parent_lease is fenced is refused immediately at Stage 4.
    let err = refused(kernel.submit(
        intent(
            "work.child.v1",
            "c-after-fence",
            Some(parent_op),
            json!({"workspace": "ws-beta"}),
        ),
        now,
    ));
    assert_eq!(err.code, Code::LeaseHeld);
    assert_eq!(err.reason, reason::SW_LEASE_FENCED);
}

/// Borrowing child settling with `Receipt.resource_generation` advances the ancestor's
/// `Resource` Lease generation without releasing it.
#[test]
fn borrowing_child_resource_generation_advances_ancestor_lease() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let parent_handler = StepHandler::new(None);
    let child_handler = StepHandler::new(Some(6));
    let ttl = SignedDuration::from_mins(5);

    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![
            make_resource_decl("res.parent.v1", parent_handler, ttl),
            make_resource_decl("res.child.v1", child_handler, ttl),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "res.parent.v1",
                "rp-1",
                None,
                json!({"resource": "box-9", "resource_generation": 5}),
            ),
            now,
        )
        .expect("test")
    else {
        panic!("expected accepted");
    };
    let parent_lease = kernel.operation(parent_op).expect("test").leases[0];
    let _parent_req = kernel.step(now).expect("test");

    let Submitted::Accepted {
        operation: child_op,
        ..
    } = kernel
        .submit(
            intent(
                "res.child.v1",
                "rc-1",
                Some(parent_op),
                json!({"resource": "box-9"}),
            ),
            now,
        )
        .expect("test")
    else {
        panic!("expected child accepted");
    };
    let step = kernel.step(now).expect("test");
    let child_req = step
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == child_op)
        .expect("test");
    kernel
        .effect_done(
            EffectDone {
                attempt: child_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "advanced".into(),
                    resource_generation: Some(6),
                })),
            },
            now,
        )
        .expect("test");

    let lease = kernel
        .leases()
        .find(parent_lease)
        .expect("still held by parent");
    assert_eq!(lease.holder, parent_op);
    assert_eq!(lease.resource.generation, 6);
}

/// Durable per-`(context_id, bundle_id, stream_name)` consumer cursors enforce monotonic
/// progression, refuse backward regressions unless `reset=true`, isolate Contexts, and
/// survive daemon store restart.
#[test]
fn durable_consumer_cursors_are_monotonic_context_isolated_and_restart_safe() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store_path = dir.path().join("cursors.db");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let mut kernel = open_kernel(&store_path, Vec::new(), now);
    let personal: ContextId = "personal".parse().expect("test");
    let acme: ContextId = "acme".parse().expect("test");

    assert_eq!(
        kernel
            .read_consumer_cursor(&personal, "puca", "events")
            .expect("test"),
        None
    );

    let first = kernel
        .ack_consumer_cursor(
            &personal,
            "puca",
            "events",
            10,
            Some("dmn:1:10".into()),
            false,
            now,
        )
        .expect("test")
        .expect("ack 10");
    assert_eq!(first.seq, 10);
    assert_eq!(first.cursor.as_deref(), Some("dmn:1:10"));

    // Backward regression refused when reset=false.
    let err = kernel
        .ack_consumer_cursor(&personal, "puca", "events", 9, None, false, now)
        .expect("test")
        .expect_err("regression must be refused");
    assert_eq!(err.reason, reason::SW_ARGUMENTS_INVALID);

    // Advancing forward succeeds.
    let second = kernel
        .ack_consumer_cursor(
            &personal,
            "puca",
            "events",
            25,
            Some("dmn:1:25".into()),
            false,
            now,
        )
        .expect("test")
        .expect("ack 25");
    assert_eq!(second.seq, 25);

    // Explicit reset=true allows moving backward.
    let reset = kernel
        .ack_consumer_cursor(&personal, "puca", "events", 5, None, true, now)
        .expect("test")
        .expect("reset 5");
    assert_eq!(reset.seq, 5);

    // Separate Context is isolated.
    assert_eq!(
        kernel
            .read_consumer_cursor(&acme, "puca", "events")
            .expect("test"),
        None
    );
    let work_cur = kernel
        .ack_consumer_cursor(
            &acme,
            "puca",
            "events",
            99,
            Some("dmn:1:99".into()),
            false,
            now,
        )
        .expect("test")
        .expect("ack 99");
    assert_eq!(work_cur.seq, 99);

    // Crash & reopen store -> both Contexts' cursors survive durably.
    drop(kernel);
    let reopened = open_kernel(&store_path, Vec::new(), now + SignedDuration::from_secs(5));
    let personal_after = reopened
        .read_consumer_cursor(&personal, "puca", "events")
        .expect("test")
        .expect("personal cursor survived restart");
    assert_eq!(personal_after.seq, 5);
    let acme_after = reopened
        .read_consumer_cursor(&acme, "puca", "events")
        .expect("test")
        .expect("acme cursor survived restart");
    assert_eq!(acme_after.seq, 99);
    assert_eq!(acme_after.cursor.as_deref(), Some("dmn:1:99"));
}

fn make_non_replayable_resource_decl(
    name: &str,
    handler: Arc<StepHandler>,
    ttl: SignedDuration,
) -> CapabilityDecl {
    let lease = LeaseDecl::on(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        LeaseOn::Member("/resource".into()),
        ttl,
    );
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(name).expect("test"),
        schema_requiring("resource"),
        any_schema(),
        Effect::NonReplayable(handler),
        "test",
    );
    decl.leases = vec![lease];
    decl
}

/// Owner-fence check runs BEFORE generation mismatch so fencing an owner Lease always fences
/// sub-Leases even after a descendant advances the sub-Lease's generation.
#[test]
fn owner_fence_check_catches_fenced_owner_even_after_generation_advance() {
    #[derive(Default)]
    struct MemoryStore {
        fences: std::collections::BTreeMap<(String, String), u64>,
    }
    impl sw_kernel_types::LeaseStore for MemoryStore {
        type Error = String;
        fn read_fence(&self, kind: &str, id: &str) -> Result<Option<u64>, String> {
            Ok(self.fences.get(&(kind.to_owned(), id.to_owned())).copied())
        }
        fn write_lease(&mut self, _: sw_kernel::LeaseId, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn write_fence(&mut self, kind: &str, id: &str, fence: u64) -> Result<(), String> {
            self.fences.insert((kind.to_owned(), id.to_owned()), fence);
            Ok(())
        }
        fn delete_lease(&mut self, _: sw_kernel::LeaseId) -> Result<(), String> {
            Ok(())
        }
        fn encode_error(&self, e: serde_json::Error) -> String {
            e.to_string()
        }
    }

    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let mut state = sw_kernel_types::LeaseState::default();
    let mut store = MemoryStore::default();
    let owner_op = OperationId::from_parts(now, 1);
    let sub_op = OperationId::from_parts(now, 2);
    let owner_lease_id = sw_kernel::LeaseId::from_parts(now, 10);
    let sub_lease_id = sw_kernel::LeaseId::from_parts(now, 11);
    let ttl = SignedDuration::from_mins(5);

    let owner_held = state
        .acquire(
            &mut store,
            owner_lease_id,
            sw_kernel::LeaseRequest {
                holder: owner_op,
                resource: sw_kernel::ResourceRef {
                    kind: ResourceKind::Resource,
                    id: "vm-1".into(),
                    generation: 0,
                },
                mode: Mode::Owner,
                ttl,
                under: None,
            },
            now,
        )
        .expect("store")
        .expect("owner lease");
    let sub_held = state
        .acquire(
            &mut store,
            sub_lease_id,
            sw_kernel::LeaseRequest {
                holder: sub_op,
                resource: sw_kernel::ResourceRef {
                    kind: ResourceKind::Resource,
                    id: "vm-1".into(),
                    generation: 0,
                },
                mode: Mode::ExclusiveWrite,
                ttl,
                under: Some(owner_held.lease),
            },
            now,
        )
        .expect("store")
        .expect("sub lease");
    let sub_before = state.find(sub_held.lease).expect("sub").clone();

    // Descendant advances sub-lease generation 0 -> 1, then owner lease is released/fenced.
    state
        .advance(&mut store, sub_held.lease, 1)
        .expect("advance");
    state
        .fence(&mut store, owner_held.lease)
        .expect("fence owner");

    // Presenting sub_lease's original (gen 0) must report LeaseError::Stale (owner fenced),
    // NOT LeaseError::Generation!
    let presented = sw_kernel::Presented {
        lease: sub_before.id,
        resource: sub_before.resource,
        fence: sub_before.fence,
    };
    let err = state
        .check(&[presented])
        .expect_err("fenced owner must be caught before generation check");
    assert!(
        matches!(err, sw_kernel::LeaseError::Stale { .. }),
        "expected LeaseError::Stale for fenced owner, got {err:?}"
    );
}

/// A `wait: false` child keeps the parent's exclusive Lease alive until the child settles, and
/// cancelling the parent propagates cancellation to live spawned children.
#[test]
fn wait_false_child_holds_parent_lease_until_settled_and_inherits_cancel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let ttl = SignedDuration::from_mins(5);
    let mut kernel = open_kernel(
        &dir.path().join("async-child.db"),
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            make_workspace_decl("work.child.v1", StepHandler::new(None), ttl, false),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-async",
                None,
                json!({"workspace": "ws-async"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected accepted");
    };
    let parent_lease = kernel.operation(parent_op).expect("parent").leases[0];
    let parent_req = kernel
        .step(now)
        .expect("step parent")
        .effects
        .into_iter()
        .next()
        .expect("parent req");

    // Spawn child borrowing parent's Lease (wait: false semantics: parent returns before child settles).
    let Submitted::Accepted {
        operation: child_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.child.v1",
                "c-async",
                Some(parent_op),
                json!({"workspace": "ws-async"}),
            ),
            now,
        )
        .expect("child")
    else {
        panic!("expected accepted");
    };
    let child_req = kernel
        .step(now)
        .expect("step child")
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == child_op)
        .expect("child req");

    // Parent's own effect completes BEFORE child settles -> parent MUST defer settlement and KEEP lease!
    kernel
        .effect_done(
            EffectDone {
                attempt: parent_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "parent returned early".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("parent effect done");
    assert!(
        !kernel.operation(parent_op).expect("parent").settled(),
        "parent must wait for live spawned child before settling"
    );
    assert!(
        kernel.leases().find(parent_lease).is_some(),
        "parent Lease must remain held while spawned child is live"
    );

    // Unrelated root writer MUST still be refused SW_LEASE_HELD!
    let err = refused(kernel.submit(
        intent(
            "work.child.v1",
            "intruder-1",
            None,
            json!({"workspace": "ws-async"}),
        ),
        now,
    ));
    assert_eq!(err.reason, reason::SW_LEASE_HELD);

    // Child settles -> stepping kernel delivers the wake, concludes parent, and releases parent's Lease!
    kernel
        .effect_done(
            EffectDone {
                attempt: child_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "child done".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("child done");
    let _ = kernel.step(now).expect("deliver child settled wake");
    let _ = kernel.step(now).expect("settle parent after wake");
    assert_eq!(
        kernel.operation(parent_op).expect("parent").state.as_str(),
        "succeeded"
    );
    assert!(
        kernel.leases().find(parent_lease).is_none(),
        "parent Lease released once child and parent settled"
    );

    // Sub-case 2: cancelling parent while child is live propagates cancel_requested to child.
    let Submitted::Accepted { operation: p2, .. } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-cancel",
                None,
                json!({"workspace": "ws-cancel"}),
            ),
            now,
        )
        .expect("p2")
    else {
        panic!("expected accepted");
    };
    let _p2_req = kernel.step(now).expect("step p2");
    let Submitted::Accepted { operation: c2, .. } = kernel
        .submit(
            intent(
                "work.child.v1",
                "c-cancel",
                Some(p2),
                json!({"workspace": "ws-cancel"}),
            ),
            now,
        )
        .expect("c2")
    else {
        panic!("expected accepted");
    };
    let c2_req = kernel
        .step(now)
        .expect("step c2")
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == c2)
        .expect("c2 req");
    let _ = kernel
        .deliver(
            p2,
            sw_kernel::OperationIntent::Cancel {
                key: IntentKey::new("cancel-p2").expect("key"),
            },
            &Principal::Person("example@mac".into()),
            now,
        )
        .expect("deliver cancel p2");
    let cancel_step = kernel.step(now).expect("step cancel p2");
    assert!(
        cancel_step.interrupts.iter().any(|a| a.operation == c2)
            || kernel.operation(c2).expect("c2").cancel_requested
    );
    assert!(
        kernel.operation(c2).expect("c2").cancel_requested,
        "cancelling parent must propagate cancel_requested to live spawned child"
    );
    kernel
        .effect_done(
            EffectDone {
                attempt: c2_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError::new(
                    Code::Failed,
                    reason::SW_CANCELLED,
                    "cancelled",
                ))),
            },
            now,
        )
        .expect("c2 done after cancel");
    let _ = kernel.step(now).expect("step after c2 cancel");
    assert!(kernel.operation(c2).expect("c2").settled());
}

/// Concurrent sibling borrowers on the same ancestor Lease are refused (`!waits`) or
/// serialized (`waits: true`), while nested `parent -> child -> grandchild` still succeeds.
#[test]
fn concurrent_sibling_borrowers_are_serialized_while_nested_chain_succeeds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let ttl = SignedDuration::from_mins(5);
    let mut kernel = open_kernel(
        &dir.path().join("siblings.db"),
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            make_workspace_decl("work.nowait.v1", StepHandler::new(None), ttl, false),
            make_workspace_decl("work.wait.v1", StepHandler::new(None), ttl, true),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-sib",
                None,
                json!({"workspace": "ws-sib"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected accepted");
    };
    let parent_lease = kernel.operation(parent_op).expect("parent").leases[0];
    let _ = kernel.step(now).expect("step parent");

    // Child A borrows ws-sib.
    let Submitted::Accepted {
        operation: child_a, ..
    } = kernel
        .submit(
            intent(
                "work.nowait.v1",
                "ca",
                Some(parent_op),
                json!({"workspace": "ws-sib"}),
            ),
            now,
        )
        .expect("child A")
    else {
        panic!("expected accepted");
    };
    assert_eq!(
        kernel.operation(child_a).expect("ca").borrowed_leases,
        vec![parent_lease]
    );

    // Non-waiting sibling Child B MUST be refused SW_LEASE_HELD.
    let err = refused(kernel.submit(
        intent(
            "work.nowait.v1",
            "cb",
            Some(parent_op),
            json!({"workspace": "ws-sib"}),
        ),
        now,
    ));
    assert_eq!(err.reason, reason::SW_LEASE_HELD);

    // Waiting sibling Child C MUST queue behind Child A (NOT borrow concurrently).
    let Submitted::Accepted {
        operation: child_c, ..
    } = kernel
        .submit(
            intent(
                "work.wait.v1",
                "cc",
                Some(parent_op),
                json!({"workspace": "ws-sib"}),
            ),
            now,
        )
        .expect("child C waits")
    else {
        panic!("expected accepted");
    };
    assert!(
        kernel
            .operation(child_c)
            .expect("cc")
            .borrowed_leases
            .is_empty(),
        "queued sibling must not hold borrow until Child A settles"
    );

    // Nested grandchild under Child A MUST still borrow immediately without deadlock.
    let Submitted::Accepted {
        operation: gc_a, ..
    } = kernel
        .submit(
            intent(
                "work.nowait.v1",
                "gca",
                Some(child_a),
                json!({"workspace": "ws-sib"}),
            ),
            now,
        )
        .expect("grandchild borrows through child A")
    else {
        panic!("expected accepted");
    };
    assert_eq!(
        kernel.operation(gc_a).expect("gca").borrowed_leases,
        vec![parent_lease]
    );

    // Step dispatches Child A and Grandchild A, NOT Child C.
    let step = kernel.step(now).expect("step");
    assert!(step.effects.iter().any(|r| r.attempt.operation == child_a));
    assert!(step.effects.iter().any(|r| r.attempt.operation == gc_a));
    assert!(!step.effects.iter().any(|r| r.attempt.operation == child_c));

    let gca_req = step
        .effects
        .iter()
        .find(|r| r.attempt.operation == gc_a)
        .expect("gca")
        .clone();
    let ca_req = step
        .effects
        .iter()
        .find(|r| r.attempt.operation == child_a)
        .expect("ca")
        .clone();

    // Finish grandchild and Child A -> Child C wakes, borrows parent_lease, and runs!
    for req in [gca_req, ca_req] {
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({"ok": true}),
                        output: Map::new(),
                        summary: "done".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .expect("done");
    }
    let mut cc_req = None;
    for _ in 0..4 {
        let s = kernel.step(now).expect("step child C");
        if let Some(found) = s
            .effects
            .into_iter()
            .find(|r| r.attempt.operation == child_c)
        {
            cc_req = Some(found);
            break;
        }
    }
    let cc_req = cc_req.expect("child C must wake and run once Child A settles");
    assert_eq!(
        kernel.operation(child_c).expect("cc").borrowed_leases,
        vec![parent_lease]
    );
    kernel
        .effect_done(
            EffectDone {
                attempt: cc_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "cc done".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("cc done");
    assert_eq!(
        kernel.operation(child_c).expect("cc").state.as_str(),
        "succeeded"
    );
}

/// Cross-principal child attachment is refused at admission before any Lease borrow.
#[test]
fn cross_principal_child_borrow_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let ttl = SignedDuration::from_mins(5);
    let mut kernel = open_kernel(
        &dir.path().join("xprincipal.db"),
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            make_workspace_decl("work.child.v1", StepHandler::new(None), ttl, false),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-alice",
                None,
                json!({"workspace": "ws-priv"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected accepted");
    };
    let mut bob_intent = intent(
        "work.child.v1",
        "c-bob",
        Some(parent_op),
        json!({"workspace": "ws-priv"}),
    );
    bob_intent.principal = Principal::Person("bob@mac".into());
    let err = refused(kernel.submit(bob_intent, now));
    assert_eq!(err.code, Code::DecisionDenied);
    assert_eq!(err.reason, reason::SW_DECISION_DENIED);
}

/// F192: a borrowing `NonReplayable` child ending `OutcomeUnknown` forces its parent to
/// `OutcomeUnknown` with `ResourceDisposition::Keep`, preserving the parent's exclusive Lease
/// both live and across store crash/reopen until `kernel.resource.resolve.v1`.
#[test]
fn non_replayable_borrowing_child_outcome_unknown_preserves_parent_lease_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store_path = dir.path().join("f192.db");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let ttl = SignedDuration::from_mins(5);
    let decls = || {
        vec![
            make_resource_decl("res.parent.v1", StepHandler::new(None), ttl),
            make_non_replayable_resource_decl("res.child.v1", StepHandler::new(None), ttl),
        ]
    };
    let mut kernel = open_kernel(&store_path, decls(), now);

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "res.parent.v1",
                "p-f192",
                None,
                json!({"resource": "res-f192"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected accepted");
    };
    let parent_lease = kernel.operation(parent_op).expect("parent").leases[0];
    let parent_req = kernel
        .step(now)
        .expect("step parent")
        .effects
        .into_iter()
        .next()
        .expect("parent req");

    let Submitted::Accepted {
        operation: child_op,
        ..
    } = kernel
        .submit(
            intent(
                "res.child.v1",
                "c-f192",
                Some(parent_op),
                json!({"resource": "res-f192"}),
            ),
            now,
        )
        .expect("child")
    else {
        panic!("expected accepted");
    };
    let child_req = kernel
        .step(now)
        .expect("step child")
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == child_op)
        .expect("child req");

    // Child ends OutcomeUnknown (e.g., subprocess crashed mid-NonReplayable effect).
    kernel
        .effect_done(
            EffectDone {
                attempt: child_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError::new(
                    Code::OutcomeUnknown,
                    reason::SW_EFFECT_INTERRUPTED,
                    "subprocess crashed mid-effect",
                ))),
            },
            now,
        )
        .expect("child outcome unknown");
    let child_after = kernel.operation(child_op).expect("child");
    assert!(child_after.outcome_unknown());

    // Parent tries to succeed, but kernel MUST upgrade parent to OutcomeUnknown and KEEP its Lease!
    kernel
        .effect_done(
            EffectDone {
                attempt: parent_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "parent tried to succeed".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("parent done");
    let parent_after = kernel.operation(parent_op).expect("parent");
    assert!(
        parent_after.outcome_unknown(),
        "parent must be upgraded to outcome_unknown when borrowing child ended outcome_unknown"
    );
    assert!(
        kernel.leases().find(parent_lease).is_some(),
        "parent Lease must be kept (ResourceDisposition::Keep)"
    );

    // Third writer MUST be blocked by the kept Lease.
    let err = refused(kernel.submit(
        intent(
            "res.parent.v1",
            "writer-3-live",
            None,
            json!({"resource": "res-f192"}),
        ),
        now,
    ));
    assert_eq!(err.reason, reason::SW_LEASE_HELD);

    // Crash & reopen store -> kept Lease MUST still block a third writer!
    drop(kernel);
    let now2 = now + SignedDuration::from_secs(5);
    let mut reopened = open_kernel(&store_path, decls(), now2);
    assert!(
        reopened.leases().find(parent_lease).is_some(),
        "kept Lease must survive daemon crash/reopen"
    );
    let err2 = refused(reopened.submit(
        intent(
            "res.parent.v1",
            "writer-3-reopened",
            None,
            json!({"resource": "res-f192"}),
        ),
        now2,
    ));
    assert_eq!(err2.reason, reason::SW_LEASE_HELD);

    // Resolve parent via OperationIntent::Resolve -> releases Lease, third writer succeeds!
    reopened
        .deliver(
            parent_op,
            sw_kernel::OperationIntent::Resolve {
                key: IntentKey::new("resolve-f192").expect("key"),
                resolution: sw_kernel::Resolution::ReleaseWithAbsence,
                evidence: "operator verified resource state".into(),
                operation: None,
            },
            &Principal::Person("example@mac".into()),
            now2,
        )
        .expect("resolve delivered");
    let _ = reopened.step(now2).expect("step resolve 1");
    let _ = reopened.step(now2).expect("step resolve 2");
    assert!(
        reopened.leases().find(parent_lease).is_none(),
        "Lease must be released after kernel.resource.resolve.v1"
    );
    let third = reopened
        .submit(
            intent(
                "res.parent.v1",
                "writer-3-after-resolve",
                None,
                json!({"resource": "res-f192"}),
            ),
            now2,
        )
        .expect("third writer succeeds after resolve");
    assert!(matches!(third, Submitted::Accepted { .. }));
}

/// Resource-scoped borrowed generation advance updates ONLY the stepped Workspace Lease and
/// never clobbers or regresses an unrelated borrowed Workspace Lease.
#[test]
fn scoped_borrowed_generation_advance_does_not_clobber_unrelated_workspace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-28T10:00:00Z".parse().expect("test");
    let ttl = SignedDuration::from_mins(5);

    let make_two_ws = |name: &str| {
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(name).expect("cap"),
            any_schema(),
            any_schema(),
            Effect::IdempotentWrite(StepHandler::new(None)),
            "test",
        );
        decl.leases = vec![
            LeaseDecl::on(
                ResourceKind::Workspace,
                Mode::ExclusiveWrite,
                LeaseOn::Member("/ws_a".into()),
                ttl,
            ),
            LeaseDecl::on(
                ResourceKind::Workspace,
                Mode::ExclusiveWrite,
                LeaseOn::Member("/ws_b".into()),
                ttl,
            ),
        ];
        decl
    };

    let mut kernel = open_kernel(
        &dir.path().join("scoped-gen.db"),
        vec![
            make_two_ws("work.two-parent.v1"),
            make_two_ws("work.two-child.v1"),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            intent(
                "work.two-parent.v1",
                "p-two",
                None,
                json!({"ws_a": "ws-a", "ws_b": "ws-b"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected accepted");
    };
    let parent_leases = kernel.operation(parent_op).expect("parent").leases.clone();
    assert_eq!(parent_leases.len(), 2);
    let lease_a = parent_leases
        .iter()
        .copied()
        .find(|id| kernel.leases().find(*id).expect("a").resource.id == "ws-a")
        .expect("lease_a");
    let lease_b = parent_leases
        .iter()
        .copied()
        .find(|id| kernel.leases().find(*id).expect("b").resource.id == "ws-b")
        .expect("lease_b");
    let _ = kernel.step(now).expect("step parent");

    // Child 1a and 1b step ws-b sequentially 0 -> 1 -> 2.
    for (k, gen_num) in [("c-step-b-1", 1u64), ("c-step-b-2", 2u64)] {
        let Submitted::Accepted { operation: c1, .. } = kernel
            .submit(
                intent(
                    "work.two-child.v1",
                    k,
                    Some(parent_op),
                    json!({"ws_a": "ws-a", "ws_b": "ws-b"}),
                ),
                now,
            )
            .expect("c1")
        else {
            panic!("expected accepted");
        };
        let c1_req = kernel
            .step(now)
            .expect("step c1")
            .effects
            .into_iter()
            .find(|r| r.attempt.operation == c1)
            .expect("c1 req");
        kernel
            .effect_done(
                EffectDone {
                    attempt: c1_req.attempt,
                    outcome: EffectOutcome::Stepped(Box::new((
                        Receipt {
                            provider: "test".into(),
                            native: json!({"step": gen_num}),
                            output: Map::new(),
                            summary: "stepped ws-b".into(),
                            resource_generation: Some(gen_num),
                        },
                        WorkspaceStep {
                            key: format!("step-b-{gen_num}"),
                            workspace: "ws-b".into(),
                            generation: gen_num,
                            touched: vec!["b.txt".into()],
                            snapshot: json!({}),
                        },
                    ))),
                },
                now,
            )
            .expect("c1 done");
        assert_eq!(
            kernel.operation(c1).expect("c1").state.as_str(),
            "succeeded"
        );
    }
    assert_eq!(
        kernel
            .leases()
            .find(lease_a)
            .expect("a")
            .resource
            .generation,
        0
    );
    assert_eq!(
        kernel
            .leases()
            .find(lease_b)
            .expect("b")
            .resource
            .generation,
        2
    );

    // Child 2 steps ws-a to generation 1 -> MUST advance ws-a (0 -> 1) and NOT clobber ws-b (stays 2)!
    let Submitted::Accepted { operation: c2, .. } = kernel
        .submit(
            intent(
                "work.two-child.v1",
                "c-step-a",
                Some(parent_op),
                json!({"ws_a": "ws-a", "ws_b": "ws-b"}),
            ),
            now,
        )
        .expect("c2")
    else {
        panic!("expected accepted");
    };
    let c2_req = kernel
        .step(now)
        .expect("step c2")
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == c2)
        .expect("c2 req");
    kernel
        .effect_done(
            EffectDone {
                attempt: c2_req.attempt,
                outcome: EffectOutcome::Stepped(Box::new((
                    Receipt {
                        provider: "test".into(),
                        native: json!({"step": 1}),
                        output: Map::new(),
                        summary: "stepped ws-a".into(),
                        resource_generation: Some(1),
                    },
                    WorkspaceStep {
                        key: "step-a-1".into(),
                        workspace: "ws-a".into(),
                        generation: 1,
                        touched: vec!["a.txt".into()],
                        snapshot: json!({}),
                    },
                ))),
            },
            now,
        )
        .expect("c2 done");
    assert_eq!(
        kernel
            .leases()
            .find(lease_a)
            .expect("a")
            .resource
            .generation,
        1
    );
    assert_eq!(
        kernel
            .leases()
            .find(lease_b)
            .expect("b")
            .resource
            .generation,
        2,
        "unrelated borrowed Workspace Lease generation must never be clobbered or regressed"
    );
}

#[test]
fn remote_composite_proxy_carrier_is_admitted_while_spoofed_children_are_refused() {
    use sw_kernel::proxy::{Carried, Issued, LIFETIME, PROXY, ProxyArguments};
    use sw_kernel::{ChildSpec, Composite, DaemonId, Planned, ProxyScope, WaitPolicy};

    let now: Timestamp = "2026-11-28T12:00:00Z".parse().unwrap();
    let dir = tempfile::tempdir().expect("tempdir");
    let remote: DaemonId = "dmn_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap();
    let proxy_handler = StepHandler::new(None);
    let compose_handler = StepHandler::new(None);
    let leaf_handler = StepHandler::new(None);

    let proxy_decl = CapabilityDecl::new(
        CapabilityName::new(PROXY).unwrap(),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(proxy_handler),
        "test",
    );
    let leaf_decl = CapabilityDecl::new(
        CapabilityName::new("work.leaf.v1").unwrap(),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(leaf_handler),
        "test",
    );
    let mut remote_composite = CapabilityDecl::new(
        CapabilityName::new("work.remote.v1").unwrap(),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(compose_handler),
        "test",
    );
    remote_composite.composite = Some(Composite {
        plan: Arc::new(move |_args, _dispatched| Planned {
            children: vec![ChildSpec {
                key: Some(IntentKey::new("remote-step").unwrap()),
                capability: CapabilityName::new("work.leaf.v1").unwrap(),
                arguments: json!({"step": 1}),
                after: Vec::new(),
                background: false,
                authority: Some(remote),
            }],
            stages: None,
            wait_for: Vec::new(),
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });

    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![proxy_decl, leaf_decl, remote_composite],
        now,
    );
    let (local_daemon, _) = kernel.daemon();
    let alice: Principal = "alice@linux".parse().unwrap();
    let bob: Principal = "bob@linux".parse().unwrap();

    // Person submits a composite that dispatches a remote child -> kernel emits a
    // Principal::Daemon(local_daemon) kernel.delegation.proxy.v1 carrier child, which MUST
    // be admitted rather than failing with SW_DECISION_DENIED.
    let Submitted::Accepted {
        operation: parent_op,
        ..
    } = kernel
        .submit(
            Intent {
                principal: alice.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("remote-parent").unwrap(),
                capability: CapabilityName::new("work.remote.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            now,
        )
        .expect("submit composite")
    else {
        panic!("expected composite accepted");
    };

    let stepped = kernel.step(now).expect("step composite");
    let parent_record = kernel.operation(parent_op).expect("parent op");
    let child_id = parent_record
        .children
        .iter()
        .find(|c| c.key.as_str() == "remote-step")
        .and_then(|c| c.id)
        .expect("remote child carrier must be admitted");
    let child_record = kernel.operation(child_id).expect("carrier op");
    assert_eq!(child_record.capability.as_str(), PROXY);
    assert_eq!(child_record.principal, Principal::Daemon(local_daemon));
    assert_eq!(child_record.parent, Some(parent_op));
    assert!(
        stepped
            .effects
            .iter()
            .any(|req| req.attempt.operation == child_id),
        "admitted proxy carrier should be dispatched for execution"
    );

    // 1. Ordinary child with mismatched principal (person or daemon) is still refused.
    for bad_principal in [bob.clone(), Principal::Daemon(local_daemon)] {
        let refusal = refused(kernel.submit(
            Intent {
                principal: bad_principal,
                delegation: None,
                parent: Some(parent_op),
                key: IntentKey::new("spoof-leaf").unwrap(),
                capability: CapabilityName::new("work.leaf.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            now,
        ));
        assert_eq!(refusal.code, Code::DecisionDenied);
        assert_eq!(refusal.reason, reason::SW_DECISION_DENIED);
    }

    // 2. Spoofed proxy child carrying a different principal than parent is refused.
    let spoof_args = serde_json::to_value(ProxyArguments::Issued(Issued {
        audience: remote,
        principal: bob,
        login: None,
        run: None,
        scope: ProxyScope {
            action: "work.leaf.v1".into(),
            resources: Vec::new(),
            destination: None,
            parent: Some(parent_op),
            key: Some(IntentKey::new("spoof-proxy-principal").unwrap()),
            payload_digest: Some(sw_digest::digest("{}").unwrap()),
        },
        expires: None,
        child: Some(Carried {
            capability: CapabilityName::new("work.leaf.v1").unwrap(),
            arguments: json!({}),
        }),
    }))
    .unwrap();
    let refusal = refused(kernel.submit(
        Intent {
            principal: Principal::Daemon(local_daemon),
            delegation: None,
            parent: Some(parent_op),
            key: IntentKey::new("spoof-proxy-principal").unwrap(),
            capability: CapabilityName::new(PROXY).unwrap(),
            arguments: spoof_args,
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        },
        now,
    ));
    assert_eq!(refusal.code, Code::DecisionDenied);
    assert_eq!(refusal.reason, reason::SW_DECISION_DENIED);

    // 3. Spoofed proxy child without `child: Some(..)` (time-bound proxy) is refused.
    let no_child_args = serde_json::to_value(ProxyArguments::Issued(Issued {
        audience: remote,
        principal: alice,
        login: None,
        run: None,
        scope: ProxyScope {
            action: "work.leaf.v1".into(),
            resources: Vec::new(),
            destination: None,
            parent: Some(parent_op),
            key: Some(IntentKey::new("spoof-proxy-no-child").unwrap()),
            payload_digest: Some(sw_digest::digest("{}").unwrap()),
        },
        expires: Some(now + LIFETIME),
        child: None,
    }))
    .unwrap();
    let refusal = refused(kernel.submit(
        Intent {
            principal: Principal::Daemon(local_daemon),
            delegation: None,
            parent: Some(parent_op),
            key: IntentKey::new("spoof-proxy-no-child").unwrap(),
            capability: CapabilityName::new(PROXY).unwrap(),
            arguments: no_child_args,
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        },
        now,
    ));
    assert_eq!(refusal.code, Code::DecisionDenied);
    assert_eq!(refusal.reason, reason::SW_DECISION_DENIED);
}

/// Three queued siblings (A, C, D) borrowing the same ancestor workspace Lease: when A settles
/// and wakes both C and D in the same `step()` transaction, `core.pending` visibility MUST
/// serialize them so only one acquires the borrowed Lease while the other waits on it.
#[test]
fn three_queued_siblings_waking_in_one_step_serialize_one_by_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");
    let ttl = SignedDuration::from_mins(5);
    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            make_workspace_decl("work.child.v1", StepHandler::new(None), ttl, true),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent, ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-q3",
                None,
                json!({"workspace": "ws-q3"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected parent");
    };
    let _ = kernel.step(now).expect("step parent");
    let parent_lease = kernel.operation(parent).expect("parent").leases[0];

    let Submitted::Accepted { operation: a, .. } = kernel
        .submit(
            intent(
                "work.child.v1",
                "child-a",
                Some(parent),
                json!({"workspace": "ws-q3"}),
            ),
            now,
        )
        .expect("a")
    else {
        panic!("expected a");
    };
    let a_req = kernel
        .step(now)
        .expect("step a")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == a)
        .expect("a dispatched");

    // Submit C and D while A holds the borrowed Lease: both wait on A settling.
    let Submitted::Accepted { operation: c, .. } = kernel
        .submit(
            intent(
                "work.child.v1",
                "child-c",
                Some(parent),
                json!({"workspace": "ws-q3"}),
            ),
            now,
        )
        .expect("c")
    else {
        panic!("expected c");
    };
    let Submitted::Accepted { operation: d, .. } = kernel
        .submit(
            intent(
                "work.child.v1",
                "child-d",
                Some(parent),
                json!({"workspace": "ws-q3"}),
            ),
            now,
        )
        .expect("d")
    else {
        panic!("expected d");
    };
    assert_eq!(kernel.operation(c).unwrap().state.as_str(), "waiting");
    assert_eq!(kernel.operation(d).unwrap().state.as_str(), "waiting");

    // Complete A -> next step wakes BOTH C and D in one transaction.
    kernel
        .effect_done(
            EffectDone {
                attempt: a_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "a ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("a done");

    // Complete A -> step 1 delivers OperationSettled(A) waking BOTH C and D; step 2 runs
    // acquire_after_wait for BOTH C and D in one transaction (`core.pending` visibility MUST
    // let only one borrow and re-wait the other); step 3 dispatches the single winner!
    let _ = kernel.step(now).expect("deliver settled event to c and d");
    let _ = kernel
        .step(now)
        .expect("acquire_after_wait for c and d in one tx");
    let stepped = kernel.step(now).expect("dispatch winner");
    let dispatched: Vec<OperationId> = stepped
        .effects
        .iter()
        .map(|e| e.attempt.operation)
        .filter(|id| *id == c || *id == d)
        .collect();
    assert_eq!(
        dispatched.len(),
        1,
        "only ONE of {{C, D}} may borrow the Lease at a time; got {dispatched:?}"
    );
    let winner = dispatched[0];
    let waiter = if winner == c { d } else { c };
    assert_eq!(
        kernel.operation(winner).unwrap().borrowed_leases,
        vec![parent_lease]
    );
    assert!(
        kernel.operation(waiter).unwrap().borrowed_leases.is_empty(),
        "second sibling must NOT borrow concurrently"
    );
    assert_eq!(kernel.operation(waiter).unwrap().state.as_str(), "waiting");

    // Finish winner -> deliver settled event, acquire_after_wait, dispatch waiter.
    let winner_req = stepped
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == winner)
        .expect("winner req");
    kernel
        .effect_done(
            EffectDone {
                attempt: winner_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "winner ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("winner done");
    let _ = kernel.step(now).expect("deliver winner settled");
    let _ = kernel.step(now).expect("acquire waiter");
    let stepped2 = kernel.step(now).expect("dispatch waiter");
    let waiter_req = stepped2
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == waiter)
        .expect("waiter must now be dispatched");
    kernel
        .effect_done(
            EffectDone {
                attempt: waiter_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "waiter ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("waiter done");
    assert_eq!(kernel.operation(c).unwrap().state.as_str(), "succeeded");
    assert_eq!(kernel.operation(d).unwrap().state.as_str(), "succeeded");
}

/// After a borrowing child settles `OutcomeUnknown` while the parent is still live, no sibling
/// may borrow the same Lease until `kernel.resource.resolve.v1` releases it.
#[test]
fn sibling_cannot_borrow_lease_after_borrower_settled_outcome_unknown_until_resolved() {
    use sw_kernel::{OperationIntent, Resolution};

    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");
    let ttl = SignedDuration::from_mins(5);

    let mut nonreplay_child = CapabilityDecl::new(
        CapabilityName::new("work.nr.v1").unwrap(),
        schema_requiring("workspace"),
        any_schema(),
        Effect::NonReplayable(StepHandler::new(None)),
        "test",
    );
    nonreplay_child.leases = vec![LeaseDecl::on(
        ResourceKind::Workspace,
        Mode::ExclusiveWrite,
        LeaseOn::Member("/workspace".into()),
        ttl,
    )];

    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            nonreplay_child,
            make_workspace_decl("work.nowait.v1", StepHandler::new(None), ttl, false),
            make_workspace_decl("work.wait.v1", StepHandler::new(None), ttl, true),
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent, ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-unk",
                None,
                json!({"workspace": "ws-unk"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected parent");
    };
    let parent_req = kernel
        .step(now)
        .expect("step parent")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == parent)
        .expect("parent req");
    let parent_lease = kernel.operation(parent).unwrap().leases[0];

    let Submitted::Accepted { operation: a, .. } = kernel
        .submit(
            intent(
                "work.nr.v1",
                "child-a-unk",
                Some(parent),
                json!({"workspace": "ws-unk"}),
            ),
            now,
        )
        .expect("a")
    else {
        panic!("expected a");
    };
    let a_req = kernel
        .step(now)
        .expect("step a")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == a)
        .expect("a req");
    kernel
        .effect_done(
            EffectDone {
                attempt: a_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError::new(
                    Code::OutcomeUnknown,
                    reason::SW_OUTCOME_UNKNOWN,
                    "write interrupted",
                ))),
            },
            now,
        )
        .expect("a unknown");
    assert!(kernel.operation(a).unwrap().outcome_unknown());

    // 1. Non-waiting sibling MUST be refused SW_LEASE_HELD (not Borrowed).
    let refusal = refused(kernel.submit(
        intent(
            "work.nowait.v1",
            "sib-nowait",
            Some(parent),
            json!({"workspace": "ws-unk"}),
        ),
        now,
    ));
    assert_eq!(refusal.reason, reason::SW_LEASE_HELD);
    assert!(
        !refusal.retryable,
        "unknown-borrower SW_LEASE_HELD must be non-retryable until resolved"
    );

    // 2. Waiting sibling MUST ALSO be refused immediately with SW_LEASE_HELD (never
    //    Wait on `parent_lease`, which would deadlock `parent` via SPAWNED_CHILDREN_WAIT_PURPOSE).
    let wait_refusal = refused(kernel.submit(
        intent(
            "work.wait.v1",
            "sib-wait",
            Some(parent),
            json!({"workspace": "ws-unk"}),
        ),
        now,
    ));
    assert_eq!(wait_refusal.reason, reason::SW_LEASE_HELD);
    assert!(
        !wait_refusal.retryable,
        "waiting sibling unknown-borrower SW_LEASE_HELD must be non-retryable"
    );

    // An independent root waiter waits on `parent_lease` until `kernel.resource.resolve.v1`.
    let Submitted::Accepted {
        operation: root_waiter,
        ..
    } = kernel
        .submit(
            intent(
                "work.wait.v1",
                "root-wait",
                None,
                json!({"workspace": "ws-unk"}),
            ),
            now,
        )
        .expect("root waiter")
    else {
        panic!("expected root waiter");
    };
    let person = Principal::Person("example@mac".into());
    // Parent finishes without any manual child cancel -> settles to OutcomeUnknown keeping Lease.
    kernel
        .effect_done(
            EffectDone {
                attempt: parent_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "parent ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("parent done");
    let _ = kernel.step(now).expect("step");
    let parent_rec = kernel.operation(parent).unwrap();
    assert!(parent_rec.settled() && parent_rec.outcome_unknown());
    assert!(kernel.leases().find(parent_lease).is_some());

    // Resolve parent with absence -> releases parent_lease and wakes root_waiter!
    kernel
        .deliver(
            parent,
            OperationIntent::Resolve {
                key: IntentKey::new("resolve-parent").unwrap(),
                resolution: Resolution::ReleaseWithAbsence,
                evidence: "verified absent".into(),
                operation: None,
            },
            &person,
            now,
        )
        .expect("resolve parent");
    assert!(kernel.leases().find(parent_lease).is_none());
    let _ = kernel.step(now).expect("acquire after resolve");
    let stepped = kernel.step(now).expect("dispatch after resolve");
    assert!(
        stepped
            .effects
            .iter()
            .any(|e| e.attempt.operation == root_waiter),
        "root waiter must run once unknown Lease is resolved"
    );
}

/// Cancel + crash while both parent and its borrowing NonReplayable child are in flight:
/// reopen + step aborts both in one transaction, upgrades the cancelled parent to
/// `OutcomeUnknown` keeping its Lease (no `exclusive_lease_single_holder` panic), and
/// `kernel.resource.resolve.v1` cleanly releases the Lease.
#[test]
fn cancel_and_crash_with_borrowing_nonreplayable_child_settles_parent_unknown_and_resolves() {
    use sw_kernel::{OperationIntent, Resolution};

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");
    let ttl = SignedDuration::from_mins(5);
    let make_decls = || {
        let mut nr = CapabilityDecl::new(
            CapabilityName::new("work.nr.v1").unwrap(),
            schema_requiring("workspace"),
            any_schema(),
            Effect::NonReplayable(StepHandler::new(None)),
            "test",
        );
        nr.leases = vec![LeaseDecl::on(
            ResourceKind::Workspace,
            Mode::ExclusiveWrite,
            LeaseOn::Member("/workspace".into()),
            ttl,
        )];
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            nr,
        ]
    };

    let mut kernel = open_kernel(&db_path, make_decls(), now);
    let person = Principal::Person("example@mac".into());
    let Submitted::Accepted {
        operation: parent, ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-cc",
                None,
                json!({"workspace": "ws-cc"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected parent");
    };
    let _ = kernel.step(now).expect("step parent");
    let parent_lease = kernel.operation(parent).unwrap().leases[0];

    let Submitted::Accepted {
        operation: child, ..
    } = kernel
        .submit(
            intent(
                "work.nr.v1",
                "c-cc",
                Some(parent),
                json!({"workspace": "ws-cc"}),
            ),
            now,
        )
        .expect("child")
    else {
        panic!("expected child");
    };
    let stepped = kernel.step(now).expect("step child");
    assert!(stepped.effects.iter().any(|e| e.attempt.operation == child));

    // Cancel parent while both parent and child effects are in flight, then simulate crash!
    kernel
        .deliver(
            parent,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-cc").unwrap(),
            },
            &person,
            now,
        )
        .expect("cancel parent");
    drop(kernel);

    // Reopen and step: aborts child (NonReplayable -> OutcomeUnknown in `core.pending`) and
    // parent in the same transaction. Parent MUST upgrade to OutcomeUnknown keeping its Lease!
    let mut reopened = open_kernel(&db_path, make_decls(), now);
    let _ = reopened.step(now).expect("step after crash");
    let child_rec = reopened.operation(child).unwrap();
    let parent_rec = reopened.operation(parent).unwrap();
    assert!(child_rec.settled() && child_rec.outcome_unknown());
    assert!(
        parent_rec.settled() && parent_rec.outcome_unknown(),
        "cancelled parent with pending OutcomeUnknown child must settle OutcomeUnknown, got {:?}",
        parent_rec.result
    );
    assert!(
        reopened.leases().find(parent_lease).is_some(),
        "parent Lease must stay held until resolved"
    );

    reopened
        .deliver(
            parent,
            OperationIntent::Resolve {
                key: IntentKey::new("resolve-cc").unwrap(),
                resolution: Resolution::ReleaseWithAbsence,
                evidence: "verified absent after crash".into(),
                operation: None,
            },
            &person,
            now,
        )
        .expect("resolve parent");
    assert!(
        reopened.leases().find(parent_lease).is_none(),
        "resolve must release the kept Lease"
    );
}

/// A parent with 150 live read children settles cleanly via bounded (`<= 32`) child-wait
/// batches without ever hitting `SW_ENTRY_TOO_LARGE`.
#[test]
fn parent_with_150_live_read_children_settles_via_batched_waits_without_entry_too_large() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");
    let ttl = SignedDuration::from_mins(5);
    let read_decl = CapabilityDecl::new(
        CapabilityName::new("work.read.v1").unwrap(),
        any_schema(),
        any_schema(),
        Effect::RepeatableRead(StepHandler::new(None)),
        "test",
    );
    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![
            make_workspace_decl("work.parent.v1", StepHandler::new(None), ttl, false),
            read_decl,
        ],
        now,
    );

    let Submitted::Accepted {
        operation: parent, ..
    } = kernel
        .submit(
            intent(
                "work.parent.v1",
                "p-150",
                None,
                json!({"workspace": "ws-150"}),
            ),
            now,
        )
        .expect("parent")
    else {
        panic!("expected parent");
    };
    let parent_req = kernel
        .step(now)
        .expect("step parent")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == parent)
        .expect("parent req");

    let mut child_attempts = Vec::with_capacity(150);
    for i in 0..150usize {
        let Submitted::Accepted { operation: cid, .. } = kernel
            .submit(
                intent("work.read.v1", &format!("r-{i}"), Some(parent), json!({})),
                now,
            )
            .expect("child")
        else {
            panic!("expected child {i}");
        };
        child_attempts.push(cid);
    }
    let stepped = kernel.step(now).expect("step children");
    let reqs: Vec<_> = stepped
        .effects
        .into_iter()
        .filter(|e| child_attempts.contains(&e.attempt.operation))
        .collect();
    assert_eq!(reqs.len(), 150);

    // Finish parent while all 150 children are still live: must defer with <= 32 subjects!
    kernel
        .effect_done(
            EffectDone {
                attempt: parent_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "parent done".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("parent effect_done must not fail SW_ENTRY_TOO_LARGE");
    let waiting = kernel
        .operation(parent)
        .unwrap()
        .waiting
        .as_ref()
        .expect("parent waiting on first batch");
    assert!(waiting.subjects.len() <= 32);

    // Settle children in waves of 32 and step between waves.
    for (idx, chunk) in reqs.chunks(32).enumerate() {
        for req in chunk {
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "test".into(),
                            native: json!({}),
                            output: Map::new(),
                            summary: "read ok".into(),
                            resource_generation: None,
                        })),
                    },
                    now,
                )
                .expect("child done");
        }
        let _ = kernel.step(now).expect("wake wave");
        let _ = kernel.step(now).expect("advance wave");
        if idx < 4 {
            assert!(
                !kernel.operation(parent).unwrap().settled(),
                "parent must not settle while live children remain"
            );
        }
    }
    assert_eq!(
        kernel.operation(parent).unwrap().state.as_str(),
        "succeeded"
    );
}

/// When `bounded_result_entry` spills a child result into `"kind": "truncated_result"` (e.g.
/// due to a huge summary), `hydrate_result_output` extracts the child's `"output"` object for
/// its parent composite rather than returning the diagnostic wrapper.
#[test]
fn truncated_result_artifact_preserves_child_output_hydration_for_composite() {
    use sw_kernel::{ChildSpec, Composite, Planned, WaitPolicy};

    #[derive(Debug)]
    struct CaptureChildOutput;

    impl Execute for CaptureChildOutput {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "composed".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");

    let child_decl = CapabilityDecl::new(
        CapabilityName::new("work.noisy.v1").unwrap(),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(StepHandler::new(None)),
        "test",
    );
    let mut parent_decl = CapabilityDecl::new(
        CapabilityName::new("work.parent-comp.v1").unwrap(),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(Arc::new(CaptureChildOutput)),
        "test",
    );
    parent_decl.composite = Some(Composite {
        plan: Arc::new(|_args, _dispatched| Planned {
            children: vec![ChildSpec {
                key: Some(IntentKey::new("noisy").unwrap()),
                capability: CapabilityName::new("work.noisy.v1").unwrap(),
                arguments: json!({}),
                after: Vec::new(),
                background: false,
                authority: None,
            }],
            stages: None,
            wait_for: Vec::new(),
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });

    let mut kernel = open_kernel(
        &dir.path().join("store.db"),
        vec![child_decl, parent_decl],
        now,
    );
    let Submitted::Accepted {
        operation: parent, ..
    } = kernel
        .submit(
            intent("work.parent-comp.v1", "comp-trunc", None, json!({})),
            now,
        )
        .expect("parent")
    else {
        panic!("expected parent");
    };
    let child_req = kernel
        .step(now)
        .expect("step child")
        .effects
        .into_iter()
        .next()
        .expect("child req");

    let mut child_out = Map::new();
    child_out.insert("answer".into(), json!("preserved-42"));
    kernel
        .effect_done(
            EffectDone {
                attempt: child_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: child_out,
                    summary: "x".repeat(5_000),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("noisy child done");

    let _ = kernel.step(now).expect("wake composite");
    let parent_req = kernel
        .step(now)
        .expect("step compose")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == parent)
        .expect("compose req");
    assert_eq!(parent_req.children.len(), 1);
    assert_eq!(
        Value::Object(parent_req.children[0].output.clone()),
        json!({"answer": "preserved-42"}),
        "composite must receive hydrated child output, not diagnostic artifact envelope"
    );

    // Part (b): a normal spilled child output that happens to contain
    // `{"kind": "truncated_result", "output": {"inner": 1}, "big": "x".repeat(5000)}`
    // must hydrate the ENTIRE top-level object untouched (structural `diagnostic_artifact`
    // skipping never inspects user JSON keys).
    let Submitted::Accepted {
        operation: parent2, ..
    } = kernel
        .submit(
            intent("work.parent-comp.v1", "comp-user-kind", None, json!({})),
            now,
        )
        .expect("parent2")
    else {
        panic!("expected parent2");
    };
    let child2_req = kernel
        .step(now)
        .expect("step child2")
        .effects
        .into_iter()
        .find(|e| e.capability.as_str() == "work.noisy.v1")
        .expect("child2 req");

    let big = "x".repeat(5_000);
    let mut user_out = Map::new();
    user_out.insert("kind".into(), json!("truncated_result"));
    user_out.insert("output".into(), json!({"inner": 1}));
    user_out.insert("big".into(), json!(big.clone()));
    kernel
        .effect_done(
            EffectDone {
                attempt: child2_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: user_out,
                    summary: "normal summary".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("user child2 done");

    let _ = kernel.step(now).expect("wake composite2");
    let parent2_req = kernel
        .step(now)
        .expect("step compose2")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == parent2)
        .expect("compose2 req");
    assert_eq!(parent2_req.children.len(), 1);
    assert_eq!(
        Value::Object(parent2_req.children[0].output.clone()),
        json!({
            "kind": "truncated_result",
            "output": {"inner": 1},
            "big": big,
        }),
        "spilled user output with kind=truncated_result must hydrate the entire top-level object untouched"
    );
}

/// Resuming a composite parent over a child whose stored SQLite `ResultRecorded` + `artifacts`
/// row was written in the pre-R6 format (`diagnostic_artifact: None`, single
/// `{"kind": "truncated_result", ...}` envelope artifact) hydrates `output` cleanly.
#[test]
fn pre_r6_stored_truncated_child_result_hydrates_on_composite_resume() {
    use sw_kernel::{ChildSpec, Composite, Planned, WaitPolicy};

    #[derive(Debug)]
    struct ComposeNoop;

    impl Execute for ComposeNoop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "composed".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");

    let make_decls = || {
        let child_decl = CapabilityDecl::new(
            CapabilityName::new("work.legacy.v1").unwrap(),
            any_schema(),
            any_schema(),
            Effect::IdempotentWrite(StepHandler::new(None)),
            "test",
        );
        let mut parent_decl = CapabilityDecl::new(
            CapabilityName::new("work.parent-legacy.v1").unwrap(),
            any_schema(),
            any_schema(),
            Effect::IdempotentWrite(Arc::new(ComposeNoop)),
            "test",
        );
        parent_decl.composite = Some(Composite {
            plan: Arc::new(|_args, _dispatched| Planned {
                children: vec![ChildSpec {
                    key: Some(IntentKey::new("legacy-child").unwrap()),
                    capability: CapabilityName::new("work.legacy.v1").unwrap(),
                    arguments: json!({}),
                    after: Vec::new(),
                    background: false,
                    authority: None,
                }],
                stages: None,
                wait_for: Vec::new(),
            }),
            policy: WaitPolicy::AllSettled,
            cleanup: None,
        });
        vec![child_decl, parent_decl]
    };

    let (parent, child_op) = {
        let mut kernel = open_kernel(&db_path, make_decls(), now);
        let Submitted::Accepted {
            operation: parent, ..
        } = kernel
            .submit(
                intent("work.parent-legacy.v1", "comp-pre-r6", None, json!({})),
                now,
            )
            .expect("parent")
        else {
            panic!("expected parent");
        };
        let child_req = kernel
            .step(now)
            .expect("step child")
            .effects
            .into_iter()
            .next()
            .expect("child req");
        let child_op = child_req.attempt.operation;
        let mut out = Map::new();
        out.insert("answer".into(), json!("placeholder"));
        kernel
            .effect_done(
                EffectDone {
                    attempt: child_req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output: out,
                        summary: "x".repeat(5_000),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .expect("child done");
        // Drop kernel BEFORE stepping parent so parent will resume and hydrate from SQLite!
        (parent, child_op)
    };

    // Rewrite the child's SQLite `result` entry and artifact into the exact pre-R6 stored shape:
    // no `diagnostic_artifact` field, single `"kind": "truncated_result"` envelope artifact.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        let ev_ref: String = conn
            .query_row(
                "SELECT ref FROM artifacts WHERE operation = ?1 LIMIT 1",
                [child_op.to_string()],
                |row| row.get(0),
            )
            .expect("existing child artifact ref");
        let envelope = json!({
            "kind": "truncated_result",
            "state": "succeeded",
            "summary": "x".repeat(5_000),
            "output": {"answer": "from-pre-r6"},
            "error": null,
            "artifacts": [],
        });
        let env_bytes = serde_json::to_vec(&envelope).expect("envelope bytes");
        let env_digest =
            sw_digest::digest::<sw_digest::Payload>(std::str::from_utf8(&env_bytes).expect("utf8"))
                .expect("digest")
                .to_string();
        conn.execute(
            "UPDATE artifacts SET content = ?1, bytes = ?2, body = ?3 WHERE ref = ?4",
            rusqlite::params![env_digest, env_bytes.len() as i64, env_bytes, ev_ref],
        )
        .expect("update pre-r6 artifact");
        let pre_r6_result_body = json!({
            "state": "succeeded",
            "summary": format!("xxx [truncated; see artifact {ev_ref}]"),
            "artifacts": [{
                "ref": ev_ref,
                "content": env_digest,
                "bytes": env_bytes.len(),
            }],
        })
        .to_string();
        let updated = conn
            .execute(
                "UPDATE entries SET body = ?1 WHERE operation = ?2 AND kind = 'result'",
                rusqlite::params![pre_r6_result_body, child_op.to_string()],
            )
            .expect("update child result row");
        assert_eq!(updated, 1);
    }

    let mut reopened = open_kernel(&db_path, make_decls(), now);
    let mut parent_req = None;
    for _ in 0..4 {
        let stepped = reopened.step(now).expect("step composite after reopen");
        if let Some(req) = stepped
            .effects
            .into_iter()
            .find(|e| e.attempt.operation == parent)
        {
            parent_req = Some(req);
            break;
        }
    }
    let parent_req = parent_req.expect("parent compose req");
    assert_eq!(parent_req.children.len(), 1);
    assert_eq!(
        Value::Object(parent_req.children[0].output.clone()),
        json!({"answer": "from-pre-r6"}),
        "composite resume over pre-R6 truncated child must hydrate inner output"
    );
}

/// Ordinary ~3 KiB spilled child output (`pipeline.rs` `else if large`, `< 4 KiB` entry so
/// `bounded_result_entry` does not truncate) whose user JSON object carries the legacy envelope
/// field names (`kind: "truncated_result"`, `state`, `summary`, `artifacts`, `output`, plus `big`)
/// records `output_artifact: Some(...)` and hydrates the ENTIRE outer object untouched on composite
/// resume without being misclassified as a truncated-result envelope.
#[test]
fn ordinary_spilled_child_output_with_envelope_keys_hydrates_entire_outer_object() {
    use sw_kernel::{ChildSpec, Composite, Planned, WaitPolicy};

    #[derive(Debug)]
    struct ComposeNoop;

    impl Execute for ComposeNoop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "composed".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");

    let make_decls = || {
        let child_decl = CapabilityDecl::new(
            CapabilityName::new("work.ordinary-spill.v1").unwrap(),
            any_schema(),
            any_schema(),
            Effect::IdempotentWrite(StepHandler::new(None)),
            "test",
        );
        let mut parent_decl = CapabilityDecl::new(
            CapabilityName::new("work.parent-ordinary-spill.v1").unwrap(),
            any_schema(),
            any_schema(),
            Effect::IdempotentWrite(Arc::new(ComposeNoop)),
            "test",
        );
        parent_decl.composite = Some(Composite {
            plan: Arc::new(|_args, _dispatched| Planned {
                children: vec![ChildSpec {
                    key: Some(IntentKey::new("ordinary-spill-child").unwrap()),
                    capability: CapabilityName::new("work.ordinary-spill.v1").unwrap(),
                    arguments: json!({}),
                    after: Vec::new(),
                    background: false,
                    authority: None,
                }],
                stages: None,
                wait_for: Vec::new(),
            }),
            policy: WaitPolicy::AllSettled,
            cleanup: None,
        });
        vec![child_decl, parent_decl]
    };

    let big = "x".repeat(2_500);
    let expected_outer = json!({
        "kind": "truncated_result",
        "state": "succeeded",
        "summary": "ok",
        "artifacts": [],
        "output": {"inner": 1},
        "big": big,
    });

    let parent = {
        let mut kernel = open_kernel(&db_path, make_decls(), now);
        let Submitted::Accepted {
            operation: parent, ..
        } = kernel
            .submit(
                intent(
                    "work.parent-ordinary-spill.v1",
                    "comp-ord-spill",
                    None,
                    json!({}),
                ),
                now,
            )
            .expect("parent")
        else {
            panic!("expected parent");
        };
        let child_req = kernel
            .step(now)
            .expect("step child")
            .effects
            .into_iter()
            .next()
            .expect("child req");
        let child_op = child_req.attempt.operation;
        let out_map = expected_outer.as_object().expect("outer obj").clone();
        kernel
            .effect_done(
                EffectDone {
                    attempt: child_req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output: out_map,
                        summary: "ok".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .expect("child done");

        // Confirm ordinary spill recorded `output_artifact: Some(...)` and `diagnostic_artifact: None`.
        let child_rec = kernel.operation(child_op).expect("child op");
        let child_res = child_rec.result.as_ref().expect("child result");
        assert!(
            child_res.output_artifact.is_some(),
            "ordinary >2 KiB spill must record structural output_artifact"
        );
        assert_eq!(
            child_res.diagnostic_artifact, None,
            "entry <4 KiB must not invoke diagnostic truncation"
        );
        parent
    };

    // Reopen from SQLite and step the composite parent so it hydrates the spilled child output.
    let mut reopened = open_kernel(&db_path, make_decls(), now);
    let mut parent_req = None;
    for _ in 0..4 {
        let stepped = reopened.step(now).expect("step composite after reopen");
        if let Some(req) = stepped
            .effects
            .into_iter()
            .find(|e| e.attempt.operation == parent)
        {
            parent_req = Some(req);
            break;
        }
    }
    let parent_req = parent_req.expect("parent compose req");
    assert_eq!(parent_req.children.len(), 1);
    assert_eq!(
        Value::Object(parent_req.children[0].output.clone()),
        expected_outer,
        "ordinary spilled child output with envelope keys must hydrate the entire outer object untouched"
    );
}
