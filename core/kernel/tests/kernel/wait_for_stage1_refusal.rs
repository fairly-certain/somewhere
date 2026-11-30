//! Regression test for W1-R6 Item 5: a composite `wait_for` child refused at Stage 1 Admit
//! records an admitted-and-immediately-settled `Failed` child Operation under `Scope::Child(parent)`
//! so subsequent teardown children still run and `Compose` propagates the failure.

use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sw_kernel::{
    ArgumentsCheck, CapabilityDecl, ChildSpec, Code, Composite, Dispatched, Effect, EffectCall,
    EffectError, EffectFuture, Execute, Kernel, KernelConfig, KernelError, LeaseDecl, LeaseOn,
    Mode, OperationState, Planned, Reason, Receipt, RegistryBuilder, ResourceKind, RngIds,
    SchemaDoc, SourceRefused, Terminal, TerminalKind, WaitPolicy,
};

use super::support::{Fake, block_on, key, name, operation_of, person};

fn t(secs: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(1_760_000_000 + secs).expect("ts")
}

fn allow_all() -> sw_kernel::policy::Policy {
    let allow = sw_kernel::policy::Layer::parse(
        "test-allow",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, effect: allow}\n",
    )
    .expect("allow layer");
    sw_kernel::policy::Policy {
        layers: vec![allow],
        ceilings: std::collections::BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

type SeenChildren = Arc<Mutex<Vec<Vec<(String, TerminalKind)>>>>;

#[derive(Debug)]
struct RecordCompose {
    seen: SeenChildren,
}

impl Execute for RecordCompose {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let rows: Vec<(String, TerminalKind)> = call
            .children
            .iter()
            .map(|c| (c.key.to_string(), c.state))
            .collect();
        self.seen.lock().expect("seen").push(rows);
        let failed = call
            .children
            .iter()
            .any(|c| c.state != TerminalKind::Succeeded);
        let res = if failed {
            Err(EffectError::new(
                Code::Failed,
                Reason::new("SW_TEST_COMPOSED_FAIL"),
                "compose saw refused wait_for child after teardown",
            ))
        } else {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        };
        Box::pin(async move { res })
    }
}

fn drive_all(kernel: &mut Kernel, at: i64) {
    for _ in 0..64 {
        let step = kernel.step(t(at)).expect("step");
        let idle = step.effects.is_empty() && step.published.is_empty();
        for req in step.effects {
            let done = block_on(req.run());
            kernel.effect_done(done, t(at)).expect("effect_done");
        }
        if idle || step.exit {
            break;
        }
    }
}

#[test]
fn wait_for_child_refused_at_stage1_admit_still_runs_teardown_and_compose() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("wait-for-stage1-admit.sqlite");
    let teardown = Fake::new("teardown");
    let compose_seen: SeenChildren = Arc::new(Mutex::new(Vec::new()));

    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut b = RegistryBuilder::new(1);
    let mut work = CapabilityDecl::new(
        name("test.admit_refused.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("never-runs")),
        "work",
    );
    work.admits = Some(ArgumentsCheck(Arc::new(|_| {
        Err(SourceRefused::new(
            Reason::new("SW_TEST_ADMIT_REFUSED"),
            "refused at stage 1 admit",
        ))
    })));
    b.register(work).expect("work");
    b.register(CapabilityDecl::new(
        name("test.teardown.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(teardown.clone()),
        "teardown",
    ))
    .expect("teardown");

    let mut parent = CapabilityDecl::new(
        name("test.parent_admit.v1"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(RecordCompose {
            seen: compose_seen.clone(),
        })),
        "test",
    );
    parent.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, dispatched: &[Dispatched]| {
            let k_work = key("work");
            let k_td = key("teardown");
            let work = dispatched.iter().find(|d| d.key == k_work);
            let td = dispatched.iter().find(|d| d.key == k_td);
            match (work, td) {
                (None, _) => Planned {
                    children: vec![ChildSpec {
                        key: Some(k_work.clone()),
                        capability: name("test.admit_refused.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }],
                    stages: None,
                    wait_for: vec![k_work],
                },
                (Some(_), None) => Planned {
                    children: vec![ChildSpec {
                        key: Some(k_td.clone()),
                        capability: name("test.teardown.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }],
                    stages: None,
                    wait_for: vec![k_work, k_td],
                },
                (Some(_), Some(_)) => Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: vec![k_work, k_td],
                },
            }
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(parent).expect("parent");
    let registry = b.build().expect("build");

    let (mut k, _) = Kernel::open(
        &path,
        registry,
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(420)),
        t(0),
    )
    .expect("open");

    let op = operation_of(
        &k.submit(
            person("test.parent_admit.v1", "k-admit-refuse", json!({})),
            t(1),
        )
        .expect("submit"),
    );
    drive_all(&mut k, 1);

    assert_eq!(
        teardown.runs().len(),
        1,
        "teardown child MUST still execute when wait_for child is refused at Stage 1 Admit"
    );
    let seen = compose_seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0],
        vec![
            ("work".into(), TerminalKind::Failed),
            ("teardown".into(), TerminalKind::Succeeded),
        ]
    );
    let rec = k.operation(op).expect("parent record");
    assert_eq!(
        rec.state,
        OperationState::Settled(Terminal::Failed(Reason::new("SW_TEST_COMPOSED_FAIL")))
    );
    let work_child_id = rec
        .children
        .iter()
        .find(|c| c.key == key("work"))
        .and_then(|c| c.id)
        .expect("refused wait_for child id recorded on parent");
    let work_rec = k.operation(work_child_id).expect("work child record");
    assert_eq!(
        work_rec.state,
        OperationState::Settled(Terminal::Failed(Reason::new("SW_TEST_ADMIT_REFUSED")))
    );
}

#[test]
fn wait_for_composite_child_grandchild_refusal_settles_once_and_releases_leases() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("wait-for-grandchild-refusal.sqlite");
    let gc_ok = Fake::new("gc-ok");
    let teardown = Fake::new("teardown");
    let lease_probe = Fake::new("lease-probe");
    let compose_seen: SeenChildren = Arc::new(Mutex::new(Vec::new()));

    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut b = RegistryBuilder::new(1);
    b.register(CapabilityDecl::new(
        name("test.gc_ok.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(gc_ok.clone()),
        "gc",
    ))
    .expect("gc_ok");

    let mut gc_refused = CapabilityDecl::new(
        name("test.gc_refused.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("gc-never")),
        "gc",
    );
    gc_refused.admits = Some(ArgumentsCheck(Arc::new(|_| {
        Err(SourceRefused::new(
            Reason::new("SW_TEST_GC_REFUSED"),
            "grandchild refused at stage 1",
        ))
    })));
    b.register(gc_refused).expect("gc_refused");

    b.register(CapabilityDecl::new(
        name("test.teardown.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(teardown.clone()),
        "teardown",
    ))
    .expect("teardown");

    let lease_decl = LeaseDecl::on(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        LeaseOn::Fixed("child-comp-lease".into()),
        jiff::SignedDuration::from_mins(5),
    );
    let mut lease_check = CapabilityDecl::new(
        name("test.lease_check.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(lease_probe.clone()),
        "lease",
    );
    lease_check.leases.push(lease_decl.clone());
    b.register(lease_check).expect("lease_check");

    // Child composite holds a Lease and dispatches [gc_ok, gc_refused] WITHOUT wait_for,
    // so gc_refused aborts child_comp's dispatch_children AFTER child_comp was already recorded.
    let mut child_comp = CapabilityDecl::new(
        name("test.child_comp.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("child-comp-never")),
        "child",
    );
    child_comp.leases.push(lease_decl);
    child_comp.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, _dispatched: &[Dispatched]| Planned {
            children: vec![
                ChildSpec {
                    key: Some(key("gc1")),
                    capability: name("test.gc_ok.v1"),
                    arguments: json!({}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                },
                ChildSpec {
                    key: Some(key("gc2")),
                    capability: name("test.gc_refused.v1"),
                    arguments: json!({}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                },
            ],
            stages: None,
            wait_for: Vec::new(),
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(child_comp).expect("child_comp");

    // Parent composite waits on `work = test.child_comp.v1` via wait_for, then runs teardown.
    let mut parent = CapabilityDecl::new(
        name("test.parent_nested.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(RecordCompose {
            seen: compose_seen.clone(),
        })),
        "test",
    );
    parent.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, dispatched: &[Dispatched]| {
            let k_work = key("work");
            let k_td = key("teardown");
            match (
                dispatched.iter().find(|d| d.key == k_work),
                dispatched.iter().find(|d| d.key == k_td),
            ) {
                (None, _) => Planned {
                    children: vec![ChildSpec {
                        key: Some(k_work.clone()),
                        capability: name("test.child_comp.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }],
                    stages: None,
                    wait_for: vec![k_work],
                },
                (Some(_), None) => Planned {
                    children: vec![ChildSpec {
                        key: Some(k_td.clone()),
                        capability: name("test.teardown.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }],
                    stages: None,
                    wait_for: vec![k_work, k_td],
                },
                (Some(_), Some(_)) => Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: vec![k_work, k_td],
                },
            }
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(parent).expect("parent");

    // Unwaited parent composite: refusal of unwaited child MUST still abort whole transaction.
    let mut unwaited_parent = CapabilityDecl::new(
        name("test.unwaited_parent.v1"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Fake::new("unwaited-never")),
        "test",
    );
    unwaited_parent.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, _dispatched: &[Dispatched]| Planned {
            children: vec![ChildSpec {
                key: Some(key("bad")),
                capability: name("test.gc_refused.v1"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }],
            stages: None,
            wait_for: Vec::new(),
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(unwaited_parent).expect("unwaited_parent");

    let registry = b.build().expect("build");
    let (mut k, _) = Kernel::open(
        &path,
        registry,
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(421)),
        t(0),
    )
    .expect("open");

    // 1. Waited child composite whose grandchild refuses settles once, rolls back gc1, releases
    // its lease, and lets parent run teardown and compose cleanly.
    let op = operation_of(
        &k.submit(
            person("test.parent_nested.v1", "k-nested-refuse", json!({})),
            t(1),
        )
        .expect("submit parent"),
    );
    drive_all(&mut k, 1);

    assert_eq!(
        gc_ok.runs().len(),
        0,
        "rolled-back sibling grandchild gc1 must never execute"
    );
    assert_eq!(
        teardown.runs().len(),
        1,
        "parent teardown must still execute after waited child composite fails"
    );
    let seen = compose_seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0],
        vec![
            ("work".into(), TerminalKind::Failed),
            ("teardown".into(), TerminalKind::Succeeded),
        ]
    );
    let rec = k.operation(op).expect("parent record");
    let work_children: Vec<_> = rec
        .children
        .iter()
        .filter(|c| c.key == key("work"))
        .collect();
    assert_eq!(
        work_children.len(),
        1,
        "parent must record exactly one child for key 'work', never a duplicate synthetic child"
    );
    let child_id = work_children[0].id.expect("child id");
    let child_rec = k.operation(child_id).expect("child record");
    assert_eq!(
        child_rec.state,
        OperationState::Settled(Terminal::Failed(Reason::new("SW_TEST_GC_REFUSED")))
    );
    assert!(
        child_rec.children.is_empty(),
        "rolled-back grandchild refs must not linger on settled child composite"
    );

    // Verify child_comp's Lease was released: test.lease_check.v1 acquires it immediately!
    let probe_op = operation_of(
        &k.submit(
            person("test.lease_check.v1", "k-lease-free", json!({})),
            t(2),
        )
        .expect("lease must be free after refused child composite settled"),
    );
    drive_all(&mut k, 2);
    assert_eq!(lease_probe.runs().len(), 1);
    assert_eq!(
        k.operation(probe_op).expect("probe").state,
        OperationState::Settled(Terminal::Succeeded)
    );

    // 2. Unwaited child refusal still aborts the whole submit transaction cleanly.
    let err = k
        .submit(
            person("test.unwaited_parent.v1", "k-unwaited", json!({})),
            t(3),
        )
        .expect_err("unwaited child refusal must abort parent submit");
    assert!(
        matches!(err, KernelError::Refused(ref r) if r.reason == Reason::new("SW_TEST_GC_REFUSED")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn wait_for_owned_composite_child_grandchild_refusal_releases_abandoned_owner() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("wait-for-owned-abandoned.sqlite");
    let compose_seen: SeenChildren = Arc::new(Mutex::new(Vec::new()));
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut b = RegistryBuilder::new(1);

    let mut gc_refused = CapabilityDecl::new(
        name("test.gc_refused_owned.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("gc-never")),
        "gc",
    );
    gc_refused.admits = Some(ArgumentsCheck(Arc::new(|_| {
        Err(SourceRefused::new(
            Reason::new("SW_TEST_GC_OWNED_REFUSED"),
            "grandchild refused at stage 1",
        ))
    })));
    b.register(gc_refused).expect("gc_refused");

    // Waited child composite declares an `owned` Lease on fresh resource `owned-r8-res` so
    // Stage 4 Acquire creates a `kernel.resource.own.v1` owner in the same transaction, then its
    // own unwaited grandchild refuses at Stage 1!
    let mut child_owned = CapabilityDecl::new(
        name("test.child_owned_comp.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("child-owned-never")),
        "child",
    );
    child_owned.leases.push(
        LeaseDecl::on(
            ResourceKind::Resource,
            Mode::ExclusiveWrite,
            LeaseOn::Fixed("owned-r8-res".into()),
            jiff::SignedDuration::from_mins(5),
        )
        .owned(),
    );
    child_owned.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, _dispatched: &[Dispatched]| Planned {
            children: vec![ChildSpec {
                key: Some(key("gc")),
                capability: name("test.gc_refused_owned.v1"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }],
            stages: None,
            wait_for: Vec::new(),
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(child_owned).expect("child_owned");

    let mut parent = CapabilityDecl::new(
        name("test.parent_owned_wait.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(RecordCompose {
            seen: compose_seen.clone(),
        })),
        "test",
    );
    parent.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, dispatched: &[Dispatched]| {
            let k_work = key("work");
            if dispatched.iter().any(|d| d.key == k_work) {
                Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: vec![k_work],
                }
            } else {
                Planned {
                    children: vec![ChildSpec {
                        key: Some(k_work.clone()),
                        capability: name("test.child_owned_comp.v1"),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }],
                    stages: None,
                    wait_for: vec![k_work],
                }
            }
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(parent).expect("parent");

    // Also register a strict 1-hop `ChildOnly` capability (`offload.cleanup.v1`-like) to prove
    // root and self-child dispatches are both refused after reverting the 2-hop exception!
    let mut strict_child = CapabilityDecl::new(
        name("test.strict_child_only.v1"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Fake::new("strict-child")),
        "test",
    );
    strict_child.child_of = Some(sw_kernel_types::ChildOnly {
        parent: name("test.parent_owned_wait.v1"),
        reason: Reason::new("SW_TEST_CHILD_ONLY"),
    });
    b.register(strict_child).expect("strict_child");

    let registry = b.build().expect("build");
    let (mut k, _) = Kernel::open(
        &path,
        registry,
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(422)),
        t(0),
    )
    .expect("open");

    let op = operation_of(
        &k.submit(
            person("test.parent_owned_wait.v1", "k-owned-refuse", json!({})),
            t(1),
        )
        .expect("submit parent"),
    );
    drive_all(&mut k, 1);

    let parent_rec = k.operation(op).expect("parent");
    let work_children: Vec<_> = parent_rec
        .children
        .iter()
        .filter(|c| c.key == key("work"))
        .collect();
    assert_eq!(work_children.len(), 1);
    let child_id = work_children[0].id.expect("child id");
    let child_rec = k.operation(child_id).expect("child");
    assert_eq!(
        child_rec.state,
        OperationState::Settled(Terminal::Failed(Reason::new("SW_TEST_GC_OWNED_REFUSED")))
    );
    let owner_id = child_rec
        .owner
        .expect("owned child composite must have created a kernel.resource.own.v1 owner");
    let owner_rec = k.operation(owner_id).expect("owner record");
    assert_eq!(owner_rec.capability.as_str(), "kernel.resource.own.v1");
    assert_eq!(
        owner_rec.state,
        OperationState::Settled(Terminal::Succeeded),
        "abandoned resource owner MUST settle Succeeded after waited child refusal: {owner_rec:?}"
    );
    assert_eq!(
        owner_rec
            .result
            .as_ref()
            .and_then(|r| r.output.get("released")),
        Some(&json!("owned-r8-res")),
        "owner output must confirm resource was released"
    );
    assert!(
        !k.leases().all().any(|l| l.resource.id == "owned-r8-res"),
        "zero Leases may remain on owned-r8-res after abandoned owner releases"
    );

    // Confirm strict 1-hop ChildOnly refuses root AND self-child dispatches:
    let root_err = k
        .submit(
            person("test.strict_child_only.v1", "k-strict-root", json!({})),
            t(2),
        )
        .expect_err("strict ChildOnly capability must refuse root dispatch");
    assert!(
        matches!(root_err, KernelError::Refused(ref r) if r.reason == Reason::new("SW_TEST_CHILD_ONLY")),
        "unexpected root err: {root_err:?}"
    );
    let live_parent = operation_of(
        &k.submit(
            person("test.parent_owned_wait.v1", "k-live-parent", json!({})),
            t(2),
        )
        .expect("submit live parent"),
    );
    let mut as_child = person("test.strict_child_only.v1", "k-strict-ok", json!({}));
    as_child.parent = Some(live_parent);
    let first_child = operation_of(&k.submit(as_child, t(2)).expect("direct child allowed"));
    let mut as_self_child = person("test.strict_child_only.v1", "k-strict-self", json!({}));
    as_self_child.parent = Some(first_child);
    let self_err = k
        .submit(as_self_child, t(2))
        .expect_err("strict ChildOnly capability must refuse 2-hop self-child dispatch");
    assert!(
        matches!(self_err, KernelError::Refused(ref r) if r.reason == Reason::new("SW_TEST_CHILD_ONLY")),
        "unexpected self-child err: {self_err:?}"
    );
}

#[test]
fn two_sibling_wave_on_same_owned_resource_sees_releasing_owner_and_succeeds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("two-sibling-releasing-owner.sqlite");
    let c2_fake = Fake::new("c2-owned-write");
    let compose_seen: SeenChildren = Arc::new(Mutex::new(Vec::new()));
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut b = RegistryBuilder::new(1);

    let mut gc_refused = CapabilityDecl::new(
        name("test.gc_refused_sib.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("gc-never")),
        "gc",
    );
    gc_refused.admits = Some(ArgumentsCheck(Arc::new(|_| {
        Err(SourceRefused::new(
            Reason::new("SW_TEST_GC_SIB_REFUSED"),
            "grandchild refused at stage 1",
        ))
    })));
    b.register(gc_refused).expect("gc_refused");

    let mut owned_lease = LeaseDecl::on(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        LeaseOn::Fixed("shared-r9-res".into()),
        jiff::SignedDuration::from_mins(5),
    )
    .owned();
    owned_lease.waits = true;

    let mut child_1 = CapabilityDecl::new(
        name("test.sib_child_1.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Fake::new("c1-never")),
        "c1",
    );
    child_1.leases.push(owned_lease.clone());
    child_1.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, _dispatched: &[Dispatched]| Planned {
            children: vec![ChildSpec {
                key: Some(key("gc")),
                capability: name("test.gc_refused_sib.v1"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }],
            stages: None,
            wait_for: Vec::new(),
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(child_1).expect("child_1");

    let mut child_2 = CapabilityDecl::new(
        name("test.sib_child_2.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(c2_fake.clone()),
        "c2",
    );
    child_2.leases.push(owned_lease);
    b.register(child_2).expect("child_2");

    // Parent dispatches [c1, c2] in ONE wave with wait_for: [c1, c2], both targeting the same
    // fresh owned resource `shared-r9-res`!
    let mut parent = CapabilityDecl::new(
        name("test.parent_two_sibs.v1"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(RecordCompose {
            seen: compose_seen.clone(),
        })),
        "test",
    );
    parent.composite = Some(Composite {
        plan: Arc::new(|_args: &Value, dispatched: &[Dispatched]| {
            let k1 = key("c1");
            let k2 = key("c2");
            if dispatched.is_empty() {
                Planned {
                    children: vec![
                        ChildSpec {
                            key: Some(k1.clone()),
                            capability: name("test.sib_child_1.v1"),
                            arguments: json!({}),
                            background: false,
                            after: Vec::new(),
                            authority: None,
                        },
                        ChildSpec {
                            key: Some(k2.clone()),
                            capability: name("test.sib_child_2.v1"),
                            arguments: json!({}),
                            background: false,
                            after: Vec::new(),
                            authority: None,
                        },
                    ],
                    stages: None,
                    wait_for: vec![k1, k2],
                }
            } else {
                Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: vec![k1, k2],
                }
            }
        }),
        policy: WaitPolicy::AllSettled,
        cleanup: None,
    });
    b.register(parent).expect("parent");

    let registry = b.build().expect("build");
    let (mut k, _) = Kernel::open(
        &path,
        registry,
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(423)),
        t(0),
    )
    .expect("open");

    let op = operation_of(
        &k.submit(
            person("test.parent_two_sibs.v1", "k-two-sibs", json!({})),
            t(1),
        )
        .expect("submit two-sibling parent"),
    );
    drive_all(&mut k, 1);

    let parent_rec = k.operation(op).expect("parent");
    let c1_id = parent_rec
        .children
        .iter()
        .find(|c| c.key == key("c1"))
        .and_then(|c| c.id)
        .expect("c1 id");
    let c2_id = parent_rec
        .children
        .iter()
        .find(|c| c.key == key("c2"))
        .and_then(|c| c.id)
        .expect("c2 id");
    let c1_rec = k.operation(c1_id).expect("c1 rec");
    let c2_rec = k.operation(c2_id).expect("c2 rec");
    assert_eq!(
        c1_rec.state,
        OperationState::Settled(Terminal::Failed(Reason::new("SW_TEST_GC_SIB_REFUSED")))
    );
    assert_eq!(
        c2_rec.state,
        OperationState::Settled(Terminal::Succeeded),
        "sibling c2 must wake after owner_1 releases, take owner_2, and succeed: {c2_rec:?}"
    );
    assert_eq!(c2_fake.runs().len(), 1);
    let owner_1_id = c1_rec.owner.expect("c1 owner_1");
    let owner_2_id = c2_rec.owner.expect("c2 owner_2");
    assert_ne!(
        owner_1_id, owner_2_id,
        "c2 must NOT be admitted under dying owner_1"
    );
    let owner_1 = k.operation(owner_1_id).expect("owner_1");
    assert_eq!(
        owner_1.state,
        OperationState::Settled(Terminal::Succeeded),
        "owner_1 must settle cleanly with zero live sub-leases"
    );
    assert_eq!(
        owner_1
            .result
            .as_ref()
            .and_then(|r| r.output.get("released")),
        Some(&json!("shared-r9-res"))
    );
    let owner_2 = k.operation(owner_2_id).expect("owner_2");
    assert!(
        !owner_2.settled(),
        "owner_2 must remain holding shared-r9-res for c2's live resource"
    );
    let seen = compose_seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0],
        vec![
            ("c1".into(), TerminalKind::Failed),
            ("c2".into(), TerminalKind::Succeeded),
        ]
    );
}
