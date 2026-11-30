//! Context seams (`ContextId`, injective `Scope::storage_key`, `LeaseScope::Context`,
//! child inheritance & mismatch rejection, `ViewRequest.context` filtering, `EffectCall.context`,
//! `Question.context`, and hydrated spilled `Composite` arguments across stages & reopen).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_kernel::{
    Budget, CapabilityDecl, ChildSpec, Code, Composite, ContextId, Dispatched, Effect, EffectCall,
    EffectError, EffectFuture, Execute, Kernel, KernelConfig, KernelError, LeaseDecl, LeaseScope,
    Mode, Planned, Principal, Receipt, RegistryBuilder, ResourceKind, RngIds, SchemaDoc, Scope,
    Submitted, TerminalKind, ViewRequest, WaitPolicy, reason,
};

use super::support::*;

fn ctx(name: &str) -> ContextId {
    name.parse().expect("valid ContextId")
}

fn refused(result: Result<Submitted, KernelError>) -> sw_kernel::Refusal {
    match result {
        Err(KernelError::Refused(refusal)) => refusal,
        other => panic!("expected refusal, got {other:?}"),
    }
}

/// A recording `Execute` handler that captures every `(ContextId, arguments)` it receives.
#[derive(Debug, Default)]
struct RecordingHandler {
    calls: Mutex<Vec<(ContextId, Value)>>,
}

impl RecordingHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn calls(&self) -> Vec<(ContextId, Value)> {
        self.calls.lock().expect("calls").clone()
    }
}

impl Execute for RecordingHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.calls
            .lock()
            .expect("calls")
            .push((call.context.clone(), call.arguments.clone()));
        let mut output = serde_json::Map::new();
        output.insert("context".into(), json!(call.context.as_str()));
        Box::pin(async move {
            Ok(Receipt {
                provider: "recorder".into(),
                native: json!({"ok": true}),
                output,
                summary: "recorded".into(),
                resource_generation: None,
            })
        })
    }
}

#[test]
fn root_intents_with_same_key_and_different_payloads_are_isolated_by_context_and_persist_reopen() {
    let mut w = World::new();

    // Same (principal, key) with DIFFERENT payloads succeed independently in "default" vs "work".
    let default_intent = person(
        "build.run.v1",
        "shared-key",
        json!({"machine": "apple/default-m"}),
    );
    let work_intent = person(
        "build.run.v1",
        "shared-key",
        json!({"machine": "apple/work-m"}),
    )
    .with_context(ctx("work"));

    let op_default = operation_of(&w.submit(default_intent.clone()).expect("default accepted"));
    let op_work = operation_of(&w.submit(work_intent.clone()).expect("work accepted"));
    assert_ne!(op_default, op_work);
    assert_eq!(w.operation(op_default).context, ContextId::default());
    assert_eq!(w.operation(op_work).context, ctx("work"));

    // Within "work", the same key with a DIFFERENT payload conflicts.
    let conflict = refused(
        w.submit(
            person(
                "build.run.v1",
                "shared-key",
                json!({"machine": "apple/work-other"}),
            )
            .with_context(ctx("work")),
        ),
    );
    assert_eq!(conflict.code, Code::IntentConflict);
    assert_eq!(conflict.reason, reason::SW_INTENT_PAYLOAD_MISMATCH);

    // Same key + same payload in "work" deduplicates to op_work.
    let existing = w.submit(work_intent.clone()).expect("existing");
    assert_eq!(existing, Submitted::Existing { operation: op_work });

    // Drive to settlement, crash, and reopen from SQLite to verify persisted intent_keys.
    w.drive();
    assert_eq!(w.state(op_default), "succeeded");
    assert_eq!(w.state(op_work), "succeeded");
    w.crash();
    w.open();

    assert_eq!(
        w.operation(op_default).context,
        ContextId::default(),
        "default context persists across reopen"
    );
    assert_eq!(
        w.operation(op_work).context,
        ctx("work"),
        "non-default context persists across reopen"
    );
    assert_eq!(
        w.submit(default_intent)
            .expect("default dedup after reopen"),
        Submitted::Existing {
            operation: op_default
        }
    );
    assert_eq!(
        w.submit(work_intent).expect("work dedup after reopen"),
        Submitted::Existing { operation: op_work }
    );
    let post_reopen_conflict = refused(
        w.submit(
            person(
                "build.run.v1",
                "shared-key",
                json!({"machine": "apple/work-third"}),
            )
            .with_context(ctx("work")),
        ),
    );
    assert_eq!(post_reopen_conflict.code, Code::IntentConflict);

    // Scope::storage_key is injective for default vs non-default contexts.
    let p: Principal = "example@mac".parse().unwrap();
    assert_eq!(Scope::root(p.clone()).storage_key(), "root:example@mac");
    assert_eq!(
        Scope::root_in(ctx("work"), p).storage_key(),
        "ctx:work/root:example@mac"
    );
}

#[test]
fn context_scoped_leases_run_concurrently_across_contexts_while_host_leases_contend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
    let handler = RecordingHandler::new();
    let schema_in = SchemaDoc::parse(
        r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#,
    )
    .unwrap();
    let schema_out = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();

    let mut ctx_write = CapabilityDecl::new(
        name("ctx.write.v1"),
        schema_in.clone(),
        schema_out.clone(),
        Effect::IdempotentWrite(handler.clone()),
        "recorder",
    );
    let ctx_lease = LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(10),
    )
    .context_scoped();
    assert_eq!(ctx_lease.scope, LeaseScope::Context);
    ctx_write.leases = vec![ctx_lease];

    let mut host_write = CapabilityDecl::new(
        name("host.write.v1"),
        schema_in,
        schema_out,
        Effect::IdempotentWrite(handler.clone()),
        "recorder",
    );
    let host_lease = LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(10),
    );
    assert_eq!(host_lease.scope, LeaseScope::Host);
    host_write.leases = vec![host_lease];

    let mut builder = RegistryBuilder::new(1);
    builder.register(ctx_write).unwrap();
    builder.register(host_write).unwrap();
    let registry = builder.build().unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(7)),
        now,
    )
    .unwrap();

    // 1) Context-scoped Lease: "default" and "work" on the SAME local resource run concurrently!
    let op_default = operation_of(
        &kernel
            .submit(
                person("ctx.write.v1", "c1", json!({"machine": "apple/shared"})),
                now,
            )
            .unwrap(),
    );
    let step1 = kernel.step(now).unwrap();
    assert_eq!(step1.effects.len(), 1);
    assert_eq!(step1.effects[0].context, ContextId::default());

    // Submit in "work" while "default" holds the Lease on "apple/shared".
    let op_work = operation_of(
        &kernel
            .submit(
                person("ctx.write.v1", "c2", json!({"machine": "apple/shared"}))
                    .with_context(ctx("work")),
                now,
            )
            .unwrap(),
    );
    let step2 = kernel.step(now).unwrap();
    assert_eq!(
        step2.effects.len(),
        1,
        "context-scoped lease in 'work' must not contend with 'default'"
    );
    assert_eq!(step2.effects[0].context, ctx("work"));
    assert_ne!(op_default, op_work);
    assert!(
        kernel
            .leases()
            .holder(ResourceKind::Resource, "apple/shared")
            .is_some()
    );
    assert!(
        kernel
            .leases()
            .holder(ResourceKind::Resource, "ctx:work/apple/shared")
            .is_some()
    );

    // A second Operation in "work" on the SAME resource MUST contend on "ctx:work/apple/shared".
    let work_contended = refused(kernel.submit(
        person("ctx.write.v1", "c3", json!({"machine": "apple/shared"})).with_context(ctx("work")),
        now,
    ));
    assert_eq!(work_contended.code, Code::LeaseHeld);
    assert!(
        work_contended.message.contains("ctx:work/apple/shared"),
        "{}",
        work_contended.message
    );

    // 2) Host-scoped Lease (default): "default" and "work" STILL contend on "apple/host-only".
    let _op_host_default = operation_of(
        &kernel
            .submit(
                person("host.write.v1", "h1", json!({"machine": "apple/host-only"})),
                now,
            )
            .unwrap(),
    );
    let step4 = kernel.step(now).unwrap();
    assert_eq!(step4.effects.len(), 1);

    let host_contended = refused(
        kernel.submit(
            person("host.write.v1", "h2", json!({"machine": "apple/host-only"}))
                .with_context(ctx("work")),
            now,
        ),
    );
    assert_eq!(host_contended.code, Code::LeaseHeld);
    assert!(
        host_contended.message.contains("apple/host-only")
            && !host_contended.message.contains("ctx:work/"),
        "{}",
        host_contended.message
    );
}

#[test]
fn child_operations_inherit_parent_context_reject_mismatch_and_propagate_to_effects_and_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
    let handler = RecordingHandler::new();
    let schema_in = SchemaDoc::parse(
        r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#,
    )
    .unwrap();
    let schema_out = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();

    let leaf = CapabilityDecl::new(
        name("leaf.run.v1"),
        schema_in.clone(),
        schema_out.clone(),
        Effect::IdempotentWrite(handler.clone()),
        "recorder",
    );
    let mut parent_decl = CapabilityDecl::new(
        name("parent.run.v1"),
        schema_in,
        schema_out,
        Effect::IdempotentWrite(handler.clone()),
        "recorder",
    );
    parent_decl.composite = Some(Composite {
        plan: Arc::new(|arguments: &Value, _: &[Dispatched]| {
            vec![ChildSpec {
                key: Some(key("planned-child")),
                capability: name("leaf.run.v1"),
                arguments: arguments.clone(),
                background: false,
                after: Vec::new(),
                authority: None,
            }]
            .into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });

    let mut builder = RegistryBuilder::new(1);
    builder.register(leaf).unwrap();
    builder.register(parent_decl).unwrap();
    let registry = builder.build().unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(11)),
        now,
    )
    .unwrap();

    // Submit composite parent in "work".
    let parent_op = operation_of(
        &kernel
            .submit(
                person("parent.run.v1", "p1", json!({"machine": "apple/m1"}))
                    .with_context(ctx("work")),
                now,
            )
            .unwrap(),
    );
    assert_eq!(kernel.operation(parent_op).unwrap().context, ctx("work"));

    // Direct child with default context inherits parent's "work".
    let mut inherited_child = person("leaf.run.v1", "c-inherit", json!({"machine": "apple/m2"}));
    inherited_child.parent = Some(parent_op);
    let inherited_op = operation_of(&kernel.submit(inherited_child, now).unwrap());
    assert_eq!(
        kernel.operation(inherited_op).unwrap().context,
        ctx("work"),
        "default child context must inherit parent's non-default context"
    );

    // Direct child with explicit matching context "work" succeeds.
    let mut matching_child =
        person("leaf.run.v1", "c-match", json!({"machine": "apple/m3"})).with_context(ctx("work"));
    matching_child.parent = Some(parent_op);
    let matching_op = operation_of(&kernel.submit(matching_child, now).unwrap());
    assert_eq!(kernel.operation(matching_op).unwrap().context, ctx("work"));

    // Direct child with explicit mismatched context "other" is rejected.
    let mut mismatched_child =
        person("leaf.run.v1", "c-bad", json!({"machine": "apple/m4"})).with_context(ctx("other"));
    mismatched_child.parent = Some(parent_op);
    let mismatch = refused(kernel.submit(mismatched_child, now));
    assert_eq!(mismatch.code, Code::Failed);
    assert_eq!(mismatch.reason, reason::SW_ARGUMENTS_INVALID);

    // Drive kernel to completion so composite plans and runs its child.
    for _ in 0..16 {
        let step = kernel.step(now).unwrap();
        if step.effects.is_empty() && step.published.is_empty() {
            break;
        }
        for req in step.effects {
            assert_eq!(req.context, ctx("work"));
            let done = block_on(req.run());
            kernel.effect_done(done, now).unwrap();
        }
    }
    assert_eq!(
        kernel.operation(parent_op).unwrap().state.as_str(),
        "succeeded"
    );

    // Composite planned child inherited "work", and every EffectCall received "work".
    let planned_child_id = kernel.operation(parent_op).unwrap().children[0]
        .id
        .expect("child operation id");
    assert_eq!(
        kernel.operation(planned_child_id).unwrap().context,
        ctx("work")
    );
    let calls = handler.calls();
    assert_eq!(
        calls.len(),
        4,
        "inherited + matching + planned child + parent composite effect"
    );
    assert!(calls.iter().all(|(c, _)| c == &ctx("work")));

    // Decision trace on parent and planned child both record question.context == "work".
    for op in [parent_op, planned_child_id] {
        let dec_id = kernel.decisions(op).unwrap()[0];
        let trace = kernel.decision_trace(dec_id).unwrap().expect("trace");
        assert_eq!(trace["question"]["context"], "work");
    }
}

#[test]
fn views_filter_operations_generations_and_decisions_by_context() {
    let mut w = World::new();
    w.hold = vec!["machine.start.v1".into()];

    let op_default = operation_of(
        &w.submit(person(
            "machine.start.v1",
            "v-default",
            json!({"machine": "apple/v1", "resource_generation": 14}),
        ))
        .unwrap(),
    );
    let op_work = operation_of(
        &w.submit(
            person(
                "machine.start.v1",
                "v-work",
                json!({"machine": "apple/v2", "resource_generation": 14}),
            )
            .with_context(ctx("work")),
        )
        .unwrap(),
    );
    w.drive();

    let view_raw =
        |w: &mut World, name: &str, op: Option<sw_kernel::OperationId>, context: ContextId| {
            let now = w.now;
            w.kernel().view(
                ViewRequest {
                    view: name.into(),
                    operation: op,
                    budget: Budget::default(),
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: BTreeMap::new(),
                    context,
                },
                now,
            )
        };
    let view = |w: &mut World,
                name: &str,
                op: Option<sw_kernel::OperationId>,
                context: ContextId| { view_raw(w, name, op, context).unwrap() };

    // 1) "generations" lists only the requested context's in-flight Operations.
    let gen_work = view(&mut w, "generations", None, ctx("work"));
    assert_eq!(gen_work.rows.len(), 1);
    assert_eq!(gen_work.rows[0]["operations"].as_array().unwrap().len(), 1);
    assert_eq!(gen_work.rows[0]["operations"][0]["id"], op_work.to_string());
    assert_eq!(gen_work.scope.as_ref().unwrap()["context"], "work");

    let gen_default = view(&mut w, "generations", None, ContextId::default());
    assert_eq!(gen_default.rows.len(), 1);
    assert_eq!(
        gen_default.rows[0]["operations"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        gen_default.rows[0]["operations"][0]["id"],
        op_default.to_string()
    );
    assert!(gen_default.scope.as_ref().unwrap().get("context").is_none());

    // 2) "operation" view isolates by context and omits "context" on default rows.
    let row_work = view(&mut w, "operation", Some(op_work), ctx("work"));
    assert_eq!(row_work.rows.len(), 1);
    assert_eq!(row_work.rows[0]["context"], "work");
    let hidden_work = view_raw(&mut w, "operation", Some(op_work), ContextId::default())
        .expect_err("default context view must not return work operation");
    assert_eq!(hidden_work.reason, reason::SW_OPERATION_UNKNOWN);

    let row_default = view(&mut w, "operation", Some(op_default), ContextId::default());
    assert_eq!(row_default.rows.len(), 1);
    assert!(row_default.rows[0].get("context").is_none());
    let hidden_default = view_raw(&mut w, "operation", Some(op_default), ctx("work"))
        .expect_err("work context view must not return default operation");
    assert_eq!(hidden_default.reason, reason::SW_OPERATION_UNKNOWN);

    // 3) "decisions" view filters pending asks by context; default rows omit "context".
    let expires = w.now + SignedDuration::from_hours(1);
    let ask_default_sub = w
        .submit(agent(
            "machine.delete.v1",
            "ask-default",
            json!({"machine": "apple/d1", "resource_generation": 14}),
            expires,
        ))
        .unwrap();
    assert!(matches!(ask_default_sub, Submitted::Asked { .. }));
    let ask_default = operation_of(&ask_default_sub);
    let ask_work_sub = w
        .submit(
            agent(
                "machine.delete.v1",
                "ask-work",
                json!({"machine": "apple/d2", "resource_generation": 14}),
                expires,
            )
            .with_context(ctx("work")),
        )
        .unwrap();
    assert!(matches!(ask_work_sub, Submitted::Asked { .. }));
    let ask_work = operation_of(&ask_work_sub);

    let dec_work = view(&mut w, "decisions", None, ctx("work"));
    assert_eq!(dec_work.rows.len(), 1);
    assert_eq!(dec_work.rows[0]["operation"], ask_work.to_string());
    assert_eq!(dec_work.rows[0]["context"], "work");

    let dec_default = view(&mut w, "decisions", None, ContextId::default());
    assert_eq!(dec_default.rows.len(), 1);
    assert_eq!(dec_default.rows[0]["operation"], ask_default.to_string());
    assert!(dec_default.rows[0].get("context").is_none());

    // Stored Decision traces omit question.context on default and include it on non-default.
    let work_dec_id = w.kernel().decisions(op_work).unwrap()[0];
    let work_trace = w.kernel().decision_trace(work_dec_id).unwrap().unwrap();
    assert_eq!(work_trace["question"]["context"], "work");
    let default_dec_id = w.kernel().decisions(op_default).unwrap()[0];
    let default_trace = w.kernel().decision_trace(default_dec_id).unwrap().unwrap();
    assert!(default_trace["question"].get("context").is_none());
}

#[test]
fn composite_with_spilled_arguments_hydrates_initial_next_stage_and_across_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
    let handler = RecordingHandler::new();

    // > 4 KiB payload to trigger compact_arguments (> 2 KiB spill to _arguments_artifact).
    let expected_payload = format!("start-{}-end", "A".repeat(4500));
    assert!(expected_payload.len() > 4096);
    let expected_for_plan = expected_payload.clone();

    let build_registry = |handler: Arc<RecordingHandler>, expected: String| {
        let schema_in = SchemaDoc::parse(
            r#"{"type":"object","required":["payload"],"properties":{"payload":{"type":"string"},"stage":{"type":"string"}}}"#,
        )
        .unwrap();
        let schema_out = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();

        let step_decl = CapabilityDecl::new(
            name("big.step.v1"),
            schema_in.clone(),
            schema_out.clone(),
            Effect::IdempotentWrite(handler.clone()),
            "recorder",
        );

        let mut comp = CapabilityDecl::new(
            name("big.stage.v1"),
            schema_in,
            schema_out,
            Effect::IdempotentWrite(handler),
            "recorder",
        );
        comp.composite = Some(Composite {
            plan: Arc::new(move |arguments: &Value, dispatched: &[Dispatched]| {
                // Planner MUST receive the full hydrated payload, NOT the _arguments_artifact stub.
                assert!(
                    arguments.get("_arguments_artifact").is_none(),
                    "composite planner received unhydrated compact_arguments stub: {arguments}"
                );
                let payload = arguments
                    .get("payload")
                    .and_then(Value::as_str)
                    .expect("hydrated payload string");
                assert_eq!(payload, expected, "hydrated payload must match original");

                let child = |stage: &str| ChildSpec {
                    key: Some(key(stage)),
                    capability: name("big.step.v1"),
                    arguments: json!({"payload": payload, "stage": stage}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                };
                let stage1_done = dispatched.iter().any(|d| {
                    d.key.as_str() == "stage1" && d.settled == Some(TerminalKind::Succeeded)
                });
                let mut children = vec![child("stage1")];
                if stage1_done {
                    children.push(child("stage2"));
                }
                Planned {
                    children,
                    stages: Some(2),
                    ..Planned::default()
                }
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });

        let mut builder = RegistryBuilder::new(1);
        builder.register(step_decl).unwrap();
        builder.register(comp).unwrap();
        builder.build().unwrap()
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        build_registry(handler.clone(), expected_for_plan.clone()),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(42)),
        now,
    )
    .unwrap();

    let comp_op = operation_of(
        &kernel
            .submit(
                person(
                    "big.stage.v1",
                    "big-1",
                    json!({"payload": expected_payload}),
                ),
                now,
            )
            .unwrap(),
    );

    // Confirm the stored record arguments really spilled to _arguments_artifact.
    assert!(
        kernel
            .operation(comp_op)
            .unwrap()
            .arguments
            .get("_arguments_artifact")
            .is_some(),
        "arguments > 2 KiB should be spilled on disk"
    );

    // Stage 1: initial dispatch hydrates arguments and spawns "stage1" with full payload.
    let step1 = kernel.step(now).unwrap();
    assert_eq!(step1.effects.len(), 1);
    assert_eq!(step1.effects[0].arguments["stage"], "stage1");
    assert_eq!(step1.effects[0].arguments["payload"], expected_payload);
    let stage1_done = block_on(step1.effects[0].run());
    kernel.effect_done(stage1_done, now).unwrap();

    // Simulate a daemon restart / kernel reopen right between stage1 completion and stage2 dispatch!
    drop(kernel);
    let (mut kernel, _) = Kernel::open(
        &path,
        build_registry(handler.clone(), expected_for_plan),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(43)),
        now,
    )
    .unwrap();

    // Drive post-reopen: reattach + plans_new_children + dispatch_planned + step_composite
    // must hydrate the spilled artifact from SQLite and dispatch stage2 with the full payload!
    let mut saw_stage2 = false;
    for _ in 0..16 {
        let step = kernel.step(now).unwrap();
        if step.effects.is_empty() && step.published.is_empty() {
            break;
        }
        for req in step.effects {
            if req.arguments["stage"] == "stage2" {
                saw_stage2 = true;
                assert_eq!(req.arguments["payload"], expected_payload);
            }
            let done = block_on(req.run());
            kernel.effect_done(done, now).unwrap();
        }
    }
    assert!(
        saw_stage2,
        "stage2 must be planned and executed after reopen"
    );
    assert_eq!(
        kernel.operation(comp_op).unwrap().state.as_str(),
        "succeeded"
    );
    let calls = handler.calls();
    assert_eq!(calls.len(), 3, "stage1 + stage2 + parent composite effect");
    assert_eq!(calls[0].1["stage"], "stage1");
    assert_eq!(calls[0].1["payload"], expected_payload);
    assert_eq!(calls[1].1["stage"], "stage2");
    assert_eq!(calls[1].1["payload"], expected_payload);
    assert_eq!(calls[2].1["payload"], expected_payload);
}

#[test]
fn composite_rehydrates_whole_retained_document_with_spilled_stdout_and_stderr() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("forged-double-spill.db");
    let now: jiff::Timestamp = "2026-11-28T16:00:00Z".parse().unwrap();

    // Both stdout and stderr exceed BULK_INLINE (2,048 B), so both spill to bulk artifacts
    // (~2.1 KiB each -> ~4.4 KiB post-spill JSON > MAX_PAYLOAD * 3/4 = 3,072 B), forcing
    // pipeline.rs to empty child.result.output and retain the post-spill document whole.
    let expected_stdout = format!("OUT-HEAD-{}-OUT-TAIL", "X".repeat(3500));
    let expected_stderr = format!("ERR-HEAD-{}-ERR-TAIL", "Y".repeat(3500));

    #[derive(Debug)]
    struct DoubleSpillExec {
        stdout: String,
        stderr: String,
    }
    impl Execute for DoubleSpillExec {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let stdout = self.stdout.clone();
            let stderr = self.stderr.clone();
            Box::pin(async move {
                let mut output = serde_json::Map::new();
                output.insert("status".into(), json!(0));
                output.insert("stdout".into(), json!(stdout));
                output.insert("stderr".into(), json!(stderr));
                Ok(Receipt {
                    provider: "double-spill".into(),
                    native: json!({}),
                    output,
                    summary: "double spill".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let seen_from_child = Arc::new(Mutex::new(None::<(String, String)>));
    let seen_for_plan = seen_from_child.clone();

    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut step_decl = CapabilityDecl::new(
        name("double.step.v1"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(DoubleSpillExec {
            stdout: expected_stdout.clone(),
            stderr: expected_stderr.clone(),
        })),
        "double-spill",
    );
    step_decl.bulk = vec!["stdout".into(), "stderr".into()];

    let mut comp_decl = CapabilityDecl::new(
        name("double.comp.v1"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(RecordingHandler::new()),
        "double-spill",
    );
    comp_decl.composite = Some(Composite {
        plan: Arc::new(move |_args: &Value, dispatched: &[Dispatched]| {
            if let Some(done) = dispatched
                .iter()
                .find(|d| d.key.as_str() == "run" && d.settled == Some(TerminalKind::Succeeded))
            {
                let out = &done.output;
                let out_s = out
                    .get("stdout")
                    .and_then(Value::as_str)
                    .expect("rehydrated stdout string")
                    .to_owned();
                let err_s = out
                    .get("stderr")
                    .and_then(Value::as_str)
                    .expect("rehydrated stderr string")
                    .to_owned();
                *seen_for_plan.lock().expect("lock") = Some((out_s, err_s));
            }
            Planned {
                children: vec![ChildSpec {
                    key: Some(key("run")),
                    capability: name("double.step.v1"),
                    arguments: json!({}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                }],
                stages: Some(1),
                ..Planned::default()
            }
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });

    let mut builder = RegistryBuilder::new(1);
    builder.register(step_decl).unwrap();
    builder.register(comp_decl).unwrap();
    let registry = builder.build().unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(77)),
        now,
    )
    .unwrap();

    let comp_op = operation_of(
        &kernel
            .submit(person("double.comp.v1", "double-1", json!({})), now)
            .unwrap(),
    );

    let mut child_op = None;
    for _ in 0..16 {
        let step = kernel.step(now).unwrap();
        if step.effects.is_empty() && step.published.is_empty() {
            break;
        }
        for req in step.effects {
            if req.capability.as_str() == "double.step.v1" {
                child_op = Some(req.attempt.operation);
            }
            let done = block_on(req.run());
            kernel.effect_done(done, now).unwrap();
        }
    }

    assert_eq!(
        kernel.operation(comp_op).unwrap().state.as_str(),
        "succeeded"
    );
    let child_rec = kernel
        .operation(child_op.expect("child dispatched"))
        .unwrap();
    let child_res = child_rec.result.as_ref().expect("child result");
    assert!(
        child_res.output.is_empty(),
        "post-spill document (> 3072 B) must empty child.result.output into whole-document retention, got {:?}",
        child_res.output
    );
    assert!(
        child_res.artifacts.len() >= 3,
        "expected stdout bulk + stderr bulk + whole retained artifacts, got {}",
        child_res.artifacts.len()
    );
    let (got_stdout, got_stderr) = seen_from_child
        .lock()
        .expect("lock")
        .clone()
        .expect("composite planner must see hydrated child output");
    assert_eq!(got_stdout, expected_stdout);
    assert_eq!(got_stderr, expected_stderr);
}
