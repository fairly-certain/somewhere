//! End-to-end tests for compiling `<repo>/somewhere.toml` (`ProjectManifest`) into canonical
//! `sw.plan.v1`, executing via `plan.apply.v1`, and enforcing the `[requires]` digest-keyed
//! `Decision` trust gate (zero prompt on empty `[requires]`, pause on non-empty `[requires]` or
//! `.env.ts`, save on `Reply::Always`, zero re-prompt until digest or context changes).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_config::parse_project_manifest;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_family_work::PLAN_APPLY;
use sw_family_work::plan_apply::{
    PROJECT_APPROVE, PlanEffectClass, compile_project_manifest_to_plan,
    compile_project_manifest_to_plan_at,
};
use sw_kernel::approval::{ApprovalStore, Stored};
use sw_kernel::policy::{Layer, Policy, Saved, SavedContext, SavedPattern};
use sw_kernel::{
    CannotPerform, CapabilityDecl, CapabilityName, ContextId, Disposition, DispositionKind, Effect,
    EffectCall, EffectError, EffectFuture, Execute, Intent, IntentKey, InterruptedHistory,
    KernelConfig, Observation, OperationIntent, OperationState, Principal, Receipt, Reconcilable,
    Reply, RngIds, SchemaDoc, TerminalKind, ViewRequest,
};

#[derive(Debug, Default)]
struct MemoryApprovals {
    saved: Mutex<Vec<SavedPattern>>,
}

impl ApprovalStore for MemoryApprovals {
    fn save<'a>(
        &'a self,
        pattern: &'a SavedPattern,
    ) -> EffectFuture<'a, Result<Stored, EffectError>> {
        let mut guard = self.saved.lock().expect("lock");
        let added = if guard.contains(pattern) {
            false
        } else {
            guard.push(pattern.clone());
            true
        };
        Box::pin(async move {
            Ok(Stored {
                source: "memory-approvals".into(),
                added,
            })
        })
    }
}

/// Shipped default policy (including `project-requires-trust-ask` on `work.project.approve.v1`)
/// with the local workspace saved approvals (`plan.apply.v1` and `machine.*`, matching
/// `forge daemon install`'s `saved-approvals.yaml`) plus a user allow-all rule.
/// Plain local plans run with ZERO prompt, while `[requires]` / `.env.ts` trust gates STILL
/// pause (`allow ⊔ ask = ask`) until explicitly approved for that `(context, digest)`.
fn shipped_with_local_approvals() -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let ctx_work: ContextId = "work".parse().expect("ctx");
    let local_saved = vec![
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "alice@laptop".into(),
            action: PLAN_APPLY.into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ContextId::default()),
        },
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "alice@laptop".into(),
            action: PLAN_APPLY.into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ctx_work.clone()),
        },
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "alice@laptop".into(),
            action: "machine.*".into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ContextId::default()),
        },
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "alice@laptop".into(),
            action: sw_names::INGRESS_BIND_V1.into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ContextId::default()),
        },
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "alice@laptop".into(),
            action: "machine.*".into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ctx_work),
        },
    ];
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("user", user_yaml).expect("user policy"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new("memory-approvals", local_saved).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

struct RecordingHandler {
    cap: &'static str,
    log: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Execute for RecordingHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let cap = self.cap.to_owned();
        let args = call.arguments.clone();
        self.log.lock().expect("log").push((cap.clone(), args));
        let mut out = Map::new();
        out.insert("capability".into(), json!(cap));
        out.insert("ok".into(), json!(true));
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({"ok": true}),
                output: out,
                summary: format!("{cap} ok"),
                resource_generation: None,
            })
        })
    }
}

impl Reconcilable for RecordingHandler {
    fn reconcile<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        Box::pin(async {
            Ok(Disposition::absent(
                Observation {
                    provider: "test".into(),
                    native: json!({"absent": true}),
                },
                "rev-1",
            ))
        })
    }
}

fn build_test_composer(
    log: Arc<Mutex<Vec<(String, Value)>>>,
    approvals: Arc<MemoryApprovals>,
) -> sw_core::Composition {
    let mut composer = Composer::new();
    composer.approvals(approvals);
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    composer.adapter("test");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    for (cap, class) in [
        (sw_names::MACHINE_EXEC_V1, "non_replayable"),
        (sw_names::MACHINE_SERVICE_ENSURE_V1, "reconcilable"),
        (sw_names::MACHINE_SERVICE_READY_V1, "read"),
        (sw_names::MACHINE_SERVICE_STOP_V1, "reconcilable"),
        (sw_names::INGRESS_BIND_V1, "idempotent"),
    ] {
        let handler = Arc::new(RecordingHandler {
            cap,
            log: log.clone(),
        });
        let effect = match class {
            "non_replayable" => Effect::NonReplayable(handler),
            "read" => Effect::RepeatableRead(handler),
            "reconcilable" => Effect::ReconcilableWrite(handler),
            _ => Effect::IdempotentWrite(handler),
        };
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(cap).expect("cap"),
            any.clone(),
            any.clone(),
            effect,
            "test",
        );
        if class == "reconcilable" {
            decl.recovery.histories = vec![InterruptedHistory::own(
                0,
                json!({}),
                DispositionKind::Absent,
            )];
            decl.recovery.cannot_perform = Some(CannotPerform::ScriptedLookups);
        }
        composer.capability(decl);
    }
    composer.compose(1).expect("compose")
}

async fn wait_settled(
    daemon: &sw_core::Daemon,
    op: sw_kernel::OperationId,
) -> sw_kernel::Operation {
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record;
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {op} did not settle");
}

async fn answer_ask(
    daemon: &sw_core::Daemon,
    ask_op: sw_kernel::OperationId,
    answer_key: &str,
    reply: Reply,
    principal: Principal,
    _context: ContextId,
) {
    daemon
        .deliver(
            ask_op,
            OperationIntent::Answer {
                key: IntentKey::new(answer_key).expect("answer key"),
                reply: Some(reply),
                code: None,
            },
            principal,
        )
        .await
        .expect("deliver answer");
}

async fn wait_pending_decision(daemon: &sw_core::Daemon, context: &ContextId) -> Value {
    for _ in 0..50_000 {
        let page = daemon
            .view(ViewRequest {
                view: "decisions".into(),
                context: context.clone(),
                ..ViewRequest::default()
            })
            .await
            .expect("decisions view");
        if let Some(row) = page.rows.first() {
            return row.clone();
        }
        tokio::task::yield_now().await;
    }
    panic!("no pending decision appeared in decisions View for context {context}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_project_manifest_compiles_validates_and_runs_with_zero_prompt_in_topological_order()
{
    let manifest = parse_project_manifest(
        Path::new("/repo/fullstack/somewhere.toml"),
        r#"
[workspace]
name = "fullstack"
workdir = "app"
setup = ["pnpm install --frozen-lockfile"]

[workspace.env]
NODE_ENV = "development"

[services.web]
run = "pnpm dev"
port = 5173
needs = ["api"]

[services.web.ready]
cmd = ["node", "esm-verify.mjs"]

[services.api]
cmd = ["node", "server.js"]
port = 8080
needs = ["db"]

[services.api.ready]
http = "/healthz"

[services.db]
uses = "postgres@16"
port = 5432

[services.db.ready]
cmd = "pg_isready -h 127.0.0.1 -p 5432"
"#,
    )
    .expect("parse manifest");

    let ctx = ContextId::default();
    let plan =
        compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx).expect("compile plan");
    assert!(
        plan.trust.is_none(),
        "empty [requires] must not attach trust gate"
    );
    let validated = plan.validate().expect("SwPlanV1::validate()");
    let step_ids: Vec<&str> = validated
        .topo_indices
        .iter()
        .map(|&i| validated.plan.steps[i].id.as_str())
        .collect();
    assert_eq!(
        step_ids,
        vec![
            "setup-1",
            "svc-db-ensure",
            "svc-db-ready",
            "svc-api-ensure",
            "svc-api-ready",
            "svc-web-ensure",
            "svc-web-ready",
        ]
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T03:00:00Z".parse().expect("ts"),
    ));
    let log = Arc::new(Mutex::new(Vec::new()));
    let approvals = Arc::new(MemoryApprovals::default());
    let comp = build_test_composer(log.clone(), approvals);
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("local.db"),
            policy: shipped_with_local_approvals(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(101)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let person: Principal = "alice@laptop".parse().expect("person");

    let submitted = daemon
        .submit(Intent {
            principal: person,
            delegation: None,
            parent: None,
            key: IntentKey::new("local-up-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit");

    let settled = wait_settled(&daemon, submitted.operation()).await;
    let res = settled.result.expect("result");
    assert_eq!(res.state, TerminalKind::Succeeded, "err={:?}", res.error);

    let executed: Vec<String> = log
        .lock()
        .expect("log")
        .iter()
        .map(|(cap, args)| {
            let slot = args.get("slot").and_then(Value::as_str).unwrap_or("setup");
            format!("{cap}:{slot}")
        })
        .collect();
    assert_eq!(
        executed,
        vec![
            "machine.exec.v1:setup",
            "machine.service.ensure.v1:db",
            "machine.service.ready.v1:db",
            "machine.service.ensure.v1:api",
            "machine.service.ready.v1:api",
            "machine.service.ensure.v1:web",
            "machine.service.ready.v1:web",
        ]
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requires_trust_gate_asks_once_per_context_digest_and_reprompts_on_change() {
    let manifest_v1 = parse_project_manifest(
        Path::new("/repo/untrusted/somewhere.toml"),
        r#"
[workspace]
name = "untrusted-app"
setup = "pnpm install"

[services.api]
cmd = ["node", "server.js"]
port = 3000

[requires]
destinations = ["api.github.com"]
secrets = ["NPM_TOKEN"]
vpn = "corp-vpn"
providers = ["cloud-pool"]
"#,
    )
    .expect("parse v1");

    let ctx_default = ContextId::default();
    let plan_v1 = compile_project_manifest_to_plan(&manifest_v1, "local/dev-1", &ctx_default)
        .expect("compile v1");
    let trust_v1 = plan_v1.trust.as_ref().expect("trust block present");
    assert!(trust_v1.requires_approval());

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T03:00:00Z".parse().expect("ts"),
    ));
    let log = Arc::new(Mutex::new(Vec::new()));
    let approvals = Arc::new(MemoryApprovals::default());
    let comp = build_test_composer(log.clone(), approvals);
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("trust.db"),
            policy: shipped_with_local_approvals(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(202)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let person: Principal = "alice@laptop".parse().expect("person");

    // 1. First run pauses on digest-keyed Decision (Ask); rejecting fails closed with ZERO steps executed.
    let op_reject = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("trust-reject-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan_v1).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_default.clone(),
        })
        .await
        .expect("submit reject run")
        .operation();

    let ask_row = wait_pending_decision(&daemon, &ctx_default).await;
    assert_eq!(ask_row["action"], json!(PROJECT_APPROVE));
    let summary = ask_row["summary"].as_str().expect("summary");
    assert!(summary.contains(&trust_v1.digest), "summary={summary}");
    assert!(
        summary.contains("destinations=api.github.com"),
        "summary={summary}"
    );
    assert!(summary.contains("secrets=NPM_TOKEN"), "summary={summary}");
    assert!(summary.contains("vpn=corp-vpn"), "summary={summary}");
    assert!(
        summary.contains("providers=cloud-pool"),
        "summary={summary}"
    );
    assert!(
        log.lock().expect("log").is_empty(),
        "no setup/service step may execute before trust approval"
    );

    let ask_op: sw_kernel::OperationId = ask_row["operation"]
        .as_str()
        .expect("op")
        .parse()
        .expect("op id");
    let answer_key = ask_row["answer_key"].as_str().expect("answer_key");
    answer_ask(
        &daemon,
        ask_op,
        answer_key,
        Reply::Reject,
        person.clone(),
        ctx_default.clone(),
    )
    .await;
    let rejected = wait_settled(&daemon, op_reject).await;
    assert_eq!(
        rejected.result.expect("res").state,
        TerminalKind::Failed,
        "rejected trust gate must fail plan.apply.v1"
    );
    assert!(
        log.lock().expect("log").is_empty(),
        "rejected plan must have executed zero steps"
    );

    // 2. Second run pauses again; replying `Always` saves the `(context, digest)` approval and executes the plan.
    let op_approve = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("trust-approve-2").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan_v1).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_default.clone(),
        })
        .await
        .expect("submit approve run")
        .operation();
    let ask_row2 = wait_pending_decision(&daemon, &ctx_default).await;
    let ask_op2: sw_kernel::OperationId = ask_row2["operation"]
        .as_str()
        .expect("op")
        .parse()
        .expect("op id");
    let answer_key2 = ask_row2["answer_key"].as_str().expect("answer_key");
    answer_ask(
        &daemon,
        ask_op2,
        answer_key2,
        Reply::Always,
        person.clone(),
        ctx_default.clone(),
    )
    .await;
    let approved_rec = wait_settled(&daemon, op_approve).await;
    assert_eq!(
        approved_rec.result.expect("res").state,
        TerminalKind::Succeeded
    );
    assert_eq!(log.lock().expect("log").len(), 2, "setup + api ensure ran");

    // 3. Subsequent run with IDENTICAL `(context, digest)` runs with ZERO prompt!
    let op_repeat = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("trust-repeat-3").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan_v1).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_default.clone(),
        })
        .await
        .expect("submit repeat run")
        .operation();
    let repeat_rec = wait_settled(&daemon, op_repeat).await;
    assert_eq!(
        repeat_rec.result.expect("res").state,
        TerminalKind::Succeeded,
        "previously approved (context, digest) must proceed without re-prompting"
    );
    assert_eq!(log.lock().expect("log").len(), 4);

    // 4. Changing `[requires]` changes the digest -> prompts again!
    let manifest_v2 = parse_project_manifest(
        Path::new("/repo/untrusted/somewhere.toml"),
        r#"
[workspace]
name = "untrusted-app"
setup = "pnpm install"

[services.api]
cmd = ["node", "server.js"]
port = 3000

[requires]
destinations = ["api.github.com", "evil.example"]
secrets = ["NPM_TOKEN"]
vpn = "corp-vpn"
providers = ["cloud-pool"]
"#,
    )
    .expect("parse v2");
    let plan_v2 = compile_project_manifest_to_plan(&manifest_v2, "local/dev-1", &ctx_default)
        .expect("compile v2");
    assert_ne!(
        plan_v1.trust.as_ref().expect("t1").digest,
        plan_v2.trust.as_ref().expect("t2").digest
    );
    let op_mutated = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("trust-mutated-4").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan_v2).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_default.clone(),
        })
        .await
        .expect("submit mutated run")
        .operation();
    let ask_row_v2 = wait_pending_decision(&daemon, &ctx_default).await;
    assert!(
        ask_row_v2["summary"]
            .as_str()
            .expect("summary")
            .contains("evil.example"),
        "changed [requires] must raise a fresh Ask naming the new destination"
    );
    let ask_op_v2: sw_kernel::OperationId = ask_row_v2["operation"]
        .as_str()
        .expect("op")
        .parse()
        .expect("op id");
    answer_ask(
        &daemon,
        ask_op_v2,
        ask_row_v2["answer_key"].as_str().expect("k"),
        Reply::Reject,
        person.clone(),
        ctx_default.clone(),
    )
    .await;
    let _ = wait_settled(&daemon, op_mutated).await;

    // 5. Same manifest in a DIFFERENT ContextId OR with a `.env.ts` blueprint_digest -> prompts again!
    let ctx_work: ContextId = "work".parse().expect("ctx");
    let plan_work = compile_project_manifest_to_plan_at(
        &manifest_v1,
        "/repo/untrusted",
        "local/dev-1",
        &ctx_work,
        Some("sha256:1111111111111111111111111111111111111111111111111111111111111111"),
    )
    .expect("compile work bp");
    let op_work = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("trust-work-5").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan_work).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_work.clone(),
        })
        .await
        .expect("submit work run")
        .operation();
    let ask_work = wait_pending_decision(&daemon, &ctx_work).await;
    assert_eq!(ask_work["context"], json!("work"));
    assert!(
        ask_work["summary"]
            .as_str()
            .expect("summary")
            .contains("blueprint=sha256:1111"),
        "summary={}",
        ask_work["summary"]
    );
    let ask_work_op: sw_kernel::OperationId = ask_work["operation"]
        .as_str()
        .expect("op")
        .parse()
        .expect("op id");
    answer_ask(
        &daemon,
        ask_work_op,
        ask_work["answer_key"].as_str().expect("k"),
        Reply::Reject,
        person,
        ctx_work.clone(),
    )
    .await;
    let _ = wait_settled(&daemon, op_work).await;

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_approve_enforces_child_only_and_plan_apply_rejects_spoofed_trust_context() {
    let manifest = parse_project_manifest(
        Path::new("/repo/spoof/somewhere.toml"),
        r#"
[workspace]
name = "spoof-app"
setup = "echo hi"

[requires]
destinations = ["api.github.com"]
"#,
    )
    .expect("parse");

    let ctx_work: ContextId = "work".parse().expect("ctx");
    let ctx_default = ContextId::default();
    let plan_for_work =
        compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx_work).expect("compile");
    let trust_for_work = plan_for_work.trust.as_ref().expect("trust");

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T03:00:00Z".parse().expect("ts"),
    ));
    let log = Arc::new(Mutex::new(Vec::new()));
    let approvals = Arc::new(MemoryApprovals::default());
    let comp = build_test_composer(log.clone(), approvals);
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("spoof.db"),
            policy: shipped_with_local_approvals(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(303)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let person: Principal = "alice@laptop".parse().expect("person");

    // 1. Direct submission of `work.project.approve.v1` is refused at Stage 1 Admit via ChildOnly.
    let direct = daemon
        .submit(Intent {
            principal: person.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("direct-approve-1").expect("key"),
            capability: CapabilityName::new(PROJECT_APPROVE).expect("cap"),
            arguments: serde_json::to_value(trust_for_work).expect("trust json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_work.clone(),
        })
        .await;
    let err = direct.expect_err("direct work.project.approve.v1 must be refused by ChildOnly");
    assert!(
        err.to_string().contains("SW_WORK_PLAN_INVALID"),
        "unexpected direct refusal: {err}"
    );

    // 2. Submitting a plan whose `trust.context == "work"` into `default` context fails closed in
    //    preflight BEFORE `work.project.approve.v1` is ever dispatched (zero pending Decision!).
    let op_spoof = daemon
        .submit(Intent {
            principal: person,
            delegation: None,
            parent: None,
            key: IntentKey::new("spoof-ctx-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan_for_work).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx_default.clone(),
        })
        .await
        .expect("submit spoofed plan")
        .operation();
    let settled = wait_settled(&daemon, op_spoof).await;
    let res = settled.result.expect("result");
    assert_eq!(res.state, TerminalKind::Failed);
    let err_msg = res
        .error
        .as_ref()
        .map(|e| e.message.as_str())
        .unwrap_or_default();
    assert!(
        err_msg.contains("trust.context") && err_msg.contains("does not match operation context"),
        "unexpected error: {err_msg}"
    );
    let decisions = daemon
        .view(ViewRequest {
            view: "decisions".into(),
            context: ctx_default,
            ..ViewRequest::default()
        })
        .await
        .expect("decisions view");
    assert!(
        decisions.rows.is_empty(),
        "spoofed trust.context must fail before any Decision is created"
    );
    assert!(log.lock().expect("log").is_empty());

    daemon.stop();
    let _ = started.thread.join();
}

#[test]
fn compiled_fullstack_manifest_matches_shared_golden_plan_fixture() {
    let manifest_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../core/config/testdata/project-manifest");
    let toml_path = manifest_dir.join("fullstack-services-workloads.toml");
    let raw = std::fs::read_to_string(&toml_path).expect("read fixture toml");
    let manifest = parse_project_manifest(&toml_path, &raw).expect("parse fixture");
    let plan = compile_project_manifest_to_plan(&manifest, "local/dev-1", &ContextId::default())
        .expect("compile plan");
    let actual = serde_json::to_value(&plan).expect("serialize actual");
    let expected: Value = serde_json::from_str(
        &std::fs::read_to_string(
            manifest_dir.join("fullstack-services-workloads.expected-plan.json"),
        )
        .expect("read golden plan json"),
    )
    .expect("parse golden plan json");
    assert_eq!(actual, expected);

    // Every service with a ready probe must pre-register `ready_argv` on `ensure`, and
    // `ready` steps must never carry `cwd` or `env` (`ServiceReadyInput` denies unknown fields).
    for step in &plan.steps {
        if step.capability == sw_names::MACHINE_SERVICE_READY_V1 {
            assert!(
                step.arguments.get("cwd").is_none() && step.arguments.get("env").is_none(),
                "machine.service.ready.v1 must not emit cwd/env: {}",
                step.arguments
            );
            let slot = step.arguments["slot"].as_str().expect("slot");
            let ensure = plan
                .steps
                .iter()
                .find(|s| {
                    s.capability == sw_names::MACHINE_SERVICE_ENSURE_V1
                        && s.arguments["slot"].as_str() == Some(slot)
                })
                .expect("matching ensure step");
            assert_eq!(
                ensure.arguments.get("ready_argv"),
                step.arguments.get("argv"),
                "ensure step must pre-register ready_argv matching ready argv for slot {slot}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_trust_always_is_scoped_to_exact_agent_principal() {
    let manifest = parse_project_manifest(
        Path::new("/repo/agent-trust/somewhere.toml"),
        r#"
[workspace]
name = "agent-trust-demo"
setup = "echo ok"

[requires]
destinations = ["api.github.com"]
"#,
    )
    .expect("parse");
    let ctx = ContextId::default();
    let plan = compile_project_manifest_to_plan(&manifest, "local/dev-1", &ctx).expect("compile");

    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let ceiling_yaml = "layer: ceiling\nversion: 1\nstatements:\n  - {id: allow-ceiling, when: {action: ['*']}, effect: allow}\n";
    let local_saved = vec![
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "agent:claude/*".into(),
            action: PLAN_APPLY.into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ctx.clone()),
        },
        SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "agent:claude/*".into(),
            action: "machine.*".into(),
            resources: vec!["*".into()],
            context: SavedContext::Exact(ctx.clone()),
        },
    ];
    let mut ceilings = BTreeMap::new();
    ceilings.insert(
        "agent-work".into(),
        Layer::parse("ceiling", ceiling_yaml).expect("ceiling"),
    );
    let policy = Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("user", user_yaml).expect("user policy"),
        ],
        ceilings,
        saved: Saved::new("memory-approvals", local_saved).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"agent-trust"}"#).expect("digest"),
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T04:00:00Z".parse().expect("ts"),
    ));
    let log = Arc::new(Mutex::new(Vec::new()));
    let approvals = Arc::new(MemoryApprovals::default());
    let comp = build_test_composer(log.clone(), approvals.clone());
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("agent-trust.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(404)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let run1: Principal = "agent:claude/run-1".parse().expect("run1");
    let run2: Principal = "agent:claude/run-2".parse().expect("run2");

    // 1. agent:claude/run-1 triggers Ask; Always -> saved for exact `agent:claude/run-1`.
    let op1 = daemon
        .submit(Intent {
            principal: run1.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("agent-trust-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx.clone(),
        })
        .await
        .expect("submit run1")
        .operation();
    let ask1 = wait_pending_decision(&daemon, &ctx).await;
    let ask1_op: sw_kernel::OperationId = ask1["operation"]
        .as_str()
        .expect("op")
        .parse()
        .expect("op id");
    answer_ask(
        &daemon,
        ask1_op,
        ask1["answer_key"].as_str().expect("k"),
        Reply::Always,
        run1.clone(),
        ctx.clone(),
    )
    .await;
    let settled1 = wait_settled(&daemon, op1).await;
    assert_eq!(
        settled1.result.expect("res1").state,
        TerminalKind::Succeeded
    );
    {
        let saved = approvals.saved.lock().expect("saved");
        assert_eq!(saved.len(), 1);
        assert_eq!(
            saved[0].principal, "agent:claude/run-1",
            "Always on work.project.approve.v1 must save exact agent principal"
        );
    }

    // 2. Retry/re-plan by the SAME agent:claude/run-1 succeeds with ZERO prompt!
    let op1_retry = daemon
        .submit(Intent {
            principal: run1,
            delegation: None,
            parent: None,
            key: IntentKey::new("agent-trust-1-retry").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx.clone(),
        })
        .await
        .expect("submit run1 retry")
        .operation();
    let settled1_retry = wait_settled(&daemon, op1_retry).await;
    assert_eq!(
        settled1_retry.result.expect("res1 retry").state,
        TerminalKind::Succeeded
    );

    // 3. Different run of the same harness (`agent:claude/run-2`) MUST still prompt Ask!
    let op2 = daemon
        .submit(Intent {
            principal: run2.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("agent-trust-2").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx.clone(),
        })
        .await
        .expect("submit run2")
        .operation();
    let ask2 = wait_pending_decision(&daemon, &ctx).await;
    let ask2_op: sw_kernel::OperationId = ask2["operation"]
        .as_str()
        .expect("op")
        .parse()
        .expect("op id");
    answer_ask(
        &daemon,
        ask2_op,
        ask2["answer_key"].as_str().expect("k"),
        Reply::Reject,
        run2,
        ctx.clone(),
    )
    .await;
    let settled2 = wait_settled(&daemon, op2).await;
    assert_eq!(settled2.result.expect("res2").state, TerminalKind::Failed);

    daemon.stop();
    let _ = started.thread.join();
}

#[test]
fn compiled_with_requires_manifest_matches_shared_golden_fixture_and_workspace_provider_trust() {
    let manifest_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../core/config/testdata/project-manifest");
    let toml_text =
        std::fs::read_to_string(manifest_dir.join("with-requires.toml")).expect("read fixture");
    let manifest =
        parse_project_manifest(Path::new("/repo/requires-demo/somewhere.toml"), &toml_text)
            .expect("parse fixture");
    let plan = compile_project_manifest_to_plan_at(
        &manifest,
        "/repo/requires-demo",
        "local/dev-1",
        &ContextId::default(),
        None,
    )
    .expect("compile plan");
    let actual = serde_json::to_value(&plan).expect("to json");

    let golden_path = manifest_dir.join("with-requires.expected-plan.json");
    let expected_text = std::fs::read_to_string(&golden_path).expect("read golden");
    let expected: Value = serde_json::from_str(&expected_text).expect("parse golden");
    assert_eq!(
        actual, expected,
        "compiled with-requires.toml sw.plan.v1 must match shared golden fixture"
    );

    // [workspace].provider = "boat" with empty [requires] triggers PlanTrust with providers=["boat"].
    let boat_manifest = parse_project_manifest(
        Path::new("/repo/boat-demo/somewhere.toml"),
        "[workspace]\nname = \"boat-demo\"\nprovider = \"boat\"\n",
    )
    .expect("parse boat");
    let boat_plan = compile_project_manifest_to_plan_at(
        &boat_manifest,
        "/repo/boat-demo",
        "boat/dev-1",
        &ContextId::default(),
        None,
    )
    .expect("compile boat");
    let boat_trust = boat_plan
        .trust
        .expect("non-local [workspace].provider must trigger PlanTrust");
    assert_eq!(boat_trust.providers, vec!["boat"]);

    // [requires].providers = ["docker"] alone (no destinations/secrets/etc.) stays exempt.
    let docker_only = parse_project_manifest(
        Path::new("/repo/docker-demo/somewhere.toml"),
        "[workspace]\nname = \"docker-demo\"\nprovider = \"docker\"\n[requires]\nproviders = [\"docker\"]\n",
    )
    .expect("parse docker-only");
    let docker_plan = compile_project_manifest_to_plan_at(
        &docker_only,
        "/repo/docker-demo",
        "docker/dev-1",
        &ContextId::default(),
        None,
    )
    .expect("compile docker-only");
    assert!(
        docker_plan.trust.is_none(),
        "exact lowercase local-free provider 'docker' alone must not trigger PlanTrust"
    );
}

struct FailingExecHandler {
    status: i32,
    stderr: String,
    log: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Execute for FailingExecHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let args = call.arguments.clone();
        self.log
            .lock()
            .expect("log")
            .push((sw_names::MACHINE_EXEC_V1.to_owned(), args));
        let mut out = Map::new();
        out.insert("machine".into(), json!("docker/app-1"));
        out.insert("status".into(), json!(self.status));
        out.insert("stderr".into(), json!(self.stderr));
        out.insert("truncated".into(), json!(false));
        out.insert("interactive".into(), json!(false));
        let status = self.status;
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({"status": status}),
                output: out,
                summary: format!("docker/app-1 exited with status {status}."),
                resource_generation: None,
            })
        })
    }
}

/// Regression for P0-4: when a workspace `setup` step (`machine.exec.v1`) exits with a non-zero
/// status (e.g. 127 `npm: not found`), `plan.apply.v1` must fail the step, halt downstream
/// service steps, and surface both the exit status and stderr tail cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonzero_setup_exec_exit_status_fails_plan_apply_and_blocks_downstream_services() {
    let manifest = parse_project_manifest(
        Path::new("/repo/bad-setup/somewhere.toml"),
        r#"
[workspace]
name = "bad-setup"
setup = "npm ci"

[services.web]
cmd = ["npm", "start"]
port = 3000
"#,
    )
    .expect("parse manifest");

    let ctx = ContextId::default();
    let plan = compile_project_manifest_to_plan(&manifest, "docker/app-1", &ctx)
        .expect("compile manifest");

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T04:00:00Z".parse().expect("ts"),
    ));
    let log = Arc::new(Mutex::new(Vec::new()));
    let approvals = Arc::new(MemoryApprovals::default());

    let mut composer = Composer::new();
    composer.approvals(approvals);
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    composer.adapter("test");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
        any.clone(),
        any.clone(),
        Effect::NonReplayable(Arc::new(FailingExecHandler {
            status: 127,
            stderr: "sh: 1: npm: not found\n".into(),
            log: log.clone(),
        })),
        "test",
    ));
    for (cap, class) in [
        (sw_names::MACHINE_SERVICE_ENSURE_V1, "reconcilable"),
        (sw_names::MACHINE_SERVICE_STOP_V1, "reconcilable"),
        (sw_names::MACHINE_SERVICE_READY_V1, "read"),
    ] {
        let handler = Arc::new(RecordingHandler {
            cap,
            log: log.clone(),
        });
        let effect = match class {
            "reconcilable" => Effect::ReconcilableWrite(handler),
            _ => Effect::RepeatableRead(handler),
        };
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(cap).expect("cap"),
            any.clone(),
            any.clone(),
            effect,
            "test",
        );
        if class == "reconcilable" {
            decl.recovery.histories = vec![InterruptedHistory::own(
                0,
                json!({}),
                DispositionKind::Absent,
            )];
            decl.recovery.cannot_perform = Some(CannotPerform::ScriptedLookups);
        }
        composer.capability(decl);
    }
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("setup-fail.db"),
            policy: shipped_with_local_approvals(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(209)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let person: Principal = "alice@laptop".parse().expect("person");

    let op_id = daemon
        .submit(Intent {
            principal: person,
            delegation: None,
            parent: None,
            key: IntentKey::new("setup-nonzero-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit plan")
        .operation();

    let rec = wait_settled(&daemon, op_id).await;
    let res = rec.result.expect("settled result");
    assert_eq!(
        res.state,
        TerminalKind::Failed,
        "plan.apply.v1 must fail when setup machine.exec.v1 exits 127"
    );
    let err = res.error.expect("error detail");
    assert_eq!(err.reason, sw_kernel::reason::SW_CHILD_FAILED);
    assert!(
        err.message.contains("127") && err.message.contains("npm: not found"),
        "expected exit code 127 and stderr tail in failure message, got: {}",
        err.message
    );

    let executed: Vec<String> = log
        .lock()
        .expect("log")
        .iter()
        .map(|(cap, _)| cap.clone())
        .collect();
    assert_eq!(
        executed,
        vec![sw_names::MACHINE_EXEC_V1.to_owned()],
        "downstream service steps must not execute after failed setup step: {executed:?}"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rootless_manifest_with_binding_uses_explicit_root_slug_and_passes_idempotent_preflight() {
    let mut manifest = parse_project_manifest(
        Path::new("/repo/ignored/somewhere.toml"),
        r#"
[services.api]
cmd = ["node", "server.js"]
port = 8080

[bindings.api]
machine = "backend-1"
service = "api"
port = 8080
listen_port = 9080
mode = "pin"
tap = true
"#,
    )
    .expect("parse manifest");
    // Simulate a rootless manifest (no workspace.name, no manifest.root).
    manifest.root = None;

    let ctx = ContextId::default();
    let plan =
        compile_project_manifest_to_plan_at(&manifest, "/repo/my-app", "local/dev-1", &ctx, None)
            .expect("compile plan");
    assert_eq!(plan.plan_id, "project:my-app");

    let bind_step = plan
        .steps
        .iter()
        .find(|s| s.id == "bind-api")
        .expect("bind-api step");
    assert_eq!(bind_step.capability, sw_names::INGRESS_BIND_V1);
    assert_eq!(bind_step.effect_class, PlanEffectClass::IdempotentWrite);
    assert_eq!(bind_step.arguments["consumer_scope"], json!("my-app"));
    assert_eq!(bind_step.after, vec!["svc-api-ensure".to_owned()]);

    // Execute through plan.apply.v1 against a live registry declaring ingress.bind.v1 as
    // IdempotentWrite (matching sw_family_ingress::register) to prove verify_effect_classes passes.
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-27T14:00:00Z".parse().expect("ts"),
    ));
    let log = Arc::new(Mutex::new(Vec::new()));
    let approvals = Arc::new(MemoryApprovals::default());
    let comp = build_test_composer(log.clone(), approvals);
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("bind-preflight.db"),
            policy: shipped_with_local_approvals(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(505)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let person: Principal = "alice@laptop".parse().expect("person");

    let op_id = daemon
        .submit(Intent {
            principal: person,
            delegation: None,
            parent: None,
            key: IntentKey::new("bind-preflight-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: serde_json::to_value(&plan).expect("plan json"),
            expires: None,
            preconditions: Vec::new(),
            context: ctx,
        })
        .await
        .expect("submit plan")
        .operation();

    let rec = wait_settled(&daemon, op_id).await;
    let res = rec.result.expect("settled result");
    assert_eq!(
        res.state,
        TerminalKind::Succeeded,
        "plan.apply.v1 preflight must accept ingress.bind.v1 as idempotent_write: {:?}",
        res.error
    );

    let executed: Vec<String> = log
        .lock()
        .expect("log")
        .iter()
        .map(|(cap, _)| cap.clone())
        .collect();
    assert_eq!(
        executed,
        vec![
            sw_names::MACHINE_SERVICE_ENSURE_V1.to_owned(),
            sw_names::INGRESS_BIND_V1.to_owned(),
        ]
    );

    daemon.stop();
    let _ = started.thread.join();
}
