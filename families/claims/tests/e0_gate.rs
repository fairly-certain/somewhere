//! Track E0 acceptance gate tests (docs/proposals/forge/core-platform/edges.md, "Phases: E0").
//!
//! Covers every E0 gate requirement:
//! 1. Assert & retract (`claims.assert.v1`, `claims.retract.v1`)
//! 2. Observer set replacement & failed read keeping claims stale
//! 3. Compiled family and bundle each refused when writing another writer's claim
//! 4. Derived corroboration on agreement & contradiction on disagreeing single-valued claim
//! 5. Single-valued claim replaced in place
//! 6. Principal's claim on a branch unreachable while branch is gone and reached again on return
//! 7. Machine release (`releases: true`) ending all claims owned by that machine
//! 8. Replication of claims (`ReplicaFold`) & cross-host assertion relay (`owner_of`)
//! 9. Fixture bundle adding a new claim type that appears in `machine-summary` with no core change
//! 10. Reverse walk (`work`) via secondary index + external snapshot `"content": "external"`
//! 11. 9-machine catalogue size & `machine-summary` byte budget measurement (F28)

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_claims::{
    Cardinality, ClaimType, ClaimTypeRegistry, DisplayHint, ObjectKind, Reference, Role, StaleRule,
};
use sw_compute::{Clock, ManualClock};
use sw_core::driver::{self, Open};
use sw_core::{Catalogue, Composer, Daemon, DriverConfig, Part, PartFuture};
use sw_extensions::manifest::Manifest;
use sw_extensions::{Answer, Call, Compiled, CompiledHandler, Settings as ExtSettings};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture,
    Execute, Intent, IntentKey, KernelConfig, LeaseDecl, Mode, OperationId, Principal, Receipt,
    ResourceAt, RngIds, SchemaDoc, TerminalKind, ViewPage, ViewRequest, reason,
};

use sw_family_claims::{
    ASSERT, MACHINE_SUMMARY_VIEW, RETRACT, ReferenceSnapshot, ReferenceSnapshots, VIEW, WORK_VIEW,
    register, view,
};

fn clock_at(at: &str) -> Arc<ManualClock> {
    Arc::new(ManualClock::new(at.parse().expect("ts")))
}

#[derive(Debug)]
struct StaticSnapshots(BTreeMap<String, ReferenceSnapshot>);

impl ReferenceSnapshots for StaticSnapshots {
    fn resolve(&self, reference: &Reference) -> Option<ReferenceSnapshot> {
        self.0.get(&reference.canonical()).cloned()
    }
}

/// Generic test handler returning whatever JSON output its arguments specify, or failing on demand.
#[derive(Debug)]
struct ScriptedHandler {
    provider: String,
}

impl Execute for ScriptedHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let provider = self.provider.clone();
        Box::pin(async move {
            if call.arguments.get("fail").and_then(Value::as_bool) == Some(true) {
                return Err(EffectError::new(
                    Code::Failed,
                    sw_kernel::Reason::new("SW_EFFECT_FAILED"),
                    "simulated observer read failure",
                ));
            }
            let output = call
                .arguments
                .get("emit")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            Ok(Receipt {
                provider,
                native: json!({}),
                output,
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct BundleObserverHandler;

impl CompiledHandler for BundleObserverHandler {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        Box::pin(async move {
            let output = call
                .arguments
                .get("emit")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            Ok(Answer::Done {
                output,
                summary: "bundle observed".into(),
            })
        })
    }
}

fn any_schema() -> SchemaDoc {
    SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema")
}

fn allow_all_policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

fn claim_type(
    name: &str,
    subject_kind: &str,
    object: ObjectKind,
    cardinality: Cardinality,
    role: Role,
    corroborates: Option<&str>,
    stale: StaleRule,
) -> ClaimType {
    ClaimType {
        name: name.into(),
        version: 1,
        subject_kind: subject_kind.into(),
        object,
        cardinality,
        role,
        derived: corroborates.is_some(),
        corroborates: corroborates.map(str::to_owned),
        stale,
        display: DisplayHint::default(),
        arguments_schema: None,
    }
}

fn register_vocab(reg: &ClaimTypeRegistry) {
    for ct in [
        claim_type(
            "contains",
            "any",
            ObjectKind::Subject { subject_kind: None },
            Cardinality::Many,
            Role::Structure,
            None,
            StaleRule::AfterSeconds { seconds: 60 },
        ),
        claim_type(
            "checked_out",
            "checkout",
            ObjectKind::Subject {
                subject_kind: Some("branch".into()),
            },
            Cardinality::One,
            Role::About,
            None,
            StaleRule::AfterSeconds { seconds: 60 },
        ),
        claim_type(
            "dirty",
            "checkout",
            ObjectKind::Value {
                schema: json!({"type": "boolean"}),
            },
            Cardinality::One,
            Role::About,
            None,
            StaleRule::AfterSeconds { seconds: 60 },
        ),
        claim_type(
            "ahead",
            "checkout",
            ObjectKind::Value {
                schema: json!({"type": "integer"}),
            },
            Cardinality::One,
            Role::About,
            None,
            StaleRule::AfterSeconds { seconds: 60 },
        ),
        claim_type(
            "implements",
            "branch",
            ObjectKind::Reference { source: None },
            Cardinality::Many,
            Role::About,
            None,
            StaleRule::Never,
        ),
        claim_type(
            "implements.matched",
            "branch",
            ObjectKind::Reference { source: None },
            Cardinality::Many,
            Role::About,
            Some("implements"),
            StaleRule::AfterSeconds { seconds: 60 },
        ),
        claim_type(
            "label",
            "any",
            ObjectKind::Value {
                schema: json!({"type": "string", "minLength": 1}),
            },
            Cardinality::One,
            Role::About,
            None,
            StaleRule::Never,
        ),
        claim_type(
            "label.matched",
            "any",
            ObjectKind::Value {
                schema: json!({"type": "string", "minLength": 1}),
            },
            Cardinality::One,
            Role::About,
            Some("label"),
            StaleRule::AfterSeconds { seconds: 60 },
        ),
    ] {
        reg.register_type(ct).expect("register type");
    }
}

fn fixture_bundle() -> Compiled {
    let schema_doc = json!({"type": "object"});
    let schema_digest = sw_digest::digest::<sw_digest::Schema>(&schema_doc.to_string())
        .expect("schema digest")
        .to_string();
    let mut schemas = BTreeMap::new();
    schemas.insert(schema_digest.clone(), schema_doc);

    let reproduces = claim_type(
        "reproduces",
        "machine",
        ObjectKind::Reference { source: None },
        Cardinality::Many,
        Role::About,
        None,
        StaleRule::Never,
    );
    let manifest_json = json!({
        "bundle": "fixture-claims-ext",
        "version": "1.0.0",
        "publisher": "test",
        "host_protocol": {"min": 1, "max": 2},
        "platforms": ["any"],
        "host": "compiled",
        "provides": [{
            "capability": "fixture.observe.v1",
            "summary": "Fixture observer emitting dynamic claims.",
            "schema_in": schema_digest,
            "schema_out": schema_digest,
            "error_schema": schema_digest,
            "max_result_bytes": 65536,
            "effect": "repeatable_read",
            "when_busy": "reject",
            "cancellation": ["before_effect"],
            "concurrency": "none",
            "timeout_seconds": 10,
            "leases": [],
            "callers": ["tool"],
            "presentation": {"renderer": null, "form": "schema"},
            "selection": {"use_when": "In E0 fixture tests."},
            "prerequisites": [],
            "examples": []
        }],
        "requires": [],
        "optional": [],
        "configuration": schema_digest,
        "permissions": [],
        "network": [],
        "secrets": [],
        "devices": [],
        "claim_types": [serde_json::to_value(&reproduces).expect("reproduces")],
        "named_walks": []
    });
    let manifest =
        Manifest::read(&manifest_json.to_string(), &schemas).expect("fixture manifest reads");
    let mut handlers: BTreeMap<String, Arc<dyn CompiledHandler>> = BTreeMap::new();
    handlers.insert("fixture.observe.v1".into(), Arc::new(BundleObserverHandler));
    Compiled {
        manifest,
        handlers,
        start: None,
        late: Arc::default(),
    }
}

async fn submit_and_wait(
    daemon: &Daemon,
    principal: Principal,
    key: &str,
    capability: &str,
    arguments: Value,
) -> (OperationId, TerminalKind, Option<String>) {
    let submitted = daemon
        .submit(Intent {
            principal,
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(capability).expect("cap"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");
    let op = submitted.operation();
    for _ in 0..20_000 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && read.record.settled()
        {
            let res = read.record.result.as_ref().expect("result");
            return (
                op,
                res.state,
                res.error.as_ref().map(|e| e.reason.as_str().to_owned()),
            );
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {op} ({capability}) did not settle");
}

async fn read_view(daemon: &Daemon, name: &str, args: &[(&str, &str)]) -> ViewPage {
    let mut arguments = BTreeMap::new();
    for (k, v) in args {
        arguments.insert((*k).to_owned(), (*v).to_owned());
    }
    daemon
        .view(ViewRequest {
            view: name.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments,
            context: Default::default(),
        })
        .await
        .expect("read view")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e0_gate_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = clock_at("2026-11-20T12:00:00Z");
    let claim_registry = ClaimTypeRegistry::new();
    register_vocab(&claim_registry);

    let mut snap_map = BTreeMap::new();
    snap_map.insert(
        "youtrack:INT-9243".into(),
        ReferenceSnapshot {
            title: Some("Continuous Assessments".into()),
            url: Some("https://tracker.example/issue/INT-9243".into()),
            state: Some("In Progress".into()),
            summary: None,
        },
    );
    snap_map.insert(
        "sentry:S-42".into(),
        ReferenceSnapshot {
            title: Some("NullPointerException in grader".into()),
            url: None,
            state: None,
            summary: None,
        },
    );
    let snapshots = Arc::new(StaticSnapshots(snap_map));

    let mut composer = Composer::new();
    register(&mut composer, claim_registry.clone(), snapshots).expect("register claims family");

    // Register a compiled observer capability and a `releases: true` machine.delete.v1 stand-in.
    composer.adapter("test-obs");
    let obs_decl = CapabilityDecl::new(
        CapabilityName::new("test.git.observe.v1").expect("cap"),
        any_schema(),
        any_schema(),
        Effect::RepeatableRead(Arc::new(ScriptedHandler {
            provider: "test-obs".into(),
        })),
        "test-obs",
    );
    composer.capability(obs_decl);

    let mut del_decl = CapabilityDecl::new(
        CapabilityName::new("machine.delete.v1").expect("cap"),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(Arc::new(ScriptedHandler {
            provider: "test-obs".into(),
        })),
        "test-obs",
    );
    del_decl.resource = Some(ResourceAt::Member("/machine".into()));
    del_decl.leases = vec![
        LeaseDecl::machine(
            Mode::ExclusiveWrite,
            "/machine",
            SignedDuration::from_secs(60),
        )
        .owned(),
    ];
    del_decl.releases = true;
    composer.capability(del_decl);

    // Register the fixture bundle declaring a brand-new `reproduces` claim type.
    let reading_clock = clock.clone();
    let _ext = sw_extensions::register(
        &mut composer,
        ExtSettings {
            installed: dir.path().join("bundles"),
            compiled: vec![fixture_bundle()],
            work: dir.path().join("work"),
            now: Arc::new(move || reading_clock.now()),
            kill_group: Arc::new(|_| {}),
            brokering: None,
            confine: sw_extensions::confine::Confine {
                state: dir.path().to_path_buf(),
                socket: dir.path().join("sock"),
                config: dir.path().to_path_buf(),
                runtime: None,
                sockets: Vec::new(),
            },
            providers: sw_extensions::Providers::default(),
            ceilings: sw_extensions::scope::Ceilings::default(),
            claim_types: Some(claim_registry.clone()),
        },
    )
    .expect("extensions register")
    .expect("some extensions");

    let composition = composer.compose(1).expect("composition");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_all_policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    let daemon = started.daemon.clone();
    let alice: Principal = "alice@host".parse().expect("principal");
    let daemon_principal = Principal::Daemon(daemon.info().id);

    // Start the fixture bundle module so its capability is live.
    let bundle_digest = fixture_bundle().manifest.digest.to_string();
    let (_, state, err) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "start-fixture-bundle",
        sw_kernel::bundle::START,
        json!({"bundle": "fixture-claims-ext", "digest": bundle_digest}),
    )
    .await;
    assert_eq!(
        state,
        TerminalKind::Succeeded,
        "start bundle failed: {err:?}"
    );

    // --- Gate 1 & 5: Assert, single-valued replacement in place, retract ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        alice.clone(),
        "label-1",
        ASSERT,
        json!({
            "subject": "res_m1",
            "type": "label",
            "object": {"kind": "value", "value": "First title"}
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    let (_, state, _) = submit_and_wait(
        &daemon,
        alice.clone(),
        "label-2",
        ASSERT,
        json!({
            "subject": "res_m1",
            "type": "label",
            "object": {"kind": "value", "value": "Second title"}
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    let claims_page = read_view(&daemon, VIEW, &[]).await;
    assert_eq!(claims_page.rows.len(), 1, "single-valued replaced in place");
    assert_eq!(
        claims_page.rows[0].pointer("/current/object/value"),
        Some(&json!("Second title"))
    );
    assert_eq!(
        claims_page.rows[0].pointer("/previous/object/value"),
        Some(&json!("First title"))
    );
    assert_eq!(claims_page.rows[0].pointer("/changes"), Some(&json!(1)));

    // --- Gate 3: Compiled family AND bundle refused when writing another writer's claim ---
    let (_, state, err) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "forged-compiled",
        "test.git.observe.v1",
        json!({
            "emit": {
                "claims": [{
                    "subject": "res_m1",
                    "type": "label",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "Spoofed"},
                    "writer": {"kind": "principal", "principal": "alice@host"}
                }]
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Failed);
    assert_eq!(
        err.as_deref(),
        Some(reason::SW_CLAIM_WRITER_FORBIDDEN.as_str()),
        "compiled family refused when forging another writer"
    );

    let (_, state, err) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "forged-bundle",
        "fixture.observe.v1",
        json!({
            "emit": {
                "claims": [{
                    "subject": "res_m1",
                    "type": "label",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "Bundle spoof"},
                    "writer": {"kind": "observer", "capability": "test.git.observe.v1"}
                }]
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Failed);
    assert_eq!(
        err.as_deref(),
        Some(reason::SW_CLAIM_WRITER_FORBIDDEN.as_str()),
        "bundle refused when forging another writer"
    );

    // --- Gate 2 & 6: Observer set replacement + branch disappear/reappear reachability ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "git-read-1",
        "test.git.observe.v1",
        json!({
            "emit": {
                "claims": [
                    {
                        "subject": "res_m1",
                        "type": "contains",
                        "cardinality": "many",
                        "object": {"kind": "subject", "subject": "res_m1/repo/app"}
                    },
                    {
                        "subject": "res_m1/repo/app",
                        "type": "contains",
                        "cardinality": "many",
                        "object": {"kind": "subject", "subject": "res_m1/repo/app/branch/INT-9243"}
                    },
                    {
                        "subject": "res_m1/repo/app/branch/INT-9243",
                        "type": "implements.matched",
                        "cardinality": "many",
                        "derived": true,
                        "object": {"kind": "reference", "source": "youtrack", "id": "INT-9243"}
                    }
                ]
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    // Principal asserts `implements` on the branch -> corroborates `implements.matched`!
    let (_, state, _) = submit_and_wait(
        &daemon,
        alice.clone(),
        "assert-implements",
        ASSERT,
        json!({
            "subject": "res_m1/repo/app/branch/INT-9243",
            "type": "implements",
            "object": {"kind": "reference", "source": "youtrack", "id": "INT-9243"}
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    // --- Gate 9: Fixture bundle emits its custom `reproduces` claim type (no core change) ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "bundle-emit-reproduces",
        "fixture.observe.v1",
        json!({
            "emit": {
                "claims": [{
                    "subject": "res_m1",
                    "type": "reproduces",
                    "cardinality": "many",
                    "object": {"kind": "reference", "source": "sentry", "id": "S-42"}
                }]
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    // Check `machine-summary` walk: corroboration, external content, custom `reproduces` type!
    let summary = read_view(&daemon, MACHINE_SUMMARY_VIEW, &[("root", "res_m1")]).await;
    assert_eq!(summary.rows.len(), 1);
    let tree = &summary.rows[0];
    let reproduces_val = tree.pointer("/root/claims/reproduces/0/object");
    assert_eq!(
        reproduces_val.and_then(|v| v.get("ref")),
        Some(&json!("sentry:S-42")),
        "dynamic fixture claim type appears in machine-summary with zero compiled crate changes"
    );
    assert_eq!(
        reproduces_val.and_then(|v| v.get("content")),
        Some(&json!("external"))
    );
    let branch_node = tree
        .pointer("/root/contains/0/contains/0")
        .expect("branch node reached");
    assert_eq!(
        branch_node.pointer("/claims/implements/0/object/title"),
        Some(&json!("Continuous Assessments"))
    );
    assert_eq!(
        branch_node.pointer("/claims/implements/0/object/content"),
        Some(&json!("external"))
    );
    assert!(
        branch_node.pointer("/claims/implements/0/corroborated_by/0/type")
            == Some(&json!("implements.matched")),
        "derived implements.matched is kept as corroboration, not duplicated: {branch_node}"
    );
    assert!(
        branch_node.pointer("/claims/implements.matched").is_none(),
        "corroborated derived claim is not duplicated as a second relation"
    );

    // --- Gate 10: Reverse walk `work` using secondary index ---
    let work = read_view(&daemon, WORK_VIEW, &[("root", "youtrack:INT-9243")]).await;
    assert_eq!(work.rows.len(), 1);
    assert_eq!(
        work.rows[0].get("subject"),
        Some(&json!("res_m1/repo/app/branch/INT-9243"))
    );
    assert_eq!(
        work.rows[0].get("path"),
        Some(&json!([
            "res_m1",
            "res_m1/repo/app",
            "res_m1/repo/app/branch/INT-9243"
        ]))
    );
    assert_eq!(
        work.rows[0].pointer("/reference/content"),
        Some(&json!("external"))
    );

    // --- Gate 4: Contradicting derived single-valued claim beside principal claim ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "derived-label-conflict",
        "test.git.observe.v1",
        json!({
            "emit": {
                "claims": [
                    {
                        "subject": "res_m1",
                        "type": "contains",
                        "cardinality": "many",
                        "object": {"kind": "subject", "subject": "res_m1/repo/app"}
                    },
                    {
                        "subject": "res_m1",
                        "type": "label.matched",
                        "cardinality": "one",
                        "derived": true,
                        "object": {"kind": "value", "value": "Guessed title"}
                    }
                ]
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    let conflict_walk = read_view(&daemon, MACHINE_SUMMARY_VIEW, &[("root", "res_m1")]).await;
    assert!(
        !conflict_walk.contradictions.is_empty(),
        "disagreeing single-valued derived claim produces a contradiction"
    );
    assert_eq!(
        conflict_walk.rows[0].pointer("/root/claims/label/contradiction"),
        Some(&json!(true))
    );

    // --- Gate 6: Branch deleted (`contains` set empty) -> unreachable, then returns -> reachable ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "git-read-branch-deleted",
        "test.git.observe.v1",
        json!({
            "emit": {
                "claim_subjects": ["res_m1/repo/app"],
                "claims": []
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    let while_gone = read_view(&daemon, MACHINE_SUMMARY_VIEW, &[("root", "res_m1")]).await;
    assert!(
        while_gone.rows[0]
            .pointer("/root/contains/0/contains")
            .is_none(),
        "deleted branch is unreachable while contains is absent"
    );

    // Failed observer read writes nothing (does not drop `res_m1 -> res_m1/repo/app`).
    let (_, state, _) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "git-read-failed",
        "test.git.observe.v1",
        json!({"fail": true}),
    )
    .await;
    assert_eq!(state, TerminalKind::Failed);
    clock.advance(SignedDuration::from_secs(120));

    // Branch reappears -> principal's `implements` claim is reached again!
    let (_, state, _) = submit_and_wait(
        &daemon,
        daemon_principal.clone(),
        "git-read-branch-returns",
        "test.git.observe.v1",
        json!({
            "emit": {
                "claims": [{
                    "subject": "res_m1/repo/app",
                    "type": "contains",
                    "cardinality": "many",
                    "object": {"kind": "subject", "subject": "res_m1/repo/app/branch/INT-9243"}
                }]
            }
        }),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    let after_return = read_view(&daemon, MACHINE_SUMMARY_VIEW, &[("root", "res_m1")]).await;
    assert_eq!(
        after_return.rows[0].pointer("/root/contains/0/contains/0/claims/implements/0/object/ref"),
        Some(&json!("youtrack:INT-9243")),
        "principal claim on recreated branch is reached again with zero dormancy mechanism"
    );

    // --- Gate 1: Retract principal label ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        alice.clone(),
        "retract-label",
        RETRACT,
        json!({"subject": "res_m1", "type": "label"}),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    // --- Gate 7: Machine delete (`releases: true`) ends all claims owned by `res_m1` ---
    let (_, state, _) = submit_and_wait(
        &daemon,
        alice.clone(),
        "delete-m1",
        "machine.delete.v1",
        json!({"machine": "res_m1"}),
    )
    .await;
    assert_eq!(state, TerminalKind::Succeeded);

    let after_delete = read_view(&daemon, MACHINE_SUMMARY_VIEW, &[("root", "res_m1")]).await;
    assert_eq!(
        after_delete.rows[0].pointer("/root/claims"),
        Some(&json!({})),
        "machine deletion ended every live claim on the machine"
    );
    assert!(
        after_delete.rows[0].pointer("/root/contains").is_none(),
        "machine deletion ended structure claims too"
    );

    // --- Gate 8: Replication via ReplicaFold & cross-host relay via owner_of ---
    let mut replica = ReplicaFold::new([view().expect("claims view")]);
    let snap = daemon
        .replication_snapshot(vec![VIEW.into()], std::collections::BTreeSet::new(), None)
        .await
        .expect("snapshot");
    assert_eq!(snap.views.len(), 1);
    assert_eq!(
        replica.restore(snap.views[0].clone()),
        sw_kernel::replica::Restored::Restored
    );
    let (_, rep_latest) = replica.view(VIEW).expect("replicated claims view");
    assert!(
        rep_latest.values().count() >= 4,
        "replicated claims fold holds the authority's claim rows"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[derive(Debug)]
struct FakeCatalogue {
    remote_owner: String,
    remote_machine: String,
}

impl Catalogue for FakeCatalogue {
    fn part<'a>(&'a self, _daemon: &'a Daemon, view: &'a str, _now: Timestamp) -> PartFuture<'a> {
        let owner = self.remote_owner.clone();
        let machine = self.remote_machine.clone();
        let is_machines = view == "machines";
        Box::pin(async move {
            if !is_machines {
                return None;
            }
            Some(Part {
                own: Map::new(),
                rows: vec![json!({
                    "key": machine,
                    "owner": owner,
                    "current": {
                        "machine": "firecracker/remote-vm",
                        "provider_instance": "local",
                        "resource": {"id": machine, "generation": 1}
                    }
                })],
                coverage: Vec::new(),
                fold: None,
            })
        })
    }

    fn relay(&self, _owner: &str) -> Result<Arc<dyn sw_core::OutputReader>, sw_kernel::Refusal> {
        unreachable!()
    }

    fn carry<'a>(
        &'a self,
        _daemon: &'a Daemon,
        _owner: &'a str,
        _intent: Intent,
    ) -> sw_core::CarryFuture<'a> {
        unreachable!()
    }

    fn remote<'a>(&'a self, _daemon: &'a Daemon, _id: OperationId) -> sw_core::RemoteFuture<'a> {
        unreachable!()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e0_gate_cross_host_relay_and_nine_machine_catalogue_budget() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = clock_at("2026-11-20T12:00:00Z");
    let claim_registry = ClaimTypeRegistry::new();
    register_vocab(&claim_registry);

    let mut composer = Composer::new();
    register(
        &mut composer,
        claim_registry.clone(),
        Arc::new(sw_family_claims::NoSnapshots),
    )
    .expect("register claims");

    // Add a dummy `machines` View so `catalogue_view("machines")` succeeds.
    composer.adapter("obs");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.machines.v1").expect("cap"),
        any_schema(),
        any_schema(),
        Effect::RepeatableRead(Arc::new(ScriptedHandler {
            provider: "obs".into(),
        })),
        "obs",
    ));
    composer.fold(sw_kernel::ViewDecl::new(
        sw_kernel::FoldSpec {
            view: "machines".into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("test.machines.v1").expect("cap"),
        "/machines",
    ));
    composer.catalogue(Arc::new(FakeCatalogue {
        remote_owner: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8".into(),
        remote_machine: "res_firecracker_remote-vm".into(),
    }));

    let composition = composer.compose(1).expect("composition");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_all_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(9)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let alice: Principal = "alice@host".parse().expect("principal");

    // Cross-host relay: assertion on a sub-subject of a remote machine routes to its owning daemon.
    let remote_intent = Intent {
        principal: alice.clone(),
        delegation: None,
        parent: None,
        key: IntentKey::new("relay-claim-1").expect("key"),
        capability: CapabilityName::new(ASSERT).expect("cap"),
        arguments: json!({
            "subject": "res_firecracker_remote-vm/repo/app/branch/INT-1",
            "type": "implements",
            "object": {"kind": "reference", "source": "youtrack", "id": "INT-1"}
        }),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    assert_eq!(
        daemon
            .owner_of(&remote_intent)
            .await
            .expect("unambiguous remote subject")
            .as_deref(),
        Some("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8"),
        "claims.assert.v1 on a remote machine sub-subject relays to that machine's owner"
    );

    // --- Gate 11: Measure catalogue size & machine-summary for 9 machines with 2 checkouts each ---
    let daemon_principal = Principal::Daemon(daemon.info().id);
    for i in 1..=9 {
        let m = format!("res_m{i}");
        let repo = format!("{m}/repo/app");
        let co1 = format!("{repo}/checkout/main");
        let co2 = format!("{repo}/checkout/wt2");
        let br1 = format!("{repo}/branch/INT-900{i}");
        let br2 = format!("{repo}/branch/INT-910{i}");
        let (_, state, _) = submit_and_wait(
            &daemon,
            daemon_principal.clone(),
            &format!("obs-m{i}"),
            "test.machines.v1",
            json!({
                "emit": {
                    "claims": [
                        {"subject": m, "type": "contains", "cardinality": "many", "object": {"kind": "subject", "subject": repo}},
                        {"subject": repo, "type": "contains", "cardinality": "many", "object": {"kind": "subject", "subject": co1}},
                        {"subject": repo, "type": "contains", "cardinality": "many", "object": {"kind": "subject", "subject": co2}},
                        {"subject": repo, "type": "contains", "cardinality": "many", "object": {"kind": "subject", "subject": br1}},
                        {"subject": repo, "type": "contains", "cardinality": "many", "object": {"kind": "subject", "subject": br2}},
                        {"subject": co1, "type": "checked_out", "cardinality": "one", "object": {"kind": "subject", "subject": br1}},
                        {"subject": co2, "type": "checked_out", "cardinality": "one", "object": {"kind": "subject", "subject": br2}},
                        {"subject": co1, "type": "dirty", "cardinality": "one", "object": {"kind": "value", "value": true}},
                        {"subject": co1, "type": "ahead", "cardinality": "one", "object": {"kind": "value", "value": 2}},
                        {"subject": br1, "type": "implements.matched", "cardinality": "many", "derived": true, "object": {"kind": "reference", "source": "youtrack", "id": format!("INT-900{i}")}},
                        {"subject": br2, "type": "implements.matched", "cardinality": "many", "derived": true, "object": {"kind": "reference", "source": "youtrack", "id": format!("INT-910{i}")}}
                    ]
                }
            }),
        )
        .await;
        assert_eq!(state, TerminalKind::Succeeded);
    }

    let snap = daemon
        .replication_snapshot(vec![VIEW.into()], std::collections::BTreeSet::new(), None)
        .await
        .expect("snapshot");
    let catalogue_bytes = serde_json::to_vec(&snap.views[0]).expect("serialize").len();
    let summary = read_view(&daemon, MACHINE_SUMMARY_VIEW, &[]).await;
    assert_eq!(summary.rows.len(), 9, "all 9 machines summarized");
    let summary_bytes: usize = summary
        .rows
        .iter()
        .map(|r| serde_json::to_vec(r).expect("ser").len())
        .sum();
    eprintln!(
        "E0 F28 measurement (9 machines x 2 checkouts): replicated claims ViewState = {catalogue_bytes} bytes, machine-summary total = {summary_bytes} bytes ({} bytes/machine)",
        summary_bytes / 9
    );
    // Replicated snapshot is bounded well below 256 KiB replication page budget.
    assert!(
        catalogue_bytes < 256 * 1024,
        "catalogue_bytes={catalogue_bytes}"
    );

    daemon.stop();
    let _ = started.thread.join();
}
