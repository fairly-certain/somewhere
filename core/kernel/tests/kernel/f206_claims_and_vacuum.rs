//! Regression and invariant tests for Finding F206:
//! 1. Rebuilding or repinning bundles across multiple `@sha256:...` digests (`Admitted::Repin`
//!    on recurring observers and `kernel.module.start.v1` upgrades on external bundles) leaves
//!    zero stale observer claims or duplicate coverage sources in the `claims` View, while
//!    preserving principal claims and `SW_CLAIM_WRITER_FORBIDDEN` writer verification.
//! 2. Pre-F206 compacted `views` snapshots holding `observer:<cap>@<digest>|<subject>` sources
//!    collapse to canonical `observer:<cap>|<subject>` on load.
//! 3. Fresh `swd.db` stores open with `auto_vacuum = 2` (`INCREMENTAL`), and `kernel.log.compact.v1`
//!    reclaims freed entry/artifact pages back to the OS without a blocking full `VACUUM`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    Admitted, Body, Budget, Builtin, Bundle, BundleSource, CapabilityDecl, CapabilityName,
    ContextId, DynamicFeed, Effect, EffectCall, EffectDone, EffectError, EffectFuture,
    EffectOutcome, Execute, FoldSpec, Host, Intent, IntentKey, Kernel, KernelConfig,
    ModuleHandlers, Offered, OwnSchedules, Principal, Rate, Receipt, Recurrence, Registry,
    RegistryBuilder, Retention, RngIds, SchemaDoc, SourceBudget, TerminalKind, ViewDecl,
    ViewRequest, reason,
};

const POLL_CAP: &str = "workspace.git.poll.v1";
const ASSERT_CAP: &str = "claims.assert.v1";
const BOAT_BUNDLE: &str = "sw-kind-boat";
const BOAT_OBS_CAP: &str = "boat.inventory.observe.v1";

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_second(1_765_000_000 + secs).expect("timestamp")
}

#[derive(Debug)]
struct NoopHandler;

impl Execute for NoopHandler {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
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
    let allow = Layer::parse(
        "test-allow",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
    )
    .expect("policy layer");
    Policy {
        layers: vec![allow],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn any_schema() -> SchemaDoc {
    SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema")
}

fn bundle_digest(tag: &str) -> Digest<BundleKind> {
    sw_digest::digest::<BundleKind>(&json!({"bundle": tag}).to_string()).expect("bundle digest")
}

#[derive(Debug)]
struct MultiGenBundleSource {
    versions: Vec<(&'static str, Digest<BundleKind>)>,
}

impl BundleSource for MultiGenBundleSource {
    fn offered(&self) -> Vec<Offered> {
        self.versions
            .iter()
            .map(|(ver, digest)| Offered {
                id: BOAT_BUNDLE.into(),
                version: (*ver).into(),
                digest: *digest,
            })
            .collect()
    }

    fn bundle(&self, digest: &Digest<BundleKind>) -> Option<Bundle> {
        let (ver, _) = self.versions.iter().find(|(_, d)| d == digest)?;
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(BOAT_OBS_CAP).expect("cap"),
            any_schema(),
            any_schema(),
            Effect::RepeatableRead(Arc::new(NoopHandler)),
            BOAT_BUNDLE,
        );
        decl.publishes = vec!["claims".into(), "operation".into()];
        Some(Bundle {
            id: BOAT_BUNDLE.into(),
            version: (*ver).into(),
            digest: *digest,
            host: Host::Compiled,
            requires: Vec::new(),
            holds: false,
            renderers: BTreeMap::new(),
            decls: vec![decl],
        })
    }
}

fn claims_view_decl() -> ViewDecl {
    ViewDecl {
        fold: FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new(ASSERT_CAP).expect("cap"),
        rows: "/claims".into(),
        updates: Vec::new(),
        resources: None,
        completeness: None,
        source: None,
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: vec![CapabilityName::new(ASSERT_CAP).expect("cap")],
        }),
        index: Some("/object_key".into()),
        partition: Default::default(),
    }
}

fn build_claims_registry_with_interval(with_modules: bool, poll_secs: i64) -> Registry {
    let mut reg = RegistryBuilder::new(1);

    let mut poll = CapabilityDecl::new(
        CapabilityName::new(POLL_CAP).expect("cap"),
        any_schema(),
        any_schema(),
        Effect::RepeatableRead(Arc::new(NoopHandler)),
        "workspace",
    );
    poll.publishes = vec!["claims".into(), "operation".into()];
    poll.retention = Retention::LatestOnly;
    poll.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(poll_secs),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("workspace-git".into())),
        budget: SourceBudget {
            capacity: 16,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(poll).expect("register poll");

    let mut assert_decl = CapabilityDecl::new(
        CapabilityName::new(ASSERT_CAP).expect("cap"),
        any_schema(),
        any_schema(),
        Effect::IdempotentWrite(Arc::new(NoopHandler)),
        "claims",
    );
    assert_decl.publishes = vec!["claims".into(), "operation".into()];
    reg.register(assert_decl).expect("register assert");

    if with_modules {
        let noop: Arc<dyn Execute> = Arc::new(NoopHandler);
        reg.modules(&ModuleHandlers {
            start: noop.clone(),
            drain: noop.clone(),
            stop: noop.clone(),
            uninstall: noop,
        })
        .expect("register module handlers");
    }

    reg.build().expect("build registry")
}

fn build_claims_registry(with_modules: bool) -> Registry {
    build_claims_registry_with_interval(with_modules, 30)
}

fn open_claims_kernel(
    path: &Path,
    seed: u64,
    at: Timestamp,
    builtin_tag: &str,
    bundles: Option<Arc<dyn BundleSource>>,
    own: OwnSchedules,
) -> Kernel {
    let builtin = Builtin {
        digest: bundle_digest(builtin_tag),
        reference: format!("builtin@{builtin_tag}"),
    };
    let (kernel, _) = Kernel::open(
        path,
        build_claims_registry(bundles.is_some()),
        allow_all(),
        KernelConfig {
            build: builtin_tag.into(),
            own,
            views: vec![claims_view_decl()],
            bundles,
            builtin: Some(builtin),
            ..KernelConfig::default()
        },
        Box::new(RngIds::seeded(seed)),
        at,
    )
    .expect("open kernel");
    kernel
}

fn drive_with<F>(kernel: &mut Kernel, at: Timestamp, mut responder: F)
where
    F: FnMut(&CapabilityName, &Value) -> Map<String, Value>,
{
    for _ in 0..16 {
        let step = kernel.step(at).expect("step");
        if step.effects.is_empty() && step.published.is_empty() {
            break;
        }
        for req in step.effects {
            let output = responder(&req.capability, &req.arguments);
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "test".into(),
                            native: json!({}),
                            output,
                            summary: "ok".into(),
                            resource_generation: None,
                        })),
                    },
                    at,
                )
                .expect("effect_done");
        }
    }
}

#[test]
fn rebuilding_and_repinning_bundles_across_digests_leaves_zero_stale_observer_claims() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");

    let boat_d1 = bundle_digest("boat-0.1.0");
    let boat_d2 = bundle_digest("boat-0.2.0");
    let boat_d3 = bundle_digest("boat-0.3.0");
    let bundles: Arc<dyn BundleSource> = Arc::new(MultiGenBundleSource {
        versions: vec![("0.1.0", boat_d1), ("0.2.0", boat_d2), ("0.3.0", boat_d3)],
    });

    // --- Epoch 1 (`builtin-v1` + `sw-kind-boat@boat_d1`) ---
    let mut k = open_claims_kernel(
        &path,
        10,
        ts(0),
        "builtin-v1",
        Some(bundles.clone()),
        OwnSchedules::default(),
    );
    let daemon_principal = Principal::Daemon(k.daemon().0);
    let alice: Principal = "alice@host".parse().expect("principal");

    // Start external bundle `sw-kind-boat` at digest `boat_d1`.
    let start_b1 = k
        .submit(
            Intent {
                principal: daemon_principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("start-boat-1").expect("key"),
                capability: CapabilityName::new(sw_kernel::bundle::START).expect("cap"),
                arguments: json!({"bundle": BOAT_BUNDLE, "digest": boat_d1.to_string()}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(1),
        )
        .expect("submit start-boat-1")
        .operation();
    drive_with(&mut k, ts(1), |_, _| {
        let mut out = Map::new();
        out.insert(
            "module".into(),
            json!({"bundle": BOAT_BUNDLE, "version": "0.1.0", "digest": boat_d1.to_string(), "state": "ready"}),
        );
        out
    });
    assert_eq!(
        k.operation(start_b1)
            .and_then(|o| o.result.as_ref())
            .map(|r| r.state),
        Some(TerminalKind::Succeeded)
    );

    // Submit daemon-followed recurring `workspace.git.poll.v1`, emitting parent, child worktree,
    // and a standalone `res_legacy` subject under `builtin-v1`.
    let poll_op = k
        .submit(
            Intent {
                principal: daemon_principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("git-poll").expect("key"),
                capability: CapabilityName::new(POLL_CAP).expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(2),
        )
        .expect("submit poll")
        .operation();
    drive_with(&mut k, ts(2), |_, _| {
        let mut out = Map::new();
        out.insert(
            "claim_subjects".into(),
            json!(["res_m1", "res_m1/checkout/wt-old", "res_legacy"]),
        );
        out.insert(
            "claims".into(),
            json!([
                {
                    "subject": "res_m1",
                    "type": "contains",
                    "cardinality": "many",
                    "object": {"kind": "subject", "subject": "res_m1/checkout/wt-old"}
                },
                {
                    "subject": "res_m1/checkout/wt-old",
                    "type": "dirty",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": 1}
                },
                {
                    "subject": "res_legacy",
                    "type": "dirty",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": 0}
                }
            ]),
        );
        out
    });

    // Principal asserts an `implements` claim on `res_m1/checkout/wt-old` (must survive observer churn!).
    let _ = k
        .submit(
            Intent {
                principal: alice.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("alice-claim").expect("key"),
                capability: CapabilityName::new(ASSERT_CAP).expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(3),
        )
        .expect("submit assert");
    drive_with(&mut k, ts(3), |_, _| {
        let mut out = Map::new();
        out.insert(
            "claims".into(),
            json!([{
                "subject": "res_m1/checkout/wt-old",
                "type": "implements",
                "cardinality": "many",
                "object": {"kind": "reference", "source": "youtrack", "id": "INT-206"}
            }]),
        );
        out
    });

    // External bundle `sw-kind-boat@boat_d1` emits 2 claims across 2 subjects.
    let _ = k
        .submit(
            Intent {
                principal: daemon_principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("boat-obs-1").expect("key"),
                capability: CapabilityName::new(BOAT_OBS_CAP).expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(4),
        )
        .expect("submit boat-obs-1");
    drive_with(&mut k, ts(4), |_, _| {
        let mut out = Map::new();
        out.insert(
            "claim_subjects".into(),
            json!(["res_boat_1", "res_boat_old"]),
        );
        out.insert(
            "claims".into(),
            json!([
                {
                    "subject": "res_boat_1",
                    "type": "region",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "eu-west-1"}
                },
                {
                    "subject": "res_boat_old",
                    "type": "region",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "us-east-1"}
                }
            ]),
        );
        out
    });
    drop(k);

    // --- Reopen across 3 builtin rebuilds (`builtin-v2`, `builtin-v3`, `builtin-v4`) and
    //     upgrade `sw-kind-boat` across `boat_d2` -> `boat_d3` ---
    for (idx, (tag, boat_digest, ver)) in [
        ("builtin-v2", boat_d2, "0.2.0"),
        ("builtin-v3", boat_d3, "0.3.0"),
        ("builtin-v4", boat_d3, "0.3.0"),
    ]
    .into_iter()
    .enumerate()
    {
        let base_t = ts(100 * (i64::try_from(idx).expect("idx") + 1));
        let mut k = open_claims_kernel(
            &path,
            20 + idx as u64,
            base_t,
            tag,
            Some(bundles.clone()),
            OwnSchedules::default(),
        );
        // Confirm `lifetime::begin` repinned `poll_op` to the new builtin bundle digest!
        let poll_rec = k.operation(poll_op).expect("poll record");
        assert_eq!(poll_rec.pinned.bundle, Some(bundle_digest(tag)));
        assert!(
            k.journal(poll_op)
                .iter()
                .any(|e| matches!(e.body, Body::Admitted(Admitted::Repin { .. })))
        );

        // Advance past the 30s poll interval so the repinned `workspace.git.poll.v1` runs:
        // now `wt-old` and `res_legacy` are gone; only `res_m1 -> res_m1/checkout/main` exists!
        drive_with(&mut k, base_t + SignedDuration::from_secs(35), |_, _| {
            let mut out = Map::new();
            out.insert("claim_subjects".into(), json!(["res_m1"]));
            out.insert(
                "claims".into(),
                json!([{
                    "subject": "res_m1",
                    "type": "contains",
                    "cardinality": "many",
                    "object": {"kind": "subject", "subject": "res_m1/checkout/main"}
                }]),
            );
            out
        });

        // Upgrade `sw-kind-boat` to `boat_digest` and run `boat.inventory.observe.v1` emitting
        // only `res_boat_1` (dropping `res_boat_old`).
        let d_principal = Principal::Daemon(k.daemon().0);
        let _ = k
            .submit(
                Intent {
                    principal: d_principal.clone(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(format!("start-boat-{tag}")).expect("key"),
                    capability: CapabilityName::new(sw_kernel::bundle::START).expect("cap"),
                    arguments: json!({"bundle": BOAT_BUNDLE, "digest": boat_digest.to_string()}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                base_t + SignedDuration::from_secs(36),
            )
            .expect("upgrade boat");
        drive_with(&mut k, base_t + SignedDuration::from_secs(36), |_, _| {
            let mut out = Map::new();
            out.insert(
                "module".into(),
                json!({"bundle": BOAT_BUNDLE, "version": ver, "digest": boat_digest.to_string(), "state": "ready"}),
            );
            out
        });

        let _ = k
            .submit(
                Intent {
                    principal: d_principal,
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(format!("boat-obs-{tag}")).expect("key"),
                    capability: CapabilityName::new(BOAT_OBS_CAP).expect("cap"),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                base_t + SignedDuration::from_secs(37),
            )
            .expect("submit boat-obs");
        drive_with(&mut k, base_t + SignedDuration::from_secs(37), |_, _| {
            let mut out = Map::new();
            out.insert("claim_subjects".into(), json!(["res_boat_1"]));
            out.insert(
                "claims".into(),
                json!([{
                    "subject": "res_boat_1",
                    "type": "region",
                    "cardinality": "one",
                    "object": {"kind": "value", "value": "eu-west-1"}
                }]),
            );
            out
        });
        assert!(
            k.views_differing_from_the_log()
                .expect("rebuild")
                .is_empty()
        );
        drop(k);
    }

    // --- Inspect final state after 4 builtin digests & 3 external bundle digests ---
    let mut k = open_claims_kernel(
        &path,
        99,
        ts(500),
        "builtin-v4",
        Some(bundles),
        OwnSchedules::default(),
    );
    let page = k
        .view(
            ViewRequest {
                view: "claims".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: ContextId::default(),
            },
            ts(500),
        )
        .expect("read claims view");

    // Exactly 3 rows must exist:
    // 1) `res_m1` -> `contains` `res_m1/checkout/main` (writer: `workspace.git.poll.v1` @ `builtin-v4`, runs == 3)
    // 2) `res_boat_1` -> `region` `"eu-west-1"` (writer: `boat.inventory.observe.v1` @ `boat_d3`, runs == 4)
    // 3) `res_m1/checkout/wt-old` -> `implements` `INT-206` (principal: `alice@host`, preserved!)
    assert_eq!(
        page.rows.len(),
        3,
        "expected zero stale observer claims from superseded digests, got: {:#?}",
        page.rows
    );
    let final_builtin = bundle_digest("builtin-v4").to_string();
    let final_boat = boat_d3.to_string();
    for row in &page.rows {
        let writer = row.pointer("/current/writer").expect("writer");
        if writer.get("kind") == Some(&json!("observer")) {
            let cap = writer.get("capability").and_then(Value::as_str).unwrap();
            let b = writer.get("bundle").and_then(Value::as_str).unwrap();
            match cap {
                POLL_CAP => {
                    assert_eq!(b, final_builtin, "stale builtin digest leaked: {row}");
                    assert_eq!(row.get("runs"), Some(&json!(3)));
                }
                BOAT_OBS_CAP => {
                    assert_eq!(b, final_boat, "stale boat bundle digest leaked: {row}");
                    assert_eq!(row.get("runs"), Some(&json!(4)));
                }
                other => panic!("unexpected observer capability {other}"),
            }
        } else {
            assert_eq!(
                writer,
                &json!({"kind": "principal", "principal": "alice@host"})
            );
        }
    }
    assert_eq!(
        page.coverage.len(),
        2,
        "expected exactly 2 live observer sources (no @sha256:... or dead sub-subject accumulation), got: {:#?}",
        page.coverage
    );
    assert!(
        page.coverage.iter().all(|c| !c.source.contains('@')),
        "observer coverage sources must be digest-independent: {:#?}",
        page.coverage
    );

    // --- Verify SW_CLAIM_WRITER_FORBIDDEN refuses forging even a superseded bundle digest! ---
    let d_principal = Principal::Daemon(k.daemon().0);
    let start_b3 = k
        .submit(
            Intent {
                principal: d_principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("restart-boat-v4").expect("key"),
                capability: CapabilityName::new(sw_kernel::bundle::START).expect("cap"),
                arguments: json!({"bundle": BOAT_BUNDLE, "digest": final_boat}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(501),
        )
        .expect("start boat");
    let _ = start_b3;
    drive_with(&mut k, ts(501), |_, _| {
        let mut out = Map::new();
        out.insert(
            "module".into(),
            json!({"bundle": BOAT_BUNDLE, "version": "0.3.0", "digest": final_boat, "state": "ready"}),
        );
        out
    });

    let spoof_op = k
        .submit(
            Intent {
                principal: d_principal,
                delegation: None,
                parent: None,
                key: IntentKey::new("spoof-superseded-digest").expect("key"),
                capability: CapabilityName::new(BOAT_OBS_CAP).expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(502),
        )
        .expect("submit spoof")
        .operation();
    drive_with(&mut k, ts(502), |_, _| {
        let mut out = Map::new();
        out.insert(
            "claims".into(),
            json!([{
                "subject": "res_boat_1",
                "type": "region",
                "cardinality": "one",
                "object": {"kind": "value", "value": "spoofed"},
                "writer": {
                    "kind": "observer",
                    "capability": BOAT_OBS_CAP,
                    "bundle": boat_d1.to_string()
                }
            }]),
        );
        out
    });
    let spoof_res = k
        .operation(spoof_op)
        .and_then(|o| o.result.clone())
        .expect("spoof result");
    assert_eq!(spoof_res.state, TerminalKind::Failed);
    assert_eq!(
        spoof_res.error.as_ref().map(|e| e.reason.clone()),
        Some(reason::SW_CLAIM_WRITER_FORBIDDEN)
    );
    assert!(
        k.views_differing_from_the_log()
            .expect("rebuild")
            .is_empty()
    );
}

#[test]
fn legacy_per_digest_claims_snapshot_collapses_on_load() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy-claims.db");

    // Open with an 85s poll interval: 8 runs at 1, 86, ..., 596 leave next poll at 681, so
    // stepping at ts(670) runs compaction (due in 601..=661) while poll is guaranteed idle!
    {
        let (mut k, _) = Kernel::open(
            &path,
            build_claims_registry_with_interval(false, 85),
            allow_all(),
            KernelConfig {
                build: "builtin-v1".into(),
                own: OwnSchedules {
                    heartbeat: false,
                    compaction: true,
                },
                views: vec![claims_view_decl()],
                builtin: Some(Builtin {
                    digest: bundle_digest("builtin-v1"),
                    reference: "builtin@builtin-v1".into(),
                }),
                ..KernelConfig::default()
            },
            Box::new(RngIds::seeded(1)),
            ts(0),
        )
        .expect("open");
        let d_principal = Principal::Daemon(k.daemon().0);
        let _ = k
            .submit(
                Intent {
                    principal: d_principal,
                    delegation: None,
                    parent: None,
                    key: IntentKey::new("poll-seed").expect("key"),
                    capability: CapabilityName::new(POLL_CAP).expect("cap"),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                ts(1),
            )
            .expect("submit");
        for step_idx in 0..8 {
            drive_with(&mut k, ts(1 + step_idx * 85), |_, _| {
                let mut out = Map::new();
                out.insert("claim_subjects".into(), json!(["res_m1"]));
                out.insert(
                    "claims".into(),
                    json!([{
                        "subject": "res_m1",
                        "type": "dirty",
                        "cardinality": "one",
                        "object": {"kind": "value", "value": 4}
                    }]),
                );
                out
            });
        }
        drive_with(&mut k, ts(670), |_, _| Map::new());
    }

    // Rewrite the persisted `views` row for `claims` to simulate a pre-F206 snapshot holding
    // 5 `@sha256:...` bundle digests (including a stale row from digest 0 that digest 4 dropped).
    {
        let conn = Connection::open(&path).expect("open sqlite");
        let raw_body: String = conn
            .query_row("SELECT body FROM views WHERE name = 'claims'", [], |r| {
                r.get(0)
            })
            .expect("read claims snapshot");
        let mut doc: Value = serde_json::from_str(&raw_body).expect("parse snapshot");
        let mut rows_map = Map::new();
        let mut sources_vec = Vec::new();
        for d in 0..5u64 {
            let t_str = format!("2026-12-05T10:0{d}:00Z");
            let digest = format!("sha256:{d:064x}");
            let src = format!("observer:{POLL_CAP}@{digest}|res_m1");
            sources_vec.push(json!({
                "source": src,
                "status": "checked",
                "complete": true,
                "detail": null,
                "observed_at": t_str,
                "received_at": t_str,
            }));
            let dirty_key = format!("sha256:1{:063x}", d);
            rows_map.insert(
                dirty_key.clone(),
                json!({
                    "source": src,
                    "current": {
                        "key": dirty_key,
                        "subject": "res_m1",
                        "resource": "res_m1",
                        "type": "dirty",
                        "cardinality": "one",
                        "object": {"kind": "value", "value": d},
                        "object_key": format!("value:{d}"),
                        "writer": {"kind": "observer", "capability": POLL_CAP, "bundle": digest},
                        "observed_at": t_str
                    },
                    "previous": null,
                    "changes": 0,
                    "runs": 1,
                    "observed_at": t_str,
                    "received_at": t_str,
                    "changed_at": t_str,
                    "seen": d * 2
                }),
            );
            if d == 0 {
                // Dropped after digest 0; must NOT survive once digest 4 wins `(POLL_CAP, res_m1)`!
                let stale_key = format!("sha256:2{:063x}", d);
                rows_map.insert(
                    stale_key.clone(),
                    json!({
                        "source": format!("observer:{POLL_CAP}@sha256:{d:064x}|res_m1"),
                        "current": {
                            "key": stale_key,
                            "subject": "res_m1",
                            "resource": "res_m1",
                            "type": "ahead",
                            "cardinality": "one",
                            "object": {"kind": "value", "value": 99},
                            "object_key": "value:99",
                            "writer": {"kind": "observer", "capability": POLL_CAP, "bundle": format!("sha256:{d:064x}")},
                            "observed_at": t_str
                        },
                        "previous": null,
                        "changes": 0,
                        "runs": 1,
                        "observed_at": t_str,
                        "received_at": t_str,
                        "changed_at": t_str,
                        "seen": 1
                    }),
                );
            }
        }
        doc["state"]["rows"] = Value::Object(rows_map);
        doc["state"]["sources"] = Value::Array(sources_vec);
        conn.execute(
            "UPDATE views SET body = ?1 WHERE name = 'claims'",
            [serde_json::to_string(&doc).expect("serialize")],
        )
        .expect("update claims snapshot");
    }

    let k = open_claims_kernel(
        &path,
        2,
        ts(800),
        "builtin-v5",
        None,
        OwnSchedules::default(),
    );
    let page = k
        .view(
            ViewRequest {
                view: "claims".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: ContextId::default(),
            },
            ts(800),
        )
        .expect("read claims view");
    assert_eq!(
        page.rows.len(),
        1,
        "all 5 legacy per-digest copies + dropped claim collapsed to 1 live row: {:#?}",
        page.rows
    );
    assert_eq!(
        page.rows[0].pointer("/current/object/value"),
        Some(&json!(4))
    );
    assert_eq!(page.coverage.len(), 1);
    assert_eq!(
        page.coverage[0].source,
        format!("observer:{POLL_CAP}|res_m1")
    );
    assert!(
        k.views_differing_from_the_log()
            .expect("rebuild")
            .is_empty()
    );
}

#[test]
fn compaction_reclaims_freed_artifact_pages_on_incremental_auto_vacuum_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("compact-vacuum.db");

    let (mut k, _) = Kernel::open(
        &path,
        build_claims_registry_with_interval(false, 85),
        allow_all(),
        KernelConfig {
            build: "builtin-v1".into(),
            own: OwnSchedules {
                heartbeat: false,
                compaction: true,
            },
            views: vec![claims_view_decl()],
            builtin: Some(Builtin {
                digest: bundle_digest("builtin-v1"),
                reference: "builtin@builtin-v1".into(),
            }),
            ..KernelConfig::default()
        },
        Box::new(RngIds::seeded(77)),
        ts(0),
    )
    .expect("open");

    // Fresh swd.db must open with auto_vacuum = INCREMENTAL (2).
    {
        let conn = Connection::open(&path).expect("inspect sqlite");
        let av: i64 = conn
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .expect("auto_vacuum");
        assert_eq!(
            av, 2,
            "fresh Kernel store must use auto_vacuum = INCREMENTAL (2)"
        );
    }

    let d_principal = Principal::Daemon(k.daemon().0);
    let _ = k
        .submit(
            Intent {
                principal: d_principal,
                delegation: None,
                parent: None,
                key: IntentKey::new("heavy-poll").expect("key"),
                capability: CapabilityName::new(POLL_CAP).expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            ts(1),
        )
        .expect("submit heavy-poll");

    // 8 runs on an 85s interval (ts(1)..=ts(596); next wake ts(681)), with the first 6 runs
    // spilling ~384 KiB each (> 2.2 MiB total) and the newest 2 runs small so compaction can
    // delete all 6 large artifacts!
    for run in 0..8i64 {
        let payload = if run < 6 {
            format!("run-{run}-{}", "x".repeat(384 * 1024))
        } else {
            format!("run-{run}-small")
        };
        drive_with(&mut k, ts(1 + run * 85), move |cap, _| {
            let mut out = Map::new();
            if cap.as_str() == POLL_CAP {
                out.insert("stdout".into(), json!(payload));
            }
            out
        });
    }

    // Flush WAL into main DB file so we measure peak on-disk `swd.db` footprint before compaction.
    {
        let conn = Connection::open(&path).expect("open checkpoint");
        let _ = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()));
    }
    let peak_bytes = std::fs::metadata(&path).expect("stat peak").len();
    assert!(
        peak_bytes > 2_000_000,
        "expected peak swd.db > 2.0 MiB from 6 large artifacts, got {peak_bytes} bytes"
    );

    // At ts(670), compaction (due in 601..=661) runs while `heavy-poll` is idle until ts(681),
    // deleting all 6 older large artifacts and reclaiming their pages via `incremental_vacuum`.
    drive_with(&mut k, ts(670), |_, _| Map::new());
    assert!(
        k.views_differing_from_the_log()
            .expect("rebuild")
            .is_empty()
    );

    let free_after: i64 = {
        let conn = Connection::open(&path).expect("inspect after compact");
        conn.pragma_query_value(None, "freelist_count", |r| r.get(0))
            .expect("freelist_count")
    };
    assert_eq!(
        free_after, 0,
        "compaction's incremental_vacuum pass must reclaim freed artifact pages"
    );
    let after_bytes = std::fs::metadata(&path).expect("stat after").len();
    assert!(
        after_bytes < peak_bytes / 2,
        "expected swd.db to shrink below 50% of peak ({peak_bytes}B), got {after_bytes}B"
    );
}
