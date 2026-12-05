#![allow(
    clippy::disallowed_methods,
    reason = "integration test creates a real Git repository and runs git"
)]
//! Track E1 gate test (docs/proposals/forge/core-platform/edges.md, "Phases: E1").
//!
//! Creates a real Git repository on disk, runs `git worktree add` outside Forge, runs the
//! one-shot `workspace.git.observe.v1` and recurring `workspace.git.poll.v1` observers over a
//! local shell `Executor`, and verifies:
//! - `contains`, `checked_out`, `path`, `dirty`, `ahead`, `behind`, and derived `implements.matched`
//!   appear in the `claims` View (with writer stamped by the kernel)
//! - removing the worktree drops its `contains` edge on the next observation
//! - `workspace.git.observe.v1` is non-recurring (settles immediately on root submission)
//! - `workspace.git.poll.v1` declares its 30 s recurrence, `triggered_by` including
//!   `workspace.edit.v1`, and `StartRead` follow registration when `follow_git: true`

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_claims::{ClaimRow, ClaimTypeRegistry};
use sw_compute::{
    ExecChunk, ExecSession, Executor, LookupContext, ManualClock, OperationContext, ProviderError,
    RunReply, RunRequest,
};
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_family_workspace::{
    EDIT, GIT_OBSERVE, GIT_POLL, Settings, match_issue_key, parse_probe, register,
};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Disposition, DynamicFeed, Effect, EffectCall,
    EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, Observation,
    Principal, Receipt, RngIds, SchemaDoc, TerminalKind, ViewDecl, ViewRequest,
};

#[derive(Debug)]
struct LocalShellExecutor;

impl Executor for LocalShellExecutor {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            let (program, args) =
                request
                    .argv
                    .split_first()
                    .ok_or_else(|| ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: "empty argv".into(),
                    })?;
            let out =
                Command::new(program)
                    .args(args)
                    .output()
                    .map_err(|e| ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: e.to_string(),
                    })?;
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(out.stdout),
                ExecChunk::Stderr(out.stderr),
                ExecChunk::Exit(out.status.code().unwrap_or(1)),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "local".into(),
                    native: json!({}),
                },
            })
        })
    }
}

struct StaticMachines(Value);

impl Execute for StaticMachines {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let rows = self.0.clone();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("machines".into(), rows);
            Ok(Receipt {
                provider: "local".into(),
                native: json!({}),
                output,
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Forge Test")
        .env("GIT_AUTHOR_EMAIL", "test@forge.invalid")
        .env("GIT_COMMITTER_NAME", "Forge Test")
        .env("GIT_COMMITTER_EMAIL", "test@forge.invalid")
        .status()
        .expect("git command");
    assert!(status.success(), "git {args:?} failed in {}", dir.display());
}

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

#[test]
fn issue_key_matcher_extracts_tracker_keys_from_branch_names() {
    assert_eq!(match_issue_key("INT-9243"), Some("INT-9243".into()));
    assert_eq!(
        match_issue_key("feat/int-9410-worktrees"),
        Some("INT-9410".into())
    );
    assert_eq!(match_issue_key("main"), None);
}

#[test]
fn probe_parser_builds_structure_and_about_claims() {
    let now: Timestamp = "2026-11-20T12:00:00Z".parse().expect("ts");
    let stdout = "\
CLONE\tbackends/app
WT\tmain\t/home/dev/ws/backends/app\tabc123\tINT-9243
DIRTY\tmain\t2
AB\tmain\t1\t3
WT\tint-9410\t/home/dev/ws/wt-9410\tdef456\tINT-9410
DIRTY\tint-9410\t0
BRANCH\tINT-9243\torigin/INT-9243
BRANCH\tINT-9410\t
";
    let (claims, subjects) = parse_probe("res_m1", stdout, now);
    assert!(subjects.contains(&"res_m1".to_owned()));
    assert!(subjects.contains(&"res_m1/repo/backends/app".to_owned()));
    assert!(claims.iter().any(|c| c["type"] == "dirty"
        && c["subject"] == "res_m1/repo/backends/app/checkout/main"
        && c["object"]["value"] == 2));
    assert!(claims.iter().any(|c| c["type"] == "ahead"
        && c["subject"] == "res_m1/repo/backends/app/checkout/main"
        && c["object"]["value"] == 3));
    assert!(claims.iter().any(|c| c["type"] == "behind"
        && c["subject"] == "res_m1/repo/backends/app/checkout/main"
        && c["object"]["value"] == 1));
    assert!(claims.iter().any(|c| c["type"] == "implements.matched"
        && c["subject"] == "res_m1/repo/backends/app/branch/INT-9243"
        && c["object"]["id"] == "INT-9243"
        && c["derived"] == true));
    assert!(claims.iter().any(|c| c["type"] == "tracks"
        && c["subject"] == "res_m1/repo/backends/app/branch/INT-9243"
        && c["object"]["id"] == "origin/INT-9243"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_worktree_added_outside_forge_appears_in_claims_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws_root = dir.path().join("ws");
    let repo_dir = ws_root.join("backends/demo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir");
    git(&repo_dir, &["init", "-b", "INT-9243"]);
    std::fs::write(repo_dir.join("README.md"), "hello\n").expect("write");
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "initial"]);

    // Add a linked worktree outside Forge via plain `git worktree add`.
    let wt_dir = dir.path().join("wt-9410");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "INT-9410",
            wt_dir.to_str().expect("utf8"),
        ],
    );
    // Make the main checkout dirty.
    std::fs::write(repo_dir.join("dirty.txt"), "changed\n").expect("dirty");

    let clock = Arc::new(ManualClock::new(
        "2026-11-20T12:00:00Z".parse().expect("ts"),
    ));
    let claim_types = ClaimTypeRegistry::new();
    let mut composer = Composer::new();

    let mut instance = common::instance();
    let instance_id = instance.id.clone();
    instance.executor = Some(Arc::new(LocalShellExecutor));
    composer.instance(instance);

    composer.adapter("local");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(StaticMachines(json!([{
            "machine": "local/dev-1",
            "provider_instance": "local",
            "observed": "running",
            "resource": {"id": "res_dev1", "generation": 1}
        }])))),
        "local",
    ));
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        "/machines",
    ));
    composer.fold(ViewDecl {
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        ..ViewDecl::new(
            FoldSpec {
                view: "claims".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(GIT_OBSERVE).expect("cap"),
            "/claims",
        )
    });

    register(
        &mut composer,
        &Settings {
            managed_guests: [instance_id].into_iter().collect(),
            checkouts: BTreeMap::new(),
            workspace_fs: BTreeMap::new(),
            claim_types: Some(claim_types.clone()),
            workspace_root: Some(ws_root.display().to_string()),
            follow_git: false,
            secrets: None,
        },
    )
    .expect("register workspace family");

    let composition = composer.compose(1).expect("compose");
    let obs_decl = composition
        .registry
        .get(&CapabilityName::new(GIT_OBSERVE).expect("cap"))
        .expect("git observe registered");
    assert!(
        obs_decl.schedule.is_none(),
        "one-shot workspace.git.observe.v1 must not declare a recurring schedule"
    );
    assert!(
        obs_decl.triggered_by.is_empty(),
        "one-shot workspace.git.observe.v1 must not declare background triggers"
    );

    let poll_decl = composition
        .registry
        .get(&CapabilityName::new(GIT_POLL).expect("cap"))
        .expect("git poll registered");
    assert!(
        poll_decl.schedule.is_some(),
        "30s recurring schedule declared on workspace.git.poll.v1"
    );
    assert!(
        poll_decl
            .triggered_by
            .contains(&CapabilityName::new(EDIT).expect("cap")),
        "workspace.edit.v1 triggers workspace.git.poll.v1"
    );
    assert!(
        claim_types.get_type("checked_out").is_some(),
        "vocabulary registered in ClaimTypeRegistry"
    );

    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(7)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // Run inventory once so `machines` lists `res_dev1` as running.
    let inv = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("inv-1").expect("key"),
            capability: CapabilityName::new("inventory.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit inv");
    for _ in 0..20_000 {
        if daemon
            .operation(inv.operation())
            .await
            .expect("op")
            .is_some_and(|r| r.record.settled())
        {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Run `workspace.git.observe.v1` -> discovers both `main` and linked worktree `wt-9410`.
    let obs1 = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("git-obs-1").expect("key"),
            capability: CapabilityName::new(GIT_OBSERVE).expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit obs");
    let mut obs1_settled = false;
    for _ in 0..20_000 {
        if let Some(read) = daemon.operation(obs1.operation()).await.expect("op")
            && read.record.settled()
        {
            assert_eq!(
                read.record.result.as_ref().expect("res").state,
                TerminalKind::Succeeded
            );
            obs1_settled = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        obs1_settled,
        "one-shot workspace.git.observe.v1 must settle immediately"
    );

    let claims_page = daemon
        .view(ViewRequest {
            view: "claims".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("claims view");
    let rows: Vec<ClaimRow> = claims_page
        .rows
        .iter()
        .filter_map(|r| serde_json::from_value(r.get("current")?.clone()).ok())
        .collect();
    assert!(
        rows.iter().any(|c| c.claim_type == "contains"
            && c.subject.as_str() == "res_dev1/repo/backends/demo"
            && matches!(&c.object, sw_claims::ClaimObject::Subject { subject } if subject.as_str() == "res_dev1/repo/backends/demo/checkout/wt-9410")),
        "linked worktree added via `git worktree add` appears in claims View: {rows:#?}"
    );
    assert!(
        rows.iter().any(|c| c.claim_type == "dirty"
            && c.subject.as_str() == "res_dev1/repo/backends/demo/checkout/main"
            && matches!(&c.object, sw_claims::ClaimObject::Value { value } if value == &json!(1))),
        "dirty count observed on main checkout"
    );
    assert!(
        rows.iter().any(|c| c.claim_type == "implements.matched"
            && c.subject.as_str() == "res_dev1/repo/backends/demo/branch/INT-9410"
            && c.derived),
        "derived implements.matched emitted for worktree branch"
    );

    // Remove the linked worktree and observe again -> `contains` edge for wt-9410 disappears.
    git(
        &repo_dir,
        &[
            "worktree",
            "remove",
            "--force",
            wt_dir.to_str().expect("utf8"),
        ],
    );
    let obs2 = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("git-obs-2").expect("key"),
            capability: CapabilityName::new(GIT_OBSERVE).expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit obs2");
    let mut obs2_settled = false;
    for _ in 0..20_000 {
        if let Some(read) = daemon.operation(obs2.operation()).await.expect("op")
            && read.record.settled()
        {
            assert_eq!(
                read.record.result.as_ref().expect("res").state,
                TerminalKind::Succeeded
            );
            obs2_settled = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        obs2_settled,
        "second one-shot workspace.git.observe.v1 must settle immediately"
    );

    let after_remove = daemon
        .view(ViewRequest {
            view: "claims".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("claims view after remove");
    let rows2: Vec<ClaimRow> = after_remove
        .rows
        .iter()
        .filter_map(|r| serde_json::from_value(r.get("current")?.clone()).ok())
        .collect();
    assert!(
        !rows2.iter().any(|c| c.claim_type == "contains"
            && matches!(&c.object, sw_claims::ClaimObject::Subject { subject } if subject.as_str() == "res_dev1/repo/backends/demo/checkout/wt-9410")),
        "removed worktree leaves the observer's set cleanly"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_observer_paginates_probes_concurrently_scans_multi_root_and_surfaces_status_errors() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Barrier;

    // 1. Multi-root discovery across `$HOME/stack` + `$HOME/workspace` AND explicit `git status` error surfacing.
    let dir = tempfile::tempdir().expect("tempdir");
    let stack_root = dir.path().join("stack");
    let ws_root = dir.path().join("workspace");
    let repo_stack = stack_root.join("svc-a");
    let repo_ws = ws_root.join("app-b");
    let repo_broken = ws_root.join("broken-c");
    for d in [&repo_stack, &repo_ws, &repo_broken] {
        std::fs::create_dir_all(d).expect("mkdir");
        git(d, &["init", "-b", "INT-1001"]);
        std::fs::write(d.join("f.txt"), "ok\n").expect("write");
        git(d, &["add", "."]);
        git(d, &["commit", "-m", "init"]);
    }
    // Corrupt `.git/index` in `broken-c` so `git status --porcelain` fails non-zero!
    std::fs::write(repo_broken.join(".git/index"), b"not-a-valid-git-index")
        .expect("corrupt index");

    let out = Command::new("sh")
        .args([
            "-c",
            sw_family_workspace::GIT_PROBE_SCRIPT,
            "git-probe",
            &stack_root.display().to_string(),
            &ws_root.display().to_string(),
        ])
        .output()
        .expect("run probe");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = sw_family_workspace::parse_probe_detailed(
        "res_multi",
        &stdout,
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    );
    assert!(
        parsed
            .claim_subjects
            .iter()
            .any(|s| s == "res_multi/repo/svc-a"),
        "must discover checkout in stack root: {:?}",
        parsed.claim_subjects
    );
    assert!(
        parsed
            .claim_subjects
            .iter()
            .any(|s| s == "res_multi/repo/app-b"),
        "must discover checkout in workspace root: {:?}",
        parsed.claim_subjects
    );
    assert!(
        !parsed.claims.iter().any(|c| {
            c["type"] == "dirty" && c["subject"] == "res_multi/repo/broken-c/checkout/main"
        }),
        "broken repo must NOT emit a clean dirty:0 claim"
    );
    assert!(
        parsed
            .errors
            .iter()
            .any(|e| { e.repo.as_deref() == Some("broken-c") && e.operation == "git_status" }),
        "failed git status must surface explicitly in errors: {:?}",
        parsed.errors
    );

    // 2. Default multi-root resolution covers $HOME/workspace, $HOME/stack, and $HOME/projects.
    let resolved_projects = sw_family_workspace::resolve_workspace_roots(Some("$HOME/projects"));
    assert!(resolved_projects.contains(&"$HOME/workspace".to_owned()));
    assert!(resolved_projects.contains(&"$HOME/stack".to_owned()));
    assert!(resolved_projects.contains(&"$HOME/projects".to_owned()));

    // 3. Pagination (> 1 page: 55 running machines > MACHINES_PAGE_ROWS=50) + true concurrent probing.
    #[derive(Debug)]
    struct ConcurrentProbeExec {
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        total: AtomicUsize,
        barrier: Arc<Barrier>,
    }

    impl Executor for ConcurrentProbeExec {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            let machine = request.machine.clone();
            Box::pin(async move {
                let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(now, Ordering::SeqCst);
                let idx = self.total.fetch_add(1, Ordering::SeqCst);
                if idx < 4 {
                    // Only releases if >= 4 probes are genuinely running concurrently!
                    self.barrier.wait().await;
                }
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                let stdout = format!(
                    "CLONE\tapp\nWT\tmain\t/home/dev/stack/app\tabc\tINT-2001\nDIRTY\tmain\t0\n# {machine}\n"
                );
                Ok(RunReply::Ran(ExecSession::replay([
                    ExecChunk::Stdout(stdout.into_bytes()),
                    ExecChunk::Exit(0),
                ])))
            })
        }

        fn reconcile<'a>(
            &'a self,
            _lookup: &'a LookupContext,
            _request: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "local".into(),
                        native: json!({}),
                    },
                })
            })
        }
    }

    let exec = Arc::new(ConcurrentProbeExec {
        in_flight: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        total: AtomicUsize::new(0),
        barrier: Arc::new(Barrier::new(4)),
    });

    let machines_json: Vec<Value> = (0..55)
        .map(|i| {
            json!({
                "machine": format!("local/m-{i:03}"),
                "provider_instance": "local",
                "observed": "running",
                "resource": {"id": format!("res_m{i:03}"), "generation": 1}
            })
        })
        .collect();

    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    let mut instance = common::instance();
    instance.executor = Some(exec.clone());
    composer.instance(instance);
    composer.adapter("local");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(StaticMachines(Value::Array(machines_json)))),
        "local",
    ));
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        "/machines",
    ));
    composer.fold(ViewDecl {
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        ..ViewDecl::new(
            FoldSpec {
                view: "claims".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(GIT_OBSERVE).expect("cap"),
            "/claims",
        )
    });
    register(&mut composer, &Settings::default()).expect("register");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("paged.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(99)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    let inv = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("inv-55").expect("key"),
            capability: CapabilityName::new("inventory.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit inv");
    for _ in 0..20_000 {
        if daemon
            .operation(inv.operation())
            .await
            .expect("op")
            .is_some_and(|r| r.record.settled())
        {
            break;
        }
        tokio::task::yield_now().await;
    }

    let obs = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("git-obs-55").expect("key"),
            capability: CapabilityName::new(GIT_OBSERVE).expect("cap"),
            arguments: json!({"roots": ["$HOME/stack", "$HOME/workspace"]}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit obs");
    let mut res = None;
    let mut last_state = None;
    for _ in 0..5_000 {
        if let Some(read) = daemon.operation(obs.operation()).await.expect("op") {
            last_state = Some(format!("{:?}", read.record.state));
            if read.record.settled() {
                res = read.record.result;
                break;
            }
        }
        tokio::task::yield_now().await;
    }
    let res = res.unwrap_or_else(|| {
        panic!(
            "one-shot workspace.git.observe.v1 did not settle: state={last_state:?}, total={}, in_flight={}, peak={}",
            exec.total.load(Ordering::SeqCst),
            exec.in_flight.load(Ordering::SeqCst),
            exec.peak.load(Ordering::SeqCst),
        )
    });
    assert_eq!(res.state, TerminalKind::Succeeded);
    assert_eq!(exec.total.load(Ordering::SeqCst), 55);
    assert!(
        exec.peak.load(Ordering::SeqCst) >= 4,
        "must probe machines concurrently, peak was {}",
        exec.peak.load(Ordering::SeqCst)
    );
    // Verify claims from both page 1 (res_m000) and page 2 (res_m054) folded into the claims View.
    let mut claim_subjects = std::collections::BTreeSet::new();
    let mut offset = 0usize;
    loop {
        let page = daemon
            .view(ViewRequest {
                view: "claims".into(),
                operation: None,
                budget: Budget {
                    rows: Some(100),
                    bytes: None,
                },
                offset,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
            .expect("claims view");
        for row in &page.rows {
            if let Some(sub) = row.pointer("/current/subject").and_then(Value::as_str) {
                claim_subjects.insert(sub.to_owned());
            }
        }
        match page.omissions.continuation {
            Some(cont) if cont.offset > offset && !page.rows.is_empty() => offset = cont.offset,
            _ => break,
        }
    }
    assert!(
        claim_subjects.contains("res_m000/repo/app/checkout/main"),
        "missing page-1 machine claim"
    );
    assert!(
        claim_subjects.contains("res_m054/repo/app/checkout/main"),
        "missing page-2 machine claim (pagination missed row 54)"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_observe_is_one_shot_and_git_poll_preserves_recurring_schedule() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws_root = dir.path().join("workspace");
    let remote_dir = dir.path().join("origin.git");
    let repo_dir = ws_root.join("app");
    std::fs::create_dir_all(&remote_dir).expect("mkdir remote");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");
    git(&remote_dir, &["init", "--bare", "-b", "main"]);
    git(&repo_dir, &["init", "-b", "main"]);
    std::fs::write(repo_dir.join("README.md"), "clean\n").expect("write");
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "initial"]);
    git(
        &repo_dir,
        &[
            "remote",
            "add",
            "origin",
            remote_dir.to_str().expect("utf8"),
        ],
    );
    git(&repo_dir, &["push", "-u", "origin", "main"]);

    let clock = Arc::new(ManualClock::new(
        "2026-12-05T10:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    let mut instance = common::instance();
    instance.executor = Some(Arc::new(LocalShellExecutor));
    composer.instance(instance);
    composer.adapter("local");

    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(StaticMachines(json!([{
            "machine": "local/dev-1",
            "provider_instance": "local",
            "observed": "running",
            "resource": {"id": "res_dev1", "generation": 1}
        }])))),
        "local",
    ));
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/resource/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        "/machines",
    ));
    composer.fold(ViewDecl {
        dynamic: Some(DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        ..ViewDecl::new(
            FoldSpec {
                view: "claims".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(GIT_OBSERVE).expect("cap"),
            "/claims",
        )
    });

    register(
        &mut composer,
        &Settings {
            workspace_root: Some(ws_root.display().to_string()),
            follow_git: true,
            ..Settings::default()
        },
    )
    .expect("register workspace family");

    let composition = composer.compose(1).expect("compose");

    // Verify follow_git schedules recurring `workspace.git.poll.v1`, never one-shot observe.
    let git_schedule = composition
        .schedules
        .iter()
        .find(|s| s.name == "workspace-git")
        .expect("workspace-git schedule registered when follow_git=true");
    assert_eq!(git_schedule.capability.as_str(), GIT_POLL);

    let obs_decl = composition
        .registry
        .get(&CapabilityName::new(GIT_OBSERVE).expect("cap"))
        .expect("git observe decl");
    assert!(obs_decl.schedule.is_none());
    assert!(obs_decl.triggered_by.is_empty());

    let poll_decl = composition
        .registry
        .get(&CapabilityName::new(GIT_POLL).expect("cap"))
        .expect("git poll decl");
    assert!(poll_decl.schedule.is_some());
    assert!(
        poll_decl
            .triggered_by
            .contains(&CapabilityName::new(EDIT).expect("cap"))
    );

    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("split.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // Seed machines view so res_dev1 is observed running.
    let inv = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("inv-split").expect("key"),
            capability: CapabilityName::new("inventory.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit inv");
    for _ in 0..20_000 {
        if daemon
            .operation(inv.operation())
            .await
            .expect("op")
            .is_some_and(|r| r.record.settled())
        {
            break;
        }
        tokio::task::yield_now().await;
    }

    // 1. One-shot `workspace.git.observe.v1` settles immediately and returns the exact clean
    //    snapshot `down_guard.go:verifyRemoteWorkspaceClean` expects.
    let obs = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("down-guard-check").expect("key"),
            capability: CapabilityName::new(GIT_OBSERVE).expect("cap"),
            arguments: json!({
                "machine": "local/dev-1",
                "roots": [ws_root.display().to_string()]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit one-shot observe");

    let mut settled_obs = None;
    for _ in 0..20_000 {
        if let Some(read) = daemon.operation(obs.operation()).await.expect("op")
            && read.record.settled()
        {
            settled_obs = Some(read.record);
            break;
        }
        tokio::task::yield_now().await;
    }
    let settled_obs = settled_obs.expect("one-shot workspace.git.observe.v1 must settle");
    let obs_result = settled_obs.result.expect("observe result");
    assert_eq!(obs_result.state, TerminalKind::Succeeded);
    let obs_output = if let Some(ev_ref) = obs_result.output_artifact {
        let retained = daemon
            .log_reader()
            .await
            .expect("log reader")
            .retained(ev_ref)
            .expect("read retained output artifact")
            .expect("retained output artifact exists");
        retained
            .body
            .as_object()
            .cloned()
            .expect("spilled output artifact is JSON object")
    } else {
        obs_result.output.clone()
    };
    assert_eq!(
        obs_output.get("machines_observed"),
        Some(&json!(1)),
        "obs_output={obs_output:?}"
    );
    assert!(
        obs_output.get("probe_errors").is_none(),
        "empty probe_errors must be omitted on wire: {obs_output:?}"
    );
    let claims = obs_output
        .get("claims")
        .and_then(Value::as_array)
        .expect("claims array");
    assert!(claims.iter().any(|c| {
        c["type"] == "dirty"
            && c["subject"] == "res_dev1/repo/app/checkout/main"
            && c["object"]["value"] == 0
    }));
    assert!(claims.iter().any(|c| {
        c["type"] == "ahead"
            && c["subject"] == "res_dev1/repo/app/checkout/main"
            && c["object"]["value"] == 0
    }));
    assert!(claims.iter().any(|c| {
        c["type"] == "checked_out"
            && c["subject"] == "res_dev1/repo/app/checkout/main"
            && c["object"]["subject"] == "res_dev1/repo/app/branch/main"
    }));

    // 2. Recurring `workspace.git.poll.v1` completes its first run and stays non-settled
    //    (scheduled for the next 30 s tick).
    let poll = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("git-poll-recurring").expect("key"),
            capability: CapabilityName::new(GIT_POLL).expect("cap"),
            arguments: json!({
                "machine": "local/dev-1",
                "roots": [ws_root.display().to_string()]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit recurring poll");

    let mut poll_record = None;
    for _ in 0..20_000 {
        if let Some(read) = daemon.operation(poll.operation()).await.expect("op")
            && read.record.result.is_some()
        {
            poll_record = Some(read.record);
            break;
        }
        tokio::task::yield_now().await;
    }
    let poll_record = poll_record.expect("recurring workspace.git.poll.v1 completes first tick");
    assert_eq!(
        poll_record.result.as_ref().expect("poll result").state,
        TerminalKind::Succeeded
    );
    assert!(
        !poll_record.settled(),
        "recurring workspace.git.poll.v1 must remain scheduled (non-settled), state={:?}",
        poll_record.state
    );

    daemon.stop();
    let _ = started.thread.join();
}
