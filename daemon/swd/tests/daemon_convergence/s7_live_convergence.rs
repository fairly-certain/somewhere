//! Phase 1B: the live convergence executor composed from configuration
//! (`updates.experimental_convergence` and `updates.live_convergence` both true), with no
//! injected hooks. Proves, on one composed daemon over a fake process runner:
//!
//! 1. `host.upgrade.v1` for this host only stages inside its Operation
//!    (`sw update --version <v> --output json --stage-only --channel stable`), checks the
//!    staged manifest's canonical digest, and once the step succeeded launches the activation
//!    detached through `/bin/sh` (`sw update --staged <dir> --expect-manifest-digest <d>
//!    --wait-for-drain --apply-daemon`): `swd` never runs a drain or restart of itself inside
//!    the step, and nothing runs `sudo`. The checkpoint is on disk as `scheduled_detached`.
//! 2. A host that is neither this one nor an enrolled peer fails `SW_HOST_UPGRADE_FAILED`
//!    naming `SW_CONVERGE_TARGET_UNKNOWN`'s cause, and the updater never runs.
//! 3. `bundle.sync.v1` dispatches a real nested `kernel.module.upgrade.v1` Operation on the same
//!    daemon, as the caller, whose own failure comes back through the convergence verb.
//! 4. `fleet.converge.v1` with a sandbox whose release is not staged halts at Wave 3, records
//!    `fleet.converge.halted` evidence, discards the canary's staged activation (nothing is
//!    launched), and the rollback quarantines the release in the `updates` View through a
//!    nested `release.quarantine.v1`, durably.
//! 5. `live_convergence` without `experimental_convergence` still fails closed.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
use sw_core::driver::{self, Open, Started};
use sw_core::{DriverConfig, OperationRead};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    Body, CapabilityName, EffectFuture, Intent, IntentKey, KernelConfig, OperationState, Principal,
    RngIds, Terminal, TerminalKind, ViewRequest,
};
use sw_names as names;
use swd::convergence::live::releases::manifest_digest;

fn t0() -> Timestamp {
    Timestamp::from_second(1_795_000_000).expect("valid timestamp")
}

fn allow_all_policy() -> Policy {
    let layer = Layer::parse(
        "default",
        "layer: default\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
    )
    .expect("parse layer");
    Policy {
        layers: vec![layer],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"s7-live-test"}"#).expect("digest"),
    }
}

/// The manifest the fake updater stages for `version`.
fn manifest(version: &str) -> String {
    json!({"channel": "stable", "schema_version": 2, "version": version}).to_string()
}

/// Answers `sw update` and `sw rollback` as the Go updater would, committing the staged
/// release's manifest under the home's `releases/`; records the detached activation's
/// `/bin/sh` launch; refuses anything else.
#[derive(Debug, Default)]
struct FakeUpdaterRunner {
    seen: Mutex<Vec<ProcessRequest>>,
    share: Mutex<Option<PathBuf>>,
}

impl FakeUpdaterRunner {
    fn updater_calls(&self) -> Vec<Vec<String>> {
        self.seen
            .lock()
            .expect("lock")
            .iter()
            .filter(|r| r.program.ends_with("sw"))
            .map(|r| r.args.clone())
            .collect()
    }

    /// The `sw` arguments of each detached activation launched through `/bin/sh`.
    fn launches(&self) -> Vec<Vec<String>> {
        self.seen
            .lock()
            .expect("lock")
            .iter()
            .filter(|r| r.program.as_path() == std::path::Path::new("/bin/sh"))
            .map(|r| r.args[6..].to_vec())
            .collect()
    }

    fn stage(&self, version: &str) -> Value {
        let text = manifest(version);
        let digest = manifest_digest(&text).expect("digest");
        let share = self.share.lock().expect("lock").clone().expect("home");
        let dir = share
            .join("releases")
            .join(format!("{version}-{}", &digest[7..19]));
        std::fs::create_dir_all(&dir).expect("release dir");
        std::fs::write(dir.join("release-manifest.json"), &text).expect("manifest");
        json!({
            "version": version,
            "active_path": "/fake/.local/bin/sw",
            "manifest_digest": digest,
            "release_dir": dir,
            "staged": true,
        })
    }
}

impl ProcessRunner for FakeUpdaterRunner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let is_updater = request.program.ends_with("sw");
        let is_launch = request.program.as_path() == std::path::Path::new("/bin/sh");
        let args = request.args.clone();
        self.seen.lock().expect("lock").push(request);
        let staged = is_updater.then(|| {
            let version = args
                .iter()
                .position(|a| a == "--version")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .unwrap_or_default();
            self.stage(&version)
        });
        Box::pin(async move {
            if is_launch {
                return Ok(ProcessOutput {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    truncated: 0,
                });
            }
            let Some(stdout) = staged else {
                return Err(ProcessError::Spawn {
                    program: "fake".into(),
                    message: "no such program in this test".into(),
                });
            };
            Ok(ProcessOutput {
                status: 0,
                stdout: stdout.to_string().into_bytes(),
                stderr: Vec::new(),
                truncated: 0,
            })
        })
    }
}

struct LiveExtras {
    runner: Arc<FakeUpdaterRunner>,
}

impl swd::serve::Extras for LiveExtras {
    fn command(&self) -> &'static str {
        "forged"
    }
    fn follow_mirrors(&self) -> bool {
        crate::support::offline().follow_mirrors()
    }
    fn follow_vpn(&self, configured: bool) -> bool {
        crate::support::offline().follow_vpn(configured)
    }
    fn observe_accounts_at_start(&self) -> bool {
        crate::support::offline().observe_accounts_at_start()
    }
    fn follow_aws_session(&self, configured: bool) -> bool {
        crate::support::offline().follow_aws_session(configured)
    }
    fn vpn_family(&self) -> bool {
        crate::support::offline().vpn_family()
    }
    fn serve_web_proxy(&self) -> bool {
        crate::support::offline().serve_web_proxy()
    }
    fn process_runner(&self) -> Arc<dyn ProcessRunner> {
        self.runner.clone()
    }
}

struct Daemon {
    started: Started,
    hooks: swd::updates::ConvergenceHooks,
    clock: Arc<ManualClock>,
    runner: Arc<FakeUpdaterRunner>,
    home: PathBuf,
    _dir: tempfile::TempDir,
}

async fn compose(name: &str, seed: u64, updates_yaml: &str) -> Daemon {
    compose_with(name, seed, updates_yaml, |_| ()).await
}

/// [`compose`], after `before` has prepared the daemon's home (state a previous start left).
async fn compose_with(
    name: &str,
    seed: u64,
    updates_yaml: &str,
    before: impl FnOnce(&std::path::Path),
) -> Daemon {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join(name);
    std::fs::create_dir_all(&home).expect("home");
    before(&home);
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    let bin_dir = home.join(".local").join("bin");
    for d in [&config_dir, &state_dir, &bin_dir] {
        std::fs::create_dir_all(d).expect("dir");
    }
    // The updater the live executor discovers: ~/.local/bin/sw.
    std::fs::write(bin_dir.join("sw"), "#!/bin/sh\n").expect("sw");
    let config_path = config_dir.join("forge.yaml");
    std::fs::write(
        &config_path,
        format!("fleet:\n  local_name: {name}\n{updates_yaml}"),
    )
    .expect("write cfg");
    let config = swd::config::load(&config_path).expect("load cfg");
    let paths = swd::serve::Paths {
        home: home.clone(),
        config: config_path,
        store: state_dir.join("swd.db"),
        state: state_dir.clone(),
        socket: state_dir.join("forged.sock"),
        control: None,
    };
    let clock = Arc::new(ManualClock::new(t0()));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let runner = Arc::new(FakeUpdaterRunner::default());
    *runner.share.lock().expect("lock") = Some(home.join(".local").join("share").join("somewhere"));
    let composed = swd::serve::compose_offline(
        &LiveExtras {
            runner: runner.clone(),
        },
        &dyn_clock,
        &config,
        &paths,
        swd::readiness::Running {
            activated: false,
            schedules: false,
        },
    )
    .expect("compose_offline");
    let started = driver::open(
        &composed.composition,
        Open {
            path: &paths.store,
            policy: allow_all_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: dyn_clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    Daemon {
        started,
        hooks: composed.convergence.clone(),
        clock,
        runner,
        home,
        _dir: dir,
    }
}

impl Daemon {
    async fn submit(
        &self,
        cap: &str,
        key: &str,
        arguments: Value,
    ) -> (TerminalKind, Option<String>, OperationRead) {
        let accepted = self
            .started
            .daemon
            .submit(Intent {
                principal: Principal::Person("example@local".into()),
                delegation: None,
                parent: None,
                key: IntentKey::new(key).expect("key"),
                capability: CapabilityName::new(cap).expect("cap"),
                arguments,
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            })
            .await
            .expect("submit");
        let op_id = accepted.operation();
        for _ in 0..40_000 {
            if let Some(op) = self.started.daemon.operation(op_id).await.expect("op")
                && let OperationState::Settled(terminal) = &op.record.state
            {
                let reason = match terminal {
                    Terminal::Failed(r) | Terminal::Faulted(r) => Some(r.to_string()),
                    _ => None,
                };
                return (terminal.kind(), reason, op);
            }
            self.clock.advance(SignedDuration::from_millis(50));
            tokio::task::yield_now().await;
        }
        panic!("operation {op_id} never settled");
    }

    async fn rows(&self, view: &str) -> Vec<Value> {
        self.started
            .daemon
            .catalogue_view(ViewRequest {
                view: view.to_owned(),
                ..ViewRequest::default()
            })
            .await
            .expect("view")
            .rows
            .into_iter()
            .map(|row| row.get("current").cloned().unwrap_or(row))
            .collect()
    }
}

impl Daemon {
    /// The activation checkpoints this daemon kept on disk.
    fn activations(&self) -> Value {
        let path = self
            .home
            .join(".local/state/somewhere/convergence/activations.json");
        std::fs::read_to_string(&path)
            .map(|t| serde_json::from_str(&t).expect("activations.json reads"))
            .unwrap_or(Value::Null)
    }
}

fn error_message(op: &OperationRead) -> String {
    op.journal
        .iter()
        .rev()
        .find_map(|e| match &e.body {
            Body::Result(r) => r.error.as_ref().map(|e| e.message.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn output(op: &OperationRead) -> serde_json::Map<String, Value> {
    op.journal
        .iter()
        .rev()
        .find_map(|e| match &e.body {
            Body::Result(r) => Some(r.output.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

const LIVE: &str = "updates:\n  experimental_convergence: true\n  live_convergence: true\n";

#[tokio::test]
async fn live_host_upgrade_runs_the_host_updater_for_this_host_only() {
    let d = compose("live-host", 901, LIVE).await;

    let (kind, reason, op) = d
        .submit(
            names::HOST_UPGRADE_V1,
            "live-host-dry",
            json!({"target_version": "v0.47.0", "host": "live-host", "dry_run": true}),
        )
        .await;
    assert_eq!(
        kind,
        TerminalKind::Succeeded,
        "{reason:?}: {}",
        error_message(&op)
    );
    assert_eq!(output(&op)["upgraded"], json!(false));

    let (kind, reason, op) = d
        .submit(
            names::HOST_UPGRADE_V1,
            "live-host-apply",
            json!({"target_version": "v0.47.0", "host": "local"}),
        )
        .await;
    assert_eq!(
        kind,
        TerminalKind::Succeeded,
        "{reason:?}: {}",
        error_message(&op)
    );
    // Staged and scheduled is not upgraded: only a verified activation is.
    assert_eq!(output(&op)["upgraded"], json!(false));

    let out = output(&op);
    assert_eq!(out["executor"], json!("live"));
    assert_eq!(out["activation"], json!("scheduled_detached"));
    assert_eq!(out["rows"][0]["state"], json!("activation_pending"));
    let digest = manifest_digest(&manifest("v0.47.0")).expect("digest");
    assert_eq!(out["manifest_digest"], json!(digest));

    let stage = vec![
        "update",
        "--version",
        "v0.47.0",
        "--output",
        "json",
        "--stage-only",
        "--channel",
        "stable",
    ];
    let calls = d.runner.updater_calls();
    assert_eq!(
        calls,
        vec![stage.clone(), stage],
        "inside the step the updater only ever stages: no drain, no swd restart"
    );
    assert!(calls.iter().flatten().all(|a| a != "sudo"));

    // The activation was launched detached, of exactly the verified staged directory.
    let launches = d.runner.launches();
    assert_eq!(launches.len(), 1, "{launches:?}");
    let launch = &launches[0];
    assert!(launch[0].ends_with("sw"), "{launch:?}");
    assert_eq!(launch[1..3], ["update", "--staged"]);
    assert!(
        launch[3].contains(&format!("v0.47.0-{}", &digest[7..19])),
        "{launch:?}"
    );
    assert_eq!(
        launch[4..6],
        ["--expect-manifest-digest".to_owned(), digest.clone()]
    );
    assert!(launch.iter().any(|a| a == "--wait-for-drain"));
    assert!(launch.iter().any(|a| a == "--apply-daemon"));
    assert!(launch.iter().all(|a| a != "sudo"));
    let checkpoints = d.activations();
    let states: Vec<&str> = checkpoints
        .as_object()
        .expect("checkpoints")
        .values()
        .filter_map(|c| c["state"].as_str())
        .collect();
    assert_eq!(states, vec!["scheduled_detached"]);

    let (kind, reason, op) = d
        .submit(
            names::HOST_UPGRADE_V1,
            "live-host-ghost",
            json!({"target_version": "v0.47.0", "host": "ghost-host"}),
        )
        .await;
    assert_eq!(kind, TerminalKind::Failed);
    assert_eq!(reason.as_deref(), Some("SW_HOST_UPGRADE_FAILED"));
    assert!(
        error_message(&op).contains("neither this host nor an enrolled peer"),
        "{}",
        error_message(&op)
    );
    assert_eq!(
        d.runner.updater_calls().len(),
        2,
        "an unknown host never runs the updater"
    );
    assert_eq!(d.runner.launches().len(), 1);
}

#[tokio::test]
async fn live_bundle_sync_dispatches_a_nested_kernel_module_upgrade() {
    let d = compose("live-bundle", 902, LIVE).await;
    let (kind, reason, op) = d
        .submit(
            names::BUNDLE_SYNC_V1,
            "live-bundle-sync",
            json!({"bundle": "acme-core", "version": "1.2.0"}),
        )
        .await;
    // No registry serves acme-core here, so the nested upgrade fails, and its failure comes
    // back through bundle.sync.v1: the dispatch reached the real capability and settled.
    assert_eq!(kind, TerminalKind::Failed);
    assert_eq!(reason.as_deref(), Some("SW_BUNDLE_SYNC_FAILED"));
    let message = error_message(&op);
    assert!(
        message.contains(names::KERNEL_MODULE_UPGRADE_V1),
        "the nested capability is named: {message}"
    );
    assert!(d.runner.updater_calls().is_empty());
}

#[tokio::test]
async fn live_fleet_converge_halts_on_an_unknown_sandbox_and_quarantines_the_release() {
    let d = compose("live-fleet", 903, LIVE).await;
    let (kind, reason, op) = d
        .submit(
            names::FLEET_CONVERGE_V1,
            "live-fleet-converge",
            json!({
                "target_version": "v0.47.0",
                "hosts": ["local"],
                "sandboxes": ["fake/sb-1"],
            }),
        )
        .await;
    assert_eq!(kind, TerminalKind::Failed, "{}", error_message(&op));
    assert_eq!(reason.as_deref(), Some("SW_CONVERGE_HALTED"));
    let message = error_message(&op);
    assert!(message.contains("wave 3 (sandboxes)"), "{message}");
    assert!(
        message.contains("no machine named fake/sb-1"),
        "a sandbox no machines row names is refused before any release is read: {message}"
    );

    // This host was staged before the sandbox wave halted, and its activation was
    // discarded: nothing was launched, so this daemon never restarted mid-run.
    assert_eq!(d.runner.updater_calls().len(), 1);
    assert!(d.runner.updater_calls()[0].contains(&"--stage-only".to_owned()));
    assert!(d.runner.launches().is_empty());
    let checkpoints = d.activations();
    let states: Vec<&str> = checkpoints
        .as_object()
        .expect("checkpoints")
        .values()
        .filter_map(|c| c["state"].as_str())
        .collect();
    assert_eq!(states, vec!["discarded"]);
    let quarantine_file = d
        .home
        .join(".local/state/somewhere/convergence/quarantine.json");
    assert!(
        std::fs::read_to_string(&quarantine_file)
            .expect("the quarantine is on disk")
            .contains("v0.47.0")
    );

    let rows = d.rows("updates").await;
    let quarantine = rows
        .iter()
        .find(|r| r.get("key").and_then(Value::as_str) == Some("quarantine:v0.47.0"))
        .unwrap_or_else(|| panic!("quarantine row folded by the rollback: {rows:?}"));
    assert_eq!(quarantine["quarantined"], json!(true));

    // The quarantine now refuses another attempt at the same release.
    let (kind, reason, _) = d
        .submit(
            names::FLEET_CONVERGE_V1,
            "live-fleet-converge-again",
            json!({"target_version": "v0.47.0", "canary_host": "local"}),
        )
        .await;
    assert_eq!(kind, TerminalKind::Failed);
    assert_eq!(reason.as_deref(), Some("SW_RELEASE_QUARANTINED"));
}

#[tokio::test]
async fn live_fleet_converge_refuses_a_local_channel_before_any_wave() {
    let d = compose("live-channel", 905, LIVE).await;
    let (kind, reason, op) = d
        .submit(
            names::FLEET_CONVERGE_V1,
            "live-fleet-local-channel",
            json!({
                "target_version": "v0.47.0",
                "channel": "local",
                "sandboxes": ["fake/sb-1"],
            }),
        )
        .await;
    assert_eq!(kind, TerminalKind::Failed);
    assert_eq!(
        reason.as_deref(),
        Some("SW_CONVERGE_TARGET_UNSUPPORTED"),
        "{}",
        error_message(&op)
    );
    assert!(error_message(&op).contains("channel local"));
    assert!(d.runner.updater_calls().is_empty());
    let rows = d.rows("updates").await;
    assert!(
        !rows
            .iter()
            .any(|r| r.get("key").and_then(Value::as_str) == Some("quarantine:v0.47.0")),
        "no wave ran, so nothing halted or was quarantined"
    );
}

/// The children a previous start's run left recorded (the driver aborted it, or the daemon
/// stopped) are recovered at the next start: one that settled, or that this daemon does not
/// know, is forgotten; one whose cancellation cannot be delivered stays recorded.
#[tokio::test]
async fn a_start_recovers_the_children_an_aborted_run_left_behind() {
    let at = t0();
    let parent = sw_kernel::OperationId::from_parts(at, 1).to_string();
    let gone = sw_kernel::OperationId::from_parts(at, 2).to_string();
    let away = sw_kernel::OperationId::from_parts(at, 3).to_string();
    let caller = json!({"run": parent, "principal": "example@local", "context": "default"});
    let ledger = json!({
        parent.clone(): [
            {"operation": gone, "caller": caller},
            {"operation": away, "owner": "dmn_unreachable", "caller": caller},
        ]
    });
    let d = compose_with("live-recover", 906, LIVE, |home| {
        let dir = home.join(".local/state/somewhere/convergence");
        std::fs::create_dir_all(&dir).expect("state");
        std::fs::write(dir.join("active_children.json"), ledger.to_string()).expect("ledger");
    })
    .await;
    let recovered = d.hooks.executor.recover().await;
    assert_eq!(recovered["cancelled_children"], json!([]), "{recovered}");
    let left: Value = serde_json::from_str(
        &std::fs::read_to_string(
            d.home
                .join(".local/state/somewhere/convergence/active_children.json"),
        )
        .expect("ledger"),
    )
    .expect("reads");
    let ops: Vec<&str> = left[&parent]
        .as_array()
        .expect("the run's children")
        .iter()
        .filter_map(|c| c["operation"].as_str())
        .collect();
    assert_eq!(
        ops,
        vec![away.as_str()],
        "the unknown child is forgotten; the undelivered one is kept: {left}"
    );
}

#[tokio::test]
async fn live_convergence_alone_still_fails_closed() {
    let d = compose("live-alone", 904, "updates:\n  live_convergence: true\n").await;
    let (kind, reason, _) = d
        .submit(
            names::HOST_UPGRADE_V1,
            "live-alone-host",
            json!({"target_version": "v0.47.0", "host": "local"}),
        )
        .await;
    assert_eq!(kind, TerminalKind::Failed);
    assert_eq!(reason.as_deref(), Some("SW_CONVERGE_DISABLED"));
    assert!(d.runner.updater_calls().is_empty());
}
