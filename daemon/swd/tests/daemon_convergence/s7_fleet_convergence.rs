//! Stage 7 end-to-end integration tests:
//! 1. Multi-peer `PeerClaim` v2 + `NodeRole::Server` HRW weighting + `updates` View replication
//!    across peers + `PeerBlobStore` / `PeerBlobRelay` verified & tampered-digest rejection.
//! 2. Single cross-device UI approval (`POST /ui/api/decisions/{id}/answer`) converging
//!    `fleet.converge.v1` across all 5 progressive waves, full-jitter backoff via `ManualClock`,
//!    `defer_offline` + `wake_reconnected`, client reload notice clearing, and snooze
//!    propagating `snooze:<op>` across peers.
//! 3. Injected Wave 1 (gateway) failure AND Wave 3 Batch 1 (sandbox) failure tripping the
//!    wave circuit breaker immediately, auto-rolling back the failed target, emitting verbatim
//!    `fleet.converge.halted` NDJSON evidence + `notifications` row, plus `release.quarantine.v1`
//!    refusal (`SW_RELEASE_QUARANTINED`) and `updates.gc.v1`.
//! 4. `LayerName::Organisation` `final` policy governing `fleet.converge.v1` and
//!    `release.quarantine.v1` overriding `LayerName::User` and `LayerName::Workspace` layers.
//! 5. `ui_app` security (`X-Sw-UI-Token`, cross-origin `Origin` rejection, CSP /
//!    `X-Frame-Options: DENY` / `X-Content-Type-Options: nosniff`) + `/v1/*` Unix socket guard.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use axum::http::{HeaderValue, StatusCode, header};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::driver::{self, Open, Started};
use sw_core::{DriverConfig, OperationRead};
use sw_federation::blobs::{
    MAX_BLOB_BYTES, PeerBlobRelay, PeerBlobStore, compute_digest, reason as blob_reason,
};
use sw_federation::{
    NodeRole, PeerBundle, PeerCandidate, PeerClaimV2, PeerProtocols, PeerRelease, PeerRoutes,
    PeerUpdateStatus, WEIGHT_LAPTOP, WEIGHT_SERVER, WEIGHT_WORKSTATION, elect_primary,
};
use sw_kernel::policy::{Effect, Layer, Policy, Question, Saved, evaluate};
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{
    CapabilityName, DaemonId, DecisionId, EffectFuture, Intent, IntentKey, KernelConfig,
    OperationState, Principal, Reason, RngIds, Terminal, TerminalKind, ViewRequest,
};
use sw_names as names;
use sw_transport::{Owner, Transport, UI_TOKEN_HEADER, app, ui_app};
use tokio::net::{TcpListener, UnixListener, UnixStream};

fn t0() -> Timestamp {
    Timestamp::from_second(1_795_000_000).expect("valid timestamp")
}

fn build_policy(yaml_layers: &[(&str, &str)]) -> Policy {
    let layers = yaml_layers
        .iter()
        .map(|(src, txt)| Layer::parse(*src, txt).expect("parse layer"))
        .collect();
    Policy {
        layers,
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"s7-test"}"#).expect("digest"),
    }
}

fn allow_all_policy() -> Policy {
    build_policy(&[(
        "default",
        "layer: default\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
    )])
}

fn ask_converge_policy() -> Policy {
    let yaml = format!(
        "layer: default\nversion: 1\nstatements:\n  - id: ask-converge\n    when: {{action: ['{}']}}\n    effect: ask\n    ask: {{replies: [once, reject], deadline: 20m, on_expiry: deny}}\n  - {{id: allow-rest, when: {{action: ['*']}}, effect: allow}}\n",
        names::FLEET_CONVERGE_V1
    );
    build_policy(&[("default", &yaml)])
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    wave: &'static str,
    target: String,
    version: String,
}

#[derive(Debug, Default)]
struct FakeConvergenceExecutor {
    calls: Mutex<Vec<RecordedCall>>,
    rollbacks: Mutex<Vec<RecordedCall>>,
    fail_targets: Mutex<BTreeMap<String, String>>,
    offline_targets: Mutex<BTreeSet<String>>,
    retry_once_targets: Mutex<BTreeSet<String>>,
    /// Hosts whose step never answers, as a child stuck waiting would.
    hang_targets: Mutex<BTreeSet<String>>,
    /// The runs halted.
    halts: Mutex<Vec<String>>,
}

impl FakeConvergenceExecutor {
    fn lock_calls(&self) -> std::sync::MutexGuard<'_, Vec<RecordedCall>> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_fail(&self, target: &str, msg: &str) {
        self.fail_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(target.to_owned(), msg.to_owned());
    }

    fn set_offline(&self, target: &str, offline: bool) {
        let mut set = self
            .offline_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if offline {
            set.insert(target.to_owned());
        } else {
            set.remove(target);
        }
    }

    fn set_retry_once(&self, target: &str) {
        self.retry_once_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(target.to_owned());
    }

    fn calls_snapshot(&self) -> Vec<RecordedCall> {
        self.lock_calls().clone()
    }

    fn rollbacks_snapshot(&self) -> Vec<RecordedCall> {
        self.rollbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn outcome_for(
        &self,
        wave: &'static str,
        target: &str,
        version: &str,
        fail_reason: Reason,
    ) -> swd::convergence::TargetOutcome {
        self.lock_calls().push(RecordedCall {
            wave,
            target: target.to_owned(),
            version: version.to_owned(),
        });
        if self
            .retry_once_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(target)
        {
            return swd::convergence::TargetOutcome::RetryableError {
                reason: fail_reason,
                message: format!("transient error on {target}"),
            };
        }
        if self
            .offline_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(target)
        {
            return swd::convergence::TargetOutcome::DeferredOffline {
                reason: format!("{target} unreachable"),
            };
        }
        if let Some(msg) = self
            .fail_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(target)
            .cloned()
        {
            return swd::convergence::TargetOutcome::Failed {
                reason: fail_reason,
                message: msg,
            };
        }
        swd::convergence::TargetOutcome::Succeeded {
            detail: json!({ "wave": wave, "target": target, "version": version }),
        }
    }
}

impl swd::convergence::ConvergenceExecutor for FakeConvergenceExecutor {
    fn halt<'a>(&'a self, ctx: &'a swd::convergence::StepContext) -> EffectFuture<'a, Value> {
        self.halts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ctx.run.clone());
        Box::pin(async { Value::Null })
    }

    fn upgrade_host<'a>(
        &'a self,
        _ctx: &'a swd::convergence::StepContext,
        host: &'a str,
        target_version: &'a str,
        _manifest_digest: Option<&'a str>,
        _dry_run: bool,
    ) -> EffectFuture<'a, swd::convergence::TargetOutcome> {
        if self
            .hang_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(host)
        {
            return Box::pin(std::future::pending());
        }
        let wave = if self.calls_snapshot().is_empty() {
            "canary"
        } else {
            "host"
        };
        let outcome = self.outcome_for(
            wave,
            host,
            target_version,
            swd::convergence::reason::SW_HOST_UPGRADE_FAILED,
        );
        Box::pin(async move { outcome })
    }

    fn upgrade_gateway<'a>(
        &'a self,
        _ctx: &'a swd::convergence::StepContext,
        gateway: &'a str,
        target_version: &'a str,
        _manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, swd::convergence::TargetOutcome> {
        let outcome = self.outcome_for(
            "gateways",
            gateway,
            target_version,
            swd::convergence::reason::SW_CONVERGE_HALTED,
        );
        Box::pin(async move { outcome })
    }

    fn sync_bundle<'a>(
        &'a self,
        _ctx: &'a swd::convergence::StepContext,
        bundle: &'a str,
        version: Option<&'a str>,
        _digest: Option<&'a str>,
        _trust: Option<&'a str>,
        _target_host: Option<&'a str>,
        _dry_run: bool,
    ) -> EffectFuture<'a, swd::convergence::TargetOutcome> {
        let ver = version.unwrap_or("latest");
        let outcome = self.outcome_for(
            "bundles",
            bundle,
            ver,
            swd::convergence::reason::SW_BUNDLE_SYNC_FAILED,
        );
        Box::pin(async move { outcome })
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        _ctx: &'a swd::convergence::StepContext,
        sandbox: &'a str,
        target_version: &'a str,
        _manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, swd::convergence::TargetOutcome> {
        let outcome = self.outcome_for(
            "sandboxes",
            sandbox,
            target_version,
            swd::convergence::reason::SW_CONVERGE_HALTED,
        );
        Box::pin(async move { outcome })
    }

    fn rollback_target<'a>(
        &'a self,
        _ctx: &'a swd::convergence::StepContext,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        self.rollbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedCall {
                wave: match wave {
                    "gateways" => "gateways",
                    "sandboxes" => "sandboxes",
                    _ => "other",
                },
                target: target.to_owned(),
                version: target_version.to_owned(),
            });
        Box::pin(async { Ok(()) })
    }
}

struct S7Extras {
    hooks: Option<swd::updates::ConvergenceHooks>,
}

impl swd::serve::Extras for S7Extras {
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
    fn convergence_hooks(&self) -> Option<swd::updates::ConvergenceHooks> {
        self.hooks.clone()
    }
}

async fn compose_daemon(
    root: &std::path::Path,
    name: &str,
    seed: u64,
    clock: &Arc<ManualClock>,
    policy: Policy,
    hooks: swd::updates::ConvergenceHooks,
) -> (swd::serve::Composed, Started, swd::serve::Paths) {
    compose_daemon_with_config(root, name, seed, clock, policy, "", Some(hooks)).await
}

async fn compose_daemon_with_config(
    root: &std::path::Path,
    name: &str,
    seed: u64,
    clock: &Arc<ManualClock>,
    policy: Policy,
    extra_yaml: &str,
    hooks: Option<swd::updates::ConvergenceHooks>,
) -> (swd::serve::Composed, Started, swd::serve::Paths) {
    let home = root.join(name);
    let config_dir = home.join(".config").join("somewhere");
    let state_dir = home.join(".local").join("state").join("somewhere");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    let config_path = config_dir.join("forge.yaml");
    std::fs::write(
        &config_path,
        format!("fleet:\n  local_name: {name}\n{extra_yaml}"),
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
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let composed = swd::serve::compose_offline(
        &S7Extras { hooks },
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
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: dyn_clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    for (start_name, outcome) in started
        .daemon
        .submit_start_reads(&composed.composition.at_start)
        .await
    {
        outcome.unwrap_or_else(|e| panic!("start read {start_name} failed: {e}"));
    }
    (composed, started, paths)
}

async fn submit_and_settle(
    started: &Started,
    clock: &ManualClock,
    cap: &str,
    key: &str,
    arguments: Value,
) -> (TerminalKind, Option<String>, OperationRead) {
    let accepted = started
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
    settle_op(started, clock, accepted.operation()).await
}

async fn settle_op(
    started: &Started,
    clock: &ManualClock,
    op_id: sw_kernel::OperationId,
) -> (TerminalKind, Option<String>, OperationRead) {
    for _ in 0..20_000 {
        if let Some(op) = started.daemon.operation(op_id).await.expect("op")
            && let OperationState::Settled(terminal) = &op.record.state
        {
            let kind = terminal.kind();
            let reason = match terminal {
                Terminal::Failed(r) | Terminal::Faulted(r) => Some(r.to_string()),
                _ => None,
            };
            return (kind, reason, op);
        }
        clock.advance(SignedDuration::from_millis(5));
        tokio::task::yield_now().await;
    }
    panic!("operation {op_id} never settled");
}

async fn raw_view_rows(started: &Started, view: &str) -> Vec<Value> {
    started
        .daemon
        .catalogue_view(ViewRequest {
            view: view.to_owned(),
            ..ViewRequest::default()
        })
        .await
        .expect("read catalogue view")
        .rows
}

async fn view_rows(started: &Started, view: &str) -> Vec<Value> {
    raw_view_rows(started, view)
        .await
        .into_iter()
        .map(|row| row.get("current").cloned().unwrap_or(row))
        .collect()
}

fn new_hooks(
    evidence_path: Option<PathBuf>,
) -> (
    Arc<FakeConvergenceExecutor>,
    Arc<swd::updates::QuarantineStore>,
    Arc<swd::convergence::ConvergenceState>,
    swd::updates::ConvergenceHooks,
) {
    let executor = Arc::new(FakeConvergenceExecutor::default());
    let quarantines = Arc::new(swd::updates::QuarantineStore::new());
    let state = Arc::new(match evidence_path {
        Some(p) => swd::convergence::ConvergenceState::with_evidence_path(p),
        None => swd::convergence::ConvergenceState::new(),
    });
    let hooks = swd::updates::ConvergenceHooks {
        quarantines: quarantines.clone(),
        executor: executor.clone(),
        state: state.clone(),
    };
    (executor, quarantines, state, hooks)
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    body: &Value,
) -> reqwest::Response {
    client
        .post(url)
        .header(UI_TOKEN_HEADER, token)
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(body).expect("encode json"))
        .send()
        .await
        .expect("post json")
}

#[tokio::test]
async fn s7_1_peer_claim_v2_hrw_server_updates_replication_and_blob_relay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));
    let (_, _, _, hooks_a) = new_hooks(None);
    let (_, _, _, hooks_b) = new_hooks(None);
    let (auth, auth_started, _) = compose_daemon(
        dir.path(),
        "authority",
        41,
        &clock,
        allow_all_policy(),
        hooks_a,
    )
    .await;
    let (cat, cat_started, _) = compose_daemon(
        dir.path(),
        "catalogue",
        42,
        &clock,
        allow_all_policy(),
        hooks_b,
    )
    .await;

    auth.federation.set_node_role(NodeRole::Server);
    let blob_bytes = b"forge-v0.45.0-release-payload".to_vec();
    let blob_digest = compute_digest(&blob_bytes);
    auth.federation.set_peer_claim_v2(PeerClaimV2 {
        release: Some(PeerRelease {
            version: "0.45.0".into(),
            channel: Some("stable".into()),
            manifest_digest: Some(blob_digest.clone()),
            platform: Some("linux-amd64".into()),
        }),
        protocols: Some(PeerProtocols {
            peers: Some("2026-11-08.1".into()),
            api_min: Some(8),
            api_max: Some(9),
            guest: Some(1),
        }),
        contexts: vec!["default".into(), "work".into()],
        bundles: vec![PeerBundle {
            name: "acme-core".into(),
            version: "1.2.0".into(),
            digest: Some(blob_digest.clone()),
            trust: Some("trusted".into()),
        }],
        update_status: Some(PeerUpdateStatus {
            state: "current".into(),
            target_version: Some("0.45.0".into()),
            last_error: None,
            quarantined: Vec::new(),
            updated_at: Some(t0()),
        }),
    });

    // HRW election: NodeRole::Server outranks Workstation & Laptop (400 vs 200 vs 100).
    const {
        assert!(WEIGHT_SERVER > WEIGHT_WORKSTATION && WEIGHT_WORKSTATION > WEIGHT_LAPTOP);
    }
    let d_server = DaemonId::from_parts(t0(), 1);
    let d_ws = DaemonId::from_parts(t0(), 2);
    let d_laptop = DaemonId::from_parts(t0(), 3);
    let winner = elect_primary(
        "sha256:s7scope",
        &[
            PeerCandidate {
                daemon_id: d_laptop,
                role: NodeRole::Laptop,
                account_scopes: vec!["sha256:s7scope".into()],
                healthy: true,
                weight_override: None,
                draining: false,
            },
            PeerCandidate {
                daemon_id: d_ws,
                role: NodeRole::Workstation,
                account_scopes: vec!["sha256:s7scope".into()],
                healthy: true,
                weight_override: None,
                draining: false,
            },
            PeerCandidate {
                daemon_id: d_server,
                role: NodeRole::Server,
                account_scopes: vec!["sha256:s7scope".into()],
                healthy: true,
                weight_override: None,
                draining: false,
            },
        ],
    )
    .expect("elected primary");
    assert_eq!(winner, d_server);

    // GET /v1/peers/hello serves v2 fields; unenrolled GET /v1/peers/blobs/{digest} is refused.
    let peer_app = sw_transport::peer_routes::peer_router(PeerRoutes::new(auth.federation.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            peer_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let hello_raw = client
        .get(format!("http://{addr}/v1/peers/hello"))
        .send()
        .await
        .expect("hello req")
        .bytes()
        .await
        .expect("hello bytes");
    let hello: Value = serde_json::from_slice(&hello_raw).expect("hello json");
    assert_eq!(hello["node_role"], "server");
    assert_eq!(hello["release"]["version"], "0.45.0");
    assert_eq!(hello["protocols"]["guest"], 1);
    assert_eq!(hello["contexts"], json!(["default", "work"]));
    assert_eq!(hello["bundles"][0]["name"], "acme-core");
    assert_eq!(hello["update_status"]["state"], "current");

    let unauth_blob = client
        .get(format!("http://{addr}/v1/peers/blobs/{blob_digest}"))
        .send()
        .await
        .expect("blob req");
    assert!(
        matches!(
            unauth_blob.status(),
            StatusCode::FORBIDDEN | StatusCode::CONFLICT | StatusCode::UNAUTHORIZED
        ),
        "unenrolled blob request must be refused, got {}",
        unauth_blob.status()
    );
    server_task.abort();

    // PeerBlobStore & PeerBlobRelay: digest verification + tampering rejection.
    let disk_dir = dir.path().join("blobs");
    let store = PeerBlobStore::open(&disk_dir).expect("open blob store");
    assert_eq!(
        store.put(&blob_digest, &blob_bytes).expect("put"),
        blob_digest
    );
    assert_eq!(store.get(&blob_digest).expect("get"), blob_bytes);
    let hex = blob_digest.strip_prefix("sha256:").expect("hex");
    std::fs::write(disk_dir.join(hex), b"tampered-bytes").expect("tamper blob");
    let tampered_err = store.get(&blob_digest).expect_err("must reject tampered");
    assert_eq!(tampered_err.reason, blob_reason::SW_BLOB_DIGEST_MISMATCH);
    let bad_err = store.put("md5:bad", &blob_bytes).expect_err("bad digest");
    assert_eq!(bad_err.reason, blob_reason::SW_BLOB_DIGEST_INVALID);
    assert_eq!(MAX_BLOB_BYTES, 256 * 1024 * 1024);

    auth.federation
        .blobs
        .put(&blob_digest, &blob_bytes)
        .expect("put local blob");
    let fetched = PeerBlobRelay::fetch(&auth.federation, &blob_digest)
        .await
        .expect("local cache relay");
    assert_eq!(fetched, blob_bytes);

    // Replicate `updates` View (quarantine + snooze) from authority -> catalogue.
    let (q_kind, q_reason, _) = submit_and_settle(
        &auth_started,
        &clock,
        names::RELEASE_QUARANTINE_V1,
        "s7-q-1",
        json!({ "version": "0.9.9-bad", "reason": "canary kernel panic" }),
    )
    .await;
    assert_eq!(q_kind, TerminalKind::Succeeded, "reason={q_reason:?}");
    let fake_op = format!("op_{}", auth_started.daemon.info().id);
    let (s_kind, s_reason, _) = submit_and_settle(
        &auth_started,
        &clock,
        names::UPDATES_DECISION_SNOOZE_V1,
        "s7-snooze-1",
        json!({ "operation": fake_op, "duration_seconds": 900, "reason": "review later" }),
    )
    .await;
    assert_eq!(s_kind, TerminalKind::Succeeded, "reason={s_reason:?}");

    let auth_id = auth_started.daemon.info().id.to_string();
    let cat_id = cat_started.daemon.info().id.to_string();
    let permit = auth
        .federation
        .served
        .permit_for(&auth_started.daemon, &cat_id);
    let empty = ReplicaFold::new([swd::updates::view().expect("updates view decl")]);
    let mut snap_seq = None;
    let mut snap_offset = 0u64;
    loop {
        let snap = auth
            .federation
            .served
            .snapshot(
                &auth_started.daemon,
                &permit,
                &cat_id,
                snap_seq,
                snap_offset,
                sw_federation::authority::DEFAULT_BYTES,
            )
            .await
            .expect("authority snapshot");
        let next = snap.next;
        snap_seq = Some(u64::try_from(snap.seq).expect("non-negative snapshot seq"));
        cat.federation.replicas.apply_snapshot_for_test(
            &auth_id,
            snap,
            &empty,
            &cat_id,
            sw_kernel::HEARTBEAT,
        );
        if next == 0 {
            break;
        }
        snap_offset = next;
    }

    let cat_updates = raw_view_rows(&cat_started, "updates").await;
    assert!(
        cat_updates
            .iter()
            .any(|r| r["current"]["key"] == "quarantine:0.9.9-bad" && r["owner"] == auth_id),
        "catalogue updates View should replicate quarantine row: {cat_updates:?}"
    );
    assert!(
        cat_updates
            .iter()
            .any(|r| r["current"]["kind"] == "snooze" && r["owner"] == auth_id),
        "catalogue updates View should replicate snooze row: {cat_updates:?}"
    );
}

#[tokio::test]
async fn s7_2_ui_approval_converges_five_waves_offline_deferral_clients_and_snooze() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));
    let (exec, _, conv_state, hooks) = new_hooks(None);
    exec.set_retry_once("host-beta");
    exec.set_offline("sb-offline", true);

    let (composed, started, _) = compose_daemon(
        dir.path(),
        "primary",
        51,
        &clock,
        ask_converge_policy(),
        hooks,
    )
    .await;
    let (cat_comp, cat_started, _) = compose_daemon(
        dir.path(),
        "peer-cat",
        52,
        &clock,
        allow_all_policy(),
        new_hooks(None).3,
    )
    .await;

    let (ck, cr, _) = submit_and_settle(
        &started,
        &clock,
        names::UPDATES_CLIENT_REGISTER_V1,
        "s7-reg-1",
        json!({
            "client_id": "mac-app-1",
            "client_kind": "mac-app",
            "version": "0.42.0",
            "platform": "darwin-arm64",
            "update_driver": "sparkle",
            "api_version": sw_contract::CONTRACT_VERSION
        }),
    )
    .await;
    assert_eq!(ck, TerminalKind::Succeeded, "reason={cr:?}");

    let owner = Owner {
        uid: 1000,
        principal: Principal::Person("example@local".into()),
    };
    let transport = Transport::new(started.daemon.clone()).with_fleet(composed.federation.clone());
    let ui_router = ui_app(transport, owner, "s7-session-secret");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ui");
    let addr = listener.local_addr().expect("ui addr");
    let ui_task = tokio::spawn(async move {
        let _ = axum::serve(listener, ui_router).await;
    });

    let client = reqwest::Client::new();
    let converged_resp = post_json(
        &client,
        &format!("http://{addr}/ui/api/converge"),
        "s7-session-secret",
        &json!({
            "target_version": "0.45.0",
            "canary_host": "host-canary",
            "gateways": ["gw-1"],
            "hosts": ["host-beta"],
            "bundles": ["acme-core"],
            "sandboxes": ["sb-live", "sb-offline"],
            "batch_size": 2,
            "defer_offline": true,
            "max_retries": 2
        }),
    )
    .await;
    assert_eq!(converged_resp.status(), StatusCode::ACCEPTED);
    let op_bytes = converged_resp.bytes().await.expect("op bytes");
    let op_json: Value = serde_json::from_slice(&op_bytes).expect("op json");
    let op_id_str = op_json["id"].as_str().expect("op id").to_owned();
    let op_id: sw_kernel::OperationId = op_id_str.parse().expect("parse op id");

    let mut seen_decisions = Value::Null;
    for _ in 0..500 {
        let snap_bytes = client
            .get(format!("http://{addr}/ui/api/snapshot"))
            .header(UI_TOKEN_HEADER, "s7-session-secret")
            .send()
            .await
            .expect("snapshot")
            .bytes()
            .await
            .expect("snap bytes");
        let snap: Value = serde_json::from_slice(&snap_bytes).expect("snap json");
        if !snap["decisions"].as_array().is_some_and(Vec::is_empty) {
            seen_decisions = snap["decisions"].clone();
            break;
        }
        clock.advance(SignedDuration::from_millis(2));
        tokio::task::yield_now().await;
    }

    let op_before = started.daemon.operation(op_id).await.expect("op");
    let ans = post_json(
        &client,
        &format!("http://{addr}/ui/api/decisions/{op_id_str}/answer"),
        "s7-session-secret",
        &json!({ "reply": "once" }),
    )
    .await;
    let ans_status = ans.status();
    let ans_body = ans.text().await.expect("ans body");
    assert_eq!(
        ans_status,
        StatusCode::ACCEPTED,
        "op_json={op_json} op_before={op_before:?} decisions={seen_decisions} answer body={ans_body}"
    );

    let (term, reason, op_done) = settle_op(&started, &clock, op_id).await;
    assert_eq!(term, TerminalKind::Succeeded, "reason={reason:?}");
    let out = op_done.record.result.expect("converge result").output;
    assert_eq!(
        out["waves_completed"],
        json!([
            "canary",
            "gateways",
            "hosts_bundles",
            "sandboxes",
            "clients"
        ])
    );
    assert_eq!(out["retries_performed"], json!(1));
    assert_eq!(out["clients_reloaded"], json!(1));

    let calls = exec.calls_snapshot();
    let order: Vec<&str> = calls.iter().map(|c| c.target.as_str()).collect();
    assert_eq!(
        order,
        vec![
            "host-canary",
            "gw-1",
            "host-beta",
            "host-beta",
            "acme-core",
            "sb-live",
            "sb-offline",
        ]
    );

    let deferred = conv_state.deferred_list();
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].target, "sb-offline");
    assert!(deferred[0].wake_on_reconnect);
    assert!(
        !deferred[0].held,
        "the run settled, so its deferral was published"
    );
    // Keyed by its run, wave and target, so another run's deferral of it is its own record.
    let key = swd::convergence::DeferredTarget::key_of(&deferred[0].run, "sandboxes", "sb-offline");
    assert_eq!(deferred[0].key, key);
    exec.set_offline("sb-offline", false);
    let woke = conv_state
        .wake_reconnected(
            exec.as_ref(),
            &swd::updates::QuarantineStore::new(),
            "sb-offline",
        )
        .await;
    assert_eq!(woke, vec![(key, swd::convergence::Woke::Converged)]);
    assert!(conv_state.deferred_list().is_empty());

    let updates_before = view_rows(&started, "updates").await;
    assert!(
        updates_before
            .iter()
            .any(|r| { r["key"] == "client:mac-app-1" && r["reload_requested"] == json!(true) })
    );
    let (rk, _, _) = submit_and_settle(
        &started,
        &clock,
        names::UPDATES_CLIENT_REGISTER_V1,
        "s7-reg-2",
        json!({
            "client_id": "mac-app-1",
            "client_kind": "mac-app",
            "version": "0.45.0",
            "platform": "darwin-arm64",
            "update_driver": "sparkle",
            "api_version": sw_contract::CONTRACT_VERSION
        }),
    )
    .await;
    assert_eq!(rk, TerminalKind::Succeeded);
    let updates_after = view_rows(&started, "updates").await;
    assert!(
        updates_after
            .iter()
            .any(|r| { r["key"] == "client:mac-app-1" && r["reload_requested"] == json!(false) })
    );

    let snooze_resp = post_json(
        &client,
        &format!("http://{addr}/ui/api/decisions/{op_id_str}/answer"),
        "s7-session-secret",
        &json!({ "action": "snooze", "duration_seconds": 1200, "reason": "defer wave" }),
    )
    .await;
    assert_eq!(snooze_resp.status(), StatusCode::ACCEPTED);
    let snooze_bytes = snooze_resp.bytes().await.expect("snooze bytes");
    let snooze_op: Value = serde_json::from_slice(&snooze_bytes).expect("snooze json");
    let snooze_id: sw_kernel::OperationId = snooze_op["id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("op id");
    let (sk, _, _) = settle_op(&started, &clock, snooze_id).await;
    assert_eq!(sk, TerminalKind::Succeeded);

    let auth_id = started.daemon.info().id.to_string();
    let cat_id = cat_started.daemon.info().id.to_string();
    let permit = composed
        .federation
        .served
        .permit_for(&started.daemon, &cat_id);
    let snap = composed
        .federation
        .served
        .snapshot(
            &started.daemon,
            &permit,
            &cat_id,
            None,
            0,
            sw_federation::authority::DEFAULT_BYTES,
        )
        .await
        .expect("snap");
    let empty = ReplicaFold::new([swd::updates::view().expect("updates decl")]);
    cat_comp.federation.replicas.apply_snapshot_for_test(
        &auth_id,
        snap,
        &empty,
        &cat_id,
        sw_kernel::HEARTBEAT,
    );
    let replicated = raw_view_rows(&cat_started, "updates").await;
    assert!(replicated.iter().any(|r| {
        r["current"]["key"] == format!("snooze:{op_id_str}") && r["owner"] == auth_id
    }));

    ui_task.abort();
}

#[tokio::test]
async fn s7_3_circuit_breaker_auto_rollback_halted_evidence_quarantine_and_gc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));
    let evidence_path = dir.path().join("halted.ndjson");
    let (exec_gw, _, state_gw, hooks_gw) = new_hooks(Some(evidence_path.clone()));
    exec_gw.set_fail("gw-1", "wireguard tunnel handshake failed");

    let (_, started_gw, _) = compose_daemon(
        dir.path(),
        "breaker-gw",
        61,
        &clock,
        allow_all_policy(),
        hooks_gw,
    )
    .await;

    let (rk, _, _) = submit_and_settle(
        &started_gw,
        &clock,
        names::UPDATES_CLIENT_REGISTER_V1,
        "s7-3-reg",
        json!({
            "client_id": "mac-2",
            "client_kind": "mac-app",
            "version": "0.42.0",
            "platform": "darwin-arm64",
            "update_driver": "sparkle"
        }),
    )
    .await;
    assert_eq!(rk, TerminalKind::Succeeded);

    let (kind_gw, reason_gw, _) = submit_and_settle(
        &started_gw,
        &clock,
        names::FLEET_CONVERGE_V1,
        "s7-3-fail-gw",
        json!({
            "target_version": "0.46.0",
            "canary_host": "host-canary",
            "gateways": ["gw-1"],
            "hosts": ["host-1"],
            "bundles": ["acme-core"],
            "sandboxes": ["sb-1", "sb-2"],
            "max_retries": 0
        }),
    )
    .await;
    assert_eq!(kind_gw, TerminalKind::Failed);
    assert_eq!(reason_gw.as_deref(), Some("SW_CONVERGE_HALTED"));
    let dispatched_gw: Vec<String> = exec_gw
        .calls_snapshot()
        .into_iter()
        .map(|c| c.target)
        .collect();
    assert!(!dispatched_gw.iter().any(|t| t == "host-1"));
    assert!(!dispatched_gw.iter().any(|t| t == "sb-1"));
    assert_eq!(exec_gw.rollbacks_snapshot().len(), 1);
    assert_eq!(exec_gw.rollbacks_snapshot()[0].target, "gw-1");
    assert_eq!(state_gw.halted_evidence().len(), 1);
    assert_eq!(
        state_gw.halted_evidence()[0]["kind"],
        "fleet.converge.halted"
    );
    assert_eq!(state_gw.halted_evidence()[0]["failed_target"], "gw-1");
    let ndjson = std::fs::read_to_string(&evidence_path).expect("ndjson");
    assert!(ndjson.contains("\"kind\":\"fleet.converge.halted\""));

    let notifications = view_rows(&started_gw, "notifications").await;
    assert!(
        notifications.iter().any(|n| {
            n["summary"]
                .as_str()
                .or_else(|| n["message"].as_str())
                .is_some_and(|m| m.contains("fleet.converge.halted"))
        }),
        "notifications should contain fleet.converge.halted alert: {notifications:?}"
    );
    let updates_gw = view_rows(&started_gw, "updates").await;
    assert!(
        updates_gw
            .iter()
            .any(|r| { r["key"] == "client:mac-2" && r["reload_requested"] == json!(false) })
    );

    // Wave 3 Batch 1 failure stops Batch 2 and Wave 4.
    let (exec_sb, _, state_sb, hooks_sb) = new_hooks(None);
    exec_sb.set_fail("sb-2", "guestd healthcheck refused");
    let (_, started_sb, home_sb) = compose_daemon(
        dir.path(),
        "breaker-sb",
        62,
        &clock,
        allow_all_policy(),
        hooks_sb,
    )
    .await;
    let (kind_sb, reason_sb, _) = submit_and_settle(
        &started_sb,
        &clock,
        names::FLEET_CONVERGE_V1,
        "s7-3-fail-sb",
        json!({
            "target_version": "0.46.0",
            "sandboxes": ["sb-1", "sb-2", "sb-3", "sb-4"],
            "batch_size": 2,
            "max_retries": 0
        }),
    )
    .await;
    assert_eq!(kind_sb, TerminalKind::Failed);
    assert_eq!(reason_sb.as_deref(), Some("SW_CONVERGE_HALTED"));
    let dispatched_sb: Vec<String> = exec_sb
        .calls_snapshot()
        .into_iter()
        .map(|c| c.target)
        .collect();
    assert_eq!(dispatched_sb, vec!["sb-1", "sb-2"]);
    assert_eq!(exec_sb.rollbacks_snapshot().len(), 1);
    assert_eq!(exec_sb.rollbacks_snapshot()[0].target, "sb-2");
    assert_eq!(state_sb.halted_evidence()[0]["wave"], "sandboxes");

    // Quarantine blocks host.upgrade.v1 and fleet.converge.v1 unless allow_quarantined=true.
    let (qk, _, _) = submit_and_settle(
        &started_sb,
        &clock,
        names::RELEASE_QUARANTINE_V1,
        "s7-3-quar",
        json!({ "version": "0.99.0-toxic", "reason": "broken ssh" }),
    )
    .await;
    assert_eq!(qk, TerminalKind::Succeeded);
    let (blocked_k, blocked_r, _) = submit_and_settle(
        &started_sb,
        &clock,
        names::HOST_UPGRADE_V1,
        "s7-3-blocked",
        json!({ "target_version": "0.99.0-toxic", "host": "h1" }),
    )
    .await;
    assert_eq!(blocked_k, TerminalKind::Failed);
    assert_eq!(blocked_r.as_deref(), Some("SW_RELEASE_QUARANTINED"));

    let (override_k, override_r, _) = submit_and_settle(
        &started_sb,
        &clock,
        names::HOST_UPGRADE_V1,
        "s7-3-override",
        json!({ "target_version": "0.99.0-toxic", "host": "h1", "allow_quarantined": true }),
    )
    .await;
    assert_eq!(override_k, TerminalKind::Succeeded, "reason={override_r:?}");

    let staging = home_sb.home.join(".local/share/somewhere/staging");
    std::fs::create_dir_all(&staging).expect("staging");
    let stale_file = staging.join("forged.previous");
    std::fs::write(&stale_file, vec![0u8; 64]).expect("write stale");
    let (gk, _, gc_op) = submit_and_settle(
        &started_sb,
        &clock,
        names::UPDATES_GC_V1,
        "s7-3-gc",
        json!({ "reason": "reclaim staging space" }),
    )
    .await;
    assert_eq!(gk, TerminalKind::Succeeded);
    assert!(!stale_file.exists());
    assert_eq!(
        gc_op.record.result.expect("gc res").output["freed_bytes"],
        json!(64)
    );
}

#[test]
fn s7_4_organisation_final_policy_governs_convergence_over_user_and_workspace() {
    let org_yaml = format!(
        "layer: organisation\nversion: 1\nstatements:\n  - id: org-converge-ask\n    final: true\n    when: {{action: ['{}']}}\n    effect: ask\n    ask: {{replies: [once, reject], deadline: 15m, on_expiry: deny}}\n  - id: org-quarantine-deny\n    final: true\n    when: {{action: ['{}']}}\n    effect: deny\n",
        names::FLEET_CONVERGE_V1,
        names::RELEASE_QUARANTINE_V1
    );
    let user_yaml = format!(
        "layer: user\nversion: 1\nstatements:\n  - {{id: u-allow, when: {{action: ['{}', '{}']}}, effect: allow}}\n",
        names::FLEET_CONVERGE_V1,
        names::RELEASE_QUARANTINE_V1
    );
    let ws_yaml = "layer: workspace\nversion: 1\nstatements:\n  - {id: w-allow, when: {action: ['*']}, effect: allow}\n";
    let policy = build_policy(&[
        (
            "default",
            "layer: default\nversion: 1\nstatements:\n  - {id: d-ask, when: {action: ['*']}, effect: ask, ask: {replies: [once], deadline: 20m, on_expiry: deny}}\n",
        ),
        ("organisation", &org_yaml),
        ("user", &user_yaml),
        ("workspace", ws_yaml),
    ]);

    let dec_id = DecisionId::from_parts(t0(), 99);
    let q_converge = Question {
        principal: Principal::Person("example@local".into()),
        delegation: None,
        context: Default::default(),
        action: names::FLEET_CONVERGE_V1.to_owned(),
        effect_class: None,
        resources: vec!["fleet".into()],
        destination: None,
        facts: BTreeMap::new(),
        intent: None,
    };
    let res_converge = evaluate(&q_converge, &[], &policy, dec_id, t0());
    assert_eq!(res_converge.outcome, Effect::Ask);

    let q_quarantine = Question {
        principal: Principal::Person("example@local".into()),
        delegation: None,
        context: Default::default(),
        action: names::RELEASE_QUARANTINE_V1.to_owned(),
        effect_class: None,
        resources: vec!["0.45.0".into()],
        destination: None,
        facts: BTreeMap::new(),
        intent: None,
    };
    let res_quarantine = evaluate(&q_quarantine, &[], &policy, dec_id, t0());
    assert_eq!(res_quarantine.outcome, Effect::Deny);
}

async fn unix_request(
    sock: &std::path::Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let stream = UnixStream::connect(sock).await.expect("connect unix");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Empty::<hyper::body::Bytes>::new())
        .expect("req");
    let res = sender.send_request(req).await.expect("send");
    let status = res.status();
    let body = res
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, body)
}

/// A step that never answers does not outlive the run: fleet.converge.v1 halts at its own
/// deadline, inside the driver's bound, cancelling its children and dropping its held
/// deferrals; a bundle.sync.v1 that fails halts its children too.
#[tokio::test]
async fn s7_8_a_stuck_run_is_halted_at_its_deadline_and_a_failed_sync_halts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));
    let (exec, _, state, hooks) = new_hooks(None);
    exec.hang_targets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("host-stuck".into());
    exec.set_offline("host-away", true);
    exec.set_fail("acme-core", "registry refused");
    let (_, started, _) =
        compose_daemon(dir.path(), "stuck", 81, &clock, allow_all_policy(), hooks).await;

    let accepted = started
        .daemon
        .submit(Intent {
            principal: Principal::Person("example@local".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("s7-8-stuck").expect("key"),
            capability: CapabilityName::new(names::FLEET_CONVERGE_V1).expect("cap"),
            arguments: json!({
                "target_version": "0.47.0",
                "hosts": ["host-away", "host-stuck"],
                "defer_offline": true,
            }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");
    let op_id = accepted.operation();
    let mut settled = None;
    for _ in 0..4_000 {
        if let Some(op) = started.daemon.operation(op_id).await.expect("op")
            && let OperationState::Settled(terminal) = &op.record.state
        {
            settled = Some((terminal.clone(), op));
            break;
        }
        clock.advance(SignedDuration::from_secs(1));
        tokio::task::yield_now().await;
    }
    let (terminal, op) = settled.expect("the stuck run settled");
    let message = op
        .journal
        .iter()
        .rev()
        .find_map(|e| match &e.body {
            sw_kernel::Body::Result(r) => r.error.as_ref().map(|e| e.message.clone()),
            _ => None,
        })
        .unwrap_or_default();
    assert!(
        matches!(&terminal, Terminal::Failed(r) if r.as_str() == "SW_CONVERGE_DISPATCH_TIMEOUT"),
        "{terminal:?}: {message}"
    );
    assert!(message.contains("was halted"), "{message}");
    assert_eq!(
        *exec.halts.lock().unwrap_or_else(PoisonError::into_inner),
        vec![op_id.to_string()],
        "the run halted once, at its own deadline"
    );
    assert!(
        state.deferred_list().is_empty(),
        "the stuck run's held deferral of host-away was dropped"
    );

    let (kind, reason, op) = submit_and_settle(
        &started,
        &clock,
        names::BUNDLE_SYNC_V1,
        "s7-8-sync",
        json!({"bundle": "acme-core", "version": "1.2.0"}),
    )
    .await;
    assert_eq!(kind, TerminalKind::Failed);
    assert_eq!(reason.as_deref(), Some("SW_BUNDLE_SYNC_FAILED"));
    assert!(
        exec.halts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&op.record.id.to_string()),
        "a failed bundle.sync.v1 withdrew its children"
    );
}

#[tokio::test]
async fn s7_5_ui_app_security_and_unix_socket_guard_preserved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));
    let (composed, started, _) = compose_daemon(
        dir.path(),
        "sec-node",
        71,
        &clock,
        allow_all_policy(),
        new_hooks(None).3,
    )
    .await;

    let meta = std::fs::metadata(dir.path()).expect("tempdir metadata");
    let uid = std::os::unix::fs::MetadataExt::uid(&meta);
    let owner = Owner {
        uid,
        principal: Principal::Person("example@local".into()),
    };
    let transport = Transport::new(started.daemon.clone()).with_fleet(composed.federation.clone());

    let ui_router = ui_app(transport.clone(), owner.clone(), "top-secret-ui-token");
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let ui_srv = tokio::spawn(async move {
        let _ = axum::serve(tcp, ui_router).await;
    });

    let client = reqwest::Client::new();
    let root_html = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect("get root");
    assert_eq!(root_html.status(), StatusCode::OK);
    let root_body = root_html.text().await.expect("root html text");
    assert!(root_body.contains("<title>Somewhere</title>"));

    let html = client
        .get(format!("http://{addr}/ui"))
        .send()
        .await
        .expect("get ui");
    assert_eq!(html.status(), StatusCode::OK);
    assert_eq!(
        html.headers().get(header::X_FRAME_OPTIONS),
        Some(&HeaderValue::from_static("DENY"))
    );
    assert_eq!(
        html.headers().get(header::X_CONTENT_TYPE_OPTIONS),
        Some(&HeaderValue::from_static("nosniff"))
    );
    assert!(html.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    let body_html = html.text().await.expect("html text");
    assert!(body_html.contains("Fleet Convergence"));
    assert!(body_html.contains("Quarantines"));

    let missing_tok = client
        .get(format!("http://{addr}/ui/api/snapshot"))
        .send()
        .await
        .expect("no token");
    assert_eq!(missing_tok.status(), StatusCode::UNAUTHORIZED);

    let wrong_tok = post_json(
        &client,
        &format!("http://{addr}/ui/api/converge"),
        "wrong-token",
        &json!({ "target_version": "0.45.0" }),
    )
    .await;
    assert_eq!(wrong_tok.status(), StatusCode::UNAUTHORIZED);

    let cross_origin = client
        .get(format!("http://{addr}/ui/api/snapshot"))
        .header(UI_TOKEN_HEADER, "top-secret-ui-token")
        .header(header::ORIGIN, "https://evil.example")
        .send()
        .await
        .expect("cross origin");
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

    let ok_snap = client
        .get(format!("http://{addr}/ui/api/snapshot"))
        .header(UI_TOKEN_HEADER, "top-secret-ui-token")
        .send()
        .await
        .expect("ok snap");
    assert_eq!(ok_snap.status(), StatusCode::OK);
    ui_srv.abort();

    let sock_dir = tempfile::tempdir_in("/tmp").expect("short tmp");
    let sock_path = sock_dir.path().join("forged.sock");
    let u_listener = UnixListener::bind(&sock_path).expect("bind unix");
    let sock_app = app(transport, owner);
    let sock_srv = tokio::spawn(async move {
        let _ = axum::serve(
            u_listener,
            sock_app.into_make_service_with_connect_info::<sw_transport::Connection>(),
        )
        .await;
    });

    let (no_hdr, _) = unix_request(&sock_path, "GET", "/v1/views/updates", &[]).await;
    assert_eq!(no_hdr, StatusCode::FORBIDDEN);

    let (with_origin, _) = unix_request(
        &sock_path,
        "GET",
        "/v1/views/updates",
        &[("X-Sw-API", "1"), ("Origin", "http://localhost")],
    )
    .await;
    assert_eq!(with_origin, StatusCode::FORBIDDEN);

    let (ok_view, _) =
        unix_request(&sock_path, "GET", "/v1/views/updates", &[("X-Sw-API", "1")]).await;
    assert_eq!(ok_view, StatusCode::OK);

    let (ok_ui, _) = unix_request(&sock_path, "GET", "/ui/snapshot", &[("X-Sw-API", "1")]).await;
    assert_eq!(ok_ui, StatusCode::OK);

    sock_srv.abort();
}

#[tokio::test]
async fn s7_6_multi_host_multi_sandbox_convergence_soak() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));
    let (exec, _, conv_state, hooks) = new_hooks(None);
    exec.set_retry_once("host-1");
    exec.set_offline("sb-offline", true);
    exec.set_fail("bundle-bad", "corrupt bundle archive");

    let (_composed, started, _) = compose_daemon(
        dir.path(),
        "soak-primary",
        55,
        &clock,
        allow_all_policy(),
        hooks,
    )
    .await;

    for (id, kind, drv) in [
        ("mac-1", "mac-app", "sparkle"),
        ("cli-1", "cli", "forge"),
        ("web-1", "web-ui", "forge"),
    ] {
        let (k, r, _) = submit_and_settle(
            &started,
            &clock,
            names::UPDATES_CLIENT_REGISTER_V1,
            &format!("soak-reg-{id}"),
            json!({
                "client_id": id,
                "client_kind": kind,
                "version": "0.45.0",
                "platform": "linux-amd64",
                "update_driver": drv,
                "api_version": sw_contract::CONTRACT_VERSION,
            }),
        )
        .await;
        assert_eq!(k, TerminalKind::Succeeded, "register {id}: {r:?}");
    }

    // Phase 1: Wave 3 batch failure trips circuit breaker and triggers rollback.
    let (fk, _, _) = submit_and_settle(
        &started,
        &clock,
        names::FLEET_CONVERGE_V1,
        "soak-conv-fail",
        json!({
            "target_version": "0.46.0",
            "canary_host": "host-canary",
            "gateways": ["gw-1", "gw-2"],
            "hosts": ["host-1", "host-2", "host-3"],
            "bundles": ["bundle-ok", "bundle-bad", "bundle-3"],
            "sandboxes": ["sb-1", "sb-2", "sb-3", "sb-offline"],
            "batch_size": 2,
            "defer_offline": true,
            "max_retries": 1,
        }),
    )
    .await;
    assert_eq!(fk, TerminalKind::Failed);
    assert!(!exec.rollbacks_snapshot().is_empty());

    // Phase 2: Quarantining 0.46.0 blocks further convergence, then clearing allows full 5-wave pass.
    let (qk, qr, _) = submit_and_settle(
        &started,
        &clock,
        names::RELEASE_QUARANTINE_V1,
        "soak-q-set",
        json!({ "version": "0.46.0", "reason": "wave 3 bundle failure" }),
    )
    .await;
    assert_eq!(qk, TerminalKind::Succeeded, "quarantine set: {qr:?}");

    let (bk, _, _) = submit_and_settle(
        &started,
        &clock,
        names::FLEET_CONVERGE_V1,
        "soak-conv-blocked",
        json!({
            "target_version": "0.46.0",
            "canary_host": "host-canary",
            "hosts": ["host-1"],
        }),
    )
    .await;
    assert_eq!(bk, TerminalKind::Failed);

    let (ck, cr, _) = submit_and_settle(
        &started,
        &clock,
        names::RELEASE_QUARANTINE_V1,
        "soak-q-clear",
        json!({ "version": "0.46.0", "reason": "fixed bundle archive", "clear": true }),
    )
    .await;
    assert_eq!(ck, TerminalKind::Succeeded, "quarantine clear: {cr:?}");

    let (sk, sr, op_done) = submit_and_settle(
        &started,
        &clock,
        names::FLEET_CONVERGE_V1,
        "soak-conv-ok",
        json!({
            "target_version": "0.46.0",
            "canary_host": "host-canary",
            "gateways": ["gw-1", "gw-2"],
            "hosts": ["host-1", "host-2", "host-3"],
            "bundles": ["bundle-ok", "bundle-2", "bundle-3"],
            "sandboxes": ["sb-1", "sb-2", "sb-3", "sb-offline"],
            "batch_size": 2,
            "defer_offline": true,
            "max_retries": 1,
        }),
    )
    .await;
    assert_eq!(sk, TerminalKind::Succeeded, "soak converge ok: {sr:?}");
    let expected_waves = json!([
        "canary",
        "gateways",
        "hosts_bundles",
        "sandboxes",
        "clients"
    ]);
    assert_eq!(
        op_done.record.receipts[0].native.get("waves"),
        Some(&expected_waves)
    );
    let updates = raw_view_rows(&started, "updates").await;
    let last_row = updates
        .iter()
        .find(|r| r["current"]["key"] == "converge:last")
        .expect("converge:last row");
    assert_eq!(last_row["current"]["waves_completed"], expected_waves);
    assert_eq!(last_row["current"]["clients_reloaded"], json!(3));
    assert_eq!(last_row["current"]["deferred_count"], json!(1));
    assert_eq!(last_row["current"]["converged_count"], json!(12));
    assert_eq!(conv_state.deferred_list().len(), 1);
    assert_eq!(conv_state.deferred_list()[0].target, "sb-offline");
}

#[tokio::test]
async fn s7_7_default_composition_fails_closed_until_experimental_convergence_enabled() {
    use swd::convergence::{
        ConvergenceExecutor, DefaultConvergenceExecutor, TargetOutcome, reason as conv_reason,
    };

    // Defense-in-depth: DefaultConvergenceExecutor::default() reports disabled and refuses all 4 step methods.
    let disabled_exec = DefaultConvergenceExecutor::default();
    assert!(!disabled_exec.is_enabled());
    let ctx = swd::convergence::StepContext {
        parent: None,
        run: "op_disabled".into(),
        principal: sw_kernel::Principal::Person("example@local".into()),
        delegation: None,
        context: Default::default(),
        channel: None,
        wave: String::new(),
        attempt: 0,
        allow_quarantined: false,
    };
    for outcome in [
        disabled_exec
            .upgrade_host(&ctx, "h1", "0.47.0", None, false)
            .await,
        disabled_exec
            .upgrade_gateway(&ctx, "gw1", "0.47.0", None)
            .await,
        disabled_exec
            .sync_bundle(&ctx, "b1", Some("0.47.0"), None, None, None, false)
            .await,
        disabled_exec
            .upgrade_sandbox(&ctx, "sb1", "0.47.0", None)
            .await,
    ] {
        match outcome {
            TargetOutcome::Failed { reason, .. } => {
                assert_eq!(reason, conv_reason::SW_CONVERGE_DISABLED);
            }
            other => panic!("expected SW_CONVERGE_DISABLED, got {other:?}"),
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(t0()));

    // 1. Default composition (experimental_convergence unset or false, no injected ConvergenceHooks) fails closed.
    for (name, seed, extra_yaml) in [
        ("default-unset", 71u64, ""),
        (
            "explicit-false",
            72u64,
            "updates:\n  experimental_convergence: false\n",
        ),
    ] {
        let (_, started, _) = compose_daemon_with_config(
            dir.path(),
            name,
            seed,
            &clock,
            allow_all_policy(),
            extra_yaml,
            None,
        )
        .await;

        // Register a thin client so we prove empty-target fleet.converge.v1 reloads 0 clients.
        let (rk, rr, _) = submit_and_settle(
            &started,
            &clock,
            names::UPDATES_CLIENT_REGISTER_V1,
            &format!("{name}-reg-client"),
            json!({
                "client_id": "client-1",
                "client_kind": "web-ui",
                "version": "0.46.0",
                "platform": "linux-amd64",
                "update_driver": "forge",
                "api_version": sw_contract::CONTRACT_VERSION,
            }),
        )
        .await;
        assert_eq!(rk, TerminalKind::Succeeded, "register client: {rr:?}");

        // Quarantine 0.47.0 to prove the disabled gate runs BEFORE quarantine checks.
        let (qk, qr, _) = submit_and_settle(
            &started,
            &clock,
            names::RELEASE_QUARANTINE_V1,
            &format!("{name}-quarantine"),
            json!({ "version": "0.47.0", "reason": "test quarantine" }),
        )
        .await;
        assert_eq!(qk, TerminalKind::Succeeded, "quarantine: {qr:?}");

        let (hk, hr, _) = submit_and_settle(
            &started,
            &clock,
            names::HOST_UPGRADE_V1,
            &format!("{name}-host-upgrade"),
            json!({ "target_version": "0.47.0" }),
        )
        .await;
        assert_eq!(hk, TerminalKind::Failed);
        assert_eq!(hr.as_deref(), Some("SW_CONVERGE_DISABLED"));

        let (bk, br, _) = submit_and_settle(
            &started,
            &clock,
            names::BUNDLE_SYNC_V1,
            &format!("{name}-bundle-sync"),
            json!({ "bundle": "acme-core", "version": "1.2.0" }),
        )
        .await;
        assert_eq!(bk, TerminalKind::Failed);
        assert_eq!(br.as_deref(), Some("SW_CONVERGE_DISABLED"));

        // Empty target lists (gateways/hosts/bundles/sandboxes all empty, no canary_host):
        // must still fail closed with SW_CONVERGE_DISABLED and reload 0 clients.
        let (fk, fr, _) = submit_and_settle(
            &started,
            &clock,
            names::FLEET_CONVERGE_V1,
            &format!("{name}-fleet-empty"),
            json!({ "target_version": "0.47.0" }),
        )
        .await;
        assert_eq!(fk, TerminalKind::Failed);
        assert_eq!(fr.as_deref(), Some("SW_CONVERGE_DISABLED"));

        let rows = view_rows(&started, "updates").await;
        assert!(
            rows.iter()
                .all(|r| r.get("key").and_then(Value::as_str) != Some("converge:last")),
            "converge:last must not be written when convergence is disabled: {rows:?}"
        );
        let client_row = rows
            .iter()
            .find(|r| r.get("key").and_then(Value::as_str) == Some("client:client-1"))
            .expect("registered client row");
        assert_eq!(
            client_row.get("reload_requested"),
            Some(&json!(false)),
            "client must not be reloaded when convergence is disabled: {client_row:?}"
        );
    }

    // 2. Explicit updates.experimental_convergence: true enables DefaultConvergenceExecutor.
    let (_, enabled_started, _) = compose_daemon_with_config(
        dir.path(),
        "explicit-true",
        73,
        &clock,
        allow_all_policy(),
        "updates:\n  experimental_convergence: true\n",
        None,
    )
    .await;

    let (hk, hr, _) = submit_and_settle(
        &enabled_started,
        &clock,
        names::HOST_UPGRADE_V1,
        "enabled-host-upgrade",
        json!({ "target_version": "0.47.0", "host": "host-1" }),
    )
    .await;
    assert_eq!(hk, TerminalKind::Succeeded, "host upgrade: {hr:?}");

    let (bk, br, _) = submit_and_settle(
        &enabled_started,
        &clock,
        names::BUNDLE_SYNC_V1,
        "enabled-bundle-sync",
        json!({ "bundle": "acme-core", "version": "1.2.0" }),
    )
    .await;
    assert_eq!(bk, TerminalKind::Succeeded, "bundle sync: {br:?}");

    let (fk, fr, _) = submit_and_settle(
        &enabled_started,
        &clock,
        names::FLEET_CONVERGE_V1,
        "enabled-fleet-converge",
        json!({
            "target_version": "0.47.0",
            "canary_host": "host-canary",
            "hosts": ["host-1"],
        }),
    )
    .await;
    assert_eq!(fk, TerminalKind::Succeeded, "fleet converge: {fr:?}");
    let rows = view_rows(&enabled_started, "updates").await;
    assert!(
        rows.iter()
            .any(|r| r.get("key").and_then(Value::as_str) == Some("converge:last")),
        "converge:last row expected when experimental_convergence is enabled"
    );
}
