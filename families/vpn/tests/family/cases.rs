//! Behavioural tests for the Multi-VPN and Split-Tunnel Gateway family (`sw-family-vpn`):
//! capability descriptor completeness, `vpn.mode` (`none` / `external` / `managed`), and
//! typed reachability conditions (`gateway.reach.v1` / `host.reach.v1`) emitted by
//! `vpn.observe.v1`.
use crate::world;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, Daemon, DriverConfig};
use sw_family_vpn::{
    ModeOptions, Settings, StoredProfileRow, TargetProber, VpnDriver, VpnMfaMode, VpnMode,
    VpnRoutingMode, register, register_with_conditions, register_with_options,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityName, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, Principal,
    RngIds, Submitted, TerminalKind, ViewRequest,
};
use world::{World, locked};

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "vpn.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

fn person() -> Principal {
    Principal::Person("m@host".into())
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: person(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("capability"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn accepted(daemon: &Daemon, req: Intent) -> OperationId {
    match daemon.submit(req).await.expect("submit") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected accepted, got {other:?}"),
    }
}

const COMMIT_WAIT: Duration = Duration::from_secs(10);

async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
    tokio::time::timeout(COMMIT_WAIT, changes.changed())
        .await
        .unwrap_or_else(|_| panic!("{what}: no commit within {COMMIT_WAIT:?}"))
        .expect("the feed");
}

async fn first_read(daemon: &Daemon, id: OperationId) -> (TerminalKind, String) {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if let Some(result) = read.record.result {
            let reason = result
                .error
                .map(|e| e.reason.to_string())
                .unwrap_or_default();
            return (result.state, reason);
        }
        committed(&mut changes, &format!("{id} never read")).await;
    }
    panic!("{id} never read");
}

async fn view(daemon: &Daemon, name: &str) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: name.into(),
            operation: None,
            budget: Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("view")
        .rows
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
}

fn rig_with_options(options: ModeOptions) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let world = Arc::new(World::default());
    let reach = world::reach(&world);
    let mut composer = Composer::new();
    register_with_options(&mut composer, Settings { follow: false }, reach, options)
        .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(14)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the daemon opens");
    Rig { _dir: dir, daemon }
}

/// Every capability the family registers describes itself: a short summary, a use_when,
/// an example its input schema takes, and every argument its schema names, and no other.
#[test]
fn every_capability_describes_itself_with_an_example_its_schema_takes() {
    let world = Arc::new(World::default());
    let mut composer = Composer::new();
    register(
        &mut composer,
        Settings { follow: false },
        world::reach(&world),
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut seen = BTreeSet::new();
    let mut problems = Vec::new();
    for decl in composition
        .registry
        .decls()
        .filter(|d| !d.name.as_str().starts_with("kernel."))
    {
        let name = decl.name.as_str().to_owned();
        let d = &decl.describe;
        if d.summary.trim().is_empty() || d.summary.len() > 110 {
            problems.push(format!("{name}: summary {:?}", d.summary));
        }
        if d.use_when.is_none() {
            problems.push(format!("{name}: no use_when"));
        }
        if d.prerequisites.len() > 1 {
            problems.push(format!("{name}: more than one prerequisite"));
        }
        match &d.example {
            None => problems.push(format!("{name}: no example")),
            Some(example) => {
                if let Err(why) = decl.input.check(example) {
                    problems.push(format!("{name}: its example fails its schema: {why}"));
                }
            }
        }
        let properties: BTreeSet<String> = decl
            .input
            .value()
            .get("properties")
            .and_then(Value::as_object)
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default();
        let described: BTreeSet<String> = d.arguments.keys().cloned().collect();
        if properties != described {
            problems.push(format!(
                "{name}: schema names {properties:?}, descriptor {described:?}"
            ));
        }
        seen.insert(name);
    }
    assert!(problems.is_empty(), "{problems:#?}");
    for capability in [
        "vpn.observe.v1",
        "vpn.profiles.observe.v1",
        "vpn.profiles.discover.v1",
        "vpn.profile.upsert.v1",
        "vpn.profile.delete.v1",
        "vpn.profile.connect.v1",
        "vpn.profile.disconnect.v1",
        "vpn.profile.log.v1",
        "vpn.profile.switch-default.v1",
        "vpn.gateway.reconcile.v1",
        "vpn.gateway.verify.v1",
        "vpn.packs.observe.v1",
    ] {
        assert!(seen.contains(capability), "{capability} was not registered");
    }
    assert_eq!(seen.len(), 12, "unexpected extra capabilities: {seen:?}");
}

#[derive(Debug)]
struct FakeProber(BTreeMap<String, Result<(), String>>);

impl TargetProber for FakeProber {
    fn probe(&self, target: &str) -> Result<(), String> {
        self.0
            .get(target)
            .cloned()
            .unwrap_or_else(|| Err("unknown target".into()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mode_none_reports_direct_networking_without_gateway() {
    let rig = rig_with_options(ModeOptions {
        mode: VpnMode::None,
        ..ModeOptions::default()
    });
    let daemon = &rig.daemon;
    let obs = accepted(daemon, intent("obs-none", "vpn.observe.v1", json!({}))).await;
    let (state, reason) = first_read(daemon, obs).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let vpn_rows = view(daemon, "vpn").await;
    let placement = vpn_rows
        .iter()
        .find(|r| r["current"]["kind"] == "placement")
        .expect("placement row");
    assert_eq!(placement["current"]["placement"]["mode"], "none");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mode_external_probes_targets_into_vpn_view() {
    let mut results = BTreeMap::new();
    results.insert("db.internal:5432".into(), Ok(()));
    results.insert("git.internal:443".into(), Err("connection refused".into()));
    let rig = rig_with_options(ModeOptions {
        mode: VpnMode::External,
        probe_targets: vec!["db.internal:5432".into(), "git.internal:443".into()],
        prober: Arc::new(FakeProber(results)),
    });
    let daemon = &rig.daemon;
    let obs = accepted(daemon, intent("obs-ext", "vpn.observe.v1", json!({}))).await;
    let (state, reason) = first_read(daemon, obs).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let vpn_rows = view(daemon, "vpn").await;
    let placement = vpn_rows
        .iter()
        .find(|r| r["current"]["kind"] == "placement")
        .expect("placement row");
    assert_eq!(placement["current"]["placement"]["mode"], "external");
    assert_eq!(
        placement["current"]["placement"]["external"]["state"],
        "unreachable"
    );
}

#[derive(Debug)]
struct FakeConditionEmitter;

impl sw_family_vpn::ConditionEmitter for FakeConditionEmitter {
    fn gateway_reach(
        &self,
        scope: &str,
        gateway: &str,
        service: &str,
        connected: bool,
        health_ok: bool,
        _at: jiff::Timestamp,
        detail: &str,
    ) -> Option<Value> {
        Some(json!({
            "scope": scope,
            "condition": {
                "type": "gateway.reach.v1",
                "arguments": {"gateway": gateway, "service": service},
                "digest": format!("gw:{scope}:{gateway}:{service}"),
                "scope": scope,
            },
            "holds": if connected && health_ok { "true" } else { "false" },
            "detail": detail,
        }))
    }

    fn host_reach(
        &self,
        mode: &str,
        target: &str,
        holds: bool,
        _at: jiff::Timestamp,
        detail: &str,
    ) -> Option<Value> {
        Some(json!({
            "scope": "default",
            "condition": {
                "type": "host.reach.v1",
                "arguments": {"host": "local", "target": target},
                "digest": format!("host:{mode}:{target}"),
                "scope": "default",
            },
            "holds": if holds { "true" } else { "false" },
            "detail": detail,
        }))
    }
}

fn rig_with_conditions(
    options: ModeOptions,
    seed_connected: bool,
    pre_fold_conditions: bool,
) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let world = Arc::new(World::default());
    if seed_connected {
        locked(&world.profiles).insert(
            "work".into(),
            StoredProfileRow {
                id: "work".into(),
                driver: VpnDriver::OpenVpn,
                placement: "userspace".into(),
                default: true,
                state: "connected".into(),
                switched_off: false,
                enabled: true,
                routing_mode: VpnRoutingMode::SplitGateway,
                remote: Some("vpn.example.com:1194".into()),
                protocol: Some("udp".into()),
                domains: vec!["corp.example.com".into()],
                routes: Vec::new(),
                dns: Vec::new(),
                synthetic_prefix: None,
                socks_addr: None,
                http_addr: None,
                mfa_mode: VpnMfaMode::OtpPrompt,
                otp_binding: None,
                password_binding: None,
                has_config_file: true,
                has_credentials: true,
                username: Some("alice".into()),
                attempt_id: None,
                challenge_prompt: None,
                problem: None,
                local_routing_state: None,
                local_routing_problem: None,
                phase: None,
                phase_since: None,
                problem_code: None,
                next_action: None,
            },
        );
        *locked(&world.default_profile) = "work".into();
    }
    let reach = world::reach(&world);
    let mut composer = Composer::new();
    if pre_fold_conditions {
        composer.fold(sw_kernel::ViewDecl::new(
            FoldSpec {
                view: sw_family_vpn::CONDITIONS_VIEW.into(),
                key: "/condition/digest".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            sw_kernel::CapabilityName::new("vpn.profiles.observe.v1").expect("capability name"),
            "/conditions",
        ));
    }
    register_with_conditions(
        &mut composer,
        Settings { follow: false },
        reach,
        options,
        Arc::new(FakeConditionEmitter),
    )
    .expect("the family registers with conditions");
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(14)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the daemon opens");
    Rig { _dir: dir, daemon }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_observe_publishes_gateway_and_host_reach_conditions_when_conditions_view_is_folded() {
    // 1. Managed mode publishes gateway.reach.v1 holding true when a stored profile is connected.
    for pre_fold in [true, false] {
        let managed = rig_with_conditions(ModeOptions::default(), true, pre_fold);
        let obs = accepted(
            &managed.daemon,
            intent("obs-cond-managed", "vpn.observe.v1", json!({})),
        )
        .await;
        let (state, reason) = first_read(&managed.daemon, obs).await;
        assert_eq!(state, TerminalKind::Succeeded, "{reason}");
        let cond_rows = view(&managed.daemon, "conditions").await;
        let gw = cond_rows
            .iter()
            .find(|r| r["current"]["condition"]["type"] == "gateway.reach.v1")
            .expect("gateway.reach.v1 condition row");
        assert_eq!(gw["current"]["holds"], "true");
        assert_eq!(gw["current"]["condition"]["arguments"]["service"], "work");
    }

    // 2. External mode publishes host.reach.v1 per probe target.
    let mut results = BTreeMap::new();
    results.insert("db.internal:5432".into(), Ok(()));
    results.insert("git.internal:443".into(), Err("refused".into()));
    let external = rig_with_conditions(
        ModeOptions {
            mode: VpnMode::External,
            probe_targets: vec!["db.internal:5432".into(), "git.internal:443".into()],
            prober: Arc::new(FakeProber(results)),
        },
        false,
        true,
    );
    let obs = accepted(
        &external.daemon,
        intent("obs-cond-ext", "vpn.observe.v1", json!({})),
    )
    .await;
    let (state, reason) = first_read(&external.daemon, obs).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let cond_rows = view(&external.daemon, "conditions").await;
    assert_eq!(cond_rows.len(), 2);
    let db = cond_rows
        .iter()
        .find(|r| r["current"]["condition"]["arguments"]["target"] == "db.internal:5432")
        .expect("db host.reach.v1 row");
    assert_eq!(db["current"]["condition"]["type"], "host.reach.v1");
    assert_eq!(db["current"]["holds"], "true");
    let git = cond_rows
        .iter()
        .find(|r| r["current"]["condition"]["arguments"]["target"] == "git.internal:443")
        .expect("git host.reach.v1 row");
    assert_eq!(git["current"]["holds"], "false");

    // 3. None mode publishes host.reach.v1 holding true for direct networking.
    let none = rig_with_conditions(
        ModeOptions {
            mode: VpnMode::None,
            ..ModeOptions::default()
        },
        false,
        false,
    );
    let obs = accepted(
        &none.daemon,
        intent("obs-cond-none", "vpn.observe.v1", json!({})),
    )
    .await;
    let (state, reason) = first_read(&none.daemon, obs).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let cond_rows = view(&none.daemon, "conditions").await;
    assert_eq!(cond_rows.len(), 1);
    assert_eq!(
        cond_rows[0]["current"]["condition"]["type"],
        "host.reach.v1"
    );
    assert_eq!(cond_rows[0]["current"]["holds"], "true");
}
