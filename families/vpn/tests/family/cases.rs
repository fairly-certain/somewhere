//! The work VPN family through core's real driver loop, over a fake native gateway behind
//! the HTTP client for Unix sockets, a scripted process runner standing in for the CLI,
//! `sw-vpnd` over Tailscale SSH and `tailscale` itself, and a host in memory: the
//! checklist reads every step of the placement and the switch; setup fixes what the CLI
//! fixes, asks the person for a root step at the terminal and settles it only once its check
//! holds, and stops at a step only the person can fix; a rule change reconciles; the switch
//! turns the gateway; and a connect forwards one code once and never stores it.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{
    Clock, HttpRequest, HttpResponse, ManualClock, ProcessError, ProcessOutput, ProcessRequest,
    ProcessRunner, UnixHttp,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_vpn::setup::{Step, StepReading};
use sw_family_vpn::{
    Gateway, Host, HostSteps, ModeOptions, NativeGateway, Placement, Reach, RemoteGateway,
    RootWork, Settings, StepError, TargetProber, VpnMode, register, register_with_options,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, EffectFuture, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationIntent,
    OperationState, Principal, RngIds, Secret, Submitted, TerminalKind, ViewRequest,
};

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The outside world: the gateway's state, the steps the CLI finds holding, and every
/// command the family ran.
#[derive(Debug, Default)]
struct World {
    state: Mutex<String>,
    rules: Mutex<Vec<String>>,
    held: Mutex<BTreeSet<String>>,
    commands: Mutex<Vec<ProcessRequest>>,
    codes: Mutex<Vec<String>>,
    off: Mutex<bool>,
}

fn status(state: &str) -> Value {
    let mut status = json!({"protocol": 1, "desired_connected": true, "state": state, "work_access": "not-verified"});
    if state == "needs-code" {
        status["attempt_id"] = json!("req-1");
    }
    status
}

impl World {
    fn rules(&self) -> Value {
        json!({
            "proxy_domains": *locked(&self.rules),
            "direct_domains": [],
            "dns_domains": [],
            "routes": ["10.20.0.0/16"],
            "synthetic_prefix": "100.64.100.0/22",
            "direct_dns_server": "1.1.1.1",
            "dns_address": "100.64.0.1",
        })
    }

    /// One control request, as the native gateway and `sw-vpnd request` answer it.
    fn control(&self, request: &Value) -> Value {
        let mut state = locked(&self.state);
        let error = match request["action"].as_str().unwrap_or_default() {
            "connect" => {
                *state = "needs-code".into();
                ""
            }
            "code" if request["attempt_id"] == "req-1" => {
                locked(&self.codes).push(request["code"].as_str().unwrap_or_default().into());
                *state = "connected".into();
                ""
            }
            "code" => {
                "authentication request is stale; refresh status before entering a fresh code"
            }
            "off" => {
                *state = "off".into();
                ""
            }
            "on" => {
                *state = "needs-code".into();
                ""
            }
            _ => "",
        };
        json!({"error": error, "status": status(&state)})
    }
}

fn answer(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }
}

/// The native gateway's HTTP API.
#[derive(Debug)]
struct NativeApi(Arc<World>);

impl UnixHttp for NativeApi {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let world = &self.0;
        let body: Value = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        let reply = match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/v1/control") => answer(200, world.control(&body)),
            ("GET", "/v1/health") => answer(
                200,
                json!({"services": {"sw-vpnd": "active"}, "tunnel": "up", "vpn_dns": "ok", "problems": []}),
            ),
            ("GET", "/v1/rules") => answer(200, world.rules()),
            ("POST", "/v1/rules") => {
                let args: Vec<String> =
                    serde_json::from_value(body["args"].clone()).unwrap_or_default();
                if let [action, name] = args.as_slice() {
                    let mut rules = locked(&world.rules);
                    match action.as_str() {
                        "add" if !rules.contains(name) => rules.push(name.clone()),
                        "remove" => rules.retain(|r| r != name),
                        _ => {}
                    }
                }
                answer(200, world.rules())
            }
            _ => answer(404, json!("not found")),
        };
        Box::pin(async move { Ok(reply) })
    }
}

fn output(status: i32, stdout: &str) -> ProcessOutput {
    ProcessOutput {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
        truncated: 0,
    }
}

/// Fake [`HostSteps`] over [`World`].
#[derive(Debug)]
struct FakeSteps(Arc<World>);

impl HostSteps for FakeSteps {
    fn check<'a>(
        &'a self,
        step: Step,
        _gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<StepReading, StepError>> {
        let holds = locked(&self.0.held).contains(step.slug());
        Box::pin(async move {
            Ok(StepReading {
                holds,
                detail: if holds { "holds" } else { "missing" }.into(),
                fix: None,
            })
        })
    }

    fn fix<'a>(
        &'a self,
        step: Step,
        _gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<(), StepError>> {
        locked(&self.0.commands).push(ProcessRequest {
            program: "host-steps".into(),
            args: vec!["vpn".into(), "fix".into(), step.slug().into()],
            stdin: None,
            timeout: jiff::SignedDuration::from_secs(1),
            output_cap: 1,
        });
        locked(&self.0.held).insert(step.slug().to_owned());
        Box::pin(async move { Ok(()) })
    }

    fn root<'a>(
        &'a self,
        step: Step,
        _gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<RootWork, StepError>> {
        locked(&self.0.commands).push(ProcessRequest {
            program: "host-steps".into(),
            args: vec!["vpn".into(), "root".into(), step.slug().into()],
            stdin: None,
            timeout: jiff::SignedDuration::from_secs(1),
            output_cap: 1,
        });
        Box::pin(async move {
            Ok(RootWork {
                account: "example".into(),
                purpose: "Forge installs the work VPN's root helper.".into(),
            })
        })
    }

    fn machine(&self) -> EffectFuture<'_, Result<Value, StepError>> {
        Box::pin(async move {
            Ok(json!({
                "provider": "gcp",
                "project": "forge-work-vpn",
                "zone": "europe-west2-a",
                "state": "running",
            }))
        })
    }

    fn upgrade<'a>(&'a self, _binary: &'a str) -> EffectFuture<'a, Result<Value, StepError>> {
        Box::pin(async move { Ok(json!({"upgraded": true})) })
    }
}

/// `sw-vpnd` over Tailscale SSH and `tailscale` itself.
#[derive(Debug)]
struct Runner(Arc<World>);

impl ProcessRunner for Runner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let world = &self.0;
        locked(&world.commands).push(request.clone());
        let program = request.program.display().to_string();
        let args: Vec<&str> = request.args.iter().map(String::as_str).collect();
        let reply = match (program.as_str(), args.as_slice()) {
            ("tailscale", ["ssh", _, _, "request"]) => {
                let body: Value =
                    serde_json::from_slice(request.stdin.as_deref().unwrap_or_default())
                        .unwrap_or_default();
                Ok(output(0, &world.control(&body).to_string()))
            }
            ("tailscale", ["ssh", _, _, "health"]) => Ok(output(0, r#"{"problems":[]}"#)),
            ("tailscale", ["ssh", _, _, "rules"]) => Ok(output(0, &world.rules().to_string())),
            ("tailscale", ["debug", "prefs"]) => Ok(output(0, r#"{"CorpDNS":true}"#)),
            ("tailscale", ["set", accept]) => {
                *locked(&world.off) = *accept == "--accept-dns=false";
                Ok(output(0, ""))
            }
            (program, _) => Err(ProcessError::Spawn {
                program: program.to_owned(),
                message: "No such file or directory".into(),
            }),
        };
        Box::pin(async move { reply })
    }
}

#[derive(Debug)]
struct Computer {
    placement: Placement,
    off: Mutex<bool>,
}

impl Host for Computer {
    fn placement(&self) -> Result<Placement, String> {
        Ok(self.placement)
    }

    fn switched_off(&self) -> bool {
        *locked(&self.off)
    }

    fn record_switch(&self, off: bool) -> Result<(), String> {
        *locked(&self.off) = off;
        Ok(())
    }
}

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

struct Rig {
    dir: tempfile::TempDir,
    daemon: Daemon,
    world: Arc<World>,
}

/// What the family reaches under `placement`, over the fakes of `world`.
fn reach(
    placement: Placement,
    guards: bool,
    dir: &tempfile::TempDir,
    world: &Arc<World>,
    clock: Arc<ManualClock>,
) -> Reach {
    let runner: Arc<dyn ProcessRunner> = Arc::new(Runner(world.clone()));
    let gateway = match placement {
        Placement::Native | Placement::Userspace => Some(Gateway::Native(NativeGateway {
            socket: dir.path().join("control.sock"),
            http: Arc::new(NativeApi(world.clone())),
        })),
        Placement::Remote => Some(Gateway::Remote(RemoteGateway {
            target: sw_family_vpn::REMOTE_TARGET.into(),
            runner: runner.clone(),
        })),
        Placement::Local => None,
    };
    Reach {
        placement,
        gateway,
        runner,
        clock,
        host: Arc::new(Computer {
            placement,
            off: Mutex::new(false),
        }),
        steps: Some(Arc::new(FakeSteps(world.clone()))),
        guards,
        contract_version: 8,
        profiles: std::collections::BTreeMap::new(),
        default_vpn: "work".into(),
        multi_gateway: None,
        profile_store: None,
        secrets: None,
        gateway_controller: None,
        pack_source: None,
    }
}

fn rig(placement: Placement, held: &[&str]) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let world = Arc::new(World::default());
    *locked(&world.state) = "connected".into();
    locked(&world.rules).push("corp.example.com".into());
    locked(&world.held).extend(held.iter().map(|s| (*s).to_owned()));
    let reach = reach(placement, false, &dir, &world, clock.clone());
    let mut composer = Composer::new();
    register(&mut composer, Settings { follow: true }, reach).expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock;
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(14)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig { dir, daemon, world }
}

fn person() -> Principal {
    "example@gate".parse().expect("a principal")
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: person(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

/// The settled result of `id`: its terminal kind, its reason and its output.
async fn settled(daemon: &Daemon, id: OperationId) -> (TerminalKind, String, Value) {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if let (OperationState::Settled(_), Some(result)) = (read.record.state, read.record.result)
        {
            let reason = result
                .error
                .as_ref()
                .map(|e| e.reason.to_string())
                .unwrap_or_default();
            return (result.state, reason, Value::Object(result.output));
        }
        committed(&mut changes, &format!("{id} never settled")).await;
    }
    let read = daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded");
    panic!(
        "{id} never settled: {:?} {:#?}",
        read.record.state,
        read.journal
            .iter()
            .map(|e| format!("{:?}", e.body))
            .collect::<Vec<_>>()
    );
}

/// The first read of a recurring read `id`, which reads again on its schedule and never
/// settles until it is cancelled.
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

/// The child of `parent` keyed `key` once it waits on a person at `attempt`.
async fn asking_child(
    daemon: &Daemon,
    parent: OperationId,
    key: &str,
    attempt: u32,
) -> (OperationId, sw_kernel::Interaction) {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon
            .operation(parent)
            .await
            .expect("a read")
            .expect("recorded");
        if let Some(id) = read
            .record
            .children
            .iter()
            .find(|c| c.key.as_str() == key)
            .and_then(|c| c.id)
        {
            let child = daemon
                .operation(id)
                .await
                .expect("a read")
                .expect("recorded");
            if let Some(state) = &child.record.interaction
                && state.open()
                && state.attempt.get() == attempt
            {
                return (id, state.raised.clone());
            }
        }
        committed(&mut changes, &format!("{key} never asked")).await;
    }
    panic!("{key} never asked");
}

async fn view(daemon: &Daemon, name: &str) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: name.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the View")
        .rows
}

async fn deliver_answer(daemon: &Daemon, id: OperationId, attempt: u32, code: Option<&str>) {
    daemon
        .deliver(
            id,
            OperationIntent::Answer {
                key: IntentKey::new(format!("attempt-{attempt}")).expect("a key"),
                reply: None,
                code: code.map(|c| Secret::new(c.into())),
            },
            person(),
        )
        .await
        .expect("the answer is taken");
}

fn cli_calls(world: &World, verb: &str) -> Vec<String> {
    locked(&world.commands)
        .iter()
        .filter(|c| c.program.display().to_string() == "host-steps")
        .filter(|c| c.args.get(1).map(String::as_str) == Some(verb))
        .filter_map(|c| c.args.get(2).cloned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_checklist_reads_each_step_and_setup_fixes_asks_at_the_terminal_and_settles_on_its_check()
 {
    let rig = rig(Placement::Native, &["rename", "gateway-agent"]);
    let daemon = &rig.daemon;
    let check = accepted(
        daemon,
        intent(
            "check-1",
            "readiness.check.vpn.v1",
            json!({"subject": "vpn"}),
        ),
    )
    .await;
    let (state, reason) = first_read(daemon, check).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let rows = view(daemon, "readiness").await;
    let steps: Vec<(String, bool)> = rows
        .iter()
        .map(|r| {
            (
                r["current"]["step"].as_str().unwrap_or_default().to_owned(),
                r["current"]["holds"] == true,
            )
        })
        .collect();
    let mut ordered = steps.clone();
    ordered.sort_by_key(|(step, _)| {
        rows.iter()
            .find(|r| r["current"]["step"] == step.as_str())
            .and_then(|r| r["current"]["order"].as_u64())
    });
    assert_eq!(
        ordered,
        [
            ("profile", false),
            ("rename", true),
            ("root helper", false),
            ("gateway agent", true),
            ("gateway", true),
            ("placement", true),
            ("split DNS", false),
            ("switch", true),
        ]
        .map(|(s, h)| (s.to_owned(), h))
    );
    let profile = rows
        .iter()
        .find(|r| r["current"]["step"] == "profile")
        .expect("profile");
    assert_eq!(profile["current"]["fix"]["capability"], "vpn.setup.v1");
    let gateway = rows
        .iter()
        .find(|r| r["current"]["step"] == "gateway")
        .expect("gateway");
    assert_eq!(
        gateway["current"]["detail"],
        "running on this computer at 100.64.0.1; VPN connected"
    );

    let setup = accepted(daemon, intent("setup-1", "vpn.setup.v1", json!({}))).await;
    let (child, asked) = asking_child(daemon, setup, "root-helper", 1).await;
    assert_eq!(asked.kind, sw_kernel::InteractionKind::LocalAdminPassword);
    assert_eq!(asked.subject, "vpn-setup:root-helper");
    assert_eq!(asked.place, sw_kernel::Place::Terminal);
    assert_eq!(asked.account.as_deref(), Some("example"));
    assert!(
        asked.purpose.contains("sw vpn setup --privileged"),
        "{}",
        asked.purpose
    );
    // An answer the check does not bear out is asked again, as the next attempt.
    deliver_answer(daemon, child, 1, None).await;
    let (_, again) = asking_child(daemon, setup, "root-helper", 2).await;
    assert!(
        again.purpose.starts_with("The step did not hold"),
        "{}",
        again.purpose
    );
    // forge vpn setup --privileged runs the step's sudo path here, then answers.
    locked(&rig.world.held).insert("root-helper".into());
    deliver_answer(daemon, child, 2, None).await;
    let (state, reason, out) = settled(daemon, setup).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let names: Vec<&str> = out["machine"]["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .filter_map(|s| s["step"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "profile",
            "rename",
            "root helper",
            "gateway agent",
            "gateway",
            "placement",
            "split DNS"
        ]
    );
    assert_eq!(cli_calls(&rig.world, "fix"), ["profile", "split-dns"]);
    assert_eq!(
        cli_calls(&rig.world, "root"),
        ["root-helper", "root-helper"]
    );
}

/// One setup asks the checklist for no more reads than its source budget holds after its
/// first read, under every placement, whatever order the reads and the settles interleave
/// in: each Operation a setup settles whose capability triggers the checklist may find the
/// read waiting and take a token. When setup's step children triggered it, a native setup
/// with resolver guards asked for nine reads of a budget of four, and the read after the
/// last fix waited half a minute for a token.
#[test]
fn one_setup_asks_the_checklist_for_no_more_reads_than_its_budget_holds() {
    for (placement, guards) in [
        (Placement::Native, true),
        (Placement::Native, false),
        (Placement::Remote, false),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let clock = Arc::new(ManualClock::new(
            "2026-11-08T09:00:00Z".parse().expect("an instant"),
        ));
        let world = Arc::new(World::default());
        let mut composer = Composer::new();
        register(
            &mut composer,
            Settings { follow: false },
            reach(placement, guards, &dir, &world, clock),
        )
        .expect("the family registers");
        let composition = composer.compose(1).expect("the composition");
        let registry = &composition.registry;
        let check = registry
            .get(&sw_kernel::CapabilityName::new("readiness.check.vpn.v1").expect("a name"))
            .expect("the checklist");
        let capacity = check
            .schedule
            .as_ref()
            .expect("a recurring read")
            .budget
            .capacity;
        // A setup settles itself and one child per step it planned.
        let settles: Vec<String> = registry
            .decls()
            .map(|d| d.name.as_str().to_owned())
            .filter(|n| n.starts_with("vpn.setup."))
            .collect();
        let triggering = settles
            .iter()
            .filter(|n| check.triggered_by.iter().any(|t| t.as_str() == n.as_str()))
            .count();
        assert!(
            u32::try_from(triggering).expect("a count") < capacity,
            "{placement:?}: one setup triggers {triggering} reads of a budget of {capacity}, \
             which its first read shares"
        );
        assert!(
            check
                .triggered_by
                .iter()
                .any(|t| t.as_str() == "vpn.setup.v1"),
            "{placement:?}: a finished setup reads the checklist again"
        );
    }
}

/// With the clock standing still, so the budget never refills and no read falls due on its
/// schedule, the checklist shows every step setup fixed holding once setup settles: the
/// read setup's settlement triggers had a token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_setup_shows_on_the_checklist_while_the_clock_stands_still() {
    let rig = rig(Placement::Native, &["rename", "gateway-agent"]);
    let daemon = &rig.daemon;
    let holding = |rows: &[Value]| {
        rows.iter()
            .filter(|r| r["current"]["holds"] == true)
            .count()
    };
    let check = accepted(
        daemon,
        intent(
            "check-1",
            "readiness.check.vpn.v1",
            json!({"subject": "vpn"}),
        ),
    )
    .await;
    let (state, reason) = first_read(daemon, check).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let mut rows = view(daemon, "readiness").await;
    assert!(holding(&rows) < rows.len(), "the first read: {rows:#?}");

    let setup = accepted(daemon, intent("setup-1", "vpn.setup.v1", json!({}))).await;
    let (child, _) = asking_child(daemon, setup, "root-helper", 1).await;
    locked(&rig.world.held).insert("root-helper".into());
    deliver_answer(daemon, child, 1, None).await;
    let (state, reason, _) = settled(daemon, setup).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        rows = view(daemon, "readiness").await;
        if holding(&rows) == rows.len() {
            return;
        }
        committed(
            &mut changes,
            &format!("after setup the checklist still reads {rows:#?}"),
        )
        .await;
    }
    panic!("after setup the checklist still reads {rows:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_only_the_person_can_fix_stops_setup_and_the_cloud_gateway_reads_through_forge_vpnd()
{
    let rig = rig(Placement::Remote, &[]);
    let daemon = &rig.daemon;
    let setup = accepted(daemon, intent("setup-1", "vpn.setup.v1", json!({}))).await;
    let (state, reason, _) = settled(daemon, setup).await;
    assert_eq!(state, TerminalKind::Failed);
    assert_eq!(reason, "SW_CHILD_FAILED");
    let read = daemon
        .operation(setup)
        .await
        .expect("a read")
        .expect("recorded");
    let child = read.record.children[0].id.expect("dispatched");
    assert_eq!(
        read.record.children.len(),
        1,
        "nothing after the stopped step"
    );
    let (_, reason, _) = settled(daemon, child).await;
    assert_eq!(reason, "SW_VPN_SETUP_STOPPED");
    assert!(cli_calls(&rig.world, "fix").is_empty());

    let observe = accepted(daemon, intent("observe-1", "vpn.observe.v1", json!({}))).await;
    let (state, reason) = first_read(daemon, observe).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let rows = view(daemon, "vpn").await;
    let kinds: BTreeSet<&str> = rows.iter().filter_map(|r| r["key"].as_str()).collect();
    assert_eq!(kinds, BTreeSet::from(["gateway", "placement", "switch"]));
    let gateway = rows
        .iter()
        .find(|r| r["key"] == "gateway")
        .expect("gateway");
    assert_eq!(
        gateway["current"]["gateway"]["infrastructure"]["state"],
        "running"
    );
    assert_eq!(gateway["current"]["gateway"]["vpn"]["state"], "connected");
    let switch = rows.iter().find(|r| r["key"] == "switch").expect("switch");
    assert_eq!(switch["current"]["switch"]["state"], "on");
    let ssh: Vec<String> = locked(&rig.world.commands)
        .iter()
        .filter(|c| {
            c.program.display().to_string() == "tailscale"
                && c.args.first().map(String::as_str) == Some("ssh")
        })
        .map(|c| c.args[1].clone())
        .collect();
    assert!(
        ssh.iter().all(|t| t == "root@sw-work-vpn.example.ts.net"),
        "{ssh:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_change_reconciles_the_switch_turns_the_gateway_and_a_code_goes_once() {
    let rig = rig(Placement::Native, &[]);
    let daemon = &rig.daemon;
    let add = accepted(
        daemon,
        intent(
            "rule-1",
            "vpn.rule.change.v1",
            json!({"action": "add", "name": "example.com"}),
        ),
    )
    .await;
    let (state, reason, out) = settled(daemon, add).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    assert!(
        out["machine"]["proxy_domains"]
            .as_array()
            .expect("rules")
            .contains(&json!("example.com"))
    );
    assert!(
        out["machine"]["next_step"]
            .as_str()
            .expect("next step")
            .contains("100.64.0.1")
    );
    let again = accepted(
        daemon,
        intent(
            "rule-2",
            "vpn.rule.change.v1",
            json!({"action": "add", "name": "example.com"}),
        ),
    )
    .await;
    let (_, _, _) = settled(daemon, again).await;
    let read = daemon
        .operation(again)
        .await
        .expect("a read")
        .expect("recorded");
    let summary = read.record.result.map(|r| r.summary).unwrap_or_default();
    assert!(summary.contains("nothing changed"), "{summary}");
    // A name that is not a lower-case DNS name is refused before the gateway is asked.
    let bad = accepted(
        daemon,
        intent(
            "rule-3",
            "vpn.rule.change.v1",
            json!({"action": "add", "name": "Bad Name"}),
        ),
    )
    .await;
    let (state, reason, _) = settled(daemon, bad).await;
    assert_eq!(
        (state, reason.as_str()),
        (TerminalKind::Failed, "SW_INTENT_ARGUMENTS")
    );

    let off = accepted(daemon, intent("off-1", "vpn.off.v1", json!({}))).await;
    let (state, reason, out) = settled(daemon, off).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    assert_eq!(out["machine"]["state"], "off");
    let on = accepted(daemon, intent("on-1", "vpn.on.v1", json!({}))).await;
    let (state, reason, out) = settled(daemon, on).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    assert_eq!(out["machine"]["state"], "needs-code");

    let connect = accepted(daemon, intent("connect-1", "vpn.connect.v1", json!({}))).await;
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon
            .operation(connect)
            .await
            .expect("a read")
            .expect("recorded");
        if read.record.interaction.as_ref().is_some_and(|i| i.open()) {
            let raised = &read.record.interaction.as_ref().expect("asked").raised;
            assert_eq!(raised.kind, sw_kernel::InteractionKind::CodeEntry);
            assert_eq!(raised.request.as_deref(), Some("req-1"));
            break;
        }
        committed(&mut changes, "the connect never asked for a code").await;
    }
    deliver_answer(daemon, connect, 1, Some("424242")).await;
    let (state, reason, out) = settled(daemon, connect).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    assert_eq!(out["machine"]["state"], "connected");
    assert_eq!(*locked(&rig.world.codes), ["424242"]);
    let stored: String = ["swd.db", "swd.db-wal"]
        .iter()
        .filter_map(|f| std::fs::read(rig.dir.path().join(f)).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect();
    assert!(!stored.contains("424242"), "the code reached the store");
}

/// Every capability the family registers, under each placement it runs and with resolver
/// guards, describes itself: a short summary, a use_when, an example its input schema takes
/// and every argument its schema names, and no other.
#[test]
fn every_capability_describes_itself_with_an_example_its_schema_takes() {
    let mut seen = BTreeSet::new();
    let mut problems = Vec::new();
    for (placement, guards) in [
        (Placement::Native, true),
        (Placement::Remote, false),
        (Placement::Local, false),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let clock = Arc::new(ManualClock::new(
            "2026-11-08T09:00:00Z".parse().expect("an instant"),
        ));
        let world = Arc::new(World::default());
        let mut composer = Composer::new();
        register(
            &mut composer,
            Settings { follow: false },
            reach(placement, guards, &dir, &world, clock),
        )
        .expect("the family registers");
        let composition = composer.compose(1).expect("the composition");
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
    }
    assert!(problems.is_empty(), "{problems:#?}");
    for capability in [
        "vpn.observe.v1",
        "vpn.rules.observe.v1",
        "vpn.rule.change.v1",
        "vpn.connect.v1",
        "vpn.off.v1",
        "vpn.on.v1",
        "vpn.setup.v1",
        "vpn.gateway.upgrade.v1",
        "readiness.check.vpn.v1",
        "vpn.setup.profile.v1",
        "vpn.setup.rename.v1",
        "vpn.setup.root-helper.v1",
        "vpn.setup.gateway-agent.v1",
        "vpn.setup.cloud-machine.v1",
        "vpn.setup.gateway.v1",
        "vpn.setup.placement.v1",
        "vpn.setup.split-dns.v1",
        "vpn.setup.resolver-guards.v1",
    ] {
        assert!(seen.contains(capability), "{capability} was not registered");
    }
}
fn rig_with_options(placement: Placement, options: ModeOptions) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let world = Arc::new(World::default());
    let reach = reach(placement, false, &dir, &world, clock.clone());
    let mut composer = Composer::new();
    register_with_options(&mut composer, Settings { follow: false }, reach, options)
        .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock;
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(14)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the daemon opens");
    Rig { dir, daemon, world }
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
    let rig = rig_with_options(
        Placement::Local,
        ModeOptions {
            mode: VpnMode::None,
            ..ModeOptions::default()
        },
    );
    let daemon = &rig.daemon;
    let obs = accepted(daemon, intent("obs-none", "vpn.observe.v1", json!({}))).await;
    let (state, reason) = first_read(daemon, obs).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let vpn_rows = view(daemon, "vpn").await;
    assert_eq!(vpn_rows.len(), 1);
    assert_eq!(vpn_rows[0]["current"]["placement"]["mode"], "none");

    let check = accepted(
        daemon,
        intent(
            "check-none",
            "readiness.check.vpn.v1",
            json!({"subject": "vpn"}),
        ),
    )
    .await;
    let (state, reason) = first_read(daemon, check).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let readiness_rows = view(daemon, "readiness").await;
    assert_eq!(readiness_rows.len(), 1);
    assert_eq!(readiness_rows[0]["current"]["step"], "vpn");
    assert_eq!(readiness_rows[0]["current"]["holds"], true);
    assert!(locked(&rig.world.commands).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mode_external_probes_targets_and_reports_readiness() {
    let mut results = BTreeMap::new();
    results.insert("db.internal:5432".into(), Ok(()));
    results.insert("git.internal:443".into(), Err("connection refused".into()));
    let rig = rig_with_options(
        Placement::Local,
        ModeOptions {
            mode: VpnMode::External,
            probe_targets: vec!["db.internal:5432".into(), "git.internal:443".into()],
            prober: Arc::new(FakeProber(results)),
            ..ModeOptions::default()
        },
    );
    let daemon = &rig.daemon;
    let obs = accepted(daemon, intent("obs-ext", "vpn.observe.v1", json!({}))).await;
    let (state, reason) = first_read(daemon, obs).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let vpn_rows = view(daemon, "vpn").await;
    assert_eq!(vpn_rows[0]["current"]["placement"]["mode"], "external");
    assert_eq!(
        vpn_rows[0]["current"]["placement"]["external"]["state"],
        "unreachable"
    );

    let check = accepted(
        daemon,
        intent(
            "check-ext",
            "readiness.check.vpn.v1",
            json!({"subject": "vpn"}),
        ),
    )
    .await;
    let (state, reason) = first_read(daemon, check).await;
    assert_eq!(state, TerminalKind::Succeeded, "{reason}");
    let readiness_rows = view(daemon, "readiness").await;
    assert_eq!(readiness_rows.len(), 2);
    let db_row = readiness_rows
        .iter()
        .find(|r| r["current"]["step"] == "probe db.internal:5432")
        .expect("db row");
    assert_eq!(db_row["current"]["holds"], true);
    let git_row = readiness_rows
        .iter()
        .find(|r| r["current"]["step"] == "probe git.internal:443")
        .expect("git row");
    assert_eq!(git_row["current"]["holds"], false);
    assert!(
        git_row["current"]["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("Connect your corporate VPN")
    );
    assert!(locked(&rig.world.commands).is_empty());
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
    placement: Placement,
    options: ModeOptions,
    initial_state: &str,
    pre_fold_conditions: bool,
) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let world = Arc::new(World::default());
    *locked(&world.state) = initial_state.into();
    let reach = reach(placement, false, &dir, &world, clock.clone());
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
            sw_kernel::CapabilityName::new("readiness.check.vpn.v1").expect("capability name"),
            "/conditions",
        ));
    }
    sw_family_vpn::register_with_conditions(
        &mut composer,
        Settings { follow: false },
        reach,
        options,
        Arc::new(FakeConditionEmitter),
    )
    .expect("the family registers with conditions");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock;
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(14)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the daemon opens");
    Rig { dir, daemon, world }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_observe_publishes_gateway_and_host_reach_conditions_when_conditions_view_is_folded() {
    // 1. Managed mode publishes gateway.reach.v1 holding true when connected and healthy,
    // both when conditions_view was folded beforehand and when folded by register_with_conditions.
    for pre_fold in [true, false] {
        let managed = rig_with_conditions(
            Placement::Native,
            ModeOptions::default(),
            "connected",
            pre_fold,
        );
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
        assert_eq!(gw["current"]["condition"]["arguments"]["gateway"], "native");
    }

    // 2. External mode publishes host.reach.v1 per probe target.
    let mut results = BTreeMap::new();
    results.insert("db.internal:5432".into(), Ok(()));
    results.insert("git.internal:443".into(), Err("refused".into()));
    let external = rig_with_conditions(
        Placement::Local,
        ModeOptions {
            mode: VpnMode::External,
            probe_targets: vec!["db.internal:5432".into(), "git.internal:443".into()],
            prober: Arc::new(FakeProber(results)),
            ..ModeOptions::default()
        },
        "disconnected",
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
        Placement::Local,
        ModeOptions {
            mode: VpnMode::None,
            ..ModeOptions::default()
        },
        "disconnected",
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

/// How long a wait for the daemon's next commit may last before the test fails. Each wait is
/// on this process's own driver, so the bound only ends a hang; no wait runs it out.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Waits for the driver's next commit, which is when anything a test reads through the
/// daemon can change, failing with `what` when none comes.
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
