//! The outside world the golden tests drive the family over: a native gateway behind the HTTP
//! client for Unix sockets, `sw-vpnd` over Tailscale SSH, the CLI's hidden `forge host
//! runtime vpn`, `tailscale` itself and a host in memory, each answering as the case sets it.
//! Nothing here reaches a real gateway, tailnet or daemon.
#![allow(dead_code, reason = "each test binary uses part of the world")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

mod profiles;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{
    Clock, HttpRequest, HttpResponse, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner,
    UnixHttp,
};
use sw_core::{Composer, Composition};
use sw_family_vpn::setup::{Step, StepReading};
use sw_family_vpn::{
    Gateway, Host, HostSteps, NativeGateway, Placement, Reach, RemoteGateway, RootWork, Settings,
    StepError, register,
};
use sw_kernel::EffectFuture;

pub(crate) fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A clock that stands still until something sleeps on it, and then moves past the span at
/// once, so a run that polls ends at its own deadline without waiting.
#[derive(Debug)]
pub(crate) struct Stepping(Mutex<Timestamp>);

impl Stepping {
    pub(crate) fn new() -> Self {
        Self(Mutex::new(
            "2026-11-17T09:00:00Z".parse().expect("an instant"),
        ))
    }
}

impl Clock for Stepping {
    fn now(&self) -> Timestamp {
        *locked(&self.0)
    }

    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
        let mut now = locked(&self.0);
        *now = now.checked_add(span).unwrap_or(*now);
        Box::pin(async {})
    }

    fn manual(&self) -> bool {
        true
    }

    fn awake(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

/// How the native gateway's socket answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Socket {
    Answers,
    /// Nothing listens on it.
    Down,
    /// Every request is answered with this status and body; `{body}` in the body is the
    /// request's own body, as a gateway that echoes what it was sent.
    Status(u16, String),
}

/// How the gateway answers a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CodeAnswer {
    /// The code is taken and the tunnel connects.
    Accept,
    /// The request was no longer current.
    Stale,
    /// Refused with this text; `{code}` in it is the code it was given.
    Refuse(String),
}

/// How a rule change is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RulePost {
    Apply,
    /// The rules come back without the change.
    Ignore,
    /// Refused with this status and body.
    Refuse(u16, String),
}

/// How a CLI fix answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FixAnswer {
    /// It fixes the step and says so.
    Fixes,
    /// It says it fixed the step, but the step does not hold after.
    Claims,
    /// It answers with an error.
    Errs(String),
}

/// How `sw-vpnd` over Tailscale SSH answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ssh {
    Answers,
    /// It fails with this last line of standard error; `{stdin}` in it is its standard input.
    Fails(String),
}

/// The upgrade's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpgradeAnswer {
    Replaced,
    Kept,
    WithReason,
    Errs(String),
}

/// The outside world, which each case sets before it runs.
#[derive(Debug)]
pub(crate) struct World {
    pub(crate) state: Mutex<String>,
    pub(crate) attempt: Mutex<String>,
    pub(crate) problem: Mutex<String>,
    /// What a connect or an on leaves the tunnel in.
    pub(crate) after_connect: Mutex<String>,
    pub(crate) after_on: Mutex<String>,
    /// Whether an off or an on changes the state at all.
    pub(crate) switches: Mutex<bool>,
    /// The error every control request other than a status read or a code answers with.
    pub(crate) control_error: Mutex<String>,
    pub(crate) code: Mutex<CodeAnswer>,
    pub(crate) codes: Mutex<Vec<String>>,
    pub(crate) socket: Mutex<Socket>,
    pub(crate) health: Mutex<Option<String>>,
    pub(crate) proxy: Mutex<Vec<String>>,
    pub(crate) direct: Mutex<Vec<String>>,
    pub(crate) dns_address: Mutex<String>,
    pub(crate) rules_unreadable: Mutex<bool>,
    pub(crate) rule_post: Mutex<RulePost>,
    pub(crate) ssh: Mutex<Ssh>,
    pub(crate) held: Mutex<BTreeSet<String>>,
    pub(crate) fix: Mutex<FixAnswer>,
    pub(crate) check_error: Mutex<Option<String>>,
    pub(crate) root_error: Mutex<Option<String>>,
    pub(crate) machine_error: Mutex<Option<String>>,
    pub(crate) upgrade: Mutex<UpgradeAnswer>,
    /// Tailscale's CorpDNS preference; none when its preferences do not read.
    pub(crate) corp_dns: Mutex<Option<bool>>,
    pub(crate) tailscale_set_error: Mutex<Option<String>>,
    pub(crate) host_placement: Mutex<Result<Placement, String>>,
    pub(crate) off: Mutex<bool>,
    pub(crate) record_error: Mutex<Option<String>>,
    pub(crate) profiles: Mutex<BTreeMap<String, sw_family_vpn::StoredProfileRow>>,
    pub(crate) default_profile: Mutex<String>,
    pub(crate) gateway_placement: Mutex<sw_family_vpn::GatewayPlacement>,
}

impl Default for World {
    fn default() -> Self {
        Self {
            state: Mutex::new("connected".into()),
            attempt: Mutex::new(String::new()),
            problem: Mutex::new(String::new()),
            after_connect: Mutex::new("needs-code".into()),
            after_on: Mutex::new("needs-code".into()),
            switches: Mutex::new(true),
            control_error: Mutex::new(String::new()),
            code: Mutex::new(CodeAnswer::Accept),
            codes: Mutex::new(Vec::new()),
            socket: Mutex::new(Socket::Answers),
            health: Mutex::new(None),
            proxy: Mutex::new(vec!["corp.example.com".into()]),
            direct: Mutex::new(vec!["www.corp.example.com".into()]),
            dns_address: Mutex::new("100.64.0.1".into()),
            rules_unreadable: Mutex::new(false),
            rule_post: Mutex::new(RulePost::Apply),
            ssh: Mutex::new(Ssh::Answers),
            held: Mutex::new(BTreeSet::new()),
            fix: Mutex::new(FixAnswer::Fixes),
            check_error: Mutex::new(None),
            root_error: Mutex::new(None),
            machine_error: Mutex::new(None),
            upgrade: Mutex::new(UpgradeAnswer::Replaced),
            corp_dns: Mutex::new(Some(true)),
            tailscale_set_error: Mutex::new(None),
            host_placement: Mutex::new(Ok(Placement::Native)),
            off: Mutex::new(false),
            record_error: Mutex::new(None),
            profiles: Mutex::new(BTreeMap::new()),
            default_profile: Mutex::new(String::new()),
            gateway_placement: Mutex::new(sw_family_vpn::GatewayPlacement::Off),
        }
    }
}

impl World {
    /// A gateway fresh from setup: it proxies no name and sends none direct, so the first rule
    /// a change adds is the list's only member.
    pub(crate) fn fresh() -> Self {
        let world = Self::default();
        locked(&world.proxy).clear();
        locked(&world.direct).clear();
        world
    }

    fn status(&self) -> Value {
        let state = locked(&self.state).clone();
        let mut status = json!({"protocol": 1, "desired_connected": true, "state": state});
        let attempt = locked(&self.attempt).clone();
        if !attempt.is_empty() {
            status["attempt_id"] = json!(attempt);
        }
        let problem = locked(&self.problem).clone();
        if !problem.is_empty() {
            status["problem"] = json!(problem);
        }
        status
    }

    fn rules(&self) -> Value {
        if *locked(&self.rules_unreadable) {
            return json!("not rules");
        }
        json!({
            "proxy_domains": *locked(&self.proxy),
            "direct_domains": *locked(&self.direct),
            "dns_domains": [],
            "routes": ["10.20.0.0/16"],
            "synthetic_prefix": "100.64.100.0/22",
            "direct_dns_server": "1.1.1.1",
            "dns_address": *locked(&self.dns_address),
        })
    }

    /// One control request, as the native gateway and `sw-vpnd request` answer it.
    fn control(&self, request: &Value) -> Value {
        let action = request["action"].as_str().unwrap_or_default().to_owned();
        let error = match action.as_str() {
            "status" => String::new(),
            "code" => {
                let code = request["code"].as_str().unwrap_or_default().to_owned();
                match locked(&self.code).clone() {
                    CodeAnswer::Accept => {
                        locked(&self.codes).push(code);
                        *locked(&self.state) = "connected".into();
                        String::new()
                    }
                    CodeAnswer::Stale => {
                        "authentication request is stale; refresh status before entering a fresh code".into()
                    }
                    CodeAnswer::Refuse(text) => text.replace("{code}", &code),
                }
            }
            other => {
                let error = locked(&self.control_error).clone();
                if error.is_empty() {
                    let next = match other {
                        "connect" => Some(locked(&self.after_connect).clone()),
                        "off" if *locked(&self.switches) => Some("off".into()),
                        "on" if *locked(&self.switches) => Some(locked(&self.after_on).clone()),
                        _ => None,
                    };
                    if let Some(next) = next {
                        *locked(&self.state) = next;
                    }
                }
                error
            }
        };
        json!({"error": error, "status": self.status()})
    }

    fn change_rules(&self, args: &[String]) -> Result<Value, (u16, String)> {
        match locked(&self.rule_post).clone() {
            RulePost::Refuse(status, body) => return Err((status, body)),
            RulePost::Ignore => {}
            RulePost::Apply => {
                if let [action, name] = args {
                    let (list, add) = match action.as_str() {
                        "add" => (&self.proxy, true),
                        "remove" => (&self.proxy, false),
                        "exclude" => (&self.direct, true),
                        _ => (&self.direct, false),
                    };
                    let mut list = locked(list);
                    list.retain(|n| n != name);
                    if add {
                        list.push(name.clone());
                    }
                }
            }
        }
        Ok(self.rules())
    }
}

fn answer(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
    }
}

/// The native gateway's HTTP API.
#[derive(Debug)]
pub(crate) struct NativeApi(pub Arc<World>);

impl UnixHttp for NativeApi {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let world = &self.0;
        let text =
            String::from_utf8_lossy(request.body.as_deref().unwrap_or_default()).into_owned();
        let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let reply = match locked(&world.socket).clone() {
            Socket::Down => Err(ProcessError::Spawn {
                program: "control.sock".into(),
                message: "connection refused".into(),
            }),
            Socket::Status(status, echo) => Ok(answer(status, &echo.replace("{body}", &text))),
            Socket::Answers => Ok(match (request.method.as_str(), request.path.as_str()) {
                ("POST", "/v1/control") => answer(200, &world.control(&body).to_string()),
                ("GET", "/v1/health") => match locked(&world.health).clone() {
                    Some(health) => answer(200, &health),
                    None => answer(
                        200,
                        r#"{"services": {"sw-vpnd": "active"}, "tunnel": "up", "vpn_dns": "ok", "problems": []}"#,
                    ),
                },
                ("GET", "/v1/rules") => answer(200, &world.rules().to_string()),
                ("POST", "/v1/rules") => {
                    let args: Vec<String> =
                        serde_json::from_value(body["args"].clone()).unwrap_or_default();
                    match world.change_rules(&args) {
                        Ok(rules) => answer(200, &rules.to_string()),
                        Err((status, body)) => answer(status, &body),
                    }
                }
                _ => answer(404, "not found"),
            }),
        };
        Box::pin(async move { reply })
    }
}

fn output(status: i32, stdout: &str, stderr: &str) -> ProcessOutput {
    ProcessOutput {
        status,
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
        truncated: 0,
    }
}

/// Fake [`HostSteps`] over [`World`] for the family's golden tests.
#[derive(Debug)]
pub(crate) struct FakeSteps(pub Arc<World>);

impl HostSteps for FakeSteps {
    fn check<'a>(
        &'a self,
        step: Step,
        _gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<StepReading, StepError>> {
        let world = &self.0;
        let slug = step.slug();
        let reply = match locked(&world.check_error).clone() {
            Some(error) => Err(StepError::Failed(error)),
            None => {
                let holds = locked(&world.held).contains(slug);
                Ok(StepReading {
                    holds,
                    detail: if holds { "holds" } else { "missing" }.into(),
                    fix: None,
                })
            }
        };
        Box::pin(async move { reply })
    }

    fn fix<'a>(
        &'a self,
        step: Step,
        _gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<(), StepError>> {
        let world = &self.0;
        let slug = step.slug();
        let reply = match locked(&world.fix).clone() {
            FixAnswer::Fixes => {
                locked(&world.held).insert(slug.to_owned());
                Ok(())
            }
            FixAnswer::Claims => Ok(()),
            FixAnswer::Errs(error) => Err(StepError::Failed(error)),
        };
        Box::pin(async move { reply })
    }

    fn root<'a>(
        &'a self,
        _step: Step,
        _gateway: Option<&'a Gateway>,
    ) -> EffectFuture<'a, Result<RootWork, StepError>> {
        let world = &self.0;
        let reply = match locked(&world.root_error).clone() {
            Some(error) => Err(StepError::Failed(error)),
            None => Ok(RootWork {
                account: "example".into(),
                purpose: "Forge installs the work VPN's root helper.".into(),
            }),
        };
        Box::pin(async move { reply })
    }

    fn machine(&self) -> EffectFuture<'_, Result<Value, StepError>> {
        let world = &self.0;
        let reply = match locked(&world.machine_error).clone() {
            Some(error) => Err(StepError::Failed(error)),
            None => Ok(json!({
                "provider": "gcp",
                "project": "forge-work-vpn",
                "zone": "europe-west2-a",
                "state": "running",
            })),
        };
        Box::pin(async move { reply })
    }

    fn upgrade<'a>(&'a self, _binary: &'a str) -> EffectFuture<'a, Result<Value, StepError>> {
        let world = &self.0;
        let reply = match locked(&world.upgrade).clone() {
            UpgradeAnswer::Replaced => Ok(json!({"upgraded": true, "from": "a1", "to": "b2"})),
            UpgradeAnswer::Kept => Ok(json!({"upgraded": false})),
            UpgradeAnswer::WithReason => Ok(
                json!({"upgraded": false, "reason": "The offered build b2 is not newer than b3."}),
            ),
            UpgradeAnswer::Errs(error) => Err(StepError::Failed(error)),
        };
        Box::pin(async move { reply })
    }
}

/// `sw-vpnd` over Tailscale SSH and `tailscale` itself.
#[derive(Debug)]
pub(crate) struct Runner(pub Arc<World>);

impl Runner {
    fn ssh(&self, args: &[&str], stdin: &str) -> Result<ProcessOutput, ProcessError> {
        let world = &self.0;
        if let Ssh::Fails(line) = locked(&world.ssh).clone() {
            return Ok(output(
                255,
                "",
                &format!("{}\n", line.replace("{stdin}", stdin)),
            ));
        }
        let body: Value = serde_json::from_str(stdin).unwrap_or(Value::Null);
        Ok(match args {
            ["request"] => output(0, &world.control(&body).to_string(), ""),
            ["health"] => output(0, r#"{"problems":[]}"#, ""),
            ["rules"] => output(0, &world.rules().to_string(), ""),
            ["rules", action, name] => {
                match world.change_rules(&[(*action).to_owned(), (*name).to_owned()]) {
                    Ok(rules) => output(0, &rules.to_string(), ""),
                    Err((_, body)) => output(1, "", &format!("{body}\n")),
                }
            }
            _ => output(1, "", "unknown command\n"),
        })
    }
}

impl ProcessRunner for Runner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let world = &self.0;
        let program = request.program.display().to_string();
        let args: Vec<&str> = request.args.iter().map(String::as_str).collect();
        let stdin =
            String::from_utf8_lossy(request.stdin.as_deref().unwrap_or_default()).into_owned();
        let reply = match (program.as_str(), args.as_slice()) {
            ("tailscale", ["ssh", _, _, rest @ ..]) => self.ssh(rest, &stdin),
            ("tailscale", ["debug", "prefs"]) => match *locked(&world.corp_dns) {
                Some(on) => Ok(output(0, &json!({"CorpDNS": on}).to_string(), "")),
                None => Ok(output(1, "", "tailscaled is not running\n")),
            },
            ("tailscale", ["set", accept]) => match locked(&world.tailscale_set_error).clone() {
                Some(error) => Ok(output(1, "", &format!("{error}\n"))),
                None => {
                    *locked(&world.corp_dns) = Some(*accept == "--accept-dns=true");
                    Ok(output(0, "", ""))
                }
            },
            (program, _) => Err(ProcessError::Spawn {
                program: program.to_owned(),
                message: "No such file or directory".into(),
            }),
        };
        Box::pin(async move { reply })
    }
}

/// The host in memory.
#[derive(Debug)]
pub(crate) struct Computer(pub Arc<World>);

impl Host for Computer {
    fn placement(&self) -> Result<Placement, String> {
        locked(&self.0.host_placement).clone()
    }

    fn switched_off(&self) -> bool {
        *locked(&self.0.off)
    }

    fn record_switch(&self, off: bool) -> Result<(), String> {
        if let Some(error) = locked(&self.0.record_error).clone() {
            return Err(error);
        }
        *locked(&self.0.off) = off;
        Ok(())
    }
}

/// What the family reaches under `placement`, over `world`, with resolver guards or not and
/// with the CLI or not.
pub(crate) fn reach(placement: Placement, guards: bool, cli: bool, world: &Arc<World>) -> Reach {
    let runner: Arc<dyn ProcessRunner> = Arc::new(Runner(world.clone()));
    let gateway = match placement {
        Placement::Native | Placement::Userspace => Some(Gateway::Native(NativeGateway {
            socket: "/run/forge/control.sock".into(),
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
        clock: Arc::new(Stepping::new()),
        host: Arc::new(Computer(world.clone())),
        steps: cli.then(|| Arc::new(FakeSteps(world.clone())) as Arc<dyn HostSteps>),
        guards,
        contract_version: 8,
        profiles: std::collections::BTreeMap::new(),
        default_vpn: "work".into(),
        multi_gateway: None,
        profile_store: Some(Arc::new(profiles::FakeProfileStore(world.clone()))),
        secrets: None,
        gateway_controller: Some(Arc::new(profiles::FakeGatewayController(world.clone()))),
        pack_source: None,
    }
}

/// The family's composition under `placement` over `world`, the reads followed.
pub(crate) fn composition(
    placement: Placement,
    guards: bool,
    cli: bool,
    world: &Arc<World>,
) -> Composition {
    let mut composer = Composer::new();
    register(
        &mut composer,
        Settings { follow: true },
        reach(placement, guards, cli, world),
    )
    .expect("the family registers");
    composer.compose(1).expect("the composition")
}

/// The placements the snapshots read, by name: every capability the family can register
/// appears under one of them.
pub(crate) fn placements() -> Vec<(&'static str, Placement, bool)> {
    vec![
        ("native", Placement::Native, false),
        ("native, guards", Placement::Native, true),
        ("remote", Placement::Remote, false),
        ("local", Placement::Local, false),
    ]
}

/// Whether `name` is one of the family's capabilities.
pub(crate) fn ours(name: &str) -> bool {
    name.starts_with("vpn.") || name == "readiness.check.vpn.v1"
}
