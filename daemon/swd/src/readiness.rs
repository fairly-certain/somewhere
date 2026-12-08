//! The daemon's readiness checks (rust-r2.md, commit 11; the Go daemon's daemon subject):
//! `readiness.check.daemon.v1` reads the subject `daemon` whole, one row per step in the
//! order a person works through them, into the `readiness` View, and the daemon follows it
//! as a recurring read: every 300 s, every 60 s while a step does not hold. `sw readiness
//! daemon` reads the View back.
//!
//! The steps are the ones this daemon can tell about itself: its heartbeat ran this epoch,
//! it is the build `sw daemon install` installed, the init system owns its socket, the
//! installed service restarts it after a failure, the service boundary it starts at, the
//! free space its store keeps, its tailnet node, its own schedules run, and nothing it owns
//! stands unknown or unaccounted or waits on a pending lookup, which links the ownership
//! ledger. The installed
//! build, the restart policy and the service boundary are read from what `sw daemon
//! install` writes under the home: the build symlink `~/.local/bin/forged`, and the systemd
//! user unit `swd.service` on Linux or the launchd agent `dev.fairlycertain.somewhere.swd` on
//! macOS.
//!
//! The service boundary is where the daemon runs without a client (durability design,
//! section 4): a systemd user service starts at login and stops at logout unless lingering
//! is on, and a launchd agent runs from login to logout. Work that falls due outside the
//! boundary is recovered once when the daemon next starts inside it. The check says which
//! boundary holds; it never turns lingering on.

use std::path::{Path, PathBuf};
use std::sync::Arc;

mod health;
mod host_diag;
#[cfg(test)]
pub(crate) use health::memory_pressure_row;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{ProcessError, ProcessRequest, ProcessRunner};
use sw_core::{Composer, DaemonSlot, ReadinessStep, StartRead};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, IntentKey, Principal, Receipt, SchemaDoc, Scope, ViewDecl, ViewUpdate,
};

/// The check and its subject.
pub const CHECK: &str = "readiness.check.daemon.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name, which it registers; forge-names is generated from its declaration
pub const SUBJECT: &str = "daemon";

const INPUT: &str = r#"{"type":"object","required":["subject"],"additionalProperties":false,"properties":{"subject":{"type":"string","enum":["daemon"]}}}"#;
const OUTPUT: &str =
    r#"{"type":"object","properties":{"subject":{"type":"string"},"steps":{"type":"array"}}}"#;

/// What the composition root knows of how it runs.
#[derive(Debug, Clone, Copy)]
pub struct Running {
    /// The init system passed the socket.
    pub activated: bool,
    /// The heartbeat, the compaction and the observations run.
    pub schedules: bool,
}

/// One step's reading.
struct Reading {
    step: &'static str,
    holds: bool,
    detail: String,
    fix: Option<Value>,
}

struct Check {
    daemon: DaemonSlot,
    running: Running,
    listener: sw_federation::Listener,
    installed: Installed,
    store: Store,
    /// `forge-broker`'s health, when the daemon brokers access (track D's D2).
    broker: Option<crate::access::Health>,
    /// The machine web proxy, when the daemon serves it.
    web_proxy: Option<Arc<crate::web_proxy::WebProxy>>,
}

/// The store whose free space the disk headroom step reads, with the gauge the kernel
/// measures it by.
#[derive(Debug, Clone)]
pub struct Store {
    pub path: PathBuf,
    pub gauge: sw_kernel::Gauge,
}

impl Store {
    /// The disk headroom step as the gauge reads it now.
    fn reading(&self) -> Reading {
        let headroom = sw_kernel::Headroom::read(Some(&self.gauge), &self.path);
        headroom_reading(&headroom, &self.path)
    }
}

/// The disk headroom step's name, and its place in the checklist.
const HEADROOM: &str = "disk headroom";
const HEADROOM_ORDER: usize = 5;

/// The `readiness` View at the moment it is read (F51). Every check is a recurring read,
/// and below the store's floor every recurring read holds, its own among them, so the View
/// would keep the last readings from above the floor. The disk headroom step is read from
/// the gauge at each read of the View, with no Operation and nothing journalled, and while
/// the store is below its floor every other step says it is held and how old its reading is.
#[derive(Debug, Clone)]
pub struct Live {
    store: Store,
    memory: Option<crate::memory::MemoryMonitor>,
}

impl Live {
    pub fn new(store: Store) -> Self {
        Live {
            store,
            memory: None,
        }
    }

    pub(crate) fn with_memory(mut self, memory: crate::memory::MemoryMonitor) -> Self {
        self.memory = Some(memory);
        self
    }
}

impl sw_transport::Readiness for Live {
    fn at(&self, steps: &mut Vec<Value>, now: jiff::Timestamp) {
        let headroom = sw_kernel::Headroom::read(Some(&self.store.gauge), &self.store.path);
        bring_to(steps, &headroom, &self.store.path, now);
        health::apply_memory_pressure(steps, self.memory.as_ref(), now);
    }
}

/// How a step's last reading stands at the moment the View is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Last {
    /// Its check reads again on its schedule: the reading is as fresh as the fold says.
    Scheduled,
    /// The store is below its floor, so its check reads again only once there is room.
    HeldBelowFloor,
}

impl Last {
    fn of(room: Room) -> Last {
        match room {
            Room::BelowFloor => Last::HeldBelowFloor,
            Room::Clear | Room::Unread | Room::Unwatched => Last::Scheduled,
        }
    }
}

/// Brings the readiness rows `steps` to `now` against `headroom`: the daemon's disk
/// headroom row is the gauge's reading now, added when no check has written it yet, and
/// below the floor every other row is stale, held, with its reading's age.
fn bring_to(
    steps: &mut Vec<Value>,
    headroom: &sw_kernel::Headroom,
    store: &Path,
    now: jiff::Timestamp,
) {
    let key = format!("{SUBJECT}#{HEADROOM}");
    let reading = headroom_reading(headroom, store);
    let mut live = step_row(HEADROOM_ORDER, reading);
    live.insert("checked_at".into(), json!(now));
    live.insert("freshness".into(), json!("current"));
    steps.retain(|step| step.get("key").and_then(Value::as_str) != Some(key.as_str()));
    if Last::of(Room::of(headroom)) == Last::HeldBelowFloor {
        for step in steps.iter_mut() {
            health::held(step, now);
        }
    }
    steps.push(Value::Object(live));
}

/// A step's row as the check writes it into the `readiness` View.
fn step_row(order: usize, r: Reading) -> Map<String, Value> {
    let mut row = Map::new();
    row.insert("key".into(), json!(format!("{SUBJECT}#{}", r.step)));
    row.insert("subject".into(), json!(SUBJECT));
    row.insert("step".into(), json!(r.step));
    row.insert("order".into(), json!(order));
    row.insert("holds".into(), json!(r.holds));
    row.insert("detail".into(), json!(r.detail));
    row.insert("fix".into(), json!(r.fix));
    row
}

/// What `sw daemon install` writes under a home, which two steps read.
#[derive(Debug, Clone)]
pub struct Installed {
    /// The build symlink the init system starts.
    pub link: PathBuf,
    /// The init system's definition of the service.
    pub service: Service,
}

/// The service definition `sw daemon install` writes for this platform's init system.
#[derive(Debug, Clone)]
pub enum Service {
    /// The systemd user unit, which restarts a failed daemon when it says
    /// `Restart=on-failure`, until systemd's start limit stops it.
    Systemd { unit: PathBuf },
    /// The launchd agent, which restarts a job that did not exit successfully when its
    /// `KeepAlive` names `SuccessfulExit`.
    Launchd { plist: PathBuf },
    /// A platform `sw daemon install` writes no service for.
    None,
}

impl Installed {
    /// What `sw daemon install` writes under `home` on this platform.
    pub fn under(home: &Path) -> Self {
        let link = home.join(".local").join("bin").join("swd");
        let service = if cfg!(target_os = "linux") {
            Service::Systemd {
                unit: home.join(".config/systemd/user/swd.service"),
            }
        } else if cfg!(target_os = "macos") {
            Service::Launchd {
                plist: home.join("Library/LaunchAgents/dev.fairlycertain.somewhere.swd.plist"),
            }
        } else {
            Service::None
        };
        Installed { link, service }
    }
}

/// How long the installed build may take to print its `--version`, and systemd its unit's
/// result.
const PROBE_TIMEOUT: SignedDuration = SignedDuration::from_secs(10);

/// Runs `program` with `args` and answers its standard output, or why it gave none.
async fn probe(program: &Path, args: &[&str]) -> Result<String, String> {
    let request = ProcessRequest {
        program: program.to_path_buf(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        stdin: None,
        timeout: PROBE_TIMEOUT,
        output_cap: 64 * 1024,
    };
    match crate::process::Runner.run(request).await {
        Err(ProcessError::Timeout { .. }) => Err(format!(
            "{} did not answer within {} s",
            program.display(),
            PROBE_TIMEOUT.as_secs()
        )),
        Err(error) => Err(error.to_string()),
        Ok(output) if output.status != 0 => Err(format!(
            "{} exited with status {}",
            program.display(),
            output.status
        )),
        Ok(output) if output.truncated != 0 => Err(format!(
            "{} exceeded its probe output limit",
            program.display()
        )),
        Ok(output) => Ok(String::from_utf8_lossy(&output.stdout).into_owned()),
    }
}

impl Reading {
    fn plain(step: &'static str, holds: bool, detail: impl Into<String>) -> Self {
        Self {
            step,
            holds,
            detail: detail.into(),
            fix: None,
        }
    }
}

fn install_fix() -> Value {
    json!({"kind": "settings", "title": "Install the daemon", "account": "daemon", "args": ["sw daemon install"]})
}

impl Check {
    async fn heartbeat(&self) -> Reading {
        let mut reading = Reading::plain("heartbeat", false, "The daemon is not open yet.");
        let Some(daemon) = self.daemon.get() else {
            return reading;
        };
        let info = daemon.info().clone();
        if !self.running.schedules {
            reading.detail = "swd runs with --no-schedules: it runs no heartbeat.".into();
            return reading;
        }
        let Ok(key) = IntentKey::new("heartbeat") else {
            return reading;
        };
        let found = match daemon
            .by_key(Scope::root(Principal::Daemon(info.id)), key)
            .await
        {
            Ok(Some(id)) => daemon.operation(id).await.ok().flatten(),
            _ => None,
        };
        let ran = found.as_ref().and_then(|read| {
            let seq = read.record.result_seq?;
            read.journal.iter().find(|e| e.seq == seq).map(|e| e.at)
        });
        reading.detail = match ran {
            Some(at) if at >= info.started => {
                reading.holds = true;
                format!(
                    "Runs {} at epoch {}; its heartbeat last ran at {at}.",
                    info.build,
                    info.epoch.get()
                )
            }
            _ => format!(
                "Runs {} at epoch {}; no heartbeat has run this epoch yet.",
                info.build,
                info.epoch.get()
            ),
        };
        reading
    }

    fn socket(&self) -> Reading {
        Reading {
            step: "socket",
            holds: self.running.activated,
            detail: if self.running.activated {
                "The init system owns the socket and starts swd on the first connection.".into()
            } else {
                "swd serves its own socket in the foreground; nothing starts it again after it exits.".into()
            },
            fix: (!self.running.activated).then(install_fix),
        }
    }

    /// Whether this daemon is the build the symlink the init system starts names, as its
    /// `--version` prints it.
    async fn installed_build(&self) -> Reading {
        let link = &self.installed.link;
        let running = crate::stamp::build();
        let mut reading = Reading {
            step: "installed build",
            holds: false,
            detail: String::new(),
            fix: Some(install_fix()),
        };
        if std::fs::symlink_metadata(link).is_err() {
            reading.detail = format!(
                "Runs {running}; nothing is installed at {}, so the init system starts no build.",
                link.display()
            );
            return reading;
        }
        let printed = match probe(link, &["--version"]).await {
            Ok(printed) => printed,
            Err(why) => {
                reading.detail =
                    format!("Runs {running}; the installed build does not answer: {why}.");
                return reading;
            }
        };
        let installed = serde_json::from_str::<Value>(printed.trim())
            .ok()
            .and_then(|v| {
                Some(format!(
                    "swd {} {}",
                    v.get("version")?.as_str()?,
                    v.get("commit")?.as_str()?
                ))
            });
        match installed {
            Some(installed) if installed == running => {
                reading.holds = true;
                reading.fix = None;
                reading.detail = format!("Runs {running}, the build {} names.", link.display());
            }
            Some(installed) => {
                reading.detail = format!(
                    "Runs {running}, and {} names {installed}: the next start runs that build.",
                    link.display()
                );
            }
            None => {
                reading.detail = format!(
                    "Runs {running}; {} does not print a swd build.",
                    link.display()
                );
            }
        }
        reading
    }

    /// Whether the service `sw daemon install` wrote restarts this daemon when it fails.
    async fn restart(&self) -> Reading {
        let (holds, detail) = match &self.installed.service {
            Service::Systemd { unit } => match std::fs::read_to_string(unit) {
                Err(error) => (false, format!("swd.service is not installed: {error}.")),
                Ok(text) if !text.contains("\nRestart=on-failure\n") => (
                    false,
                    "swd.service does not restart a daemon that fails, so a crash waits for the next client to connect.".into(),
                ),
                Ok(text) => {
                    let limits = |key: &str| {
                        text.lines()
                            .find_map(|l| l.strip_prefix(key))
                            .unwrap_or("?")
                            .to_owned()
                    };
                    let (burst, interval) =
                        (limits("StartLimitBurst="), limits("StartLimitIntervalSec="));
                    let result = probe(
                        Path::new("systemctl"),
                        &["--user", "show", "--property=Result", "--value", "swd.service"],
                    )
                    .await;
                    if result.as_deref().map(str::trim) == Ok("start-limit-hit") {
                        (
                            false,
                            format!("systemd stopped restarting swd after {burst} failures in {interval} s; read swd.log, then run sw daemon install."),
                        )
                    } else {
                        (
                            true,
                            format!("swd.service restarts a daemon that fails, at most {burst} times in {interval} s."),
                        )
                    }
                }
            },
            Service::Launchd { plist } => match std::fs::read_to_string(plist) {
                Err(error) => (false, format!("The launchd agent is not installed: {error}.")),
                Ok(text) if !text.contains("<key>SuccessfulExit</key>") => (
                    false,
                    "The launchd agent does not restart a daemon that fails, so a crash waits for the next client to connect.".into(),
                ),
                Ok(_) => (
                    true,
                    "The launchd agent restarts a daemon that exits with an error, at most once every 10 s.".into(),
                ),
            },
            Service::None => (
                false,
                "sw daemon install writes no service on this platform, so nothing restarts a daemon that fails.".into(),
            ),
        };
        Reading {
            step: "restart on failure",
            holds,
            detail,
            fix: (!holds).then(install_fix),
        }
    }

    /// Whether the init system starts this daemon at its service boundary without a client,
    /// and which boundary that is: from login to logout, or from boot under lingering.
    async fn boundary(&self) -> Reading {
        let (holds, detail) = match &self.installed.service {
            Service::Systemd { unit } => {
                if let Err(error) = std::fs::metadata(unit) {
                    (false, format!("swd.service is not installed: {error}."))
                } else {
                    // is-enabled exits non-zero for a unit that is not enabled.
                    let enabled = match probe(
                        Path::new("systemctl"),
                        &["--user", "is-enabled", "swd.service"],
                    )
                    .await
                    {
                        Ok(state) => state.trim().to_owned(),
                        Err(why) => why,
                    };
                    if enabled == "enabled" {
                        (true, systemd_boundary(lingering()))
                    } else {
                        (
                            false,
                            format!("swd.service is not enabled ({enabled}): after a reboot or a new login nothing starts swd until a client connects, so work that falls due waits for one."),
                        )
                    }
                }
            }
            Service::Launchd { plist } => match std::fs::read_to_string(plist) {
                Err(error) => (false, format!("The launchd agent is not installed: {error}.")),
                Ok(text) if !runs_at_load(&text) => (
                    false,
                    "The launchd agent does not run at load: after a reboot or a new login nothing starts swd until a client connects, so work that falls due waits for one.".into(),
                ),
                Ok(_) => {
                    let uid = std::fs::metadata(plist)
                        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
                        .unwrap_or_default();
                    let domain = format!("gui/{uid}");
                    let disabled = probe(Path::new("launchctl"), &["print-disabled", &domain])
                        .await
                        .is_ok_and(|listing| launchd_disabled(&listing));
                    if disabled {
                        (
                            false,
                            "launchd has the agent dev.fairlycertain.somewhere.swd disabled, so nothing starts swd until it is enabled again.".into(),
                        )
                    } else {
                        (
                            true,
                            "The launchd agent starts swd at login and runs it until logout. Work that falls due while you are logged out, or while the Mac sleeps, runs once at the next login or wake.".into(),
                        )
                    }
                }
            },
            Service::None => (
                false,
                "sw daemon install writes no service on this platform, so nothing starts swd without a client.".into(),
            ),
        };
        Reading {
            step: "service boundary",
            holds,
            detail,
            fix: (!holds).then(install_fix),
        }
    }

    /// The free space on the store's volume against its floor, as the kernel reads it at
    /// each admission. The View shows the gauge's reading at each read instead ([`Live`]),
    /// since below the floor this check holds with every other recurring read.
    fn headroom(&self) -> Reading {
        self.store.reading()
    }

    /// The tailnet listener's state: serving the peer routes on the host's node, or why not.
    fn tailnet(&self) -> Reading {
        tailnet_reading(&self.listener.state())
    }

    /// The ownership ledger (durability design, section 6): holds while nothing the daemon
    /// owns stands unknown and nothing live is unaccounted, and links the View either way.
    async fn ownership(&self) -> Reading {
        let mut reading = Reading::plain("ownership", false, "The daemon is not open yet.");
        let Some(daemon) = self.daemon.get() else {
            return reading;
        };
        let req = sw_kernel::ViewRequest {
            view: sw_kernel::ledger::VIEW.into(),
            operation: None,
            budget: sw_kernel::Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        };
        match daemon.view(req).await {
            Ok(page) => ownership_reading(page.scope.as_ref(), &page.rows, daemon.now()),
            Err(e) => {
                reading.detail = format!("The ownership View could not be read: {e}.");
                reading
            }
        }
    }

    /// Whether each host service unit forged wrote is the one this build writes.
    fn host_services(&self) -> Reading {
        let (holds, detail, fix) = crate::host_units::reading(&self.installed.link);
        Reading {
            step: "host services",
            holds,
            detail,
            fix,
        }
    }

    async fn schedules(&self) -> (Reading, Vec<sw_kernel::FailingSchedule>) {
        let failing = if self.running.schedules
            && let Some(daemon) = self.daemon.get()
        {
            daemon.failing_schedules().await.unwrap_or_default()
        } else {
            Vec::new()
        };
        let (holds, detail) = health::schedules_reading(self.running.schedules, &failing);
        (Reading::plain("schedules", holds, detail), failing)
    }
}

impl Execute for Check {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            if call.arguments.get("subject").and_then(Value::as_str) != Some(SUBJECT) {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: sw_kernel::reason::SW_ARGUMENTS_INVALID,
                    message: format!("{CHECK} reads the subject {SUBJECT}"),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            let ((schedules_reading, failing_schedules), host_diag_readings) =
                tokio::join!(self.schedules(), host_diag::readings(&self.daemon));
            let mut readings = vec![
                self.heartbeat().await,
                self.installed_build().await,
                self.socket(),
                self.restart().await,
                self.boundary().await,
                self.headroom(),
                self.tailnet(),
                schedules_reading,
                self.ownership().await,
                self.host_services(),
            ];
            readings.extend(host_diag_readings);
            // The broker's step is listed only where access.yaml names a destination.
            if let Some(health) = &self.broker {
                let (holds, raw) = (health.up(), health.detail());
                let detail = match (holds, raw.is_empty()) {
                    (true, _) => raw,
                    (false, true) => "sw-broker has not started yet; swd starts it with the daemon and again when it exits.".into(),
                    (false, false) => format!("sw-broker is down and swd starts it again: {raw}"),
                };
                readings.push(Reading::plain("broker", holds, detail));
            }
            // The web proxy's step is listed only where the daemon serves it.
            if let Some(proxy) = &self.web_proxy {
                let (holds, detail) = crate::web_proxy::readiness(proxy);
                readings.push(Reading::plain("web-proxy", holds, detail));
            }
            // ast-grep-ignore: no-debug-assert-outside-invariant -- ok(invariant): the order of the list built above, not kernel state
            debug_assert_eq!(readings[HEADROOM_ORDER].step, HEADROOM);
            let holding = readings.iter().filter(|r| r.holds).count();
            let base_order = readings.len();
            let mut steps: Vec<Value> = readings
                .into_iter()
                .enumerate()
                .map(|(order, r)| Value::Object(step_row(order, r)))
                .collect();
            steps.extend(health::failing_schedule_rows(
                &failing_schedules,
                base_order,
            ));
            let total = steps.len();
            let mut output = Map::new();
            output.insert("subject".into(), json!(SUBJECT));
            output.insert("steps".into(), json!(steps));
            Ok(Receipt {
                provider: SUBJECT.into(),
                native: json!({"holding": holding, "steps": total}),
                output,
                summary: format!("{holding} of {total} readiness steps of the daemon hold."),
                resource_generation: None,
            })
        })
    }
}

/// Registers the check, folds it into the `readiness` View beside the machines' checklists,
/// and follows it from each start.
pub fn register(
    composer: &mut Composer,
    running: Running,
    listener: sw_federation::Listener,
    installed: Installed,
    store: Store,
    broker: Option<crate::access::Health>,
    web_proxy: Option<Arc<crate::web_proxy::WebProxy>>,
) -> Result<(), crate::SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| crate::SwdError::Failed(format!("the readiness check: {e}"));
    let name = CapabilityName::new(CHECK).map_err(|e| bad(&e))?;
    let mut check = CapabilityDecl::new(
        name.clone(),
        SchemaDoc::parse(INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(Check {
            daemon: composer.daemon(),
            running,
            listener,
            installed,
            store,
            broker,
            web_proxy,
        })),
        sw_core::DAEMON_PROVIDER,
    )
    .recurring(sw_family_machines::readiness::schedule(|_| {
        Ok(format!("readiness:{SUBJECT}"))
    }));
    check.publishes = vec![
        sw_family_machines::readiness::VIEW.into(),
        "operation".into(),
    ];
    check.timeout = SignedDuration::from_secs(30);
    check.describe = sw_kernel::describe::Describe {
        summary: "Check whether the daemon's own readiness steps hold, changing nothing.".into(),
        use_when: Some(
            "swd misbehaves, or before installing or relying on it: read sw://views/readiness?subject=daemon.".into(),
        ),
        prerequisites: vec![sw_kernel::describe::Prerequisite {
            name: "none; swd is running".into(),
            detail: None,
        }],
        example: Some(serde_json::json!({"subject": "daemon"})),
        arguments: sw_kernel::describe::arguments(&[(
            "subject",
            "Whose checklist to read: daemon, the one this check reads.",
        )]),
        ..Default::default()
    };
    composer.daemon_capability(check);
    let view = sw_family_machines::readiness::VIEW;
    if composer.folds(view) {
        composer.update(view, ViewUpdate::whole(name.clone(), "/steps"));
    } else {
        composer.fold(ViewDecl::new(
            FoldSpec {
                view: view.into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            name.clone(),
            "/steps",
        ));
    }
    composer.readiness(ReadinessStep {
        name: SUBJECT.into(),
        capability: name.clone(),
    });
    composer.follow(StartRead {
        name: "readiness-daemon".into(),
        capability: name,
        arguments: json!({"subject": SUBJECT}),
    });
    Ok(())
}

/// The tailnet listener step from its current [`sw_federation::ListenerState`]: holds while
/// serving peer routes, surfacing any active Tailscale `Health` advisories in `detail`.
fn tailnet_reading(state: &sw_federation::ListenerState) -> Reading {
    use sw_federation::ListenerState;
    let settings = |title, arg| {
        Some(json!({"kind": "settings", "title": title, "account": "daemon", "args": [arg]}))
    };
    let (holds, detail, fix) = match state {
        ListenerState::Off => (
            false,
            "swd runs without --tailnet: it serves no peer route, so it enrolls no peer.".into(),
            settings("Join the tailnet", "swd --tailnet"),
        ),
        ListenerState::Serving {
            url,
            health_warnings,
            ..
        } => {
            let mut detail =
                format!("The host's tailscaled runs; the peer routes are served at {url}.");
            if !health_warnings.is_empty() {
                detail.push_str(" Tailscale health warnings: ");
                detail.push_str(&health_warnings.join("; "));
            }
            (true, detail, None)
        }
        ListenerState::Waiting(why) => (
            false,
            format!("The peer routes wait: {why}."),
            settings("Log in to Tailscale", "tailscale up"),
        ),
        ListenerState::Failed(why) => (
            false,
            format!("The peer routes failed and are tried again: {why}."),
            None,
        ),
        ListenerState::Stopped => (
            false,
            "The peer routes stopped with the daemon.".into(),
            None,
        ),
    };
    Reading {
        step: "tailnet",
        holds,
        detail,
        fix,
    }
}

/// Where the ownership step stands, read from the ownership View's page at `now`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owning {
    /// Nothing stands unknown, nothing live is unaccounted and no lookup is pending.
    Clear,
    /// A lookup is pending: a provider has not said what became of owned work, as for a VM
    /// frozen under a closed laptop lid. It settles, or ends unknown at its budget's end.
    Pending,
    /// Live work this daemon never started.
    Unaccounted,
    /// Owned work stands unknown until a person resolves it.
    Unknown,
}

/// The ownership step (durability design, section 6, and finding F50's campaign row): it
/// holds while nothing the daemon owns stands unknown, nothing live is unaccounted and no
/// lookup of owned work is pending, and it links the View either way. A pending lookup reads
/// with its age and the end of its budget.
fn ownership_reading(scope: Option<&Value>, rows: &[Value], now: jiff::Timestamp) -> Reading {
    let count = |standing: &str| {
        scope
            .and_then(|s| s.pointer(&format!("/standings/{standing}")))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let (unknown, unaccounted) = (count("unknown"), count("unaccounted"));
    let owned: u64 = ["unknown", "in_flight", "confirmed", "releasing"]
        .iter()
        .map(|s| count(s))
        .sum();
    let oldest = rows
        .iter()
        .flat_map(|r| r["unknowns"].as_array().cloned().unwrap_or_default())
        .filter_map(|u| u["age_seconds"].as_i64())
        .max();
    let pending: Vec<(jiff::Timestamp, jiff::Timestamp)> = rows
        .iter()
        .flat_map(|r| r["in_flight"].as_array().cloned().unwrap_or_default())
        .filter_map(|w| {
            let since = w["since"].as_str()?.parse().ok()?;
            let ends = w["budget_ends"].as_str()?.parse().ok()?;
            Some((since, ends))
        })
        .collect();
    let owning = if unknown > 0 {
        Owning::Unknown
    } else if unaccounted > 0 {
        Owning::Unaccounted
    } else if !pending.is_empty() {
        Owning::Pending
    } else {
        Owning::Clear
    };
    let detail = match owning {
        Owning::Clear => {
            format!("Owns {owned}; none stands unknown and nothing live is unaccounted.")
        }
        Owning::Unknown => match oldest {
            Some(age) => format!(
                "{unknown} unknown of {owned} owned, the oldest for {:#}; {unaccounted} unaccounted.",
                jiff::SignedDuration::from_secs(age)
            ),
            None => format!("{unknown} unknown of {owned} owned; {unaccounted} unaccounted."),
        },
        Owning::Unaccounted => {
            format!("Owns {owned}; {unaccounted} unaccounted: live work it never started.")
        }
        Owning::Pending => {
            let since = pending.iter().map(|(since, _)| *since).min().unwrap_or(now);
            let ends = pending.iter().map(|(_, ends)| *ends).max().unwrap_or(now);
            let age = now.duration_since(since).max(jiff::SignedDuration::ZERO);
            format!(
                "{} pending of {owned} owned: a provider has not said what became of the work, the oldest accepted {:#} ago. Each settles when its provider answers, or ends unknown by {ends}.",
                pending.len(),
                jiff::SignedDuration::from_secs(age.as_secs())
            )
        }
    };
    let holds = owning == Owning::Clear;
    Reading {
        step: "ownership",
        holds,
        detail,
        fix: (!holds).then(|| {
            json!({"kind": "view", "title": "Show the ownership ledger", "view": sw_kernel::ledger::VIEW, "arguments": {}, "args": ["sw ownership"]})
        }),
    }
}

/// Where the disk headroom step stands, judged from the store's headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// Free space is at or above the floor: work is admitted.
    Clear,
    /// Free space is below the floor: nothing new is admitted and every recurring read,
    /// readiness among them, holds, while accepted work settles.
    BelowFloor,
    /// The volume could not be read, so nothing is refused for space.
    Unread,
    /// Nothing measures the volume.
    Unwatched,
}

impl Room {
    fn of(headroom: &sw_kernel::Headroom) -> Room {
        match headroom {
            sw_kernel::Headroom::Clear { .. } => Room::Clear,
            sw_kernel::Headroom::Low { .. } => Room::BelowFloor,
            sw_kernel::Headroom::Unread { .. } => Room::Unread,
            sw_kernel::Headroom::Unwatched => Room::Unwatched,
        }
    }
}

/// The disk headroom step for the store at `store` with `headroom`: the free space and the
/// floor, what forged does about them, and what to do.
fn headroom_reading(headroom: &sw_kernel::Headroom, store: &Path) -> Reading {
    let room = Room::of(headroom);
    let dir = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let (detail, fix) = match room {
        Room::Clear => (format!("{headroom}."), None),
        Room::BelowFloor => (
            format!(
                "{headroom}: swd admits nothing new and holds every recurring read, readiness checks among them, while accepted work settles. Free space on the volume that holds {}: work resumes at the next step with room.",
                dir.display()
            ),
            Some(volume_fix(dir)),
        ),
        Room::Unread => (
            format!("{headroom}: nothing is refused for space, and a full disk fails each write."),
            Some(volume_fix(dir)),
        ),
        Room::Unwatched => (format!("{headroom}."), None),
    };
    Reading {
        step: HEADROOM,
        holds: room == Room::Clear,
        detail,
        fix,
    }
}

/// The command that shows the store's volume and its free space.
fn volume_fix(dir: &Path) -> Value {
    let command = format!("df -h {}", dir.display());
    json!({"kind": "copy", "title": format!("Copy {command}"), "args": [command]})
}

/// What a systemd user service enabled at login covers, by whether the user lingers.
fn systemd_boundary(lingering: bool) -> String {
    if lingering {
        "swd.service is enabled and lingering is on: systemd starts swd at boot and runs it while you are logged out.".into()
    } else {
        "swd.service is enabled: systemd starts swd at login and stops it at logout. Work that falls due while you are logged out runs once at your next login; lingering, which this check never turns on, would run it from boot.".into()
    }
}

/// Whether systemd keeps this user's manager running without a login: the file
/// `loginctl enable-linger` writes.
fn lingering() -> bool {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .is_ok_and(|user| Path::new("/var/lib/systemd/linger").join(user).exists())
}

/// Whether a launchd agent's plist starts the job when launchd loads it, at login.
fn runs_at_load(plist: &str) -> bool {
    plist
        .split("<key>RunAtLoad</key>")
        .nth(1)
        .is_some_and(|rest| rest.trim_start().starts_with("<true/>"))
}

/// Whether `launchctl print-disabled` lists the daemon's agent as disabled.
fn launchd_disabled(listing: &str) -> bool {
    listing.lines().any(|line| {
        line.contains("\"dev.fairlycertain.somewhere.swd\"")
            && (line.contains("=> disabled") || line.contains("=> true"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boundary_reads_the_plist_and_launchds_disabled_list() {
        assert!(runs_at_load(
            "<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>"
        ));
        assert!(!runs_at_load("<key>RunAtLoad</key>\n\t<false/>"));
        assert!(!runs_at_load("<key>KeepAlive</key>"));
        let listing = "disabled services = {\n\t\"com.apple.x\" => enabled\n\t\"dev.fairlycertain.somewhere.swd\" => disabled\n}";
        assert!(launchd_disabled(listing));
        assert!(!launchd_disabled(
            &listing.replace("=> disabled", "=> enabled")
        ));
        assert!(systemd_boundary(false).contains("at login"));
        assert!(systemd_boundary(true).contains("at boot"));
    }

    /// `launchctl print-disabled gui/<uid>` as macOS 27.0.1 printed it on the owner's Mac on
    /// 10 November 2026, reduced to two made-up labels (F52). The real list did not name the
    /// daemon's agent, which launchd lists only once it has been disabled or enabled by hand.
    const PRINT_DISABLED: &str = include_str!("../testdata/launchd/print-disabled.txt");

    #[test]
    fn the_boundary_reads_launchds_disabled_list_as_a_mac_prints_it() {
        assert!(!launchd_disabled(PRINT_DISABLED), "the agent is not listed");
        let listed = |state: &str| {
            PRINT_DISABLED.replace(
                "\t}\n",
                &format!("\t\t\"dev.fairlycertain.somewhere.swd\" => {state}\n\t}}\n"),
            )
        };
        assert!(launchd_disabled(&listed("disabled")));
        assert!(!launchd_disabled(&listed("enabled")));
        // Another label that is disabled does not disable the daemon's agent.
        assert!(PRINT_DISABLED.contains("\"org.example.agent\" => disabled"));
    }

    #[derive(Debug)]
    struct Free(u64);
    impl sw_kernel::Volume for Free {
        fn free(&self, _: &Path) -> std::io::Result<u64> {
            Ok(self.0)
        }
    }

    fn headroom(free: u64) -> sw_kernel::Headroom {
        let gauge = sw_kernel::Gauge {
            floor: sw_kernel::Gauge::FLOOR,
            volume: Arc::new(Free(free)),
        };
        sw_kernel::Headroom::read(Some(&gauge), Path::new("/state/swd.db"))
    }

    #[test]
    fn the_headroom_step_names_free_space_the_floor_and_what_to_do() {
        let store = Path::new("/state/swd.db");
        let clear = headroom_reading(&headroom(1 << 30), store);
        assert!(clear.holds);
        assert_eq!(
            clear.detail,
            "1024 MiB free on the store's volume, at or above its 256 MiB floor."
        );
        assert!(clear.fix.is_none());

        let low = headroom_reading(&headroom(100 << 20), store);
        assert!(!low.holds);
        assert!(
            low.detail.starts_with("100 MiB free on the store's volume, below its 256 MiB floor: swd admits nothing new")
                && low.detail.contains("Free space on the volume that holds /state"),
            "{}",
            low.detail
        );
        assert_eq!(low.fix.expect("a fix")["args"][0], "df -h /state");

        let unread = headroom_reading(
            &sw_kernel::Headroom::Unread {
                error: "permission denied".into(),
            },
            store,
        );
        assert!(!unread.holds && unread.detail.contains("permission denied"));
        assert!(!headroom_reading(&sw_kernel::Headroom::Unwatched, store).holds);
        assert_eq!(Room::of(&headroom(100 << 20)), Room::BelowFloor);
        assert_eq!(Last::of(Room::BelowFloor), Last::HeldBelowFloor);
        assert_eq!(Last::of(Room::Unread), Last::Scheduled);
    }

    /// The View as the checks last wrote it: the heartbeat and the disk headroom read five
    /// minutes before `NOW`, from above the floor.
    fn checked() -> Vec<Value> {
        let row = |order: usize, step: &'static str, detail: &str| {
            let mut row = step_row(
                order,
                Reading {
                    step,
                    holds: true,
                    detail: detail.into(),
                    fix: None,
                },
            );
            row.insert("checked_at".into(), json!("2026-11-10T09:55:00Z"));
            row.insert("freshness".into(), json!("current"));
            Value::Object(row)
        };
        vec![
            row(0, "heartbeat", "Runs swd at epoch 3."),
            row(
                HEADROOM_ORDER,
                HEADROOM,
                "319 MiB free on the store's volume, at or above its 256 MiB floor.",
            ),
        ]
    }

    const NOW: &str = "2026-11-10T10:00:00Z";

    /// F51: below the floor the checks hold, so the View read must not show the headroom
    /// read from above it, nor any other step as fresh.
    #[test]
    fn below_the_floor_the_view_reads_the_gauge_and_every_other_step_says_it_is_held() {
        let now: jiff::Timestamp = NOW.parse().expect("an instant");
        let mut steps = checked();
        bring_to(
            &mut steps,
            &headroom(190 << 20),
            Path::new("/state/swd.db"),
            now,
        );
        let step = |name: &str| {
            steps
                .iter()
                .find(|s| s["step"] == name)
                .unwrap_or_else(|| panic!("the step {name}: {steps:?}"))
                .clone()
        };
        let room = step(HEADROOM);
        assert_eq!(steps.len(), 2, "one row per step: {steps:?}");
        assert_eq!(room["holds"], false);
        assert!(
            room["detail"]
                .as_str()
                .is_some_and(|d| d
                    .starts_with("190 MiB free on the store's volume, below its 256 MiB floor")),
            "{room}"
        );
        assert_eq!(room["checked_at"], json!(now));
        assert_eq!(room["freshness"], "current");
        assert_eq!(room["order"], HEADROOM_ORDER);
        let heartbeat = step("heartbeat");
        assert_eq!(heartbeat["freshness"], "stale");
        assert_eq!(heartbeat["checked_at"], "2026-11-10T09:55:00Z");
        assert_eq!(
            heartbeat["detail"],
            "Held below the store's floor, last read 5m ago, and read again once there is room: Runs swd at epoch 3."
        );
    }

    #[test]
    fn above_the_floor_the_view_reads_the_gauge_and_leaves_every_other_step_as_checked() {
        let now: jiff::Timestamp = NOW.parse().expect("an instant");
        let mut steps = checked();
        bring_to(
            &mut steps,
            &headroom(1 << 30),
            Path::new("/state/swd.db"),
            now,
        );
        assert_eq!(steps, {
            let mut want = checked();
            want[1]["detail"] =
                json!("1024 MiB free on the store's volume, at or above its 256 MiB floor.");
            want[1]["checked_at"] = json!(now);
            want
        });
    }

    /// A daemon that opened below the floor never ran its check: the View still names the
    /// free space and the floor.
    #[test]
    fn a_daemon_that_never_checked_still_shows_its_headroom() {
        let now: jiff::Timestamp = NOW.parse().expect("an instant");
        let mut steps = Vec::new();
        bring_to(
            &mut steps,
            &headroom(10 << 20),
            Path::new("/state/swd.db"),
            now,
        );
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0]["key"], "daemon#disk headroom");
        assert_eq!(steps[0]["holds"], false);
    }

    /// F50's campaign row: a VM frozen under a closed laptop lid is pending with an age, not
    /// unknown, and readiness says not ready and links the next supported action.
    #[test]
    fn a_pending_lookup_reads_not_ready_with_its_age_and_its_budgets_end() {
        let now: jiff::Timestamp = "2026-11-10T10:00:00Z".parse().expect("an instant");
        let scope = json!({"standings": {"in_flight": 1}});
        let pending = json!([{
            "resource": "apple/int-9900",
            "standing": "in_flight",
            "in_flight": [{
                "operation": "op_01M6GYS6C0D12ZB7SFBBKG3NE9",
                "capability": "machine.start.v1",
                "state": "waiting",
                "since": "2026-11-10T08:55:00Z",
                "budget_ends": "2026-11-10T10:08:00Z",
            }],
            "unknowns": [],
        }]);
        let reading = ownership_reading(Some(&scope), pending.as_array().expect("rows"), now);
        assert!(!reading.holds, "a pending lookup is not ready");
        assert!(
            reading.detail.starts_with("1 pending of 1 owned")
                && reading.detail.contains("accepted 1h 5m ago")
                && reading.detail.contains("2026-11-10T10:08:00Z"),
            "{}",
            reading.detail
        );
        assert_eq!(reading.fix.expect("a fix")["view"], sw_kernel::ledger::VIEW);

        let settled = json!([{
            "resource": "apple/int-9900",
            "standing": "confirmed",
            "in_flight": [],
            "unknowns": [],
        }]);
        let clear = ownership_reading(
            Some(&json!({"standings": {"confirmed": 1}})),
            settled.as_array().expect("rows"),
            now,
        );
        assert!(clear.holds, "{}", clear.detail);
    }

    #[test]
    fn tailnet_reading_surfaces_tailscale_health_warnings_while_serving() {
        let clean = tailnet_reading(&sw_federation::ListenerState::Serving {
            url: "https://host-linux.example.ts.net:7443/".into(),
            name: "host-linux.example.ts.net".into(),
            addresses: vec!["100.64.0.2:7443".parse().unwrap()],
            health_warnings: Vec::new(),
        });
        assert!(clean.holds);
        assert_eq!(
            clean.detail,
            "The host's tailscaled runs; the peer routes are served at https://host-linux.example.ts.net:7443/."
        );
        assert!(clean.fix.is_none());

        let warned = tailnet_reading(&sw_federation::ListenerState::Serving {
            url: "https://host-linux.example.ts.net:7443/".into(),
            name: "host-linux.example.ts.net".into(),
            addresses: vec!["100.64.0.2:7443".parse().unwrap()],
            health_warnings: vec![
                "DNS unreachable".into(),
                "Subnet routing enabled, IP forwarding disabled".into(),
            ],
        });
        assert!(
            warned.holds,
            "non-fatal Tailscale advisories should not block peer enrollment while routes serve"
        );
        assert_eq!(
            warned.detail,
            "The host's tailscaled runs; the peer routes are served at https://host-linux.example.ts.net:7443/. Tailscale health warnings: DNS unreachable; Subnet routing enabled, IP forwarding disabled"
        );
        assert!(warned.fix.is_none());
    }
}
