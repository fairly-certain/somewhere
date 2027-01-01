//! The supervised external host (capabilities.md, "Module lifecycle"): one process per
//! started subprocess module, spoken to over private pipes ([`crate::protocol`]).
//!
//! A subprocess is a crash boundary, and a box that hides the daemon's own directories
//! ([`crate::confine`]), not a sandbox. The host enforces a cleared environment, a private
//! working directory, private pipes, its own process group, no secret (a destination's
//! credential is the broker's to add), the executable pinned to its install record's digest
//! and the box; it
//! records, and does not enforce, the rest of the filesystem the daemon's user can reach and
//! the network destinations, devices and permissions the manifest names. So a trusted bundle
//! starts with its row's isolation `partial`. An untrusted one runs in the second tier's box
//! inside a scope that limits its memory, CPU and processes, with its row's isolation `full`
//! (K4); a host that cannot give it both, macOS among them, refuses its start
//! `SW_EXTENSION_ISOLATION` before anything runs.
//!
//! Starting acquires, in order, the working directory, the executable's copy, the three
//! pipes, the process and the session, then says hello and probes. The copy is hashed as it
//! is written and runs only when its digest is the install record's; otherwise the start
//! fails `SW_EXTENSION_DIGEST` with nothing spawned (F142). The copy is what runs, so a
//! file replaced after the check is not. The process runs boxed; a host that cannot box it
//! fails the start `SW_EXTENSION_ISOLATION`. A process that exits, or serves another protocol,
//! digest or capability list than the manifest's, fails the start with everything acquired
//! released in reverse, which the failure names. Stopping closes the process's input, waits
//! [`STOP_GRACE`] and kills its group, then removes its directory.
//!
//! An invocation takes one of the module's places ([`Limit`]: the manifest's
//! `limits.in_flight`), waiting in arrival order up to its deadline behind at most sixteen
//! times as many callers, or fails `SW_EXTENSION_BUSY` with nothing run; it is bounded by the manifest's timeout in
//! wall-clock time, past which it fails `SW_EXTENSION_TIMEOUT` and the process is asked to
//! cancel when the manifest allows a cancel during the effect. An ask from the process
//! becomes its Operation's interaction: the invocation parks, its call and slot held, and
//! the answer resumes the same call. An Operation that ends while it waits, cancelled or
//! expired, has its ask answered with how it ended.
//!
//! The supervision of one process is an explicit state machine, [`Supervision`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{Clock, SystemClock};
use sw_kernel::{Code, EffectError, OperationId, reason::Reason};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::confine::{self, Confine, Mechanism, Network, Tier};
use crate::installed::Installed;
use sw_bundle::frame::{self as protocol, Conn, Ended, Incoming};
use sw_bundle::limit::Limit;

/// How long hello and the probe may take.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a process has to exit once its input is closed, before its group is killed.
pub const STOP_GRACE: Duration = Duration::from_secs(2);
/// How long an ended Operation's invocation waits for its answer before it is dropped.
pub const CANCEL_GRACE: Duration = Duration::from_secs(1);
/// The most bytes of a process's standard error the daemon log takes, one line of it, and
/// what an exit's detail quotes.
pub const STDERR_BUDGET: usize = 1 << 20;
pub const STDERR_LINE: usize = 4 << 10;
pub const STDERR_TAIL: usize = 512;

/// The host's reasons.
pub const EXITED: Reason = Reason::new("SW_EXTENSION_EXITED");
pub const PROTOCOL: Reason = Reason::new("SW_EXTENSION_PROTOCOL");
pub const TIMEOUT: Reason = Reason::new("SW_EXTENSION_TIMEOUT");
pub const BUSY: Reason = Reason::new("SW_EXTENSION_BUSY");
pub const NOT_RUNNING: Reason = Reason::new("SW_EXTENSION_NOT_RUNNING");
pub const HELLO: Reason = Reason::new("SW_EXTENSION_HELLO");
pub const ISOLATION: Reason = Reason::new("SW_EXTENSION_ISOLATION");
pub const CONFINEMENT_UNSUPPORTED_HOST: Reason = crate::confine::CONFINEMENT_UNSUPPORTED_HOST;
/// A bundle whose destinations were not granted, or whose broker socket did not open: nothing
/// ran.
pub const GRANT: Reason = Reason::new("SW_EXTENSION_GRANT");
pub const ASK_INVALID: Reason = Reason::new("SW_INTERACTION_INVALID");
pub const DIGEST: Reason = Reason::new("SW_EXTENSION_DIGEST");

/// Where one process stands, from its spawn to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Supervision {
    /// Spawned; hello and the probe have not both answered.
    Starting,
    /// Hello and the probe answered: invocations run.
    Serving,
    /// An invocation ran past its timeout and the process was asked to cancel it; the next
    /// answer it gives makes it serving again.
    Unresponsive,
    /// It ended unasked and the daemon starts it again: how many times this epoch.
    Restarted(u32),
    /// It ended unasked past the restart limit: the module stays failed.
    GivenUp,
    /// The daemon stopped it.
    Stopped,
}

impl Supervision {
    /// `served`: hello and the probe answered, or an unresponsive process answered again.
    pub fn served(self) -> Supervision {
        match self {
            Supervision::Starting | Supervision::Unresponsive | Supervision::Serving => {
                Supervision::Serving
            }
            other => other,
        }
    }

    /// `timed_out`: an invocation ran past its timeout.
    pub fn timed_out(self) -> Supervision {
        match self {
            Supervision::Serving | Supervision::Unresponsive => Supervision::Unresponsive,
            other => other,
        }
    }

    /// `ended`: the process ended unasked, after `restarts` earlier ends this epoch.
    pub fn ended(self, restarts: u32, limit: u32) -> Supervision {
        match self {
            Supervision::Stopped => Supervision::Stopped,
            _ if restarts < limit => Supervision::Restarted(restarts + 1),
            _ => Supervision::GivenUp,
        }
    }

    /// `stopped`: the daemon stopped it.
    pub fn stopped(self) -> Supervision {
        Supervision::Stopped
    }
}

fn failure(code: Code, reason: Reason, message: impl Into<String>) -> EffectError {
    EffectError::new(code, reason, message)
}

pub(crate) use crate::host_callbacks_cursor::Asked;
pub use crate::parked::{BROKER_SOCKET, MAX_SOCKET_PATH};
pub(crate) use crate::parked::{DirGuard, Parked, broker_socket, private_dir};

/// One running process and its session.
#[derive(Debug)]
pub struct Process {
    pub(crate) conn: Conn,
    child: Mutex<Option<Child>>,
    group: Option<u32>,
    dir: PathBuf,
    pub(crate) start: OperationId,
    pub(crate) supervision: Mutex<Supervision>,
    pub(crate) limit: Arc<Limit>,
    /// The invocations in flight by Operation, each with where an ask of its goes.
    pub(crate) asking: Mutex<HashMap<OperationId, mpsc::UnboundedSender<Asked>>>,
    /// The invocations parked on an ask.
    pub(crate) parked: Mutex<HashMap<OperationId, Parked>>,
    /// Active invocation authority handles keyed by unforgeable `call_token`.
    pub(crate) active_calls: Mutex<HashMap<String, Arc<crate::host_callbacks::ActiveCall>>>,
    /// Bound delegated `(Principal, Delegation)` when this process was spawned under a delegated
    /// `ProcessKey::authority`, so background callbacks preserve that ceiling instead of widening.
    pub(crate) bound_authority: Mutex<Option<(sw_kernel::Principal, sw_kernel::Delegation)>>,
    /// The principal the broker knows the process by, when its bundle names destinations.
    pub(crate) principal: Option<String>,
    pub(crate) stopping: AtomicBool,
    /// How the process ended, once it has: its exit in words and stderr's last line.
    pub(crate) exit: watch::Receiver<Option<String>>,
    stderr: Arc<Mutex<String>>,
    /// Whether it runs inside `bwrap`, which reports a signal's death as an exit status.
    boxed: bool,
    /// Background tasks owned by this process (stderr pump, exit watcher, parked ask watchers).
    tasks: Mutex<JoinSet<()>>,
}

impl Process {
    /// Spawns a background task owned by this process, reaping finished tasks first.
    pub(crate) fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(task);
    }
    /// The process group the process runs in, which a kill of the whole group names.
    pub fn group(&self) -> Option<u32> {
        self.group
    }

    /// The process's private broker Unix socket path, when its bundle declared destinations.
    pub(crate) fn broker_socket(&self) -> Option<PathBuf> {
        self.principal
            .as_ref()
            .map(|_| self.dir.join(BROKER_SOCKET))
    }

    pub fn supervision(&self) -> Supervision {
        *self
            .supervision
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn transition(&self, change: impl FnOnce(Supervision) -> Supervision) {
        let mut at = self
            .supervision
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *at = change(*at);
    }

    /// How the process ended, waiting up to `wait` for it.
    pub(crate) async fn exited(&self, wait: Duration) -> String {
        let mut exit = self.exit.clone();
        match tokio::time::timeout(wait, exit.wait_for(Option::is_some)).await {
            Ok(Ok(text)) => text.clone().unwrap_or_default(),
            _ => "it ended".into(),
        }
    }

    /// Stops the process: its input closed, a grace to exit, then its group killed, and its
    /// directory removed.
    pub(crate) async fn stop(&self, kill: &crate::KillGroup) {
        self.stopping.store(true, Ordering::SeqCst);
        self.transition(Supervision::stopped);
        self.release(kill).await;
    }

    /// Releases what an ended or stopped process held, leaving its supervision as it is.
    pub(crate) async fn release(&self, kill: &crate::KillGroup) {
        // The child is taken before the session closes, so the exit watcher never waits on
        // it in place of the stop.
        let child = self
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.conn.close();
        // A process that does not exit within the grace is killed with its whole group. One
        // that exited is reaped, so its group ID may already name another group: it is left.
        if let Some(mut child) = child
            && tokio::time::timeout(STOP_GRACE, child.wait())
                .await
                .is_err()
        {
            if let Some(group) = self.group {
                kill(group);
            }
            let _ = child.kill().await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A provider bundle's process started as the module host starts one, outside any daemon
/// (K3): `forge-conform` hosts a kind's process with it, so the pinned copy, the box with no
/// network, the broker's socket and hello under test are the ones `forged` runs.
#[derive(Debug)]
pub struct Standalone {
    process: Arc<Process>,
    requests: Option<mpsc::UnboundedReceiver<Incoming>>,
}

impl Standalone {
    /// Starts `installed`'s process in a private directory under `work`, boxed by `confine`,
    /// with the broker's socket `broker` opens for its principal when it names destinations.
    pub async fn start(
        installed: &Installed,
        work: &Path,
        kill: &crate::KillGroup,
        broker: Option<(&dyn crate::Brokering, &str)>,
        confine: &Confine,
    ) -> Result<Standalone, String> {
        static STARTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let start = OperationId::from_parts(
            SystemClock.now(),
            u128::from(STARTS.fetch_add(1, Ordering::SeqCst)),
        );
        let (process, requests) = spawn(installed, start, work, kill, broker, confine, None)
            .await
            .map_err(|e| format!("{}: {}", e.reason, e.message))?;
        Ok(Standalone {
            process,
            requests: Some(requests),
        })
    }

    /// The connection to the process.
    pub fn conn(&self) -> Conn {
        self.process.conn.clone()
    }

    /// The module's call limit.
    pub fn limit(&self) -> Arc<Limit> {
        self.process.limit.clone()
    }

    /// The process group, which a kill of the whole group names.
    pub fn group(&self) -> Option<u32> {
        self.process.group()
    }

    /// The process's own broker socket announced in `hello`, when destinations are brokered.
    pub fn broker_socket(&self) -> Option<PathBuf> {
        self.process.broker_socket()
    }

    /// What the process asks the host, once: a provider's `deps.http`.
    pub fn requests(&mut self) -> Option<mpsc::UnboundedReceiver<Incoming>> {
        self.requests.take()
    }

    /// Waits until the process's connection ends.
    pub async fn ended(&self) {
        let _ = self.process.conn.closed().await;
    }

    /// Stops the process and removes its directory.
    pub async fn stop(&self, kill: &crate::KillGroup) {
        self.process.stop(kill).await;
    }
}

/// What the module's row says the host enforces of its grants. A trusted bundle's box is
/// the first tier's, `partial`, naming what it leaves to the user's own; an untrusted one's is
/// the second tier's with its limits, `full`, with nothing left unenforced (K4).
pub fn isolation(installed: &Installed) -> Value {
    let m = &installed.manifest.manifest;
    let planted = cfg!(feature = "planted");
    let mut enforced: Vec<String> = [
        "environment cleared",
        "private working directory",
        "private pipes",
        "own process group",
        "no secret: each destination's credential is the broker's to add",
        "executable pinned to its install record's digest",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let scoped = installed.limits.any() && !planted;
    if scoped {
        enforced.extend(installed.limits.describe());
    }
    let mechanism = Mechanism::here().as_str();
    let (enforcement, not_enforced, confinement) = match installed.tier() {
        Tier::Second if !planted => {
            enforced.extend(
                [
                    "filesystem: the private directory read-write and /usr read-only, nothing else",
                    "network: none; the broker's socket is the only route out",
                    "every namespace unshared, own session, no capability",
                ]
                .into_iter()
                .map(str::to_owned),
            );
            ("full", Vec::new(), format!("{mechanism}+scope"))
        }
        _ => {
            let mut not_enforced =
                vec!["filesystem: the daemon's user's, outside the hidden directories".to_owned()];
            not_enforced.extend(m.network.iter().map(|n| format!("network: {n}")));
            not_enforced.extend(m.devices.iter().map(|d| format!("device: {d}")));
            not_enforced.extend(m.permissions.iter().map(|p| format!("permission: {p}")));
            if !planted {
                enforced.push("the daemon's socket, state and runtime directories hidden".into());
                enforced.push("the configuration directory read-only".into());
            }
            let confinement = match (planted, scoped) {
                (true, _) => "none".to_owned(),
                (false, true) => format!("{mechanism}+scope"),
                (false, false) => mechanism.to_owned(),
            };
            ("partial", not_enforced, confinement)
        }
    };
    let mut row = json!({
        "trust": installed.trust,
        "enforcement": enforcement,
        "enforced": enforced,
        "not_enforced": not_enforced,
        "confinement": confinement,
        "code": {
            "manifest": installed.manifest.digest.to_string(),
            "executable_sha256": installed.executable_sha256,
        },
    });
    if installed.limits.any() {
        row["limits"] = json!(installed.limits);
    }
    if let Some(signer) = &installed.signer {
        row["signer"] = json!(signer);
    }
    if installed.manifest.provider().is_some() {
        let (class, why) =
            crate::class::class_of(&installed.dir, &installed.generation.to_string());
        row["class"] = json!({"name": class.name(), "why": why});
    }
    row
}

/// What a start acquired so far, in order, released in reverse when it fails.
#[derive(Debug, Default)]
struct Acquired(Vec<&'static str>);

impl Acquired {
    fn took(&mut self, what: &'static str) {
        self.0.push(what);
    }

    fn unwound(&self) -> String {
        format!(
            "unwound {}",
            self.0.iter().rev().copied().collect::<Vec<_>>().join(", ")
        )
    }
}

/// Starts `installed`'s process for the start Operation `start`, optionally passing resolved
/// per-bundle `settings` in `hello`.
pub(crate) async fn spawn(
    installed: &Installed,
    start: OperationId,
    work: &Path,
    kill: &crate::KillGroup,
    broker: Option<(&dyn crate::Brokering, &str)>,
    confine: &Confine,
    settings: Option<&Value>,
) -> Result<(Arc<Process>, mpsc::UnboundedReceiver<Incoming>), EffectError> {
    spawn_with_actuator_argv(
        installed, start, work, kill, broker, confine, settings, None,
    )
    .await
}

/// Like [`spawn`], also authorizing `actuator_argv` against the bundle's
/// `IngressActuatorProfile` before allocating or spawning any process.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_with_actuator_argv(
    installed: &Installed,
    start: OperationId,
    work: &Path,
    kill: &crate::KillGroup,
    broker: Option<(&dyn crate::Brokering, &str)>,
    confine: &Confine,
    settings: Option<&Value>,
    actuator_argv: Option<&[String]>,
) -> Result<(Arc<Process>, mpsc::UnboundedReceiver<Incoming>), EffectError> {
    let reference = installed.manifest.reference();
    confine::check_launch_actuator(installed, actuator_argv).map_err(|err| {
        failure(
            Code::Failed,
            err.reason,
            format!("{reference} did not start: {}; nothing ran", err.message),
        )
    })?;
    let mut acquired = Acquired::default();
    let dir = private_dir(work, start);
    let made = std::fs::create_dir_all(&dir).and_then(|()| {
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
    });
    if let Err(e) = made {
        return Err(failure(
            Code::Failed,
            EXITED,
            format!("{reference}'s working directory {}: {e}", dir.display()),
        ));
    }
    let dir_guard = DirGuard::new(dir.clone());
    acquired.took("working directory");
    let refuse = |reason: Reason, why: String| {
        failure(
            Code::Failed,
            reason,
            format!("{reference} did not start: {why}; nothing ran; unwound working directory"),
        )
    };
    let (inst, mut copy_set) = (installed.clone(), JoinSet::new());
    copy_set.spawn_blocking(move || {
        let guard = dir_guard;
        pinned_copy(&inst, guard.path()).map(|copy| (copy, guard))
    });
    let (copy, mut dir_guard) = copy_set
        .join_next()
        .await
        .ok_or_else(|| refuse(EXITED, "copy task missing".into()))?
        .map_err(|e| refuse(EXITED, format!("copy task: {e}")))?
        .map_err(|(r, w)| refuse(r, w))?;
    acquired.took("executable copy");
    // The broker's socket for the bundle's destinations opens in its private directory before
    // the process runs, and hello names it (K3).
    let socket = dir.join(BROKER_SOCKET);
    if let Some((brokering, principal)) = broker {
        broker_socket(&dir).map_err(|why| refuse(GRANT, format!("the broker's socket: {why}")))?;
        brokering
            .open(principal, &socket)
            .await
            .map_err(|why| refuse(GRANT, format!("the broker's socket: {why}")))?;
        acquired.took("broker socket");
    }
    // A provider bundle's process has no network of its own (K3): every call it makes goes
    // through its pipe or the broker's socket.
    let network = if installed.manifest.provider().is_some() {
        Network::Unshared
    } else {
        Network::Host
    };
    let unit = crate::scope::unit(installed.manifest.id(), &start.to_string());
    let scope = installed
        .limits
        .any()
        .then_some((unit.as_str(), &installed.limits));
    let mut command = boxed(confine, &dir, &copy, network, installed.tier(), scope)
        .map_err(|err| refuse(err.reason, err.message))?;
    command
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let undo = |acquired: &Acquired, why: String| {
        failure(
            Code::Failed,
            EXITED,
            format!("{reference} did not start: {why}; {}", acquired.unwound()),
        )
    };
    acquired.took("stdin");
    acquired.took("stdout");
    acquired.took("stderr");
    let mut child = launch(command)
        .await
        .map_err(|e| undo(&acquired, e.to_string()))?;
    acquired.took("process");
    let group = child.id();
    let (Some(stdin), Some(stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(undo(&acquired, "its pipes were not opened".into()));
    };
    let (conn, inbox) = Conn::open(BufReader::new(stdout), stdin);
    acquired.took("session");
    let tail = Arc::new(Mutex::new(String::new()));
    let (exit_tx, exit) = watch::channel(None);
    let process = Arc::new(Process {
        conn,
        child: Mutex::new(Some(child)),
        group,
        dir: dir.clone(),
        start,
        supervision: Mutex::new(Supervision::Starting),
        limit: Arc::new(
            installed
                .manifest
                .in_flight_limit()
                .map_or_else(Limit::unbounded, Limit::new),
        ),
        asking: Mutex::default(),
        parked: Mutex::default(),
        active_calls: Mutex::default(),
        bound_authority: Mutex::default(),
        principal: broker.map(|(_, principal)| principal.to_owned()),
        stopping: AtomicBool::new(false),
        exit,
        stderr: tail.clone(),
        boxed: !cfg!(feature = "planted") && Mechanism::here() == Mechanism::Bwrap,
        tasks: Mutex::new(JoinSet::new()),
    });
    process.spawn_task(stderr_to_log(stderr, reference.clone(), tail));
    let (conn, weak) = (process.conn.clone(), Arc::downgrade(&process));
    process.spawn_task(watch_exit(conn, weak, exit_tx));
    let failed = |why: String, reason: Reason| {
        let process = process.clone();
        let kill = kill.clone();
        let unwound = acquired.unwound();
        let reference = reference.clone();
        async move {
            let exited = if process.conn.ended().is_some() {
                format!(" ({})", process.exited(STOP_GRACE).await)
            } else {
                String::new()
            };
            // The box failed, not the bundle: nothing of the bundle ran.
            let last = process
                .stderr
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let reason = if confine::box_failed(&last)
                || exited.contains("its last line: bwrap: ")
                || exited.contains("its last line: sandbox-exec: ")
            {
                ISOLATION
            } else {
                reason
            };
            process.stop(&kill).await;
            failure(
                Code::Failed,
                reason,
                format!("{reference} did not start: {why}{exited}; {unwound}"),
            )
        }
    };
    let hello = tokio::time::timeout(
        HELLO_TIMEOUT,
        process.conn.call(protocol::HELLO, {
            let mut hello =
                json!({"protocol": {"min": protocol::MIN_VERSION, "max": protocol::VERSION}});
            if broker.is_some() {
                hello["broker"] = json!(socket);
            }
            if let Some(settings) = settings {
                hello["settings"] = settings.clone();
            }
            hello
        }),
    )
    .await;
    let hello = match hello {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) => return Err(failed(format!("hello: {e}"), HELLO).await),
        Err(_) => return Err(failed("hello was not answered".into(), HELLO).await),
    };
    let digest = installed.manifest.digest.to_string();
    let served = match crate::upgrade_health::check_hello_shape_and_digest(&hello, installed) {
        Ok(served) => served,
        Err(msg) => return Err(failed(msg, HELLO).await),
    };
    let mut provided: Vec<String> = installed
        .manifest
        .manifest
        .provides
        .iter()
        .map(|p| p.capability.as_str().to_owned())
        .collect();
    provided.sort();
    // The process answers the newest protocol it speaks in the daemon's range, which must
    // also be in the manifest's; a provider bundle must speak protocol 2.
    let range = &installed.manifest.manifest.host_protocol;
    let spoken = hello["protocol"].as_i64().filter(|v| {
        (protocol::MIN_VERSION..=protocol::VERSION).contains(v)
            && u64::try_from(*v).is_ok_and(|v| (range.min.get()..=range.max.get()).contains(&v))
    });
    let provider = installed.manifest.provider();
    if spoken.is_none() || (provider.is_some() && spoken != Some(sw_bundle::wire::PROTOCOL)) {
        return Err(failed(
            format!("it speaks host protocol {}", hello["protocol"]),
            HELLO,
        )
        .await);
    }
    if let Some(provider) = &provider {
        let verbs: Vec<&str> = provider
            .verbs
            .iter()
            .map(|v| sw_bundle::wire::verb_name(*v))
            .collect();
        let named = &hello["provider"];
        if named["kind"].as_str() != Some(provider.kind.as_str()) || named["verbs"] != json!(verbs)
        {
            return Err(failed(
                format!(
                    "it serves the provider {named}, not the manifest's {} with {verbs:?}",
                    provider.kind
                ),
                HELLO,
            )
            .await);
        }
    }
    if hello["bundle"].as_str() != Some(digest.as_str()) {
        return Err(failed(
            format!(
                "it serves the manifest {}, not the manifest's {digest}",
                hello["bundle"]
            ),
            HELLO,
        )
        .await);
    }
    if served != provided {
        return Err(failed(
            format!("it provides {served:?}, not the manifest's {provided:?}"),
            HELLO,
        )
        .await);
    }
    let probe =
        tokio::time::timeout(PROBE_TIMEOUT, process.conn.call(protocol::PROBE, json!({}))).await;
    match probe {
        Ok(Ok(answer)) if answer["ready"].as_bool() == Some(true) => {}
        Ok(Ok(answer)) => {
            return Err(failed(
                format!("its probe says not ready: {}", answer["detail"]),
                HELLO,
            )
            .await);
        }
        Ok(Err(e)) => return Err(failed(format!("the probe: {e}"), HELLO).await),
        Err(_) => return Err(failed("the probe was not answered".into(), HELLO).await),
    }
    process.transition(Supervision::served);
    // Keep `dir_guard` armed across HELLO and PROBE so future cancellation cannot leak `dir`.
    dir_guard.disarm();
    Ok((process, inbox.requests))
}

/// Copies `installed`'s executable into the private directory `dir` with mode 0500,
/// hashing it as it reads, and answers the copy's path when its SHA-256 is the install
/// record's. The `planted` feature skips the comparison, to prove the test catches it.
fn pinned_copy(installed: &Installed, dir: &Path) -> Result<PathBuf, (Reason, String)> {
    use sha2::Digest as _;
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let name = installed
        .executable
        .file_name()
        .map_or_else(|| "bundle".into(), std::ffi::OsStr::to_os_string);
    let copy = dir.join(name);
    let io = |what: &str, e: std::io::Error| (EXITED, format!("{what}: {e}"));
    let mut from = std::fs::File::open(&installed.executable).map_err(|e| {
        io(
            &format!("its executable {}", installed.executable.display()),
            e,
        )
    })?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): the pinned copy of a bundle's executable"
    )]
    let mut to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&copy)
        .map_err(|e| io("its executable's copy", e))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0u8; 64 << 10];
    loop {
        let n = from
            .read(&mut buffer)
            .map_err(|e| io("reading its executable", e))?;
        if n == 0 {
            break;
        }
        let part = buffer.get(..n).unwrap_or_default();
        hasher.update(part);
        to.write_all(part)
            .map_err(|e| io("writing its executable's copy", e))?;
    }
    to.sync_all()
        .map_err(|e| io("writing its executable's copy", e))?;
    drop(to);
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual != installed.executable_sha256 && !cfg!(feature = "planted") {
        return Err((
            DIGEST,
            format!(
                "its executable {} has the SHA-256 {actual}, not the install record's {}",
                installed.executable.display(),
                installed.executable_sha256
            ),
        ));
    }
    Ok(copy)
}

/// The command that runs `executable` boxed by `confine` in `dir`, in `tier`'s box and in
/// `scope` when it names one, with a cleared environment, or why this host cannot box it.
/// The `planted` feature runs it unboxed and unscoped, to prove the tests catch it.
fn boxed(
    confine: &Confine,
    dir: &Path,
    executable: &Path,
    network: Network,
    tier: Tier,
    scope: Option<(&str, &crate::scope::Limits)>,
) -> Result<Command, confine::ConfineError> {
    let boxed = if cfg!(feature = "planted") {
        confine::Boxed {
            program: executable.to_path_buf(),
            args: Vec::new(),
            env: Vec::new(),
        }
    } else {
        confine.program(dir, executable, network, tier, scope)?
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): the module host builds the planned command"
    )]
    let mut command = Command::new(boxed.program);
    command.args(boxed.args).env_clear().envs(boxed.env);
    Ok(command)
}

/// Spawns `command`. On Linux the spawn runs on one thread that lives as long as the
/// daemon: the box's `--die-with-parent` follows the thread that spawned it, and a runtime
/// thread can end while the daemon lives. A copy just written can be busy for a moment
/// while another thread's child still holds it open, so a busy text is tried again.
async fn launch(mut command: Command) -> std::io::Result<Child> {
    let handle = tokio::runtime::Handle::current();
    let mut retries = 5u8;
    loop {
        let (reply, answer) = oneshot::channel();
        spawner()
            .send(Spawn(command, handle.clone(), reply))
            .map_err(|_| std::io::Error::other("the spawning thread is gone"))?;
        match answer
            .await
            .map_err(|_| std::io::Error::other("the spawning thread did not answer"))?
        {
            Ok(child) => return Ok(child),
            Err((returned, err)) if err.raw_os_error() == Some(ETXTBSY) && retries > 0 => {
                retries -= 1;
                command = returned;
                SystemClock.sleep(SignedDuration::from_millis(10)).await;
            }
            Err((_, err)) => return Err(err),
        }
    }
}

/// One spawn the spawning thread runs.
struct Spawn(
    Command,
    tokio::runtime::Handle,
    oneshot::Sender<Result<Child, (Command, std::io::Error)>>,
);

/// The spawning thread's queue, started on first use.
fn spawner() -> &'static std::sync::mpsc::Sender<Spawn> {
    static SPAWNER: std::sync::OnceLock<std::sync::mpsc::Sender<Spawn>> =
        std::sync::OnceLock::new();
    SPAWNER.get_or_init(|| {
        let (send, receive) = std::sync::mpsc::channel::<Spawn>();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): the module host's spawning thread, for the daemon's life"
        )]
        let started = std::thread::Builder::new()
            .name("forge-extensions-spawn".into())
            .spawn(move || {
                for Spawn(mut command, handle, reply) in receive {
                    let _entered = handle.enter();
                    let _ = reply.send(command.spawn().map_err(|e| (command, e)));
                }
            });
        if let Err(error) = started {
            tracing::error!(%error, "the extensions' spawning thread did not start");
        }
        send
    })
}

/// `ETXTBSY`: a file being written cannot be run, on Linux and macOS alike.
const ETXTBSY: i32 = 26;

/// Waits for the process to end and records how: its exit status and the last line of its
/// standard error. A protocol violation kills its group, since nothing it says can be
/// trusted.
async fn watch_exit(conn: Conn, process: Weak<Process>, exit: watch::Sender<Option<String>>) {
    let ended = conn.closed().await;
    let Some(process) = process.upgrade() else {
        return;
    };
    let mut child = process
        .child
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if ended.violated()
        && let Some(c) = child.as_mut()
    {
        // Nothing a process that broke the protocol says can be trusted: it is killed, and
        // the module host's stop for its exit kills its group.
        let _ = c.start_kill();
    }
    let status = match child.as_mut() {
        Some(child) => match tokio::time::timeout(STOP_GRACE, child.wait()).await {
            Ok(Ok(status)) => describe(status, process.boxed),
            Ok(Err(e)) => format!("its exit could not be read: {e}"),
            Err(_) => {
                let _ = child.start_kill();
                "it did not exit".into()
            }
        },
        None => "it was stopped".into(),
    };
    // A stop takes the child itself; a child read here goes back for nothing.
    let last = process
        .stderr
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let detail = match (&ended, last.is_empty()) {
        (Ended::Violation(why), _) => format!("{why}; {status}"),
        (_, true) => status,
        (_, false) => format!("{status}; its last line: {last}"),
    };
    let _ = exit.send(Some(detail));
}

/// An exit status as Go's `os.ProcessState` writes it, so a reason reads the same. `bwrap`
/// passes its child's death by a signal on as the exit status 128 plus the signal, so a
/// boxed process's status past 128 is read as that signal.
fn describe(status: std::process::ExitStatus, boxed: bool) -> String {
    use std::os::unix::process::ExitStatusExt;
    let signal = status.signal().or_else(|| {
        status
            .code()
            .filter(|c| boxed && (129..=192).contains(c))
            .map(|c| c - 128)
    });
    let code = status.code().filter(|_| signal.is_none());
    match (code, signal) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(9)) => "signal: killed".into(),
        (None, Some(15)) => "signal: terminated".into(),
        (None, Some(signal)) => format!("signal: {signal}"),
        (None, None) => "it ended".into(),
    }
}

/// Copies a process's standard error to the daemon log, each line cut at [`STDERR_LINE`]
/// and the whole within [`STDERR_BUDGET`], keeping its last line for an exit's detail.
async fn stderr_to_log(
    stderr: tokio::process::ChildStderr,
    bundle: String,
    tail: Arc<Mutex<String>>,
) {
    let mut lines = BufReader::new(stderr).lines();
    let mut spent = 0usize;
    while let Ok(Some(line)) = lines.next_line().await {
        let mut cut = line;
        if cut.len() > STDERR_LINE {
            let at = (0..=STDERR_LINE)
                .rev()
                .find(|i| cut.is_char_boundary(*i))
                .unwrap_or(0);
            cut.truncate(at);
        }
        spent += cut.len();
        if spent <= STDERR_BUDGET {
            tracing::info!(bundle = %bundle, "extension stderr: {cut}");
        }
        let mut last = tail.lock().unwrap_or_else(PoisonError::into_inner);
        let at = (0..=STDERR_TAIL.min(cut.len()))
            .rev()
            .find(|i| cut.is_char_boundary(*i))
            .unwrap_or(0);
        *last = cut[..at].to_owned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Process {
        pub(crate) fn test_stub(start: OperationId, dir: PathBuf) -> Arc<Self> {
            let (r, _w) = tokio::io::duplex(64);
            let (_r2, w2) = tokio::io::duplex(64);
            let (conn, _inbox) = Conn::open(BufReader::new(r), w2);
            let (_exit_tx, exit) = watch::channel(None);
            Arc::new(Self {
                conn,
                child: Mutex::new(None),
                group: None,
                dir,
                start,
                supervision: Mutex::new(Supervision::Serving),
                limit: Arc::new(Limit::new(1)),
                asking: Mutex::default(),
                parked: Mutex::default(),
                active_calls: Mutex::default(),
                bound_authority: Mutex::default(),
                principal: None,
                stopping: AtomicBool::new(false),
                exit,
                stderr: Arc::new(Mutex::new(String::new())),
                boxed: false,
                tasks: Mutex::new(JoinSet::new()),
            })
        }

        pub(crate) fn test_stub_exited(
            start: OperationId,
            dir: PathBuf,
            detail: &str,
        ) -> Arc<Self> {
            let (r, _w) = tokio::io::duplex(64);
            let (_r2, w2) = tokio::io::duplex(64);
            let (conn, _inbox) = Conn::open(BufReader::new(r), w2);
            let (exit_tx, exit) = watch::channel(Some(detail.to_owned()));
            drop(exit_tx);
            Arc::new(Self {
                conn,
                child: Mutex::new(None),
                group: None,
                dir,
                start,
                supervision: Mutex::new(Supervision::Serving),
                limit: Arc::new(Limit::new(1)),
                asking: Mutex::default(),
                parked: Mutex::default(),
                active_calls: Mutex::default(),
                bound_authority: Mutex::default(),
                principal: None,
                stopping: AtomicBool::new(false),
                exit,
                stderr: Arc::new(Mutex::new(String::new())),
                boxed: false,
                tasks: Mutex::new(JoinSet::new()),
            })
        }
    }

    #[test]
    fn supervision_moves_only_by_its_named_transitions() {
        let serving = Supervision::Starting.served();
        assert_eq!(serving, Supervision::Serving);
        assert_eq!(serving.timed_out(), Supervision::Unresponsive);
        assert_eq!(serving.timed_out().served(), Supervision::Serving);
        assert_eq!(serving.ended(0, 5), Supervision::Restarted(1));
        assert_eq!(serving.ended(5, 5), Supervision::GivenUp);
        assert_eq!(serving.stopped().ended(0, 5), Supervision::Stopped);
        assert_eq!(Supervision::GivenUp.served(), Supervision::GivenUp);
    }

    #[test]
    fn the_broker_socket_fits_under_the_real_state_directory_with_a_long_bundle_id() {
        // macOS's installed daemon keeps its state in /Users/dev/.local/state/somewhere.
        let work = Path::new("/Users/dev/.local/state/somewhere/extensions");
        // An ID's length is the same at every instant.
        let start = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1);
        let socket = broker_socket(&private_dir(work, start)).expect("a socket path that fits");
        let length = socket.as_os_str().len();
        assert!(
            length <= MAX_SOCKET_PATH - 10,
            "{length}: {}",
            socket.display()
        );
        // The bundle's ID is not in the path, so a long one costs nothing.
        assert!(!socket.to_string_lossy().contains("forge-provider-filed"));
    }

    #[test]
    fn a_state_directory_too_long_for_a_socket_is_refused_with_its_length() {
        let work = Path::new(
            "/Users/someone-with-a-long-account-name/.local/state/somewhere-production-site/extensions",
        );
        // An ID's length is the same at every instant.
        let start = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1);
        let why = broker_socket(&private_dir(work, start)).expect_err("too long for macOS");
        assert!(why.contains("bytes") && why.contains("103"), "{why}");
    }

    #[test]
    fn a_start_names_what_it_released_in_reverse() {
        let mut acquired = Acquired::default();
        for what in [
            "working directory",
            "executable copy",
            "stdin",
            "stdout",
            "stderr",
            "process",
            "session",
        ] {
            acquired.took(what);
        }
        assert_eq!(
            acquired.unwound(),
            "unwound session, process, stderr, stdout, stdin, executable copy, working directory"
        );
    }
}
