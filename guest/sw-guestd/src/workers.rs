//! The root agent's per-user workspace workers. The first v2 call for a guest user starts
//! one `sw-guestd --worker` process with that user's groups, group and user ID applied
//! before exec, and later calls reuse it. Root never opens a guest file for a call: it only
//! relays frames between a session and the worker. A worker that exits fails its calls in
//! flight and is started again by the next call. The root account is refused.

use crate::account;
use crate::fsys;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use sw_guest_protocol::v2::{self, CANCEL, FAILURE, Failure, RESULT};

/// How long one frame write to a workspace worker may block before the worker is treated as
/// wedged and closed.
const WRITE_DEADLINE: Duration = Duration::from_secs(30);

/// Where a worker's replies go: a v2 session's connection. It never blocks the relay, which
/// every session of the user shares.
pub(crate) trait Sink: Send + Sync {
    /// One frame of a reply; `last` marks the final frame of the call's final message.
    fn frame(&self, stream: u32, kind: u8, data: &[u8], last: bool);
}

struct Route {
    sink: Arc<dyn Sink>,
    stream: u32,
}

pub(crate) struct Worker {
    writer: Mutex<UnixStream>,
    routes: Mutex<HashMap<u32, Route>>,
    next: AtomicU32,
    dead: AtomicBool,
    pid: Option<libc::pid_t>,
    exited: Mutex<bool>,
    exited_changed: Condvar,
}

static WORKERS: Mutex<BTreeMap<String, Arc<Worker>>> = Mutex::new(BTreeMap::new());

/// Whether `user` may hold a session: a guest account that is not root and, in local test
/// mode, the agent's own user.
pub(crate) fn check_user(user: &str) -> Result<(), Failure> {
    identity(user).map(|_| ())
}

/// The running worker for `user`, started if need be.
pub(crate) fn for_user(user: &str) -> Result<Arc<Worker>, Failure> {
    let mut workers = WORKERS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(worker) = workers.get(user)
        && !worker.dead.load(Ordering::SeqCst)
    {
        return Ok(Arc::clone(worker));
    }
    let worker = spawn(user)?;
    workers.insert(user.to_owned(), Arc::clone(&worker));
    Ok(worker)
}

/// The identity to apply: `None` when the agent already runs as the user (local test mode).
type Credential = Option<(u32, u32, Vec<u32>)>;

fn identity(user: &str) -> Result<(account::Account, Credential), Failure> {
    let unknown = || {
        Failure::new(
            "unknown_user",
            format!("guest user {user:?} is unavailable"),
        )
    };
    let account = File::open("/etc/passwd")
        .ok()
        .and_then(|file| account::lookup(user, file))
        .ok_or_else(unknown)?;
    let bad = |message: String| Failure::new("unknown_user", message);
    let uid = account::parse_id(&account.uid).map_err(bad)?;
    let gid = account::parse_id(&account.gid).map_err(bad)?;
    if uid == 0 {
        return Err(Failure::new(
            "root_refused",
            "workspace calls never run as root",
        ));
    }
    let euid = fsys::euid();
    if euid != 0 {
        return if uid == euid {
            Ok((account, None))
        } else {
            Err(Failure::new(
                "user_mismatch",
                "the agent cannot change to the requested user",
            ))
        };
    }
    let groups = File::open("/etc/group")
        .map_err(|e| bad(format!("open /etc/group: {e}")))
        .and_then(|file| account::group_ids(&account, file).map_err(bad))?
        .iter()
        .map(|id| account::parse_id(id).map_err(bad))
        .collect::<Result<Vec<u32>, Failure>>()?;
    Ok((account, Some((uid, gid, groups))))
}

fn spawn(user: &str) -> Result<Arc<Worker>, Failure> {
    let (account, credential) = identity(user)?;
    let unavailable = |e: io::Error| {
        Failure::new(
            "worker_unavailable",
            format!("start the workspace worker: {e}"),
        )
    };
    let (ours, theirs) = UnixStream::pair().map_err(unavailable)?;
    ours.set_write_timeout(Some(WRITE_DEADLINE))
        .map_err(unavailable)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): the agent starts its own workspace worker"
    )]
    let mut command = Command::new("/proc/self/exe");
    command.arg("--worker");
    for base in crate::path_guard::test_bases() {
        command.arg("--allow-root").arg(base);
    }
    command
        .env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.username)
        .env("LOGNAME", &account.username)
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the closure runs in the forked child before exec. It calls only async-signal-safe
    // functions and allocates nothing: the groups were built before the fork, and an io::Error
    // from errno does not allocate.
    unsafe {
        command.pre_exec(move || {
            use crate::sys::check;
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            // Its own session: signals for the agent's terminal or group never reach it.
            check(libc::setsid())?;
            if let Some((uid, gid, groups)) = &credential {
                check(libc::setgroups(groups.len(), groups.as_ptr()))?;
                check(libc::setgid(*gid))?;
                check(libc::setuid(*uid))?;
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(unavailable)?;
    let pid = child.id() as libc::pid_t;
    drop(command);
    let reader = ours.try_clone().map_err(unavailable)?;
    let worker = Arc::new(Worker {
        writer: Mutex::new(ours),
        routes: Mutex::new(HashMap::new()),
        next: AtomicU32::new(1),
        dead: AtomicBool::new(false),
        pid: Some(pid),
        exited: Mutex::new(false),
        exited_changed: Condvar::new(),
    });
    let relay = Arc::clone(&worker);
    let name = user.to_owned();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): a worker's reply relay, which ends with the worker"
    )]
    let started = std::thread::Builder::new().spawn(move || relay.relay(reader, child, &name));
    started.map_err(unavailable)?;
    Ok(worker)
}

impl Worker {
    #[cfg(test)]
    pub(crate) fn for_test(writer: UnixStream) -> Arc<Self> {
        Arc::new(Self {
            writer: Mutex::new(writer),
            routes: Mutex::new(HashMap::new()),
            next: AtomicU32::new(1),
            dead: AtomicBool::new(false),
            pid: None,
            exited: Mutex::new(true),
            exited_changed: Condvar::new(),
        })
    }

    fn routes(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Route>> {
        self.routes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, stream: u32, kind: u8, data: &[u8]) -> io::Result<()> {
        v2::for_each_frame(stream, kind, data, |frame| {
            self.writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .write_all(frame)
        })
    }

    /// Relays one call; returns the worker's stream for it.
    pub(crate) fn call(
        &self,
        sink: Arc<dyn Sink>,
        stream: u32,
        message: &[u8],
    ) -> Result<u32, Failure> {
        let ours = {
            let mut routes = self.routes();
            let mut ours = 0;
            while ours == 0 || routes.contains_key(&ours) {
                ours = self.next.fetch_add(1, Ordering::Relaxed);
            }
            routes.insert(ours, Route { sink, stream });
            ours
        };
        if let Err(e) = self.send(ours, v2::CALL, message) {
            self.routes().remove(&ours);
            self.dead.store(true, Ordering::SeqCst);
            let _ = self
                .writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .shutdown(Shutdown::Both);
            return Err(Failure::new(
                "worker_unavailable",
                format!("relay to the workspace worker: {e}"),
            ));
        }
        Ok(ours)
    }

    pub(crate) fn cancel(&self, ours: u32) {
        let _ = self.send(ours, CANCEL, &[]);
    }

    /// Forgets a call's route: its session has gone, so nothing more is relayed for it.
    pub(crate) fn detach(&self, ours: u32) {
        self.routes().remove(&ours);
    }

    /// Forwards the worker's frames to their sessions until it exits.
    fn relay(self: Arc<Self>, mut reader: UnixStream, mut child: std::process::Child, user: &str) {
        while let Ok((header, data)) = v2::read_frame(&mut reader) {
            let last = !header.more() && matches!(header.base(), RESULT | FAILURE);
            let route = if last {
                self.routes().remove(&header.stream)
            } else {
                self.routes().get(&header.stream).map(|r| Route {
                    sink: Arc::clone(&r.sink),
                    stream: r.stream,
                })
            };
            if let Some(route) = route {
                route.sink.frame(route.stream, header.kind, &data, last);
            }
        }
        self.dead.store(true, Ordering::SeqCst);
        {
            let mut workers = WORKERS.lock().unwrap_or_else(|e| e.into_inner());
            if workers.get(user).is_some_and(|w| Arc::ptr_eq(w, &self)) {
                workers.remove(user);
            }
        }
        let failure = Failure::new(
            "worker_exited",
            "the workspace worker exited during the call",
        )
        .encode();
        // Taken out first: a sink's last frame takes its session's lock, which a session holds
        // while it adds a route here.
        let orphans: Vec<Route> = self.routes().drain().map(|(_, route)| route).collect();
        for route in orphans {
            route.sink.frame(route.stream, FAILURE, &failure, true);
        }
        let _ = child.wait();
        *self.exited.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.exited_changed.notify_all();
    }

    fn close_socket(&self) {
        self.dead.store(true, Ordering::SeqCst);
        let _ = self
            .writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shutdown(Shutdown::Both);
    }

    fn wait_exit_until(&self, deadline: Instant) -> bool {
        let mut exited = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        while !*exited {
            let Some(remaining) = deadline.checked_duration_since(now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (guard, timeout) = self
                .exited_changed
                .wait_timeout_while(exited, remaining, |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
            exited = guard;
            if timeout.timed_out() {
                return *exited;
            }
        }
        true
    }

    fn force_kill_and_wait(&self) {
        let mut exited = self.exited.lock().unwrap_or_else(|e| e.into_inner());
        if !*exited && let Some(pid) = self.pid {
            // SAFETY: kill takes only integers; the worker child is still unreaped (`!*exited`),
            // so its PID has not been reused.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        while !*exited {
            exited = self
                .exited_changed
                .wait(exited)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "debt(time): worker shutdown deadline on the guest's monotonic clock"
)]
fn now() -> Instant {
    Instant::now()
}

/// Detaches every active workspace worker and closes its socket so it immediately cancels and
/// escalates (`SIGTERM` -> `SIGKILL`) any running v2 steps before exiting.
pub(crate) fn begin_shutdown() -> Vec<Arc<Worker>> {
    let workers: Vec<Arc<Worker>> = {
        let mut map = WORKERS.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *map).into_values().collect()
    };
    for worker in &workers {
        worker.close_socket();
    }
    workers
}

/// Waits for every worker returned by [`begin_shutdown`] to finish escalating and reaping its
/// active steps and exit, force-killing any wedged worker past `grace` plus a reap margin.
pub(crate) fn wait_shutdown(workers: Vec<Arc<Worker>>, grace: Duration) {
    if workers.is_empty() {
        return;
    }
    let deadline = now() + grace + Duration::from_secs(2);
    for worker in &workers {
        if !worker.wait_exit_until(deadline) {
            worker.force_kill_and_wait();
        }
    }
}
