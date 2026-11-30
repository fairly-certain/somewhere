//! One daemon process over its own home: started with real flags, ready when it says so and
//! both its sockets answer, and killed when dropped, a panicking test's included. Every wait
//! on a process is bounded by [`BOUND`]: a wait that runs out kills the process group and
//! fails naming what did not happen. On Linux the daemon also dies with the test process that
//! started it, a `kill -9` of the test included.
//!
//! The process code is here, in a test file, because the debt counts of the process, spawn
//! and files bans are at their limits: each item that calls a banned method allows it, with
//! its reason.

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use sw_harness::client_core::{http, sse};
use sw_harness::{Client, Config, Home, REQUEST};
use tempfile::TempDir;

/// `forged-harness`, built by Cargo from this source with the `harness` feature.
pub(crate) const HARNESS: &str = env!("CARGO_BIN_EXE_swd-harness");
/// The shipped `forged`'s `main`, built by Cargo beside it.
pub(crate) const SHIPPED: &str = env!("CARGO_BIN_EXE_swd");

/// The bound on every wait for a process: a start, an exit after a give-way or a signal, a
/// death after SIGKILL, an Operation's settling. It is a backstop on a loaded host, not a
/// wait: the event ends each wait sooner.
pub(crate) const BOUND: Duration = Duration::from_secs(60);

/// The folder every home is made in, short and fixed whatever `TMPDIR` names: a socket's
/// path is at most 103 bytes, and a home's socket is 44 bytes below it.
const BASE: &str = "/tmp";

/// A new home, removed when the value is dropped.
pub(crate) fn home() -> (TempDir, Home) {
    let dir = tempfile::Builder::new()
        .prefix("fh")
        .tempdir_in(BASE)
        .expect("a temporary home");
    let home = Home::at(dir.path());
    (dir, home)
}

/// Writes `config`'s files under `home`.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: writes the home's files before the daemon under test starts"
)]
pub(crate) fn write(home: &Home, config: &Config) {
    for (path, text) in home.files(config) {
        std::fs::create_dir_all(path.parent().expect("a file has a folder")).expect("the folder");
        std::fs::write(&path, text).expect("the file");
    }
}

/// `sw-kind-filed`, the provider bundle's process the bundle rows install (F195).
pub(crate) const FILED: &str = env!("CARGO_BIN_EXE_sw-kind-filed");

/// Installs `sw-kind-filed` as a trusted provider bundle beside `home`'s configuration,
/// as `forge bundle install` lays one out, and answers the directory its kind keeps its
/// machines in, outside the daemon's state and configuration, holding each of `machines`
/// stopped.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: writes the bundle and its machines before the daemon under test starts"
)]
pub(crate) fn install_filed(home: &Home, machines: &[&str]) -> std::path::PathBuf {
    use sha2::Digest as _;
    use std::os::unix::fs::PermissionsExt as _;
    let dir = home
        .config
        .parent()
        .expect("the configuration's folder")
        .join("bundles/sw-kind-filed");
    std::fs::create_dir_all(&dir).expect("the bundle's folder");
    let wrote = run(FILED, &home.root, &["manifest".into(), dir.clone().into()]);
    assert!(wrote.status.success(), "the manifest: {wrote:?}");
    let script = format!("#!/bin/sh\nexec '{FILED}'\n");
    let executable = dir.join("filed");
    std::fs::write(&executable, &script).expect("the executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
        .expect("its mode");
    let sha256: String = sha2::Sha256::digest(script.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let install =
        serde_json::json!({"executable": "filed", "executable_sha256": sha256, "trust": "trusted"});
    std::fs::write(dir.join("install.json"), install.to_string()).expect("install.json");
    let engine = home.root.join("engine");
    std::fs::create_dir_all(&engine).expect("the kind's folder");
    for machine in machines {
        std::fs::write(engine.join(machine), "").expect("a stopped machine");
    }
    engine
}

/// Whether `sw-kind-filed`'s note `name` is in `engine`, and its text.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: reads what the bundle's process wrote"
)]
pub(crate) fn filed_note(engine: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(engine.join(name)).ok()
}

/// The command of a process under test: `HOME` is its home, its soft limit on open files is
/// `open_files` when given, it leads a process group of its own, so a kill reaches what it
/// started, and on Linux the kernel sends it SIGKILL when the thread that started it dies, so a test killed by `kill -9` leaves no daemon behind. macOS
/// has no such signal and the daemon watches no pipe from its parent, so there a killed test
/// leaves its daemon running until the next kill of its group.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: the command of the daemon under test"
)]
#[allow(
    unsafe_code,
    reason = "tests: PR_SET_PDEATHSIG and a file limit between fork and exec need pre_exec"
)]
fn command(binary: &str, home: &Path, open_files: Option<u64>) -> Command {
    let mut command = Command::new(binary);
    command
        .env("HOME", home)
        .stdin(Stdio::null())
        .process_group(0);
    if let Some(limit) = open_files {
        // SAFETY: in the child between fork and exec; getrlimit and setrlimit are
        // async-signal-safe and nothing allocates. A failed getrlimit fails the setrlimit.
        unsafe {
            command.pre_exec(move || {
                let mut files = std::mem::zeroed::<libc::rlimit>();
                libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut files);
                files.rlim_cur = limit;
                match libc::setrlimit(libc::RLIMIT_NOFILE, &raw const files) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
    }
    #[cfg(target_os = "linux")]
    {
        let parent = libc::pid_t::try_from(std::process::id()).expect("a pid");
        // SAFETY: the closure runs in the child between fork and exec. It calls prctl and
        // getppid, which are async-signal-safe, and allocates nothing: the error it may
        // return is made from a raw OS error. The second check covers a parent that died
        // before prctl ran, when no signal would come.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    command
}

/// Sends `signal` to `pid`, or to its whole group when `group`.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: kill(1) signals the daemon under test"
)]
pub(crate) fn signal(pid: u32, signal: &str, group: bool) -> bool {
    let target = if group {
        format!("-{pid}")
    } else {
        pid.to_string()
    };
    Command::new("kill")
        .args([&format!("-{signal}"), "--", &target])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs `binary` with `args` over `home` to its end, as an install check or a refused start
/// does. One that has not ended within [`BOUND`], because it serves instead, is killed with
/// its group, and the row fails.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: waits for the binary under test on a thread, to bound the wait"
)]
pub(crate) fn run(binary: &str, home: &Path, args: &[OsString]) -> Output {
    let child = command(binary, home, None)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    let pid = child.id();
    let (tx, rx) = channel();
    let waiter = std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = if let Ok(output) = rx.recv_timeout(BOUND) {
        output
    } else {
        signal(pid, "KILL", true);
        let _ = waiter.join();
        panic!("{binary} did not end within {BOUND:?}: it started instead of refusing");
    };
    let _ = waiter.join();
    output.expect("the binary is waited for")
}

/// Follows `operation`'s journal stream on `home`'s socket until its `settled` entry and
/// answers the Operation's state, or fails naming the Operation and its last entry when it
/// has not settled within `bound`.
pub(crate) fn settled(home: &Home, operation: &str, bound: Duration) -> Result<String, String> {
    follow(
        home,
        &format!("/v1/operations/{operation}/events"),
        operation,
        bound,
        |entry| entry["kind"] == "settled",
    )?;
    let op = home.client().get(&format!("/v1/operations/{operation}"))?;
    op.json["state"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("the Operation: {} {}", op.status, op.text))
}

/// Reads the event stream at `path` on `home`'s socket until `done` holds for a frame's
/// data, or fails naming `what` and the last frame when `bound` passes first. The stream's
/// keep-alives come every 15 s, so its idle timeout never ends it: a watchdog shuts the
/// connection down at the bound.
#[allow(
    clippy::disallowed_methods,
    reason = "tests: the watchdog thread that bounds the wait on a stream"
)]
pub(crate) fn follow(
    home: &Home,
    path: &str,
    what: &str,
    bound: Duration,
    mut done: impl FnMut(&serde_json::Value) -> bool,
) -> Result<serde_json::Value, String> {
    let stream = http::stream(&home.socket, path, REQUEST, REQUEST)
        .map_err(|e| format!("GET {path}: {e}"))?;
    if stream.status != 200 {
        return Err(format!("GET {path}: {}", stream.status));
    }
    let socket = stream.socket.try_clone().map_err(|e| e.to_string())?;
    let (stop, until) = channel::<()>();
    let watchdog = std::thread::spawn(move || {
        let fired = matches!(until.recv_timeout(bound), Err(RecvTimeoutError::Timeout));
        if fired {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        fired
    });
    let mut parser = sse::Parser::default();
    let mut last = String::from("none");
    let mut found = None;
    for line in stream.body.lines() {
        let Ok(line) = line else { break };
        let Some(frame) = parser.line(&line) else {
            continue;
        };
        let data: serde_json::Value = serde_json::from_str(&frame.data).unwrap_or_default();
        last = data["kind"].as_str().unwrap_or(&frame.event).to_owned();
        if done(&data) {
            found = Some(data);
            break;
        }
    }
    let _ = stop.send(());
    let fired = watchdog.join().unwrap_or(true);
    let _ = stream.socket.shutdown(std::net::Shutdown::Both);
    found.ok_or_else(|| {
        if fired {
            format!("{what} did not settle within {bound:?}; its last entry: {last}")
        } else {
            format!("{path} ended before {what} settled; its last entry: {last}")
        }
    })
}

/// Waits for `pid`, which need not be this process's child, to end, up to `bound`: a
/// `pidfd` the kernel makes readable when the process exits, and one bounded `poll`.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "tests: pidfd_open and poll through libc, to wait on a process that is not a child"
)]
pub(crate) fn ends_within(pid: u32, bound: Duration) -> bool {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let pid = libc::pid_t::try_from(pid).expect("a pid");
    // SAFETY: pidfd_open takes a pid and no flags and answers a new descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        // No such process: it has ended and been reaped.
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    // SAFETY: the descriptor pidfd_open just made is open and owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(libc::c_int::try_from(fd).expect("a descriptor")) };
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = libc::c_int::try_from(bound.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one valid pollfd, which outlives the call.
    unsafe { libc::poll(&raw mut poll, 1, millis) == 1 }
}

/// Runs the ignored test `name` of this binary in a process of its own, where it starts a
/// daemon and prints `orphan <pid> <home>`, then kills that process with SIGKILL, so that
/// no Drop runs, and answers the daemon's pid and home.
#[cfg(target_os = "linux")]
#[allow(
    clippy::disallowed_methods,
    reason = "tests: runs this test binary as the test process to kill"
)]
pub(crate) fn kill_a_test_that_started_a_daemon(name: &str) -> (u32, std::path::PathBuf) {
    let exe = std::env::current_exe().expect("this test binary");
    let mut helper = command(exe.to_str().expect("a UTF-8 path"), Path::new(BASE), None)
        .args([
            "--ignored",
            "--exact",
            name,
            "--nocapture",
            "--test-threads=1",
        ])
        .env("SOMEWHERE_HARNESS_ORPHAN", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper test starts");
    let stdout = helper.stdout.take().expect("the helper's stdout");
    // libtest prints the line after the test's name, so the marker is found anywhere in it.
    // The read is on a thread, so a helper that never prints fails at the bound.
    let (tx, rx) = channel();
    let reader = std::thread::spawn(move || {
        let seen = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| {
                let (_, rest) = line.split_once("orphan ")?;
                let (pid, root) = rest.split_once(' ')?;
                Some((pid.parse::<u32>().ok()?, std::path::PathBuf::from(root)))
            });
        let _ = tx.send(seen);
    });
    let seen = rx.recv_timeout(BOUND).ok().flatten();
    assert!(signal(helper.id(), "KILL", false), "kill -9 the helper");
    let _ = helper.wait();
    let _ = reader.join();
    seen.expect("the helper test printed its daemon")
}

/// Removes a home a killed test left behind.
#[cfg(target_os = "linux")]
pub(crate) fn remove_home(root: &Path) {
    assert!(root.starts_with(BASE), "{} is not a home", root.display());
    let _ = std::fs::remove_dir_all(root);
}

/// What the stderr reader saw.
enum Seen {
    Ready,
    Ended,
}

/// The running process: its ID, the reaper's answer when it exits, and its stderr reader.
struct Process {
    pid: u32,
    exited: Receiver<std::io::Result<ExitStatus>>,
    status: Option<ExitStatus>,
    reaper: Option<JoinHandle<()>>,
    lines: Receiver<Seen>,
    reader: Option<JoinHandle<()>>,
}

/// One `forged-harness` process.
pub(crate) struct Daemon {
    pub(crate) home: Home,
    config: Config,
    process: Option<Process>,
    stderr: Arc<Mutex<String>>,
    // Dropped last, after the process: the home goes with the test.
    _dir: TempDir,
}

impl Daemon {
    /// Writes the configuration into a new home and starts the daemon there.
    pub(crate) fn start(config: Config) -> Daemon {
        Daemon::start_with(|_| config)
    }

    /// Makes a new home, writes the configuration `make` answers for it, after whatever
    /// else `make` puts there, and starts the daemon there.
    pub(crate) fn start_with(make: impl FnOnce(&Home) -> Config) -> Daemon {
        let (dir, home) = home();
        let config = make(&home);
        write(&home, &config);
        let mut daemon = Daemon {
            home,
            config,
            process: None,
            stderr: Arc::default(),
            _dir: dir,
        };
        daemon.launch(true);
        daemon
    }

    /// Starts the process over the home, waits for its ready line, which it writes once its
    /// store is open and its contract socket bound, then for its answer to one request,
    /// which it serves only once its control socket is bound too, and for that socket. An
    /// unattended start waits for the ready line alone and connects to neither socket.
    #[allow(
        clippy::disallowed_methods,
        reason = "tests: the reaper and stderr reader threads of the daemon under test"
    )]
    fn launch(&mut self, attended: bool) {
        let mut child = command(HARNESS, &self.home.root, self.config.open_files)
            .args(self.home.flags(&self.config))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("forged-harness starts");
        let pipe = child.stderr.take().expect("the stderr pipe");
        let pid = child.id();
        let (exit, exited) = channel();
        let reaper = std::thread::spawn(move || {
            let _ = exit.send(child.wait());
        });
        let (tx, lines) = channel();
        let stderr = self.stderr.clone();
        // The reader keeps the pipe drained for the process's life, so the daemon never
        // blocks on a full pipe, and ends at the pipe's end.
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                let ready = line == swd::harness::READY;
                {
                    let mut kept = stderr.lock().unwrap_or_else(PoisonError::into_inner);
                    kept.push_str(&line);
                    kept.push('\n');
                }
                if ready {
                    let _ = tx.send(Seen::Ready);
                }
            }
            let _ = tx.send(Seen::Ended);
        });
        self.process = Some(Process {
            pid,
            exited,
            status: None,
            reaper: Some(reaper),
            lines,
            reader: Some(reader),
        });
        let seen = self.process().lines.recv_timeout(BOUND);
        match seen {
            Ok(Seen::Ready) => {}
            Ok(Seen::Ended) | Err(RecvTimeoutError::Disconnected) => {
                let status = self.wait_within(BOUND, "exit once its stderr ended");
                panic!(
                    "forged-harness ended before it was ready ({status}):\n{}",
                    self.stderr()
                );
            }
            Err(RecvTimeoutError::Timeout) => {
                self.kill();
                panic!(
                    "forged-harness was not ready within {BOUND:?}:\n{}",
                    self.stderr()
                );
            }
        }
        if !attended {
            return;
        }
        let answer = self.client().get("/v1/daemon");
        assert!(
            answer.as_ref().is_ok_and(|a| a.status == 200),
            "the daemon did not answer GET /v1/daemon: {answer:?}\n{}",
            self.stderr()
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&self.home.control).is_ok(),
            "the control socket {} does not answer\n{}",
            self.home.control.display(),
            self.stderr()
        );
    }

    fn process(&mut self) -> &mut Process {
        self.process.as_mut().expect("a started daemon")
    }

    /// Everything the process wrote to standard error so far, the ready line included.
    pub(crate) fn stderr(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A client of the contract's socket.
    pub(crate) fn client(&self) -> Client {
        self.home.client()
    }

    /// A client of the control socket.
    pub(crate) fn control(&self) -> Client {
        self.home.control()
    }

    /// The process's ID.
    pub(crate) fn pid(&self) -> u32 {
        self.process.as_ref().expect("a started daemon").pid
    }

    /// Waits for the process to exit on its own, up to [`BOUND`].
    pub(crate) fn wait(&mut self) -> ExitStatus {
        self.wait_within(BOUND, "exit")
    }

    /// Waits up to `bound` for the process to exit, with every line it wrote read. When it has
    /// not, it is killed with its group and the test fails, naming `what` it did not do.
    pub(crate) fn wait_within(&mut self, bound: Duration, what: &str) -> ExitStatus {
        if let Some(status) = self.process().status {
            return status;
        }
        if let Ok(status) = self.process().exited.recv_timeout(bound) {
            let status = status.expect("the daemon is waited for");
            self.reaped(status);
            return status;
        }
        self.kill();
        panic!(
            "forged-harness did not {what} within {bound:?}:\n{}",
            self.stderr()
        );
    }

    /// Records the exit and joins the threads; the reader only once the pipe has ended,
    /// which a process the daemon started and that kept the pipe may delay.
    fn reaped(&mut self, status: ExitStatus) {
        let process = self.process();
        process.status = Some(status);
        if let Some(reaper) = process.reaper.take() {
            let _ = reaper.join();
        }
        loop {
            match process.lines.recv_timeout(BOUND) {
                Ok(Seen::Ready) => {}
                Ok(Seen::Ended) | Err(RecvTimeoutError::Disconnected) => {
                    if let Some(reader) = process.reader.take() {
                        let _ = reader.join();
                    }
                    return;
                }
                Err(RecvTimeoutError::Timeout) => return,
            }
        }
    }

    /// Sends SIGTERM, which the daemon takes as its own give-way, and waits for its exit.
    pub(crate) fn stop(&mut self) -> ExitStatus {
        let pid = self.pid();
        assert!(signal(pid, "TERM", false), "kill -TERM {pid}");
        self.wait_within(BOUND, "exit after SIGTERM")
    }

    /// Sends SIGTERM through kill(2), with no kill(1) to start first, and waits for the exit:
    /// the stop of a client that stops the daemon the moment it answers (F196).
    #[allow(
        unsafe_code,
        reason = "tests: kill(2) through libc, to signal at once rather than after a fork"
    )]
    pub(crate) fn stop_at_once(&mut self) -> ExitStatus {
        let pid = libc::pid_t::try_from(self.pid()).expect("a pid");
        // SAFETY: kill takes a pid and a signal number and touches no memory.
        let sent = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(sent, 0, "kill -TERM {pid}");
        self.wait_within(BOUND, "exit after SIGTERM")
    }

    /// Kills the process and its group, as a process loss does, and waits for it.
    pub(crate) fn kill(&mut self) {
        let Some(process) = self.process.as_mut() else {
            return;
        };
        if process.status.is_some() {
            return;
        }
        signal(process.pid, "KILL", true);
        match process.exited.recv_timeout(BOUND) {
            Ok(status) => {
                let status = status.expect("the daemon is waited for");
                self.reaped(status);
            }
            Err(_) if std::thread::panicking() => {}
            Err(_) => panic!("forged-harness did not die within {BOUND:?} of SIGKILL"),
        }
    }

    /// Kills the process, if it runs, and starts the same home again: the same store at its
    /// next epoch.
    pub(crate) fn restart(&mut self) {
        self.kill();
        self.launch(true);
    }

    /// Kills the process and starts the same home again with its manual clock at `clock`, as
    /// the init system starts it after a crash, and connects to neither socket: it waits for
    /// the ready line, then for a line naming `want` in the log written since.
    pub(crate) fn restart_unattended(&mut self, clock: &str, want: &'static str) {
        self.kill();
        let written = self.log_len();
        self.config.manual_clock = Some(clock.to_owned());
        self.launch(false);
        self.logged(written, want);
    }

    /// The log's length now, from which [`Daemon::logged`] reads.
    pub(crate) fn log_len(&self) -> u64 {
        std::fs::metadata(&self.home.log).map_or(0, |m| m.len())
    }

    /// Waits up to [`BOUND`] for a line naming `want` in the log past byte `from`, which
    /// `tail -f` reads as the kernel tells it of each write, and answers that line.
    #[allow(
        clippy::disallowed_methods,
        reason = "tests: follows the daemon's log with tail(1), on a thread, to bound the wait"
    )]
    pub(crate) fn logged(&self, from: u64, want: &'static str) -> String {
        // tail(1) is launched as the daemon is, so a killed test leaves no tail behind.
        let mut tail = command("tail", &self.home.root, None)
            .args([format!("-c+{}", from + 1).as_str(), "-f"])
            .arg(&self.home.log)
            .stdout(Stdio::piped())
            .spawn()
            .expect("tail follows the log");
        let lines = BufReader::new(tail.stdout.take().expect("tail's stdout")).lines();
        let (tx, rx) = channel();
        let reader = std::thread::spawn(move || {
            let _ = tx.send(lines.map_while(Result::ok).find(|l| l.contains(want)));
        });
        let seen = rx.recv_timeout(BOUND).ok().flatten();
        let _ = tail.kill();
        let _ = (tail.wait(), reader.join());
        seen.unwrap_or_else(|| panic!("no {want} in the log:\n{}", self.stderr()))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill();
    }
}
