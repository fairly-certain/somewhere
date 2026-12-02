//! One connection: one request, readiness, and for `exec` one command with
//! its streams, controls and exit status; or, for a protocol v2 `session` request, the
//! multiplexed calls of [`crate::mux`]. This mirrors `serveConnection`
//! and `readCommandInput` in `cli/internal/guestcontrol/agent_linux.go`.
//! Nothing here logs or keeps a request, its environment or its input.

use crate::command::{self, Mode};
use crate::frame::{self, Conn};
use crate::json;
use crate::request::{self, Decoded, Request, Window};
use crate::sys::{self, SharedFd};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::Duration;

pub(crate) const PROTOCOL: i64 = 1;
pub(crate) const NO_CORE_CAPABILITY: &str = "process-dumps-disabled-v1";
const HANDSHAKE: Duration = Duration::from_secs(5);
const WAIT_DELAY: Duration = Duration::from_secs(2);
/// Coyote-time grace window after `SIGTERM` before escalating to `SIGKILL`.
pub(crate) const TERM_GRACE: Duration = Duration::from_secs(1);
const COPY_BUFFER: usize = 32 << 10;

/// The direct child, and whether it has been reaped. Signals go to its
/// process group only while it is unreaped, so its ID cannot have been
/// reused by then.
#[derive(Default)]
struct Child {
    pid: Option<libc::pid_t>,
    reaped: bool,
    term_sent: bool,
}

pub(crate) struct Session {
    conn: Conn,
    child: Mutex<Child>,
    child_changed: Condvar,
    cancelled: AtomicBool,
}

impl Session {
    pub(crate) fn new(fd: OwnedFd) -> Arc<Self> {
        Arc::new(Self {
            conn: Conn::new(fd),
            child: Mutex::new(Child::default()),
            child_changed: Condvar::new(),
            cancelled: AtomicBool::new(false),
        })
    }

    /// Starts graceful cancellation without blocking: closes the connection and sends `SIGTERM`
    /// once to the unreaped child process group.
    pub(crate) fn begin_cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.conn.shutdown();
        self.signal_term_once();
    }

    /// Escalates immediately to `SIGKILL` on any unreaped child process group.
    pub(crate) fn force_kill(&self) {
        self.signal(libc::SIGKILL);
    }

    /// Ends the operation: closes the connection, sends `SIGTERM` to the command's process group,
    /// waits up to [`TERM_GRACE`] for it to exit cleanly, and escalates to `SIGKILL` if it stays
    /// alive.
    pub(crate) fn cancel(&self) {
        self.cancel_with_grace(TERM_GRACE);
    }

    fn cancel_with_grace(&self, grace: Duration) {
        self.begin_cancel();
        let child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if child.pid.is_none() || child.reaped {
            return;
        }
        let (child, _) = self
            .child_changed
            .wait_timeout_while(child, grace, |c| !c.reaped)
            .unwrap_or_else(|e| e.into_inner());
        if let (Some(pid), false) = (child.pid, child.reaped) {
            // SAFETY: kill takes only integers; the process group is the unreaped child's, so its ID
            // has not been reused.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }

    fn signal_term_once(&self) {
        let mut child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(pid), false, false) = (child.pid, child.reaped, child.term_sent) {
            child.term_sent = true;
            // SAFETY: kill takes only integers; the process group is the unreaped child's, so its ID
            // has not been reused.
            unsafe { libc::kill(-pid, libc::SIGTERM) };
        }
    }

    fn signal(&self, signal: libc::c_int) {
        let child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let (Some(pid), false) = (child.pid, child.reaped) {
            // SAFETY: kill takes only integers; the process group is the unreaped child's, so its ID
            // has not been reused.
            unsafe { libc::kill(-pid, signal) };
        }
    }

    pub(crate) fn conn(&self) -> &Conn {
        &self.conn
    }

    fn fail(&self, message: &str) {
        let _ = self.conn.frame(frame::FAILURE, message.as_bytes());
    }

    pub(crate) fn serve(self: &Arc<Self>, version: &str) {
        self.serve_inner(version);
        self.conn.shutdown();
    }

    fn serve_inner(self: &Arc<Self>, version: &str) {
        self.conn
            .set_deadline(Some(sys::Deadline::after(HANDSHAKE)));
        let request = match self.conn.read_frame() {
            Ok((frame::REQUEST, data)) => request::decode_request(&data),
            _ => Decoded::Invalid,
        };
        let request = match request {
            Decoded::Invalid => return self.fail("invalid guest request"),
            Decoded::NotOneObject => return self.fail("guest request must contain one object"),
            Decoded::Request(request) => request,
        };
        let session = request.protocol == sw_guest_protocol::PROTOCOL_VERSION_V2
            && request.method == sw_guest_protocol::v2::SESSION_METHOD;
        if !session
            && (request.protocol != PROTOCOL
                || (request.method != "ping" && request.method != "exec"))
        {
            return self.fail("unsupported guest protocol or method");
        }
        if request.method == "exec"
            && (request.user.is_empty() || request.argv.first().is_none_or(String::is_empty))
        {
            return self.fail("guest execution requires an explicit user and argument vector");
        }
        // A v2 session is bound to one guest user, checked before READY.
        if session {
            if request.user.is_empty() {
                return self.fail("a guest v2 session requires an explicit user");
            }
            if let Err(failure) = crate::workers::check_user(&request.user) {
                return self.fail(&format!("{}: {}", failure.code, failure.message));
            }
        }
        let Ok(boot) = std::fs::read("/proc/sys/kernel/random/boot_id") else {
            return self.fail("guest boot identity is unavailable");
        };
        let boot = trim_space(&boot);
        if !request.expected_boot_id.is_empty() && request.expected_boot_id.as_bytes() != boot {
            return self.fail("guest boot identity differs from the requested machine");
        }
        let protected = crate::protect::protected();
        let readiness = if session {
            let capabilities = crate::mux::capabilities(protected);
            sw_guest_protocol::v2::encode_ready(version, boot, &capabilities)
        } else {
            ready(version, boot, protected)
        };
        if self.conn.frame(frame::READY, &readiness).is_err() {
            return;
        }
        self.conn.set_deadline(None);
        if session {
            return crate::mux::serve(self, &request.user, version, boot);
        }
        if request.method == "exec" {
            self.execute(&request);
        }
    }

    fn execute(self: &Arc<Self>, request: &Request) {
        let prepared = match command::prepare(request) {
            Ok(prepared) => prepared,
            Err(message) => return self.refuse_start(&format!("{message}\n")),
        };
        if let Some(window) = request.terminal
            && (window.rows == 0 || window.columns == 0)
        {
            return self.fail("invalid terminal dimensions");
        }
        thread::scope(|scope| {
            let started = match request.terminal {
                Some(window) => self.start_terminal(scope, &prepared, window),
                None => self.start_pipes(scope, &prepared),
            };
            let Some(streams) = started else {
                return self.refuse_start("guest command could not start\n");
            };
            // A cancellation that arrived while the command started signals it now; the reader
            // thread observes the closed connection and escalates to SIGKILL after TERM_GRACE.
            if self.cancelled.load(Ordering::SeqCst) {
                self.signal_term_once();
            }
            let reader = {
                let session = Arc::clone(self);
                let streams = Arc::clone(&streams);
                scope.spawn(move || {
                    session.read_input(&streams);
                    session.cancel();
                })
            };
            let status = self.wait_child();
            let mut code = match status {
                Some(status) if libc::WIFEXITED(status) => libc::WEXITSTATUS(status),
                Some(status) if libc::WIFSIGNALED(status) => 128 + libc::WTERMSIG(status),
                _ => 127,
            };
            // Bound the output drain: a descendant may still hold the output.
            let drained = streams.drain(WAIT_DELAY);
            streams.input.close();
            // Go's Wait reports ErrWaitDelay for a successful exit whose piped
            // output did not close in time, which the agent reports as 127. A
            // terminal is not waited on, as creack/pty hands Go a file.
            if !drained && !streams.terminal && code == 0 {
                code = 127;
            }
            let _ = self.conn.frame(frame::EXIT, code.to_string().as_bytes());
            self.conn.shutdown();
            let _ = reader.join();
        });
    }

    fn refuse_start(&self, message: &str) {
        let _ = self.conn.frame(frame::ERROR_OUTPUT, message.as_bytes());
        let _ = self.conn.frame(frame::EXIT, b"127");
    }

    fn start_pipes<'scope>(
        self: &Arc<Self>,
        scope: &'scope thread::Scope<'scope, '_>,
        prepared: &command::Prepared,
    ) -> Option<Arc<Streams>> {
        let (stdin_read, stdin_write) = sys::pipe(libc::O_CLOEXEC).ok()?;
        let (stdout_read, stdout_write) = sys::pipe(libc::O_CLOEXEC).ok()?;
        let (stderr_read, stderr_write) = sys::pipe(libc::O_CLOEXEC).ok()?;
        let stdio = [stdin_read.into(), stdout_write.into(), stderr_write.into()];
        let mut command = prepared.command(Mode::Pipes, stdio).ok()?;
        let child = command.spawn().ok()?;
        drop(command);
        self.child.lock().unwrap_or_else(|e| e.into_inner()).pid = Some(child.id() as libc::pid_t);
        let streams = Arc::new(Streams {
            terminal: false,
            input: SharedFdRef::Owned(SharedFd::new(stdin_write).ok()?),
            outputs: vec![
                (frame::OUTPUT, Arc::new(SharedFd::new(stdout_read).ok()?)),
                (
                    frame::ERROR_OUTPUT,
                    Arc::new(SharedFd::new(stderr_read).ok()?),
                ),
            ],
            done: Mutex::new(None),
        });
        streams.pump(scope, self);
        Some(streams)
    }

    fn start_terminal<'scope>(
        self: &Arc<Self>,
        scope: &'scope thread::Scope<'scope, '_>,
        prepared: &command::Prepared,
        window: Window,
    ) -> Option<Arc<Streams>> {
        let (master, slave) = open_terminal(window).ok()?;
        let stdio = [
            Stdio::from(slave.try_clone().ok()?),
            Stdio::from(slave.try_clone().ok()?),
            Stdio::from(slave),
        ];
        let mut command = prepared.command(Mode::Terminal, stdio).ok()?;
        let child = command.spawn().ok()?;
        // The parent's slave descriptors close here, so the master reports
        // the end of output once the command's side closes.
        drop(command);
        self.child.lock().unwrap_or_else(|e| e.into_inner()).pid = Some(child.id() as libc::pid_t);
        let master = Arc::new(SharedFd::new(master).ok()?);
        let streams = Arc::new(Streams {
            terminal: true,
            input: SharedFdRef::Shared(Arc::clone(&master)),
            outputs: vec![(frame::OUTPUT, master)],
            done: Mutex::new(None),
        });
        streams.pump(scope, self);
        Some(streams)
    }

    /// Waits for the direct child without reaping it, marks it reaped under
    /// the lock signals take, then reaps it.
    fn wait_child(&self) -> Option<libc::c_int> {
        let pid = self.child.lock().unwrap_or_else(|e| e.into_inner()).pid?;
        loop {
            // SAFETY: an all-zero siginfo_t is a valid value of this plain C struct.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: waitid writes one live siginfo_t.
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if result == 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return None;
            }
        }
        self.child.lock().unwrap_or_else(|e| e.into_inner()).reaped = true;
        self.child_changed.notify_all();
        let mut status = 0;
        loop {
            // SAFETY: waitpid writes one live int.
            let result = unsafe { libc::waitpid(pid, &mut status, 0) };
            if result == pid {
                return Some(status);
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return None;
            }
        }
    }

    /// `readCommandInput`: input, end of input, resize and signal frames
    /// until the connection ends or a frame is invalid.
    fn read_input(&self, streams: &Streams) {
        let mut closed = false;
        while let Ok((kind, data)) = self.conn.read_frame() {
            match kind {
                frame::INPUT => {
                    if !closed && streams.input.write_all(&data).is_err() {
                        closed = true;
                    }
                }
                frame::INPUT_END => {
                    if !closed {
                        if streams.terminal {
                            let _ = streams.input.write_all(&[4]);
                        } else {
                            streams.input.close();
                        }
                        closed = true;
                    }
                }
                frame::RESIZE => {
                    let Some(window) = request::decode_window(&data) else {
                        break;
                    };
                    if !streams.terminal || window.rows == 0 || window.columns == 0 {
                        break;
                    }
                    if streams.input.with(|fd| set_size(fd, window)).is_err() {
                        break;
                    }
                }
                frame::SIGNAL => {
                    let signal = match data.as_slice() {
                        b"INT" => libc::SIGINT,
                        b"TERM" => libc::SIGTERM,
                        b"HUP" => libc::SIGHUP,
                        b"QUIT" => libc::SIGQUIT,
                        _ => break,
                    };
                    self.signal(signal);
                }
                _ => break,
            }
        }
        streams.input.close();
    }
}

/// The command's stdin, or for a terminal the master it shares with output.
enum SharedFdRef {
    Owned(SharedFd),
    Shared(Arc<SharedFd>),
}

impl std::ops::Deref for SharedFdRef {
    type Target = SharedFd;
    fn deref(&self) -> &SharedFd {
        match self {
            SharedFdRef::Owned(fd) => fd,
            SharedFdRef::Shared(fd) => fd,
        }
    }
}

struct Streams {
    terminal: bool,
    input: SharedFdRef,
    outputs: Vec<(u8, Arc<SharedFd>)>,
    done: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Streams {
    /// Copies each output to its frames until it ends or the connection
    /// fails, as Go's copying goroutines do.
    fn pump<'scope>(&self, scope: &'scope thread::Scope<'scope, '_>, session: &Arc<Session>) {
        let (sender, receiver) = mpsc::channel();
        for (kind, source) in &self.outputs {
            let (kind, source, session, sender) = (
                *kind,
                Arc::clone(source),
                Arc::clone(session),
                sender.clone(),
            );
            scope.spawn(move || {
                let mut buffer = vec![0u8; COPY_BUFFER];
                while let Ok(n @ 1..) = source.read(&mut buffer) {
                    if session.conn.stream(kind, &buffer[..n]).is_err() {
                        break;
                    }
                }
                let _ = sender.send(());
            });
        }
        *self.done.lock().unwrap_or_else(|e| e.into_inner()) = Some(receiver);
    }

    /// Waits up to `delay` for every output to end, then closes the rest.
    /// Returns whether they all ended in time.
    fn drain(&self, delay: Duration) -> bool {
        let deadline = sys::Deadline::after(delay);
        let receiver = self.done.lock().unwrap_or_else(|e| e.into_inner()).take();
        let Some(receiver) = receiver else {
            return true;
        };
        let mut ended = 0;
        while ended < self.outputs.len() {
            let left = deadline.remaining_or_zero();
            if receiver.recv_timeout(left).is_err() {
                break;
            }
            ended += 1;
        }
        let drained = ended == self.outputs.len();
        for (_, source) in &self.outputs {
            source.close();
        }
        while ended < self.outputs.len() && receiver.recv().is_ok() {
            ended += 1;
        }
        drained
    }
}

/// Go's `strings.TrimSpace` over the boot ID file's bytes.
fn trim_space(data: &[u8]) -> &[u8] {
    match std::str::from_utf8(data) {
        Ok(text) => text.trim().as_bytes(),
        Err(_) => data.trim_ascii(),
    }
}

/// The readiness object as Go marshals `Ready`, fields in declaration order.
pub(crate) fn ready(version: &str, boot: &[u8], protected: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(format!("{{\"protocol\":{PROTOCOL},\"version\":").as_bytes());
    json::write_string(&mut out, version.as_bytes());
    out.extend_from_slice(b",\"boot_id\":");
    json::write_string(&mut out, boot);
    if protected {
        out.extend_from_slice(b",\"capabilities\":[");
        json::write_string(&mut out, NO_CORE_CAPABILITY.as_bytes());
        out.push(b']');
    }
    out.push(b'}');
    out
}

fn set_size(fd: libc::c_int, window: Window) -> std::io::Result<()> {
    let size = libc::winsize {
        ws_row: window.rows,
        ws_col: window.columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one live winsize.
    sys::check(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) }).map(|_| ())
}

/// A new pseudo-terminal pair, opened as creack/pty opens it, with the
/// requested size set on the master.
fn open_terminal(window: Window) -> std::io::Result<(OwnedFd, OwnedFd)> {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: the path is a NUL-terminated literal and the flags are valid for open.
    let master = sys::check(unsafe { libc::open(c"/dev/ptmx".as_ptr(), flags) })?;
    // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let unlock: libc::c_int = 0;
    // SAFETY: TIOCSPTLCK reads one live int.
    sys::check(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock) })?;
    let mut number: libc::c_uint = 0;
    // SAFETY: TIOCGPTN writes one live unsigned int.
    sys::check(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut number) })?;
    let path = std::ffi::CString::new(format!("/dev/pts/{number}"))?;
    // SAFETY: the path is a NUL-terminated CString and the flags are valid for open.
    let slave = sys::check(unsafe { libc::open(path.as_ptr(), flags) })?;
    // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    set_size(master.as_raw_fd(), window)?;
    Ok((master, slave))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_matches_go_marshalling() {
        assert_eq!(
            String::from_utf8(ready("dev", b"abc", false)).unwrap(),
            r#"{"protocol":1,"version":"dev","boot_id":"abc"}"#
        );
        assert_eq!(
            String::from_utf8(ready("v<1>", b"abc", true)).unwrap(),
            r#"{"protocol":1,"version":"v%u003c1%u003e","boot_id":"abc","capabilities":["process-dumps-disabled-v1"]}"#
                .replace('%', "\\")
        );
    }

    #[test]
    fn boot_identity_is_trimmed_as_go_trims_it() {
        assert_eq!(trim_space(b"\t id \n"), b"id");
    }

    #[test]
    fn cancel_sends_sigterm_grace_window_before_escalating_to_sigkill() {
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;

        let base = std::env::temp_dir().join(format!("forge-session-grace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // 1. A child that traps SIGTERM gets a grace window to flush and exit cleanly.
        let flushed = base.join("flushed");
        let ready = base.join("ready");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&ready)
                .status()
                .unwrap()
                .success()
        );
        let (server, _client) = UnixStream::pair().unwrap();
        let session = Session::new(OwnedFd::from(server));
        #[expect(
            clippy::disallowed_methods,
            reason = "test: spawns a process group child to exercise Session::cancel_with_grace"
        )]
        let mut cmd = std::process::Command::new("sh");
        cmd.args([
            "-c",
            &format!(
                "trap 'printf flushed > {}; exit 0' TERM; printf ok > {}; sleep 30 & wait $!",
                flushed.display(),
                ready.display()
            ),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
        #[expect(
            clippy::zombie_processes,
            reason = "test: reaped by Session::wait_child via libc::waitpid"
        )]
        let child = cmd.spawn().unwrap();
        session.child.lock().unwrap().pid = Some(child.id() as libc::pid_t);
        // Wait until the trap is installed.
        let _ = std::fs::read(&ready);

        let waiter_session = Arc::clone(&session);
        let waiter = std::thread::spawn(move || waiter_session.wait_child());
        session.cancel_with_grace(Duration::from_secs(2));
        let status = waiter.join().unwrap().expect("child reaped");
        assert!(libc::WIFEXITED(status), "expected clean exit, got {status}");
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert_eq!(std::fs::read_to_string(&flushed).unwrap(), "flushed");

        // 2. A child that ignores SIGTERM is escalated to SIGKILL after the grace window.
        let (server2, _client2) = UnixStream::pair().unwrap();
        let session2 = Session::new(OwnedFd::from(server2));
        let ready2 = base.join("ready2");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&ready2)
                .status()
                .unwrap()
                .success()
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "test: spawns a SIGTERM-ignoring child to verify SIGKILL escalation"
        )]
        let mut cmd2 = std::process::Command::new("sh");
        cmd2.args([
            "-c",
            &format!("trap '' TERM; printf ok > {}; sleep 30", ready2.display()),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
        #[expect(
            clippy::zombie_processes,
            reason = "test: reaped by Session::wait_child via libc::waitpid"
        )]
        let child2 = cmd2.spawn().unwrap();
        session2.child.lock().unwrap().pid = Some(child2.id() as libc::pid_t);
        let _ = std::fs::read(&ready2);

        let waiter_session2 = Arc::clone(&session2);
        let waiter2 = std::thread::spawn(move || waiter_session2.wait_child());
        session2.cancel_with_grace(Duration::from_millis(150));
        let status2 = waiter2.join().unwrap().expect("stubborn child reaped");
        assert!(
            libc::WIFSIGNALED(status2) && libc::WTERMSIG(status2) == libc::SIGKILL,
            "expected SIGKILL escalation, got {status2}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
