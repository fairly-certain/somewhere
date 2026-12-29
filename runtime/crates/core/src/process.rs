//! Single `home(process)` command runner for `sw-machined-core`, plus injectable `CommandRunner`.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use sw_compute::{Clock as _, SystemClock};

use crate::error::{CoreError, CoreResult};

/// Specification for running an external command in its own process group.
#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub env_set: Vec<(OsString, OsString)>,
    pub env_remove: Vec<OsString>,
    pub env_clear: bool,
    pub stdin_bytes: Option<Vec<u8>>,
    pub timeout: Option<Duration>,
    pub cancel: Option<Arc<AtomicBool>>,
    pub kill_grace: Duration,
}

impl CommandSpec {
    /// Creates a command spec for `program`.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env_set: Vec::new(),
            env_remove: Vec::new(),
            env_clear: false,
            stdin_bytes: None,
            timeout: None,
            cancel: None,
            kill_grace: Duration::from_secs(2),
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    pub fn env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.env_set.push((key.into(), val.into()));
        self
    }

    pub fn env_remove(mut self, key: impl Into<OsString>) -> Self {
        self.env_remove.push(key.into());
        self
    }

    pub fn stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin_bytes = Some(bytes);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets `timeout` only when no explicit timeout has already been configured.
    pub fn default_timeout(mut self, timeout: Duration) -> Self {
        if self.timeout.is_none() {
            self.timeout = Some(timeout);
        }
        self
    }

    pub fn cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

/// Captured command output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub code: i32,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Injectable command runner trait for unit tests and host helpers.
pub trait CommandRunner: Send + Sync + std::fmt::Debug {
    fn run(&self, spec: &CommandSpec) -> CoreResult<CommandOutput>;
    fn run_status(&self, spec: &CommandSpec) -> CoreResult<i32>;
}

/// Default OS process-group command runner.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExecRunner;

impl CommandRunner for ExecRunner {
    fn run(&self, spec: &CommandSpec) -> CoreResult<CommandOutput> {
        run_captured(spec)
    }

    fn run_status(&self, spec: &CommandSpec) -> CoreResult<i32> {
        let status = run_status(spec)?;
        Ok(status.code().unwrap_or(-1))
    }
}

/// Builds a [`Command`] configured in its own Unix process group.
///
/// This is the single `home(process)` for `sw-machined-core`.
pub fn build_command(spec: &CommandSpec) -> Command {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): sw-machined-core's process-group runner builds child commands"
    )]
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    if let Some(dir) = &spec.cwd {
        cmd.current_dir(dir);
    }
    if spec.env_clear {
        cmd.env_clear();
    }
    for key in &spec.env_remove {
        cmd.env_remove(key);
    }
    for (k, v) in &spec.env_set {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    cmd
}

/// Runs `spec`, capturing stdout and stderr with process-group cleanup on timeout/cancel.
pub fn run_captured(spec: &CommandSpec) -> CoreResult<CommandOutput> {
    let mut cmd = build_command(spec);
    if spec.stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|err| {
        CoreError::process("SW_PROCESS_SPAWN", format!("start {}: {err}", spec.program))
    })?;

    let child_pid = child.id();
    let started = SystemClock.awake();
    let mut stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let readers_done = Arc::new((Mutex::new(0usize), Condvar::new()));
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    let status = std::thread::scope(|scope| {
        if let (Some(mut pipe), Some(data)) = (stdin_pipe.take(), spec.stdin_bytes.as_deref()) {
            scope.spawn(move || {
                let _ = pipe.write_all(data);
            });
        }
        let out_done = Arc::clone(&readers_done);
        let out_handle = scope.spawn(move || {
            let _guard = ReaderDoneGuard(out_done);
            let mut buf = Vec::new();
            if let Some(mut reader) = stdout_pipe {
                let _ = reader.read_to_end(&mut buf);
            }
            buf
        });
        let err_done = Arc::clone(&readers_done);
        let err_handle = scope.spawn(move || {
            let _guard = ReaderDoneGuard(err_done);
            let mut buf = Vec::new();
            if let Some(mut reader) = stderr_pipe {
                let _ = reader.read_to_end(&mut buf);
            }
            buf
        });
        let status = wait_guarded(&mut child, spec, started).and_then(|st| {
            wait_readers_guarded(child_pid, &readers_done, spec, started)?;
            Ok(st)
        });
        stdout_buf = out_handle.join().unwrap_or_default();
        stderr_buf = err_handle.join().unwrap_or_default();
        status
    })?;

    Ok(CommandOutput {
        code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

/// Runs `spec` with inherited stdio.
pub fn run_status(spec: &CommandSpec) -> CoreResult<ExitStatus> {
    let mut cmd = build_command(spec);
    let mut child = cmd.spawn().map_err(|err| {
        CoreError::process("SW_PROCESS_SPAWN", format!("start {}: {err}", spec.program))
    })?;
    wait_guarded(&mut child, spec, SystemClock.awake())
}

/// Looks up `program` on `PATH` without spawning a subprocess.
pub fn look_path(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return is_executable(p).then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn pause_briefly(duration: Duration) {
    let lock = Mutex::new(());
    let cv = Condvar::new();
    if let Ok(guard) = lock.lock() {
        let _ = cv.wait_timeout(guard, duration);
    }
}

struct ReaderDoneGuard(Arc<(Mutex<usize>, Condvar)>);

impl Drop for ReaderDoneGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0;
        let mut count = lock.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_add(1);
        cv.notify_all();
    }
}

fn wait_readers_guarded(
    child_pid: u32,
    readers_done: &Arc<(Mutex<usize>, Condvar)>,
    spec: &CommandSpec,
    started: Duration,
) -> CoreResult<()> {
    if spec.timeout.is_none() && spec.cancel.is_none() {
        return Ok(());
    }
    let (lock, cv) = &**readers_done;
    let mut count = lock.lock().unwrap_or_else(|e| e.into_inner());
    while *count < 2 {
        if spec
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            drop(count);
            kill_pgid_if_alive(child_pid, spec.kill_grace);
            return Err(CoreError::Cancelled(format!(
                "{} interrupted",
                spec.program
            )));
        }
        if let Some(limit) = spec.timeout {
            let elapsed = SystemClock.awake().saturating_sub(started);
            if elapsed >= limit {
                drop(count);
                kill_pgid_if_alive(child_pid, spec.kill_grace);
                return Err(CoreError::process(
                    "SW_PROCESS_TIMEOUT",
                    format!(
                        "{} timed out after {}ms waiting for output pipes to close",
                        spec.program,
                        limit.as_millis()
                    ),
                ));
            }
            let remaining = limit.saturating_sub(elapsed).min(Duration::from_millis(15));
            let (next, _) = cv
                .wait_timeout(count, remaining)
                .unwrap_or_else(|e| e.into_inner());
            count = next;
        } else {
            let (next, _) = cv
                .wait_timeout(count, Duration::from_millis(15))
                .unwrap_or_else(|e| e.into_inner());
            count = next;
        }
    }
    Ok(())
}

fn wait_guarded(
    child: &mut Child,
    spec: &CommandSpec,
    started: Duration,
) -> CoreResult<ExitStatus> {
    if spec.timeout.is_none() && spec.cancel.is_none() {
        return child.wait().map_err(|err| {
            CoreError::process("SW_PROCESS_WAIT", format!("wait {}: {err}", spec.program))
        });
    }
    loop {
        if let Some(st) = child.try_wait().map_err(|err| {
            CoreError::process("SW_PROCESS_WAIT", format!("wait {}: {err}", spec.program))
        })? {
            return Ok(st);
        }
        if spec
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            kill_group(child, spec.kill_grace);
            return Err(CoreError::Cancelled(format!(
                "{} interrupted",
                spec.program
            )));
        }
        if let Some(limit) = spec.timeout {
            let elapsed = SystemClock.awake().saturating_sub(started);
            if elapsed >= limit {
                kill_group(child, spec.kill_grace);
                return Err(CoreError::process(
                    "SW_PROCESS_TIMEOUT",
                    format!("{} timed out after {}ms", spec.program, limit.as_millis()),
                ));
            }
        }
        pause_briefly(Duration::from_millis(15));
    }
}

/// Terminates `child`'s process group cleanly (`SIGTERM`, grace window, then `SIGKILL`).
pub fn kill_group(child: &mut Child, grace: Duration) {
    #[cfg(unix)]
    {
        let mut reaped = false;
        if let Ok(raw) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            let term_start = SystemClock.awake();
            while SystemClock.awake().saturating_sub(term_start) < grace {
                if !reaped && matches!(child.try_wait(), Ok(Some(_))) {
                    reaped = true;
                }
                if reaped && !group_alive(pid) {
                    return;
                }
                pause_briefly(Duration::from_millis(20));
            }
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            let kill_start = SystemClock.awake();
            let kill_grace = Duration::from_millis(500);
            while SystemClock.awake().saturating_sub(kill_start) < kill_grace {
                if !reaped && matches!(child.try_wait(), Ok(Some(_))) {
                    reaped = true;
                }
                if reaped && !group_alive(pid) {
                    return;
                }
                pause_briefly(Duration::from_millis(10));
            }
        }
        if !reaped {
            let _ = child.wait();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = grace;
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Kills any surviving members of `pgid` after the direct child has already exited.
#[cfg(unix)]
fn kill_pgid_if_alive(raw_pid: u32, grace: Duration) {
    if let Ok(raw) = i32::try_from(raw_pid)
        && let Some(pid) = rustix::process::Pid::from_raw(raw)
        && group_alive(pid)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
        let term_start = SystemClock.awake();
        while SystemClock.awake().saturating_sub(term_start) < grace {
            if !group_alive(pid) {
                return;
            }
            pause_briefly(Duration::from_millis(20));
        }
        if !group_alive(pid) {
            return;
        }
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        let kill_start = SystemClock.awake();
        let kill_grace = Duration::from_millis(500);
        while SystemClock.awake().saturating_sub(kill_start) < kill_grace {
            if !group_alive(pid) {
                return;
            }
            pause_briefly(Duration::from_millis(10));
        }
    }
}

#[cfg(not(unix))]
fn kill_pgid_if_alive(_raw_pid: u32, _grace: Duration) {}

#[cfg(unix)]
fn group_alive(pid: rustix::process::Pid) -> bool {
    matches!(
        rustix::process::test_kill_process_group(pid),
        Ok(()) | Err(rustix::io::Errno::PERM)
    )
}

/// Installs safe Unix `SIGINT`, `SIGTERM`, and `SIGHUP` handlers that set the returned flag.
pub fn install_cancel_signals() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        for sig in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ] {
            let _ = signal_hook::flag::register(sig, Arc::clone(&flag));
        }
    }
    flag
}
