//! Single `home(process)` command runner for the Rust CLI crates, plus injectable `CommandRunner`.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sw_client_core::{HostClock as _, SystemClock};

use crate::error::{CliError, CliResult};

/// Specification for running an external command in its own process group.
#[derive(Debug, Clone)]
pub struct CommandSpec {
    /// Executable name or path.
    pub program: String,
    /// Arguments passed to the executable.
    pub args: Vec<OsString>,
    /// Optional working directory.
    pub cwd: Option<PathBuf>,
    /// Extra environment variables to set.
    pub env_set: Vec<(OsString, OsString)>,
    /// Environment variables to unset.
    pub env_remove: Vec<OsString>,
    /// If true, clear inherited environment before applying `env_set`.
    pub env_clear: bool,
    /// Optional stdin payload.
    pub stdin_bytes: Option<Vec<u8>>,
    /// Optional execution timeout.
    pub timeout: Option<Duration>,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Grace window between `SIGTERM` and `SIGKILL`.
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

    /// Appends one argument.
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Appends multiple arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Sets working directory.
    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Sets an environment variable.
    pub fn env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.env_set.push((key.into(), val.into()));
        self
    }

    /// Removes an environment variable.
    pub fn env_remove(mut self, key: impl Into<OsString>) -> Self {
        self.env_remove.push(key.into());
        self
    }

    /// Supplies stdin bytes.
    pub fn stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin_bytes = Some(bytes);
        self
    }

    /// Sets execution timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Attaches a cancellation flag.
    pub fn cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

/// Captured command output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit code (`-1` if terminated by signal).
    pub code: i32,
    /// True if exit code was 0.
    pub success: bool,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
}

/// Injectable command runner trait for unit tests.
pub trait CommandRunner: Send + Sync + std::fmt::Debug {
    /// Runs `spec` capturing stdout and stderr.
    fn run(&self, spec: &CommandSpec) -> CliResult<CommandOutput>;
    /// Runs `spec` with inherited stdio.
    fn run_interactive(&self, spec: &CommandSpec) -> CliResult<i32>;
}

/// Default OS process-group command runner.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExecRunner;

impl CommandRunner for ExecRunner {
    fn run(&self, spec: &CommandSpec) -> CliResult<CommandOutput> {
        run_captured(spec)
    }

    fn run_interactive(&self, spec: &CommandSpec) -> CliResult<i32> {
        let status = run_status(spec)?;
        Ok(status.code().unwrap_or(-1))
    }
}

/// Builds a [`Command`] configured in its own Unix process group.
///
/// This is the single `home(process)` for all `sw-client-cli*` crates.
pub fn build_command(spec: &CommandSpec) -> Command {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): sw-client-cli-core's process-group runner builds child commands"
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
pub fn run_captured(spec: &CommandSpec) -> CliResult<CommandOutput> {
    let mut cmd = build_command(spec);
    if spec.stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::new("SW_PROCESS_SPAWN", format!("start {}: {e}", spec.program)))?;

    let mut stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    let status = std::thread::scope(|s| {
        if let (Some(mut pipe), Some(data)) = (stdin_pipe.take(), spec.stdin_bytes.as_deref()) {
            s.spawn(move || {
                let _ = pipe.write_all(data);
            });
        }
        let out_h = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });
        let err_h = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });
        let st = wait_guarded(&mut child, spec);
        stdout_buf = out_h.join().unwrap_or_default();
        stderr_buf = err_h.join().unwrap_or_default();
        st
    })?;

    Ok(CommandOutput {
        code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

/// Runs `spec` with inherited stdio.
pub fn run_status(spec: &CommandSpec) -> CliResult<ExitStatus> {
    let mut cmd = build_command(spec);
    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::new("SW_PROCESS_SPAWN", format!("start {}: {e}", spec.program)))?;
    wait_guarded(&mut child, spec)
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

fn wait_guarded(child: &mut Child, spec: &CommandSpec) -> CliResult<ExitStatus> {
    if spec.timeout.is_none() && spec.cancel.is_none() {
        return child
            .wait()
            .map_err(|e| CliError::new("SW_PROCESS_WAIT", format!("wait {}: {e}", spec.program)));
    }
    let clock = SystemClock;
    let started_ms = clock.now_ms();
    loop {
        if let Some(st) = child
            .try_wait()
            .map_err(|e| CliError::new("SW_PROCESS_WAIT", format!("wait {}: {e}", spec.program)))?
        {
            return Ok(st);
        }
        if spec
            .cancel
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            kill_group(child, spec.kill_grace);
            return Err(CliError::new(
                "SW_OPERATION_CANCELLED",
                format!("{} interrupted", spec.program),
            )
            .with_exit_code(crate::error::EXIT_OPERATION_CANCELLED));
        }
        if let Some(limit) = spec.timeout {
            let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
            if elapsed_ms >= i64::try_from(limit.as_millis()).unwrap_or(i64::MAX) {
                kill_group(child, spec.kill_grace);
                return Err(CliError::new(
                    "SW_PROCESS_TIMEOUT",
                    format!("{} timed out after {}s", spec.program, limit.as_secs()),
                ));
            }
        }
        clock.sleep_ms(15);
    }
}

/// Terminates `child`'s process group cleanly (`SIGTERM`, grace window checking both child
/// exit and group liveness, then `SIGKILL`).
pub fn kill_group(child: &mut Child, grace: Duration) {
    #[cfg(unix)]
    {
        let clock = SystemClock;
        let mut reaped = false;
        if let Ok(raw) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            let deadline_ms = clock
                .now_ms()
                .saturating_add(i64::try_from(grace.as_millis()).unwrap_or(2000));
            while clock.now_ms() < deadline_ms {
                if !reaped && matches!(child.try_wait(), Ok(Some(_))) {
                    reaped = true;
                }
                if reaped && !group_alive(pid) {
                    return;
                }
                clock.sleep_ms(20);
            }
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            let kill_ms = clock.now_ms().saturating_add(500);
            while clock.now_ms() < kill_ms {
                if !reaped && matches!(child.try_wait(), Ok(Some(_))) {
                    reaped = true;
                }
                if reaped && !group_alive(pid) {
                    return;
                }
                clock.sleep_ms(10);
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
