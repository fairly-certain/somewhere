//! Safe process-group runner: the single `home(process)` for Somewhere repository tools.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::ToolsError;
use crate::fs::group_alive;
use crate::time::{monotonic_elapsed, sleep_blocking};

/// Configuration for running an external command in its own process group.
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
    /// Environment variable keys to unset.
    pub env_remove: Vec<OsString>,
    /// If true, clear inherited environment before applying `env_set`.
    pub env_clear: bool,
    /// Optional bytes written to child stdin.
    pub stdin_bytes: Option<Vec<u8>>,
    /// Optional timeout before terminating the child's process group.
    pub timeout: Option<Duration>,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Grace window between SIGTERM and SIGKILL on cancellation/timeout.
    pub kill_grace: Duration,
}

impl CommandSpec {
    /// Creates a new specification for `program` with string arguments.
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

    /// Sets the working directory.
    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Sets an environment variable.
    pub fn env(mut self, key: impl Into<OsString>, val: impl Into<OsString>) -> Self {
        self.env_set.push((key.into(), val.into()));
        self
    }

    /// Removes an inherited environment variable.
    pub fn env_remove(mut self, key: impl Into<OsString>) -> Self {
        self.env_remove.push(key.into());
        self
    }

    /// Clears the inherited environment before applying `env_set`.
    pub fn env_clear(mut self) -> Self {
        self.env_clear = true;
        self
    }

    /// Supplies bytes on standard input.
    pub fn stdin(mut self, bytes: Vec<u8>) -> Self {
        self.stdin_bytes = Some(bytes);
        self
    }

    /// Sets a wall-clock timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Attaches a cancellation flag.
    pub fn cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Formats a compact human-readable command line.
    pub fn display_command(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(self.program.clone());
        for arg in &self.args {
            parts.push(arg.to_string_lossy().into_owned());
        }
        parts.join(" ")
    }
}

/// Captured output of a completed child process.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    /// Exit status code (`-1` when killed by signal).
    pub code: i32,
    /// True when the process exited with status 0.
    pub success: bool,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
}

/// Rich outcome of running a child process, preserving captured stdout/stderr even when
/// terminated due to timeout or cooperative cancellation.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    /// Captured exit status and streams.
    pub output: CommandOutput,
    /// True when terminated because `spec.timeout` elapsed.
    pub timed_out: bool,
    /// True when terminated because `spec.cancel` became true.
    pub cancelled: bool,
}

impl CommandOutput {
    /// Returns stdout as UTF-8, trimmed of leading/trailing whitespace.
    pub fn stdout_trimmed(&self) -> Result<String, ToolsError> {
        let text = String::from_utf8(self.stdout.clone()).map_err(|e| ToolsError::Utf8 {
            context: "stdout".into(),
            source: e,
        })?;
        Ok(text.trim().to_owned())
    }

    /// Returns stderr lossily decoded and trimmed.
    pub fn stderr_trimmed(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_owned()
    }
}

/// Builds a [`Command`] configured to spawn inside its own Unix process group.
///
/// This is the single `home(process)` across all `tools/crates/*` binaries.
pub fn build_command(spec: &CommandSpec) -> Command {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): sw-tools-core's process-group runner builds child commands"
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

/// Runs `spec`, capturing stdout and stderr, returning a [`RunOutcome`] that retains partial
/// captured output when the process group is terminated on timeout or cancellation.
///
/// If `on_spawn` is provided, it is invoked with the spawned child's PID/PGID immediately
/// after `spawn()` succeeds.
pub fn run_captured_outcome(
    spec: &CommandSpec,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<RunOutcome, ToolsError> {
    let mut cmd = build_command(spec);
    if spec.stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| ToolsError::Spawn {
        program: spec.program.clone(),
        source: e,
    })?;
    if let Some(cb) = on_spawn {
        cb(child.id());
    }

    let mut stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    let wait_res = std::thread::scope(|s| {
        if let (Some(mut pipe), Some(data)) = (stdin_pipe.take(), spec.stdin_bytes.as_deref()) {
            s.spawn(move || {
                let _ = pipe.write_all(data);
            });
        }
        let out_handle = s.spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });
        let err_handle = s.spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });

        let state = wait_for_outcome(&mut child, spec);
        stdout_buf = out_handle.join().unwrap_or_default();
        stderr_buf = err_handle.join().unwrap_or_default();
        state
    });

    let WaitOutcome {
        status,
        timed_out,
        cancelled,
    } = wait_res?;
    Ok(RunOutcome {
        output: CommandOutput {
            code: status.and_then(|s| s.code()).unwrap_or(-1),
            success: !timed_out && !cancelled && status.is_some_and(|s| s.success()),
            stdout: stdout_buf,
            stderr: stderr_buf,
        },
        timed_out,
        cancelled,
    })
}

/// Runs `spec`, streaming stdout and stderr chunks live to `on_chunk` as they arrive.
///
/// Returns exit code plus timeout/cancellation flags while ensuring surviving grandchildren
/// in the process group are terminated on timeout or cancellation.
pub fn run_streaming(
    spec: &CommandSpec,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
    on_chunk: &(dyn Fn(&[u8]) + Sync),
) -> Result<RunOutcome, ToolsError> {
    let mut cmd = build_command(spec);
    if spec.stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| ToolsError::Spawn {
        program: spec.program.clone(),
        source: e,
    })?;
    if let Some(cb) = on_spawn {
        cb(child.id());
    }

    let mut stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let wait_res = std::thread::scope(|s| {
        if let (Some(mut pipe), Some(data)) = (stdin_pipe.take(), spec.stdin_bytes.as_deref()) {
            s.spawn(move || {
                let _ = pipe.write_all(data);
            });
        }
        let out_handle = s.spawn(move || {
            if let Some(mut r) = stdout_pipe {
                let mut buf = [0u8; 4096];
                while let Ok(n) = r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    on_chunk(&buf[..n]);
                }
            }
        });
        let err_handle = s.spawn(move || {
            if let Some(mut r) = stderr_pipe {
                let mut buf = [0u8; 4096];
                while let Ok(n) = r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    on_chunk(&buf[..n]);
                }
            }
        });

        let state = wait_for_outcome(&mut child, spec);
        let _ = out_handle.join();
        let _ = err_handle.join();
        state
    });

    let WaitOutcome {
        status,
        timed_out,
        cancelled,
    } = wait_res?;
    Ok(RunOutcome {
        output: CommandOutput {
            code: status.and_then(|s| s.code()).unwrap_or(-1),
            success: !timed_out && !cancelled && status.is_some_and(|s| s.success()),
            stdout: Vec::new(),
            stderr: Vec::new(),
        },
        timed_out,
        cancelled,
    })
}

/// Runs `spec`, capturing stdout and stderr, and kills the child's process group on
/// timeout or cancellation.
pub fn run_captured(spec: &CommandSpec) -> Result<CommandOutput, ToolsError> {
    let outcome = run_captured_outcome(spec, None)?;
    if outcome.cancelled {
        return Err(ToolsError::Cancelled {
            command: spec.display_command(),
            reason: "interrupted".into(),
        });
    }
    if outcome.timed_out {
        let secs = spec.timeout.map_or(0, |d| d.as_secs());
        return Err(ToolsError::Cancelled {
            command: spec.display_command(),
            reason: format!("timed out after {secs}s"),
        });
    }
    Ok(outcome.output)
}

/// Runs `spec` and requires exit status 0, returning trimmed UTF-8 stdout.
pub fn run_stdout(spec: &CommandSpec) -> Result<String, ToolsError> {
    let out = run_captured(spec)?;
    if !out.success {
        return Err(ToolsError::CommandFailed {
            command: spec.display_command(),
            code: out.code,
            stderr: out.stderr_trimmed(),
        });
    }
    out.stdout_trimmed()
}

/// Runs `spec` with inherited stdio (or redirected files) and returns the exit status.
pub fn run_status(spec: &CommandSpec) -> Result<ExitStatus, ToolsError> {
    run_status_with_spawn(spec, None)
}

/// Runs `spec` with inherited stdio, invoking `on_spawn` with the child's PID/PGID immediately
/// after spawn.
pub fn run_status_with_spawn(
    spec: &CommandSpec,
    on_spawn: Option<&(dyn Fn(u32) + Sync)>,
) -> Result<ExitStatus, ToolsError> {
    let mut cmd = build_command(spec);
    let mut child = cmd.spawn().map_err(|e| ToolsError::Spawn {
        program: spec.program.clone(),
        source: e,
    })?;
    if let Some(cb) = on_spawn {
        cb(child.id());
    }
    let outcome = wait_for_outcome(&mut child, spec)?;
    if outcome.cancelled {
        return Err(ToolsError::Cancelled {
            command: spec.display_command(),
            reason: "interrupted".into(),
        });
    }
    if outcome.timed_out {
        let secs = spec.timeout.map_or(0, |d| d.as_secs());
        return Err(ToolsError::Cancelled {
            command: spec.display_command(),
            reason: format!("timed out after {secs}s"),
        });
    }
    outcome.status.ok_or_else(|| ToolsError::Cancelled {
        command: spec.display_command(),
        reason: "terminated".into(),
    })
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

struct WaitOutcome {
    status: Option<ExitStatus>,
    timed_out: bool,
    cancelled: bool,
}

fn wait_for_outcome(child: &mut Child, spec: &CommandSpec) -> Result<WaitOutcome, ToolsError> {
    if spec.timeout.is_none() && spec.cancel.is_none() {
        let status = child.wait().map_err(|e| ToolsError::Spawn {
            program: spec.program.clone(),
            source: e,
        })?;
        return Ok(WaitOutcome {
            status: Some(status),
            timed_out: false,
            cancelled: false,
        });
    }
    let started = monotonic_elapsed();
    let poll_step = Duration::from_millis(15);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| ToolsError::Spawn {
            program: spec.program.clone(),
            source: e,
        })? {
            return Ok(WaitOutcome {
                status: Some(status),
                timed_out: false,
                cancelled: false,
            });
        }
        if spec
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            let status = kill_group(child, spec.kill_grace);
            return Ok(WaitOutcome {
                status,
                timed_out: false,
                cancelled: true,
            });
        }
        if let Some(limit) = spec.timeout
            && monotonic_elapsed().saturating_sub(started) >= limit
        {
            let status = kill_group(child, spec.kill_grace);
            return Ok(WaitOutcome {
                status,
                timed_out: true,
                cancelled: false,
            });
        }
        sleep_blocking(poll_step);
    }
}

/// Terminates `child`'s entire process group cleanly (`SIGTERM`, wait grace until BOTH the
/// immediate child and all descendants in the group have exited, then `SIGKILL` to the group).
pub fn kill_group(child: &mut Child, grace: Duration) -> Option<ExitStatus> {
    #[cfg(unix)]
    {
        let mut status: Option<ExitStatus> = None;
        if let Ok(raw) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            let deadline = monotonic_elapsed().saturating_add(grace);
            while monotonic_elapsed() < deadline {
                if status.is_none()
                    && let Ok(Some(s)) = child.try_wait()
                {
                    status = Some(s);
                }
                if status.is_some() && !group_alive(raw) {
                    return status;
                }
                sleep_blocking(Duration::from_millis(20));
            }
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            let kill_deadline = monotonic_elapsed().saturating_add(Duration::from_millis(500));
            while monotonic_elapsed() < kill_deadline {
                if status.is_none()
                    && let Ok(Some(s)) = child.try_wait()
                {
                    status = Some(s);
                }
                if status.is_some() && !group_alive(raw) {
                    return status;
                }
                sleep_blocking(Duration::from_millis(10));
            }
        }
        if status.is_none() {
            status = child.wait().ok();
        }
        status
    }
    #[cfg(not(unix))]
    {
        let _ = grace;
        let _ = child.kill();
        child.wait().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_stdout_captures_output() {
        let out = run_stdout(&CommandSpec::new("sh").args(["-c", "printf 'hello world\\n'"]))
            .expect("sh");
        assert_eq!(out, "hello world");
    }

    #[test]
    fn look_path_finds_sh() {
        assert!(look_path("sh").is_some());
        assert!(look_path("nonexistent-binary-xyz-999").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_surviving_grandchild_holding_stdout_open() {
        // Parent exits on SIGTERM while a grandchild traps SIGTERM and keeps stdout open.
        // kill_group must escalate to SIGKILL on the process group so reader joins never hang.
        let mut spec = CommandSpec::new("sh").args([
            "-c",
            "sh -c 'trap \"\" TERM; echo partial; while :; do read _ </dev/zero || exit 0; done' & wait",
        ]);
        spec.timeout = Some(Duration::from_millis(150));
        spec.kill_grace = Duration::from_millis(100);
        let outcome = run_captured_outcome(&spec, None).expect("run");
        assert!(outcome.timed_out);
        assert!(!outcome.output.success);
    }

    #[cfg(unix)]
    #[test]
    fn on_spawn_reports_positive_pgid() {
        use std::sync::atomic::AtomicU32;
        let seen = AtomicU32::new(0);
        let spec = CommandSpec::new("sh").args(["-c", "printf 'ok'"]);
        let out = run_captured_outcome(
            &spec,
            Some(&|pid| {
                seen.store(pid, Ordering::Release);
            }),
        )
        .expect("run");
        assert!(out.output.success);
        assert!(seen.load(Ordering::Acquire) > 0);
    }
}
