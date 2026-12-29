//! The process runner (rust-r2.md, "forged"): `tokio::process`, each child in its own
//! process group, killed as a group at its deadline, its output capped and its secrets
//! passed on standard input. Providers and families receive it through `Deps`, so killing a
//! group, the only process code that needs `unsafe`, stays here.
#![expect(unsafe_code, reason = "killing a process group calls killpg")]

use std::process::Stdio;
use std::time::Duration;

use sw_compute::{ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
use sw_kernel::EffectFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// The runner `forged` hands every provider and family.
#[derive(Debug, Clone, Copy, Default)]
pub struct Runner;

/// Reads `reader` to its end, keeping at most `cap` bytes and counting the rest.
async fn capped(mut reader: impl AsyncRead + Unpin, cap: usize) -> std::io::Result<(Vec<u8>, u64)> {
    let mut kept = Vec::new();
    let mut dropped = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            return Ok((kept, dropped));
        }
        let room = cap.saturating_sub(kept.len());
        let take = n.min(room);
        kept.extend_from_slice(&buffer[..take]);
        dropped += (n - take) as u64;
    }
}

/// Kills the process group whose ID is `pid` with SIGKILL: what a process the extension
/// host supervises leaves when it outlives its stop.
pub fn kill_group(pid: u32) {
    let Ok(pgid) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: the child was started in its own process group, whose ID is its PID, so the
    // signal reaches that group and nothing else; killpg has no memory effects.
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
}

/// A running command's process group. It ends one of three ways: the command finished
/// ([`Group::finished`]), it ran past its deadline ([`Group::kill`]), or the call was dropped
/// before either, when the group is killed as it is dropped, so a cancelled call leaves
/// nothing behind. `kill_on_drop` reaches only the direct child. Both ends consume the
/// group, so a group is killed at most once and never after it finished.
struct Group {
    /// The group's ID while it runs; taken by the end that settles it.
    running: Option<u32>,
}

impl Group {
    fn running(pid: Option<u32>) -> Self {
        Self { running: pid }
    }

    /// The command exited: its group is left alone.
    fn finished(mut self) {
        self.running = None;
    }

    /// The command ran past its deadline: its whole group is killed now.
    fn kill(mut self) {
        if let Some(pid) = self.running.take() {
            kill_group(pid);
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = self.running.take() {
            kill_group(pid);
        }
    }
}

/// Constructs a `tokio::process::Command` in the workspace's single `home(process)` owner.
#[expect(
    clippy::disallowed_methods,
    reason = "home(process): the Runner starts a command in its own process group"
)]
pub(crate) fn new_command(program: impl AsRef<std::ffi::OsStr>) -> tokio::process::Command {
    tokio::process::Command::new(program)
}

async fn run_inner(
    request: ProcessRequest,
    cwd: Option<&str>,
    env: &[(String, &str)],
) -> Result<ProcessOutput, ProcessError> {
    let program = request.program.display().to_string();
    let io = |e: std::io::Error| ProcessError::Io {
        program: program.clone(),
        message: e.to_string(),
    };
    let mut command = new_command(&request.program);
    command
        .args(&request.args)
        .stdin(if request.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    if let Some(dir) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        command.current_dir(dir);
    }
    // On macOS Sequoia+, launchd agents are blocked by Sandbox/TCC from reading
    // 1Password's Group Container settings.json, causing `op` to assume desktop app
    // integration is off and fail with "You are not currently signed in". Setting
    // `OP_BIOMETRIC_UNLOCK_ENABLED=true` lets `op` use 1Password's Mach XPC helper
    // directly without touching the Group Container file.
    #[cfg(target_os = "macos")]
    if request.program.file_name().and_then(|n| n.to_str()) == Some("op")
        && std::env::var_os("OP_BIOMETRIC_UNLOCK_ENABLED").is_none()
        && std::env::var_os("OP_SERVICE_ACCOUNT_TOKEN").is_none()
        && !env
            .iter()
            .any(|(k, _)| k == "OP_BIOMETRIC_UNLOCK_ENABLED" || k == "OP_SERVICE_ACCOUNT_TOKEN")
    {
        command.env("OP_BIOMETRIC_UNLOCK_ENABLED", "true");
    }
    for (k, v) in env {
        command.env(k, v);
    }
    let mut child = crate::spawn_tokio(&mut command).map_err(|e| ProcessError::Spawn {
        program: program.clone(),
        message: e.to_string(),
    })?;
    let group = Group::running(child.id());
    let stdin = child.stdin.take();
    let input = request.stdin;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let cap = request.output_cap;
    let work = async {
        let write_in = async move {
            if let (Some(input), Some(mut stdin)) = (input, stdin) {
                match stdin.write_all(&input).await {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                    Err(e) => return Err(e),
                }
                // Drop stdin immediately so EOF reaches the child while stdout/stderr drain.
                drop(stdin);
            }
            Ok::<_, std::io::Error>(())
        };
        let out = async {
            match stdout {
                Some(s) => capped(s, cap).await,
                None => Ok((Vec::new(), 0)),
            }
        };
        let err = async {
            match stderr {
                Some(s) => capped(s, cap).await,
                None => Ok((Vec::new(), 0)),
            }
        };
        let (wrote, out, err, status) = tokio::join!(write_in, out, err, child.wait());
        wrote?;
        Ok::<_, std::io::Error>((out?, err?, status?))
    };
    let timeout = Duration::try_from(request.timeout).unwrap_or(Duration::ZERO);
    let ran = tokio::time::timeout(timeout, work).await;
    match ran {
        Ok(Ok(((stdout, a), (stderr, b), status))) => {
            group.finished();
            Ok(ProcessOutput {
                status: status.code().unwrap_or(-1),
                stdout,
                stderr,
                truncated: a + b,
            })
        }
        Ok(Err(e)) => Err(io(e)),
        Err(_) => {
            group.kill();
            Err(ProcessError::Timeout {
                program,
                timeout: request.timeout,
            })
        }
    }
}

/// Runs `request` inside its own process group with optional working directory and ephemeral
/// environment variables (for example resolved secret bindings in `secrets.run.v1`).
pub async fn run_with_env(
    request: ProcessRequest,
    cwd: Option<&str>,
    env: &[(String, &str)],
) -> Result<ProcessOutput, ProcessError> {
    run_inner(request, cwd, env).await
}

impl ProcessRunner for Runner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        Box::pin(run_inner(request, None, &[]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::SignedDuration;

    fn request(program: &str, args: &[&str], timeout: SignedDuration) -> ProcessRequest {
        ProcessRequest {
            program: program.into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            stdin: None,
            timeout,
            output_cap: 8,
        }
    }

    /// Runs `future` on a runtime of its own (`crate::spawn_tokio` serialises `FORKS`).
    fn serial<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn a_command_runs_with_its_output_capped_and_its_input_on_stdin() {
        let mut cat = request("cat", &[], SignedDuration::from_secs(5));
        cat.stdin = Some(b"a secret over the cap".to_vec());
        let out = serial(Runner.run(cat)).unwrap();
        assert_eq!(out.status, 0);
        assert_eq!(out.stdout, b"a secret");
        assert_eq!(out.truncated, 13);
    }

    #[test]
    fn a_command_past_its_deadline_is_killed_with_its_group() {
        let sleep = request(
            "sh",
            &["-c", "sleep 30 & sleep 30"],
            SignedDuration::from_millis(200),
        );
        // ast-grep-ignore: no-real-time-in-tests -- ok(time): times the kill at the command's deadline
        let began = std::time::Instant::now();
        assert!(matches!(
            serial(Runner.run(sleep)),
            Err(ProcessError::Timeout { .. })
        ));
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn large_stdin_and_stdout_echo_does_not_deadlock() {
        let payload = vec![b'a'; 256 << 10];
        let mut cat = request("cat", &[], SignedDuration::from_secs(5));
        cat.stdin = Some(payload.clone());
        cat.output_cap = payload.len();
        let out = serial(Runner.run(cat)).unwrap();
        assert_eq!(out.status, 0);
        assert_eq!(out.stdout.len(), payload.len());
        assert_eq!(out.stdout, payload);
        assert_eq!(out.truncated, 0);
    }

    #[test]
    fn timeout_fires_when_child_ignores_large_stdin() {
        let mut ignore = request("sh", &["-c", "sleep 30"], SignedDuration::from_millis(200));
        ignore.stdin = Some(vec![b'z'; 256 << 10]);
        assert!(matches!(
            serial(Runner.run(ignore)),
            Err(ProcessError::Timeout { .. })
        ));
    }

    #[test]
    fn early_child_exit_ignores_broken_pipe_on_large_stdin() {
        let mut early = request(
            "sh",
            &["-c", "printf done; exit 0"],
            SignedDuration::from_secs(5),
        );
        early.stdin = Some(vec![b'q'; 256 << 10]);
        early.output_cap = 64;
        let out = serial(Runner.run(early)).unwrap();
        assert_eq!(out.status, 0);
        assert_eq!(out.stdout, b"done");
    }
}
