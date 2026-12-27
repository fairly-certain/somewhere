//! Process-group execution for `hostdir` using `tokio::process::Command::process_group(0)`
//! and safe `rustix::process::kill_process_group`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::{
    Action, Clock, ExecIo, Executor, InstanceId, LookupContext, MachineState, OperationContext,
    ProviderError, ProviderRefusal, RunOutput, RunReply, RunRequest, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, Observation};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::fs::resolve_dir_confined;
use crate::registry::{HostdirRegistry, kill_pgid};

/// Default per-stream capture cap for `Executor::run`.
pub(crate) const DEFAULT_OUTPUT_CAP_BYTES: usize = 4 << 20;

/// RAII guard tracking a spawned child process group in [`HostdirRegistry`].
/// On normal exit, [`PgidGuard::finished`] unregisters without killing; on drop/cancel/timeout,
/// it kills the whole process group and unregisters it.
struct PgidGuard {
    registry: HostdirRegistry,
    machine: String,
    pgid: Option<u32>,
}

impl PgidGuard {
    fn try_start(
        registry: HostdirRegistry,
        machine: String,
        generation: u64,
        pgid: Option<u32>,
    ) -> Result<Self, ProviderError> {
        if let Some(pid) = pgid
            && !registry.register_pgid(&machine, generation, pid)
        {
            kill_pgid(pid);
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("hostdir {machine} was detached or re-enrolled during spawn"),
            )
            .action(Action::EXEC)
            .resource(&machine)
            .into());
        }
        Ok(Self {
            registry,
            machine,
            pgid,
        })
    }

    fn finished(mut self) {
        if let Some(pid) = self.pgid.take() {
            self.registry.unregister_pgid(&self.machine, pid);
        }
    }

    fn kill(mut self) {
        if let Some(pid) = self.pgid.take() {
            kill_pgid(pid);
            self.registry.unregister_pgid(&self.machine, pid);
        }
    }
}

impl Drop for PgidGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pgid.take() {
            kill_pgid(pid);
            self.registry.unregister_pgid(&self.machine, pid);
        }
    }
}

async fn read_capped(
    mut reader: impl AsyncRead + Unpin,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok((kept, truncated));
        }
        let room = cap.saturating_sub(kept.len());
        let take = n.min(room);
        kept.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
        }
    }
}

pub(crate) struct RawExecOutcome {
    pub(crate) status: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) timed_out: bool,
    pub(crate) duration_ms: u64,
}

fn elapsed_ms(start: jiff::Timestamp, end: jiff::Timestamp) -> u64 {
    end.duration_since(start)
        .as_millis()
        .max(0)
        .try_into()
        .unwrap_or(u64::MAX)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper shared by HostdirExecutor::run and HostdirWorkspaceFs::warm_exec"
)]
pub(crate) async fn run_argv(
    registry: &HostdirRegistry,
    clock: &Arc<dyn Clock>,
    machine: &str,
    generation: u64,
    cwd: &Path,
    argv: &[String],
    env: &BTreeMap<String, String>,
    stdin_bytes: Option<&[u8]>,
    timeout: SignedDuration,
    cap_bytes: usize,
) -> Result<RawExecOutcome, ProviderError> {
    let Some((program, args)) = argv.split_first() else {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            "command argv must not be empty",
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    };
    if !registry.is_reservation_live(machine, generation) {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_TARGET_ABSENT,
            format!("hostdir {machine} was detached or re-enrolled before spawn"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }
    let start = clock.now();
    #[expect(
        clippy::disallowed_methods,
        reason = "home(process): hostdir runs commands in enrolled directories inside tracked process groups"
    )]
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .envs(env)
        .process_group(0)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("spawn {program:?} in {}: {e}", cwd.display()),
    })?;
    let guard =
        match PgidGuard::try_start(registry.clone(), machine.to_owned(), generation, child.id()) {
            Ok(g) => g,
            Err(err) => {
                let _ = child.wait().await;
                return Err(err);
            }
        };

    let mut stdin_handle = child.stdin.take();
    let stdout_handle = child.stdout.take();
    let stderr_handle = child.stderr.take();

    let wait_dur = std::time::Duration::try_from(timeout).ok();
    let drive = async move {
        let stdin_fut = async {
            if let (Some(mut pipe), Some(bytes)) = (stdin_handle.take(), stdin_bytes) {
                let _ = pipe.write_all(bytes).await;
                let _ = pipe.shutdown().await;
            }
        };
        let stdout_fut = async {
            match stdout_handle {
                Some(pipe) => read_capped(pipe, cap_bytes).await.unwrap_or_default(),
                None => (Vec::new(), false),
            }
        };
        let stderr_fut = async {
            match stderr_handle {
                Some(pipe) => read_capped(pipe, cap_bytes).await.unwrap_or_default(),
                None => (Vec::new(), false),
            }
        };
        let ((), (stdout, stdout_truncated), (stderr, stderr_truncated), status) =
            tokio::join!(stdin_fut, stdout_fut, stderr_fut, child.wait());
        (status, stdout, stderr, stdout_truncated, stderr_truncated)
    };

    match wait_dur {
        Some(dur) if !dur.is_zero() => match tokio::time::timeout(dur, drive).await {
            Ok((status_res, stdout, stderr, stdout_truncated, stderr_truncated)) => {
                guard.finished();
                let status = status_res.map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("wait for {program:?}: {e}"),
                })?;
                Ok(RawExecOutcome {
                    status: exit_code(status),
                    stdout,
                    stderr,
                    stdout_truncated,
                    stderr_truncated,
                    timed_out: false,
                    duration_ms: elapsed_ms(start, clock.now()),
                })
            }
            Err(_) => {
                guard.kill();
                Ok(RawExecOutcome {
                    status: 124,
                    stdout: Vec::new(),
                    stderr: format!("command timed out after {timeout}").into_bytes(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: true,
                    duration_ms: elapsed_ms(start, clock.now()),
                })
            }
        },
        _ => {
            let (status_res, stdout, stderr, stdout_truncated, stderr_truncated) = drive.await;
            guard.finished();
            let status = status_res.map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("wait for {program:?}: {e}"),
            })?;
            Ok(RawExecOutcome {
                status: exit_code(status),
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                timed_out: false,
                duration_ms: elapsed_ms(start, clock.now()),
            })
        }
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(-1)
}

/// `Executor` implementation running commands inside enrolled host directories.
#[derive(Debug, Clone)]
pub(crate) struct HostdirExecutor {
    id: InstanceId,
    registry: HostdirRegistry,
    clock: Arc<dyn Clock>,
}

impl HostdirExecutor {
    pub(crate) fn new(id: InstanceId, registry: HostdirRegistry, clock: Arc<dyn Clock>) -> Self {
        Self {
            id,
            registry,
            clock,
        }
    }
}

impl Executor for HostdirExecutor {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            let reservation = self.registry.begin_exec(&request.machine).map_err(|_| {
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("{} lists no enrolled hostdir {}", self.id, request.machine),
                )
                .action(request.action())
                .resource(&request.machine)
            })?;
            if !reservation.canonical_root().is_dir() {
                return Ok(RunReply::NotRunning {
                    state: MachineState::Stopped,
                });
            }
            if request.terminal.is_some() {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("the {} instance allocates no interactive terminal", self.id),
                )
                .action(request.action())
                .resource(&request.machine)
                .constraint("exec: no terminal")
                .into());
            }
            if matches!(request.io, ExecIo::Stream) {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    "hostdir does not support streaming stdin/interactive sessions yet; pass bounded stdin or run a direct command",
                )
                .action(request.action())
                .resource(&request.machine)
                .constraint("exec: no streaming io")
                .into());
            }
            let cwd =
                resolve_dir_confined(reservation.canonical_root(), &request.dir).map_err(|p| {
                    ProviderRefusal::new(reason::SW_PROVIDER_CONFIGURATION, p.message)
                        .action(request.action())
                        .resource(&request.machine)
                })?;
            let outcome = run_argv(
                &self.registry,
                &self.clock,
                &request.machine,
                reservation.generation(),
                &cwd,
                &request.argv,
                &request.env,
                request.stdin.as_deref(),
                request.timeout,
                DEFAULT_OUTPUT_CAP_BYTES,
            )
            .await?;
            if outcome.timed_out {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_TIMEOUT,
                    message: format!("command timed out after {}", request.timeout),
                });
            }
            let output = RunOutput {
                status: outcome.status,
                stdout: outcome.stdout,
                stderr: outcome.stderr,
                truncated: outcome.stdout_truncated || outcome.stderr_truncated,
            };
            Ok(RunReply::Ran(output.into()))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: self.id.to_string(),
            native: json!({
                "machine": request.machine,
                "run": "hostdir keeps no command replay log",
            }),
        };
        Box::pin(async move { Ok(Disposition::Unknown { observation }) })
    }
}
