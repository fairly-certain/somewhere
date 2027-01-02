//! The host's tools as typed calls: Apple's `container` CLI, `ps` and `kill` for the runtime
//! helpers a machine leaves behind, and `sysctl` and `vm_stat` for the host's memory. Every
//! call goes through the [`ProcessRunner`] the composition root hands the kind, with an
//! argument vector, never a shell string, a deadline and a cap on the output kept. The
//! runner kills a call's process group at its timeout; a manual clock is read on every
//! poll, so a test that moves it sees the deadline without a timer.

#[path = "helper_cache.rs"]
mod helper_cache;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use helper_cache::HelperCache;

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use sw_compute::{Clock, MachineState, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};

/// Where Apple's installer puts the `container` CLI.
pub const CONTAINER: &str = "/usr/local/bin/container";
/// `script`, which gives a first boot the terminal its user setup needs.
pub const SCRIPT: &str = "/usr/bin/script";
pub const PS: &str = "/bin/ps";
pub const KILL: &str = "/bin/kill";
pub const SYSCTL: &str = "/usr/sbin/sysctl";
pub const VM_STAT: &str = "/usr/bin/vm_stat";
pub const CP: &str = "/bin/cp";
/// The command a boot and its probe run in the guest.
pub const GUEST_TRUE: &str = "/usr/bin/true";

/// The most bytes of each output stream kept. A listing of every process on the host is the
/// longest answer read.
const OUTPUT_CAP: usize = 4 << 20;

/// How long each kind of call may take when the caller's deadline allows it: a read, a
/// boot with its first-boot setup, a stop with the guest's shutdown, and a signal.
pub(crate) const READ: SignedDuration = SignedDuration::from_secs(30);
pub(crate) const BOOT: SignedDuration = SignedDuration::from_mins(5);
pub(crate) const STOP: SignedDuration = SignedDuration::from_secs(90);
pub(crate) const SIGNAL: SignedDuration = SignedDuration::from_secs(10);

/// What the tools print when a machine is not there, and when a runtime helper still holds
/// a machine's hostname.
const NOT_FOUND: &str = "notFound";
const HOSTNAME_HELD: &str = "hostname(s) already exist";

/// Why a call did not answer with what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolError {
    /// The program could not be started, so nothing ran.
    #[error("{what}: {source}")]
    Spawn {
        what: &'static str,
        #[source]
        source: ProcessError,
    },
    /// The command started and gave no answer: it ran past its timeout and its process group
    /// was killed, or its output was lost. It may have had its effect.
    #[error("{what}: no answer: {source}")]
    Unanswered {
        what: &'static str,
        #[source]
        source: ProcessError,
    },
    /// The caller's deadline passed while the call waited.
    #[error("{what}: the deadline passed before the command answered")]
    Deadline { what: &'static str },
    /// The command answered with a failure.
    #[error("{what}: exit status {status}: {message}")]
    Failed {
        what: &'static str,
        status: i32,
        message: String,
    },
    /// An answer this kind cannot read.
    #[error("{what}: the answer cannot be read: {detail}")]
    Unreadable { what: &'static str, detail: String },
}

impl ToolError {
    /// Whether the command may have had its effect: it started and never answered.
    pub fn ambiguous(&self) -> bool {
        matches!(
            self,
            ToolError::Unanswered { .. } | ToolError::Deadline { .. }
        )
    }

    /// Whether the tools said the machine is not there.
    pub fn not_found(&self) -> bool {
        matches!(self, ToolError::Failed { message, .. } if message.contains(NOT_FOUND))
    }

    /// Whether a runtime helper still holds the machine's hostname.
    pub fn hostname_held(&self) -> bool {
        matches!(self, ToolError::Failed { message, .. } if message.contains(HOSTNAME_HELD))
    }
}

/// One machine as `container machine ls --format json` lists it (container 1.4.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Machine {
    /// The machine's name, which is its ID.
    pub id: String,
    pub status: String,
    #[serde(default)]
    pub created_date: Option<Timestamp>,
    /// Its memory in bytes.
    #[serde(default)]
    pub memory: Option<u64>,
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub disk_size: Option<u64>,
    #[serde(default)]
    pub ip_address: Option<String>,
    /// The machine `container machine run` uses when none is named.
    #[serde(default)]
    pub default: bool,
}

/// The machine state a listing's `status` names, read in lower case. Start and stop move a
/// machine between `running` and `stopped`. The tools name no paused or broken state, so any
/// other word, such as one the tools add later, is a machine moving, in that word or
/// `unknown`, and no transition reads it as done or as not begun.
pub fn state(status: &str) -> MachineState {
    match status.to_lowercase().as_str() {
        "running" => MachineState::Running,
        "stopped" => MachineState::Stopped,
        "" => MachineState::Moving {
            native: "unknown".into(),
        },
        other => MachineState::Moving {
            native: other.to_owned(),
        },
    }
}

impl Machine {
    /// Its state, as the machines View shows it in lower case.
    pub fn state(&self) -> MachineState {
        state(&self.status)
    }
}

/// The listing of `container machine ls --format json`.
pub fn machines(stdout: &str) -> Result<Vec<Machine>, ToolError> {
    let listed: Vec<Machine> = serde_json::from_str(stdout).map_err(|e| ToolError::Unreadable {
        what: "machine listing",
        detail: e.to_string(),
    })?;
    if listed.iter().any(|m| m.id.is_empty()) {
        return Err(ToolError::Unreadable {
            what: "machine listing",
            detail: "a machine has an empty id".into(),
        });
    }
    Ok(listed)
}

/// Whether `container system status` says the service is running: a line `status running`.
pub fn service_running(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("status") && fields.next() == Some("running")
    })
}

/// The PIDs of the runtime helpers serving `name` in a `ps -axo pid=,command=` listing. Each
/// boot runs one `container-runtime-linux start ... --uuid <name>-<6 hex>`; the six-digit
/// suffix keeps a machine named `int-1-abcdef`, whose helpers end in a second suffix, apart
/// from `int-1`.
pub fn helpers(listing: &str, name: &str) -> Vec<u32> {
    runtime_helpers(listing, name)
        .into_iter()
        .map(|(pid, _)| pid)
        .collect()
}

/// The runtime helpers serving `name`, each its PID and the runtime ID, `<name>-<6 hex>`,
/// that `container exec` reaches the running guest through.
pub fn runtime_helpers(listing: &str, name: &str) -> Vec<(u32, String)> {
    let serves = |uuid: &str| {
        uuid.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|hex| {
                hex.len() == 6
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    };
    listing
        .lines()
        .filter_map(|line| {
            let (pid, command) = line.trim().split_once(' ')?;
            if !command.contains("container-runtime-linux start") {
                return None;
            }
            let (_, after) = command.split_once(" --uuid ")?;
            let uuid = after.split_whitespace().next()?;
            let pid = pid.parse().ok()?;
            serves(uuid).then(|| (pid, uuid.to_owned()))
        })
        .collect()
}

/// The last line of a command's diagnostics, which is where the tools put the error:
/// progress lines before it are redrawn with carriage returns.
fn message(output: &ProcessOutput) -> String {
    let text = String::from_utf8_lossy(if output.stderr.is_empty() {
        &output.stdout
    } else {
        &output.stderr
    });
    text.split(['\n', '\r'])
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("no diagnostics")
        .chars()
        .take(400)
        .collect()
}

/// Polls `future` until it answers or `deadline` passes on `clock`.
async fn bounded<T>(
    clock: &dyn Clock,
    deadline: Option<Timestamp>,
    what: &'static str,
    future: impl Future<Output = Result<T, ToolError>>,
) -> Result<T, ToolError> {
    let mut future = pin!(future);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(answer) = future.as_mut().poll(cx) {
            return Poll::Ready(answer);
        }
        if deadline.is_some_and(|d| clock.now() >= d) {
            return Poll::Ready(Err(ToolError::Deadline { what }));
        }
        Poll::Pending
    })
    .await
}

/// The shell `container exec` runs a guest command through, so the executable resolves on
/// the `PATH` the command's environment sets.
const GUEST_SHELL: &str = r#"exec "$0" "$@""#;

/// One `container exec`: the runtime helper, the user and directory, the environment, the
/// argument vector and optional standard input, under a timeout.
#[derive(Debug, Clone)]
pub struct GuestExec<'a> {
    pub helper: &'a str,
    pub user: Option<&'a str>,
    pub dir: &'a str,
    pub env: &'a [(String, String)],
    pub argv: &'a [String],
    pub stdin: Option<Vec<u8>>,
    pub timeout: SignedDuration,
}

/// The tools of one host.
#[derive(Clone)]
pub struct Tools {
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    container: PathBuf,
    helper_cache: Arc<HelperCache>,
}

impl std::fmt::Debug for Tools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tools")
            .field("container", &self.container)
            .finish_non_exhaustive()
    }
}

impl Tools {
    pub fn new(runner: Arc<dyn ProcessRunner>, clock: Arc<dyn Clock>, container: PathBuf) -> Self {
        Self {
            runner,
            clock,
            container,
            helper_cache: Arc::new(HelperCache::default()),
        }
    }

    pub(crate) fn lifecycle_gen(&self, name: &str) -> (u64, u64) {
        self.helper_cache.lifecycle_gen(name)
    }

    pub(crate) fn target_gen(&self, name: &str) -> (u64, u64) {
        self.helper_cache.target_gen(name)
    }

    pub(crate) fn helper_cache_ttl(&self) -> SignedDuration {
        helper_cache::HELPER_CACHE_TTL
    }

    pub(crate) fn cached_helper(&self, name: &str) -> Option<String> {
        self.helper_cache.get(name, self.clock.now())
    }

    pub(crate) fn cache_helper_if_gen(
        &self,
        name: &str,
        helper: String,
        expected_gen: (u64, u64),
    ) -> bool {
        self.helper_cache
            .insert_if_gen(name, helper, expected_gen, self.clock.now())
    }

    pub(crate) fn invalidate_helper(&self, name: &str) {
        self.helper_cache.invalidate(name);
    }

    pub(crate) fn invalidate_all_helpers(&self) {
        self.helper_cache.invalidate_all();
    }

    pub fn container(&self) -> &Path {
        &self.container
    }

    /// The time left before `deadline`, at most `bound`.
    fn timeout(&self, deadline: Option<Timestamp>, bound: SignedDuration) -> SignedDuration {
        deadline.map_or(bound, |d| {
            d.duration_since(self.clock.now())
                .clamp(SignedDuration::ZERO, bound)
        })
    }

    /// Runs `program` with `args` and answers its output; a non-zero status is a failure.
    async fn run(
        &self,
        what: &'static str,
        program: &Path,
        args: &[&str],
        deadline: Option<Timestamp>,
        bound: SignedDuration,
    ) -> Result<String, ToolError> {
        let request = ProcessRequest {
            program: program.to_path_buf(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            stdin: None,
            timeout: self.timeout(deadline, bound),
            output_cap: OUTPUT_CAP,
        };
        let output = bounded(self.clock.as_ref(), deadline, what, async {
            self.runner
                .run(request)
                .await
                .map_err(|source| match source {
                    ProcessError::Spawn { .. } => ToolError::Spawn { what, source },
                    other => ToolError::Unanswered {
                        what,
                        source: other,
                    },
                })
        })
        .await?;
        if output.status != 0 {
            return Err(ToolError::Failed {
                what,
                status: output.status,
                message: message(&output),
            });
        }
        if output.truncated > 0 {
            return Err(ToolError::Unreadable {
                what,
                detail: format!("{} bytes past the output cap", output.truncated),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// `container machine ls --format json`.
    pub async fn list(&self, deadline: Option<Timestamp>) -> Result<Vec<Machine>, ToolError> {
        let out = self
            .run(
                "machine listing",
                &self.container,
                &["machine", "ls", "--format", "json"],
                deadline,
                READ,
            )
            .await?;
        let listed = machines(&out)?;
        self.helper_cache.reconcile_listing(&listed);
        Ok(listed)
    }

    /// Boots `name` and runs `true` in it, through `script` so the first boot's user setup
    /// has the terminal it needs even when nothing else gives one.
    pub async fn boot(&self, name: &str, deadline: Option<Timestamp>) -> Result<(), ToolError> {
        self.invalidate_helper(name);
        let container = self.container.display().to_string();
        let res = self
            .run(
                "boot",
                Path::new(SCRIPT),
                &[
                    "-q",
                    "/dev/null",
                    &container,
                    "machine",
                    "run",
                    "-n",
                    name,
                    "-t",
                    "--",
                    GUEST_TRUE,
                ],
                deadline,
                BOOT,
            )
            .await
            .map(drop);
        self.invalidate_helper(name);
        res
    }

    /// Runs `true` in `name` again, the check that a boot that answered stayed up.
    pub async fn probe(&self, name: &str, deadline: Option<Timestamp>) -> Result<(), ToolError> {
        self.run(
            "probe",
            &self.container,
            &["machine", "run", "-n", name, "--", GUEST_TRUE],
            deadline,
            BOOT,
        )
        .await
        .map(drop)
    }

    /// `container machine stop`: the guest shuts down first.
    pub async fn stop(&self, name: &str, deadline: Option<Timestamp>) -> Result<(), ToolError> {
        self.invalidate_helper(name);
        let res = self
            .run(
                "stop",
                &self.container,
                &["machine", "stop", name],
                deadline,
                STOP,
            )
            .await
            .map(drop);
        self.invalidate_helper(name);
        res
    }

    /// The PIDs of the runtime helpers serving `name`.
    pub async fn helpers(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<u32>, ToolError> {
        Ok(self
            .runtime_helpers(name, deadline)
            .await?
            .into_iter()
            .map(|(pid, _)| pid)
            .collect())
    }

    /// The runtime helpers serving `name`, each its PID and runtime ID.
    pub async fn runtime_helpers(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<(u32, String)>, ToolError> {
        let out = self
            .run(
                "runtime helper listing",
                Path::new(PS),
                &["-axo", "pid=,command="],
                deadline,
                READ,
            )
            .await?;
        Ok(runtime_helpers(&out, name))
    }

    /// `container exec` of `argv` in the running guest behind the runtime `helper`, as
    /// `user` in `dir`, with `env`. `container exec` resolves the executable without the
    /// guest's `PATH`, so `/bin/sh` runs it with the `PATH` the environment sets. A command
    /// that ran and exited non-zero is its output, not an error.
    pub async fn exec(&self, guest: GuestExec<'_>) -> Result<ProcessOutput, ToolError> {
        let mut args: Vec<String> = vec!["exec".into()];
        if guest.stdin.is_some() {
            args.push("-i".into());
        }
        if let Some(user) = guest.user {
            args.extend(["-u".into(), user.to_owned()]);
        }
        args.extend(["-w".into(), guest.dir.to_owned()]);
        for (key, value) in guest.env {
            args.extend(["-e".into(), format!("{key}={value}")]);
        }
        args.extend([
            guest.helper.to_owned(),
            "/bin/sh".into(),
            "-c".into(),
            GUEST_SHELL.into(),
        ]);
        args.extend(guest.argv.iter().cloned());
        let what = "guest command";
        let request = ProcessRequest {
            program: self.container.clone(),
            args,
            stdin: guest.stdin,
            timeout: guest.timeout,
            output_cap: OUTPUT_CAP,
        };
        self.runner
            .run(request)
            .await
            .map_err(|source| match source {
                ProcessError::Spawn { .. } => ToolError::Spawn { what, source },
                other => ToolError::Unanswered {
                    what,
                    source: other,
                },
            })
    }

    /// Sends SIGTERM to `pids`. A helper may exit between the listing and the signal, so the
    /// caller's next listing is the real check.
    pub async fn terminate(
        &self,
        pids: &[u32],
        deadline: Option<Timestamp>,
    ) -> Result<(), ToolError> {
        self.invalidate_all_helpers();
        let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
        let mut args = vec!["-TERM"];
        args.extend(pids.iter().map(String::as_str));
        let res = self
            .run("signal", Path::new(KILL), &args, deadline, SIGNAL)
            .await
            .map(drop);
        self.invalidate_all_helpers();
        res
    }

    /// `container --version`.
    pub async fn version(&self, deadline: Option<Timestamp>) -> Result<String, ToolError> {
        self.run("version", &self.container, &["--version"], deadline, READ)
            .await
    }

    /// `container machine create --no-boot --name <name> --home-mount none [--cpus <n>] <image>`.
    pub async fn create_machine(
        &self,
        name: &str,
        image: &str,
        cpus: Option<u32>,
        deadline: Option<Timestamp>,
    ) -> Result<(), ToolError> {
        let cpus_str = cpus.map(|c| c.to_string());
        let mut args = vec![
            "machine",
            "create",
            "--no-boot",
            "--name",
            name,
            "--home-mount",
            "none",
        ];
        if let Some(c) = cpus_str.as_deref() {
            args.extend(["--cpus", c]);
        }
        args.push(image);
        self.run("create", &self.container, &args, deadline, BOOT)
            .await
            .map(drop)
    }

    /// `container machine set -n <name> memory=<mib>M`.
    pub async fn set_memory(
        &self,
        name: &str,
        memory_mib: u32,
        deadline: Option<Timestamp>,
    ) -> Result<(), ToolError> {
        let mem = format!("memory={memory_mib}M");
        self.run(
            "set memory",
            &self.container,
            &["machine", "set", "-n", name, &mem],
            deadline,
            READ,
        )
        .await
        .map(drop)
    }

    /// `container machine delete <name>`.
    pub async fn delete_machine(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<(), ToolError> {
        self.invalidate_helper(name);
        let res = self
            .run(
                "delete",
                &self.container,
                &["machine", "delete", name],
                deadline,
                STOP,
            )
            .await
            .map(drop);
        self.invalidate_helper(name);
        res
    }

    /// `/bin/cp -c -- <source> <target>`: APFS copy-on-write clone without a full-copy fallback.
    pub async fn clone_file(
        &self,
        source: &Path,
        target: &Path,
        deadline: Option<Timestamp>,
    ) -> Result<(), ToolError> {
        let src = source.to_string_lossy();
        let dst = target.to_string_lossy();
        self.run(
            "APFS disk clone",
            Path::new(CP),
            &["-c", "--", &src, &dst],
            deadline,
            BOOT,
        )
        .await
        .map(drop)
    }

    /// `container system status`.
    pub async fn status(&self) -> Result<String, ToolError> {
        self.run(
            "service status",
            &self.container,
            &["system", "status"],
            None,
            READ,
        )
        .await
    }

    /// `container image inspect`, which fails when the image is not held locally.
    pub async fn image(&self, image: &str) -> Result<(), ToolError> {
        self.run(
            "image",
            &self.container,
            &["image", "inspect", image],
            None,
            READ,
        )
        .await
        .map(drop)
    }

    /// `sysctl -n hw.memsize` and `vm_stat`.
    pub async fn memory(&self) -> Result<(String, String), ToolError> {
        let memsize = self
            .run(
                "memory size",
                Path::new(SYSCTL),
                &["-n", "hw.memsize"],
                None,
                READ,
            )
            .await?;
        let pages = self
            .run("memory pages", Path::new(VM_STAT), &[], None, READ)
            .await?;
        Ok((memsize, pages))
    }

    /// Waits `span` on the kind's clock.
    pub async fn pause(&self, span: SignedDuration) {
        self.clock.sleep(span).await;
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_is_named_by_its_machine_and_six_hex_digits() {
        let listing = "  4242 /usr/local/libexec/container/plugins/container-runtime-linux/bin/container-runtime-linux start --root /Users/me/Library/Application Support/com.apple.container/containers/int-1-b280ca --uuid int-1-b280ca\n\
              4343 /x/container-runtime-linux start --root /x --uuid int-1-abcdef-123456\n\
              4444 /bin/zsh -c echo --uuid int-1-c391db\n\
              4545 /x/container-runtime-linux start --root /x --uuid int-1-C391DB\n";
        assert_eq!(helpers(listing, "int-1"), [4242]);
        assert_eq!(helpers(listing, "int-1-abcdef"), [4343]);
        assert!(helpers(listing, "int-2").is_empty());
    }

    #[test]
    fn a_failure_reads_the_last_diagnostic_line() {
        let output = ProcessOutput {
            status: 1,
            stdout: Vec::new(),
            stderr: b"Stopping container machine [0s]\rStopping container machine [0s]\nError: failed to stop container machine (cause: \"notFound\")\n".to_vec(),
            truncated: 0,
        };
        assert_eq!(
            message(&output),
            "Error: failed to stop container machine (cause: \"notFound\")"
        );
    }

    #[test]
    fn the_service_runs_when_its_status_line_says_so() {
        assert!(service_running(
            "FIELD   VALUE\nstatus  running\nclient.version 1.4.1\n"
        ));
        assert!(!service_running("FIELD   VALUE\nstatus  stopped\n"));
        assert!(!service_running(""));
    }
}
