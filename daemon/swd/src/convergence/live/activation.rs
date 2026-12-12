//! Activating a staged local release without `swd` restarting itself inside a step.
//!
//! Applying a release with `--apply-daemon` stops and starts this daemon, and
//! `--wait-for-drain` waits for the Operations that pin it, the running step among them: run
//! inside `host.upgrade.v1` or `fleet.converge.v1` it would wait on itself (the kernel's
//! give-way waits for running effects) or kill `swd` mid-wave. So a step only **stages** this
//! host's release, pinned to its digest, and the handoff is:
//!
//! 1. The step stages and verifies the release ([`super::LiveConvergenceExecutor`]) and
//!    records a [`PendingActivation`] checkpoint in `activations.json`, durably, with state
//!    `staged_pending_activation`. Its outcome says `activation: "staged_pending_activation"`.
//! 2. When every step of the run succeeded, [`crate::convergence::ConvergenceExecutor::finish`]
//!    records the intent to launch (`launching_detached`) durably first, then launches the
//!    activation detached, in its own session (and, under systemd, its own transient unit,
//!    outside `swd`'s cgroup, which `systemctl stop` would kill):
//!    `sw update --staged <release dir> --expect-manifest-digest <digest> --version <v>
//!    --wait-for-drain [--apply-daemon] [--channel <c>]`. The checkpoint becomes
//!    `scheduled_detached` once it started (`launch_failed` if it did not) and the Operation
//!    returns, so the drain the activation waits for includes it. `--staged` activates
//!    exactly the verified directory; nothing is downloaded.
//! 3. A halted run discards its pending checkpoints ([`crate::convergence::ConvergenceExecutor::halt`]):
//!    nothing was made current, so nothing needs undoing.
//! 4. Each start reconciles the checkpoints still `launching_detached` or `scheduled_detached`
//!    ([`super::LiveConvergenceExecutor::reconcile_activations`]): one whose digest is the
//!    current release's is `activated`, and only then are its rollback records retired; one
//!    whose activation exited (its log's last `sw-activate-exit` line) without making it
//!    current, or whose launch never started, is `activation_failed`, its rollback records
//!    kept. One still running stays as it is until the next start.
//!
//! The activation's own output, and its exit status, are appended to `activation-<run>.log`
//! beside the checkpoint.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_kernel::EffectFuture;

use super::ActivationLauncher;

/// A staged local release waiting to be made current after its run returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingActivation {
    /// The run that staged it (its Operation's ID).
    pub run: String,
    pub target: String,
    pub version: String,
    pub release_dir: String,
    pub manifest_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub apply_daemon: bool,
    /// `staged_pending_activation`, `launching_detached`, `scheduled_detached`,
    /// `launch_failed`, `activated`, `activation_failed` or `discarded`.
    pub state: String,
    pub recorded_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    /// Why a launch or activation failed, or what reconciliation found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

pub const STAGED: &str = "staged_pending_activation";
/// The launch is about to start: recorded before it, so a crash mid-launch is reconciled.
pub const LAUNCHING: &str = "launching_detached";
pub const SCHEDULED: &str = "scheduled_detached";
pub const LAUNCH_FAILED: &str = "launch_failed";
/// The release is current on this host: verified, not assumed.
pub const ACTIVATED: &str = "activated";
pub const ACTIVATION_FAILED: &str = "activation_failed";
pub const DISCARDED: &str = "discarded";

/// The line [`DETACH_SCRIPT`] appends to the log once the activation exits.
pub const EXIT_MARKER: &str = "sw-activate-exit ";

/// The exit status the last [`EXIT_MARKER`] line of `log` names; none while it runs.
pub fn exit_status(log: &str) -> Option<i32> {
    log.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(EXIT_MARKER.trim_end()))
        .and_then(|code| code.trim().parse().ok())
}

impl PendingActivation {
    /// The `sw update` arguments that activate exactly this staged release.
    pub fn args(&self) -> Vec<String> {
        let mut args = vec![
            "update".to_owned(),
            "--staged".to_owned(),
            self.release_dir.clone(),
            "--expect-manifest-digest".to_owned(),
            self.manifest_digest.clone(),
            "--version".to_owned(),
            self.version.clone(),
            "--wait-for-drain".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        if self.apply_daemon {
            args.push("--apply-daemon".to_owned());
        }
        if let Some(channel) = &self.channel {
            args.push("--channel".to_owned());
            args.push(channel.clone());
        }
        args
    }
}

/// The durable checkpoints of staged local releases, by run and target, in
/// `activations.json` when a directory is given; in memory otherwise (tests).
#[derive(Debug, Default)]
pub struct Activations {
    dir: Option<PathBuf>,
    records: Mutex<BTreeMap<String, PendingActivation>>,
}

fn record_key(run: &str, target: &str) -> String {
    format!("{run}/{}", target.to_ascii_lowercase())
}

impl Activations {
    /// Checkpoints kept under `dir`, reloading what a previous start left there.
    pub fn durable(dir: &Path) -> Result<Self, String> {
        let path = dir.join("activations.json");
        let records = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} does not read: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            dir: Some(dir.to_path_buf()),
            records: Mutex::new(records),
        })
    }

    /// Where the activation of `run` logs.
    pub fn log_path(&self, run: &str) -> PathBuf {
        let name: String = run
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        self.dir
            .clone()
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("activation-{name}.log"))
    }

    fn write(&self, records: &BTreeMap<String, PendingActivation>) -> Result<(), String> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join("activations.json");
        let bytes = serde_json::to_vec_pretty(records).map_err(|e| e.to_string())?;
        sw_store::durable::replace(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, PendingActivation>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `pending` durably; an error means the checkpoint would not survive a restart.
    pub fn record(&self, pending: PendingActivation) -> Result<(), String> {
        let mut records = self.lock();
        records.insert(record_key(&pending.run, &pending.target), pending);
        self.write(&records)
    }

    /// The checkpoint of `target` in `run`.
    pub fn get(&self, run: &str, target: &str) -> Option<PendingActivation> {
        self.lock().get(&record_key(run, target)).cloned()
    }

    /// Every checkpoint whose activation was launched (or was about to be) and is not yet
    /// known to have made its release current or failed.
    pub fn in_flight(&self) -> Vec<PendingActivation> {
        self.lock()
            .values()
            .filter(|p| p.state == LAUNCHING || p.state == SCHEDULED)
            .cloned()
            .collect()
    }

    /// Every recorded checkpoint across all states.
    pub fn all(&self) -> Vec<PendingActivation> {
        self.lock().values().cloned().collect()
    }

    /// Sets the state of `target`'s checkpoint in `run` with what was found, durably.
    pub fn settle(
        &self,
        run: &str,
        target: &str,
        state: &str,
        detail: Option<String>,
    ) -> Result<(), String> {
        let mut records = self.lock();
        let Some(record) = records.get_mut(&record_key(run, target)) else {
            return Err(format!("no checkpoint of {target} in {run}"));
        };
        record.state = state.to_owned();
        record.detail = detail;
        self.write(&records)
    }

    /// The checkpoints of `run` still waiting to be launched.
    pub fn staged_in(&self, run: &str) -> Vec<PendingActivation> {
        self.lock()
            .values()
            .filter(|p| p.run == run && p.state == STAGED)
            .cloned()
            .collect()
    }

    /// Sets the state of `target`'s checkpoint in `run`, durably.
    pub fn set_state(
        &self,
        run: &str,
        target: &str,
        state: &str,
        log: Option<String>,
    ) -> Result<(), String> {
        let mut records = self.lock();
        let Some(record) = records.get_mut(&record_key(run, target)) else {
            return Err(format!("no checkpoint of {target} in {run}"));
        };
        record.state = state.to_owned();
        if log.is_some() {
            record.log = log;
        }
        self.write(&records)
    }
}

/// The command the detached shell runs: the activation, its output appended to the log
/// (`$0`), then an [`EXIT_MARKER`] line with its exit status, which the next start reads.
pub const MARKED_RUN: &str = r#""$@" >>"$0" 2>&1 </dev/null; echo "sw-activate-exit $?" >>"$0""#;

/// The shell script that starts the activation detached and returns at once. Under systemd
/// (`INVOCATION_ID` set, `systemd-run` present) it starts in its own transient user unit,
/// outside `swd`'s cgroup; otherwise in its own session (`setsid`), else `nohup`. Its
/// arguments are `<log> <unit> <marked run> <program> <args>...`, the marked run being
/// [`MARKED_RUN`].
pub const DETACH_SCRIPT: &str = r#"log=$1; unit=$2; run=$3; shift 3
if [ -n "${INVOCATION_ID:-}" ] && command -v systemd-run >/dev/null 2>&1; then
  exec systemd-run --user --collect --quiet --unit="$unit" -- /bin/sh -c "$run" "$log" "$@"
fi
if command -v setsid >/dev/null 2>&1; then
  setsid /bin/sh -c "$run" "$log" "$@" >/dev/null 2>&1 </dev/null &
else
  nohup /bin/sh -c "$run" "$log" "$@" >/dev/null 2>&1 </dev/null &
fi
"#;

/// Launches activations through `/bin/sh` and [`DETACH_SCRIPT`] on the daemon's process
/// runner: the shell exits as soon as the activation started, so the runner's process-group
/// kill never reaches the activation itself.
#[derive(Debug, Clone)]
pub struct ProcessActivationLauncher {
    runner: Arc<dyn ProcessRunner>,
}

impl ProcessActivationLauncher {
    pub fn new(runner: Arc<dyn ProcessRunner>) -> Self {
        Self { runner }
    }

    /// The `/bin/sh` request that starts `program` with `args` detached.
    pub fn request(program: &Path, args: Vec<String>, log: &Path, unit: &str) -> ProcessRequest {
        let mut sh = vec![
            "-c".to_owned(),
            DETACH_SCRIPT.to_owned(),
            "sw-activate".to_owned(),
            log.display().to_string(),
            unit.to_owned(),
            MARKED_RUN.to_owned(),
            program.display().to_string(),
        ];
        sh.extend(args);
        ProcessRequest {
            program: PathBuf::from("/bin/sh"),
            args: sh,
            stdin: None,
            timeout: jiff::SignedDuration::from_secs(30),
            output_cap: 16 << 10,
        }
    }
}

impl ActivationLauncher for ProcessActivationLauncher {
    fn launch<'a>(
        &'a self,
        program: &'a Path,
        args: Vec<String>,
        log: &'a Path,
        unit: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let request = Self::request(program, args, log, unit);
            match self.runner.run(request).await {
                Ok(out) if out.status == 0 => Ok(()),
                Ok(out) => Err(format!(
                    "the detached activation did not start (exit {}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => Err(format!("the detached activation did not start: {e}")),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(run: &str) -> PendingActivation {
        PendingActivation {
            run: run.into(),
            target: "local".into(),
            version: "v0.47.0".into(),
            release_dir: "/h/.local/share/somewhere/releases/v0.47.0-111111111111".into(),
            manifest_digest: super::super::fakes::DIGEST.into(),
            channel: Some("beta".into()),
            apply_daemon: true,
            state: STAGED.into(),
            recorded_at: super::super::fakes::t0(),
            log: None,
            detail: None,
        }
    }

    /// What the detached shell runs appends the activation's output, then its exit status.
    #[tokio::test]
    async fn the_marked_run_appends_the_activations_exit_status_to_its_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("activation.log");
        let out = crate::process::Runner
            .run(ProcessRequest {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".into(),
                    MARKED_RUN.into(),
                    log.display().to_string(),
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo staged; exit 3".into(),
                ],
                stdin: None,
                timeout: jiff::SignedDuration::from_secs(30),
                output_cap: 4096,
            })
            .await
            .expect("ran");
        assert_eq!(out.status, 0);
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.starts_with("staged\n"), "{text}");
        assert_eq!(exit_status(&text), Some(3), "{text}");
        assert_eq!(exit_status("x\nsw-activate-exit 0\n"), Some(0));
        assert_eq!(exit_status("still running\n"), None);
    }

    #[test]
    fn the_activation_runs_the_staged_directory_pinned_and_never_sudo() {
        let args = pending("op_1").args();
        assert_eq!(
            args,
            [
                "update",
                "--staged",
                "/h/.local/share/somewhere/releases/v0.47.0-111111111111",
                "--expect-manifest-digest",
                super::super::fakes::DIGEST,
                "--version",
                "v0.47.0",
                "--wait-for-drain",
                "--output",
                "json",
                "--apply-daemon",
                "--channel",
                "beta"
            ]
        );
        assert!(!args.iter().any(|a| a.contains("sudo")));
        let request = ProcessActivationLauncher::request(
            Path::new("/h/.local/bin/sw"),
            args,
            Path::new("/state/activation-op-1.log"),
            "sw-activate-op-1",
        );
        assert_eq!(request.program, PathBuf::from("/bin/sh"));
        assert!(request.stdin.is_none());
        assert_eq!(request.args[0], "-c");
        assert!(request.args[1].contains("setsid") && request.args[1].contains("systemd-run"));
        assert_eq!(
            &request.args[3..7],
            [
                "/state/activation-op-1.log",
                "sw-activate-op-1",
                MARKED_RUN,
                "/h/.local/bin/sw"
            ]
        );
    }

    #[test]
    fn checkpoints_survive_a_restart_and_move_through_their_states() {
        let dir = tempfile::tempdir().unwrap();
        let store = Activations::durable(dir.path()).unwrap();
        store.record(pending("op_1")).unwrap();
        store.record(pending("op_2")).unwrap();
        assert_eq!(store.staged_in("op_1").len(), 1);

        let again = Activations::durable(dir.path()).unwrap();
        assert_eq!(again.get("op_1", "LOCAL"), Some(pending("op_1")));
        again
            .set_state("op_1", "local", SCHEDULED, Some("/l".into()))
            .unwrap();
        assert!(again.staged_in("op_1").is_empty());
        let third = Activations::durable(dir.path()).unwrap();
        assert_eq!(third.get("op_1", "local").unwrap().state, SCHEDULED);
        assert_eq!(third.staged_in("op_2").len(), 1);
        assert!(third.set_state("op_9", "local", DISCARDED, None).is_err());
    }
}
