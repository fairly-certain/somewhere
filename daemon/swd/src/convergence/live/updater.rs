//! The process-backed [`HostUpdater`] (`sw update`, `sw rollback`).
//!
//! The updater runs as this daemon's own user with no standard input, under a bounded
//! deadline that kills its process group. It never runs `sudo`: a release whose root-owned
//! helper changed reports `pending_privileged`, which the executor passes on.
//!
//! Inside a convergence step it only ever stages (`--stage-only`), within
//! [`STAGE_TIMEOUT`], well inside the 5-minute capability bound: applying a release restarts
//! `swd`, so it is never run inside the step (see [`super::activation`]).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{ProcessError, ProcessRequest, ProcessRunner};
use sw_kernel::EffectFuture;

use super::{HostUpdateOutcome, HostUpdateRequest, HostUpdater};
use crate::convergence::reason;

/// How long one `sw update --stage-only` run may take inside a convergence step: the
/// download and verification, kept well inside the step's 5-minute capability bound so the
/// step settles with its own answer rather than the kernel's timeout.
pub const STAGE_TIMEOUT: SignedDuration = SignedDuration::from_mins(4);
/// How long any other updater run may take (a rollback).
pub const DEFAULT_UPDATE_TIMEOUT: SignedDuration = SignedDuration::from_mins(4);
const OUTPUT_CAP: usize = 256 << 10;

/// The channels `sw update --channel` accepts.
const UPDATER_CHANNELS: &[&str] = &["stable", "beta", "canary"];

/// The updater's reasons, by suffix, that a later run may clear: a download, a busy daemon, a
/// drain or idle wait, a temporary file.
const RETRYABLE_SUFFIXES: &[&str] = &[
    "_DOWNLOAD_FAILED",
    "_RELEASE_UNAVAILABLE",
    "_DRAIN_TIMEOUT",
    "_TEMP_FAILED",
    "_IDLE_CHECK_FAILED",
    "_BUILD_PINNED",
];

/// Runs the installed `sw` CLI's updater.
pub struct ProcessHostUpdater {
    runner: Arc<dyn ProcessRunner>,
    program: PathBuf,
    timeout: SignedDuration,
}

impl fmt::Debug for ProcessHostUpdater {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessHostUpdater")
            .field("program", &self.program)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl ProcessHostUpdater {
    pub fn new(runner: Arc<dyn ProcessRunner>, program: PathBuf) -> Self {
        Self {
            runner,
            program,
            timeout: DEFAULT_UPDATE_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: SignedDuration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The `sw` this host's updater installed (`~/.local/bin/sw`), else one beside the running
    /// daemon, else `sw` on the `PATH`.
    pub fn discover(home: &Path) -> PathBuf {
        let installed = home.join(".local").join("bin").join("sw");
        if installed.is_file() {
            return installed;
        }
        std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.join("sw")))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("sw"))
    }

    /// The `sw` this updater runs, which the detached activation runs too.
    pub fn program(&self) -> &Path {
        &self.program
    }

    async fn run(&self, args: Vec<String>) -> HostUpdateOutcome {
        let request = ProcessRequest {
            program: self.program.clone(),
            args,
            stdin: None,
            timeout: self.timeout,
            output_cap: OUTPUT_CAP,
        };
        match self.runner.run(request).await {
            Ok(out) if out.status == 0 => match serde_json::from_slice::<Value>(&out.stdout) {
                Ok(result) => HostUpdateOutcome::Done { result },
                Err(e) => HostUpdateOutcome::Failed {
                    reason: reason::SW_HOST_UPGRADE_FAILED.as_str().to_owned(),
                    message: format!("the host updater's answer does not read as JSON: {e}"),
                    retryable: false,
                },
            },
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let (code, message) = updater_error(&stderr)
                    .or_else(|| updater_error(&stdout))
                    .unwrap_or_else(|| {
                        (
                            reason::SW_HOST_UPGRADE_FAILED.as_str().to_owned(),
                            format!("the host updater exited {}: {}", out.status, stderr.trim()),
                        )
                    });
                let retryable = RETRYABLE_SUFFIXES.iter().any(|s| code.ends_with(s));
                HostUpdateOutcome::Failed {
                    reason: code,
                    message,
                    retryable,
                }
            }
            Err(e @ ProcessError::Timeout { .. }) => HostUpdateOutcome::Failed {
                reason: reason::SW_HOST_UPGRADE_FAILED.as_str().to_owned(),
                message: e.to_string(),
                // A run past its deadline may have applied part of the release: never rerun it blind.
                retryable: false,
            },
            Err(e) => HostUpdateOutcome::Failed {
                reason: reason::SW_HOST_UPGRADE_FAILED.as_str().to_owned(),
                message: e.to_string(),
                retryable: false,
            },
        }
    }
}

/// The arguments of one `sw update` run.
pub(crate) fn update_args(request: &HostUpdateRequest) -> Vec<String> {
    let mut args = vec![
        "update".to_owned(),
        "--version".to_owned(),
        request.version.clone(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    if request.stage_only {
        args.push("--stage-only".to_owned());
    } else {
        args.push("--wait-for-drain".to_owned());
        if request.apply_daemon {
            args.push("--apply-daemon".to_owned());
        }
    }
    if let Some(channel) = request
        .channel
        .as_deref()
        .filter(|c| UPDATER_CHANNELS.contains(c))
    {
        args.push("--channel".to_owned());
        args.push(channel.to_owned());
    }
    if let Some(digest) = &request.expect_manifest_digest {
        args.push("--expect-manifest-digest".to_owned());
        args.push(digest.clone());
    }
    args
}

/// Whether `sw update --channel` accepts `channel`.
pub(crate) fn is_updater_channel(channel: &str) -> bool {
    UPDATER_CHANNELS.contains(&channel)
}

/// The `SW_*` code and message the updater wrote: its JSON error, or the first code in text.
pub(crate) fn updater_error(text: &str) -> Option<(String, String)> {
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let err = v.get("error").unwrap_or(&v);
        let code = ["code", "reason"]
            .iter()
            .find_map(|k| err.get(*k).and_then(Value::as_str))
            .filter(|c| c.starts_with("SW_"));
        if let Some(code) = code {
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or(trimmed)
                .to_owned();
            return Some((code.to_owned(), message));
        }
    }
    let at = trimmed.find("SW_")?;
    let code: String = trimmed[at..]
        .chars()
        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
        .collect();
    (code.len() > "SW_".len()).then(|| (code, trimmed.to_owned()))
}

impl HostUpdater for ProcessHostUpdater {
    fn update<'a>(&'a self, request: &'a HostUpdateRequest) -> EffectFuture<'a, HostUpdateOutcome> {
        Box::pin(self.run(update_args(request)))
    }

    fn rollback(&self) -> EffectFuture<'_, HostUpdateOutcome> {
        Box::pin(self.run(vec![
            "rollback".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ]))
    }
}

/// A staged release's guest-upgrade inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseArtifacts {
    pub manifest_json: String,
    pub manifest_sig: String,
    pub guest_binary: PathBuf,
    /// The canonical digest hashed from `manifest_json` itself.
    pub manifest_digest: String,
    /// The platform the guest agent was built for (`linux-amd64`, `linux-arm64`).
    pub platform: String,
    /// The channel the signed manifest names (`stable`, `beta`, `canary`).
    pub channel: Option<String>,
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests: fixture files are written straight to a temporary directory"
    )]

    use std::sync::Mutex;

    use sw_compute::ProcessOutput;

    use super::*;
    use crate::convergence::live::fakes::DIGEST;

    #[test]
    fn update_args_never_combine_stage_only_with_drain_and_skip_local_channel() {
        let base = HostUpdateRequest {
            version: "v0.47.0".into(),
            channel: Some("canary".into()),
            stage_only: false,
            apply_daemon: true,
            expect_manifest_digest: None,
        };
        assert_eq!(
            update_args(&base),
            [
                "update",
                "--version",
                "v0.47.0",
                "--output",
                "json",
                "--wait-for-drain",
                "--apply-daemon",
                "--channel",
                "canary"
            ]
        );
        let staged = HostUpdateRequest {
            stage_only: true,
            apply_daemon: false,
            channel: Some("local".into()),
            expect_manifest_digest: Some(DIGEST.into()),
            ..base
        };
        assert_eq!(
            update_args(&staged),
            [
                "update",
                "--version",
                "v0.47.0",
                "--output",
                "json",
                "--stage-only",
                "--expect-manifest-digest",
                DIGEST
            ]
        );
        assert!(!update_args(&staged).iter().any(|a| a.contains("sudo")));
    }

    #[test]
    fn updater_errors_read_from_json_or_text() {
        assert_eq!(
            updater_error(r#"{"error":{"code":"SW_UPDATE_SIGNER_REVOKED","message":"revoked"}}"#),
            Some(("SW_UPDATE_SIGNER_REVOKED".into(), "revoked".into()))
        );
        let (code, _) = updater_error("Error: SW_UPDATE_DRAIN_TIMEOUT: operations still pinned")
            .expect("a code in text");
        assert_eq!(code, "SW_UPDATE_DRAIN_TIMEOUT");
        assert_eq!(updater_error("plain failure"), None);
    }

    #[derive(Debug)]
    struct ScriptedRunner {
        seen: Mutex<Vec<ProcessRequest>>,
        answer: Result<ProcessOutput, ProcessError>,
    }

    impl ProcessRunner for ScriptedRunner {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            self.seen.lock().unwrap().push(request);
            let answer = self.answer.clone();
            Box::pin(async move { answer })
        }
    }

    #[tokio::test]
    async fn the_process_updater_reads_results_and_classifies_failures() {
        let ok = Arc::new(ScriptedRunner {
            seen: Mutex::default(),
            answer: Ok(ProcessOutput {
                status: 0,
                stdout: br#"{"version":"v0.47.0","manifest_digest":"sha256:11"}"#.to_vec(),
                stderr: Vec::new(),
                truncated: 0,
            }),
        });
        let updater = ProcessHostUpdater::new(ok.clone(), PathBuf::from("/home/u/.local/bin/sw"))
            .with_timeout(SignedDuration::from_secs(30));
        let request = HostUpdateRequest {
            version: "v0.47.0".into(),
            channel: None,
            stage_only: true,
            apply_daemon: false,
            expect_manifest_digest: None,
        };
        let out = updater.update(&request).await;
        assert!(
            matches!(out, HostUpdateOutcome::Done { ref result } if result["version"] == "v0.47.0")
        );
        let seen = ok.seen.lock().unwrap().clone();
        assert_eq!(seen[0].program, PathBuf::from("/home/u/.local/bin/sw"));
        assert!(
            seen[0].stdin.is_none(),
            "no stdin: a sudo prompt can never be answered"
        );
        assert_eq!(seen[0].timeout, SignedDuration::from_secs(30));

        let retry = ProcessHostUpdater::new(
            Arc::new(ScriptedRunner {
                seen: Mutex::default(),
                answer: Ok(ProcessOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: br#"{"error":{"code":"SW_UPDATE_DOWNLOAD_FAILED","message":"503"}}"#
                        .to_vec(),
                    truncated: 0,
                }),
            }),
            PathBuf::from("sw"),
        );
        assert_eq!(
            retry.update(&request).await,
            HostUpdateOutcome::Failed {
                reason: "SW_UPDATE_DOWNLOAD_FAILED".into(),
                message: "503".into(),
                retryable: true,
            }
        );

        let timeout = ProcessHostUpdater::new(
            Arc::new(ScriptedRunner {
                seen: Mutex::default(),
                answer: Err(ProcessError::Timeout {
                    program: "sw".into(),
                    timeout: SignedDuration::from_secs(30),
                }),
            }),
            PathBuf::from("sw"),
        );
        assert!(matches!(
            timeout.update(&request).await,
            HostUpdateOutcome::Failed {
                retryable: false,
                ..
            }
        ));
    }
}
