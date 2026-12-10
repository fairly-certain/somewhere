//! The process-backed [`HostUpdater`] (`sw update`, `sw rollback`) and the
//! [`StagedReleaseLocator`] that finds a staged release's signed manifest and guest agent.
//!
//! The updater runs as this daemon's own user with no standard input, under a bounded
//! deadline that kills its process group. It never runs `sudo`: a release whose root-owned
//! helper changed reports `pending_privileged`, which the executor passes on.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{ProcessError, ProcessRequest, ProcessRunner};
use sw_kernel::EffectFuture;

use super::{HostUpdateOutcome, HostUpdateRequest, HostUpdater, ReleaseLocator};
use crate::convergence::reason;

/// How long one `sw update` run may take: its own drain wait is 5 minutes, plus the download
/// and the daemon's health gate.
pub const DEFAULT_UPDATE_TIMEOUT: SignedDuration = SignedDuration::from_mins(12);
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
    args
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
    /// The digest the host updater recorded for the staged release, when it did.
    pub manifest_digest: Option<String>,
}

/// Finds releases the host updater committed under `~/.local/share/somewhere`.
#[derive(Debug, Clone)]
pub struct StagedReleaseLocator {
    root: PathBuf,
    platform: &'static str,
}

impl StagedReleaseLocator {
    /// Releases under `home`, with the guest agent built for this host's architecture.
    pub fn under(home: &Path) -> Self {
        Self {
            root: home.join(".local").join("share").join("somewhere"),
            platform: guest_platform(),
        }
    }

    pub fn at(root: PathBuf, platform: &'static str) -> Self {
        Self { root, platform }
    }

    /// The release directories that may hold `version`: `staged.json`'s, `current`, then
    /// every `releases/<version>*` directory, newest name last.
    fn candidates(&self, version: &str) -> Vec<(PathBuf, Option<String>)> {
        let mut out = Vec::new();
        if let Ok(text) = std::fs::read_to_string(self.root.join("staged.json"))
            && let Ok(staged) = serde_json::from_str::<Value>(&text)
            && same_version(
                staged.get("version").and_then(Value::as_str).unwrap_or(""),
                version,
            )
            && let Some(path) = staged.get("path").and_then(Value::as_str)
        {
            let digest = staged
                .get("manifest_digest")
                .and_then(Value::as_str)
                .map(str::to_owned);
            out.push((PathBuf::from(path), digest));
        }
        out.push((self.root.join("current"), None));
        if let Ok(entries) = std::fs::read_dir(self.root.join("releases")) {
            let bare = version.trim_start_matches('v');
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.trim_start_matches('v').starts_with(bare))
                })
                .collect();
            dirs.sort();
            out.extend(dirs.into_iter().map(|d| (d, None)));
        }
        out
    }
}

impl ReleaseLocator for StagedReleaseLocator {
    fn artifacts(&self, version: &str) -> Result<ReleaseArtifacts, String> {
        for (dir, digest) in self.candidates(version) {
            let Ok(manifest_json) = std::fs::read_to_string(dir.join("release-manifest.json"))
            else {
                continue;
            };
            let named = serde_json::from_str::<Value>(&manifest_json)
                .ok()
                .and_then(|m| m.get("version").and_then(Value::as_str).map(str::to_owned));
            if !named.is_some_and(|v| same_version(&v, version)) {
                continue;
            }
            let manifest_sig = std::fs::read_to_string(dir.join("release-manifest.sig"))
                .map_err(|e| format!("{} has no release-manifest.sig: {e}", dir.display()))?;
            let guest_binary = dir.join(self.platform).join("sw-guestd");
            if !guest_binary.is_file() {
                return Err(format!("{} is missing", guest_binary.display()));
            }
            return Ok(ReleaseArtifacts {
                manifest_json,
                manifest_sig,
                guest_binary,
                manifest_digest: digest,
            });
        }
        Err(format!(
            "no release {version} under {}",
            self.root.join("releases").display()
        ))
    }
}

fn same_version(a: &str, b: &str) -> bool {
    a.trim_start_matches('v') == b.trim_start_matches('v')
}

/// The Linux platform a guest on this host runs.
fn guest_platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "linux-arm64"
    } else {
        "linux-amd64"
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests: fixture files are written straight to a temporary directory"
    )]

    use std::sync::Mutex;

    use serde_json::json;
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
                "--stage-only"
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

    #[test]
    fn the_staged_release_locator_reads_staged_json_and_the_platform_binary() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("share");
        let release = root.join("releases").join("v0.47.0-0123456789ab");
        std::fs::create_dir_all(release.join("linux-amd64")).unwrap();
        std::fs::write(
            release.join("release-manifest.json"),
            r#"{"schema_version":2,"version":"v0.47.0","channel":"stable"}"#,
        )
        .unwrap();
        std::fs::write(release.join("release-manifest.sig"), "SIG").unwrap();
        std::fs::write(release.join("linux-amd64").join("sw-guestd"), b"\x7fELF").unwrap();
        std::fs::write(
            root.join("staged.json"),
            json!({"version": "v0.47.0", "path": release, "manifest_digest": DIGEST}).to_string(),
        )
        .unwrap();

        let locator = StagedReleaseLocator::at(root.clone(), "linux-amd64");
        let found = locator.artifacts("0.47.0").expect("found");
        assert_eq!(found.manifest_sig, "SIG");
        assert_eq!(found.manifest_digest.as_deref(), Some(DIGEST));
        assert_eq!(
            found.guest_binary,
            release.join("linux-amd64").join("sw-guestd")
        );

        // Without staged.json the releases/ directory is scanned and no digest is claimed.
        std::fs::remove_file(root.join("staged.json")).unwrap();
        let found = locator.artifacts("v0.47.0").expect("found by scan");
        assert_eq!(found.manifest_digest, None);

        assert!(locator.artifacts("v0.48.0").is_err());
        let arm = StagedReleaseLocator::at(root, "linux-arm64");
        assert!(arm.artifacts("v0.47.0").unwrap_err().contains("sw-guestd"));
    }
}
