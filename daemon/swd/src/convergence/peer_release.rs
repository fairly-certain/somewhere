//! Advertises this host's verified running release on `PeerClaim` v2 (`federation`).
//!
//! A peer coordinator's Wave 1 canary check verifies that a peer actually finished activating
//! its staged release by reading `release.manifest_digest` from the peer's live `/v1/peers/hello`.
//! To ensure a canary never advertises an unverified or failed release, `manifest_digest` is
//! published ONLY when:
//!
//! 1. `~/.local/share/somewhere/current/release-manifest.json` exists and parses cleanly;
//! 2. `~/.local/share/somewhere/update-state.json` is absent or readable with a settled state
//!    (permission/I/O errors, corrupt JSON, `applying`, `rolled_back`, and `error` all fail
//!    closed); and
//! 3. `<home>/.local/state/somewhere/convergence/activations.json` (the exact directory the
//!    live executor writes to, regardless of custom `SW_STATE_DIR` / `--store`) has neither an
//!    in-flight checkpoint (`launching_detached` / `scheduled_detached`) nor a latest failed
//!    checkpoint (`activation_failed` / `launch_failed`) for that digest.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sw_federation::{Federation, PeerRelease};

use super::live::activation::{
    ACTIVATED, ACTIVATION_FAILED, Activations, LAUNCH_FAILED, LAUNCHING, SCHEDULED,
};
use super::live::releases::{manifest_digest, manifest_identity};

/// Updater states during which `current` may still be health-gated, rolled back, or failed.
const UNSETTLED_UPDATER_STATES: &[&str] = &["applying", "rolled_back", "error"];

/// The release platform label for this host (`linux-amd64`, `darwin-arm64`, etc.).
pub fn host_platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-amd64",
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("windows", "x86_64") => "windows-amd64",
        ("windows", "aarch64") => "windows-arm64",
        _ => concat!(env!("CARGO_PKG_NAME"), "-unknown"),
    }
}

/// Reads `update-state.json`'s `"state"` string under `home`:
/// - `Ok(None)` when the file does not exist (`NotFound`),
/// - `Ok(Some(state))` when readable valid JSON,
/// - `Err(())` on any permission/I/O error or unreadable JSON (callers fail closed).
fn read_updater_state(home: &Path) -> Result<Option<String>, ()> {
    let path = home
        .join(".local")
        .join("share")
        .join("somewhere")
        .join("update-state.json");
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let val = serde_json::from_str::<Value>(&text).map_err(|_| ())?;
            let state = val
                .get("state")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(())?;
            Ok(Some(state.to_owned()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// Whether `update-state.json` under `home` blocks advertising a verified digest (in-progress,
/// failed/rolled back, corrupt, or unreadable due to I/O/permission errors).
pub fn has_unsettled_update_state(home: &Path) -> bool {
    match read_updater_state(home) {
        Ok(None) => false,
        Ok(Some(state)) => UNSETTLED_UPDATER_STATES.contains(&state.as_str()),
        Err(()) => true,
    }
}

/// Whether `update-state.json` under `home` reports an active in-progress `"applying"` run
/// that warrants short-interval polling. Terminal `"rolled_back"` / `"error"` states do NOT
/// arm idle polling.
pub fn has_in_progress_update_state(home: &Path) -> bool {
    matches!(read_updater_state(home), Ok(Some(state)) if state == "applying")
}

/// Whether `activations.json` under `conv_dir` blocks advertising `digest`:
/// - fails closed if `activations.json` exists but cannot be read,
/// - blocks if any checkpoint for `digest` is still in flight (`launching_detached` or
///   `scheduled_detached`), or
/// - blocks if the latest checkpoint for `digest` failed (`activation_failed` or
///   `launch_failed`).
fn activation_blocks_digest(conv_dir: &Path, digest: &str) -> bool {
    let Ok(store) = Activations::durable(conv_dir) else {
        // Activations::durable already treats NotFound as an empty store, so any Err is a
        // real permission/I/O/parse failure and must fail closed.
        return true;
    };
    let matching: Vec<_> = store
        .all()
        .into_iter()
        .filter(|p| p.manifest_digest.eq_ignore_ascii_case(digest))
        .collect();
    if matching
        .iter()
        .any(|p| p.state == LAUNCHING || p.state == SCHEDULED)
    {
        return true;
    }
    // Only a later ACTIVATED clears an earlier failure; a later STAGED or DISCARDED must
    // never hide an earlier ACTIVATION_FAILED / LAUNCH_FAILED.
    let mut outcomes: Vec<_> = matching
        .into_iter()
        .filter(|p| {
            p.state == ACTIVATED || p.state == ACTIVATION_FAILED || p.state == LAUNCH_FAILED
        })
        .collect();
    outcomes.sort_by(|a, b| a.recorded_at.cmp(&b.recorded_at).then(a.run.cmp(&b.run)));
    outcomes
        .last()
        .is_some_and(|p| p.state == ACTIVATION_FAILED || p.state == LAUNCH_FAILED)
}

/// Computes the `PeerRelease` metadata safe to advertise on `PeerClaim` v2 for this host.
pub fn current_peer_release(
    home: &Path,
    conv_dir: &Path,
    default_version: &str,
    default_channel: &str,
) -> PeerRelease {
    let manifest_path = home
        .join(".local")
        .join("share")
        .join("somewhere")
        .join("current")
        .join("release-manifest.json");
    let platform = Some(host_platform().to_owned());

    let Ok(text) = std::fs::read_to_string(&manifest_path) else {
        return PeerRelease {
            version: default_version.to_owned(),
            channel: Some(default_channel.to_owned()),
            manifest_digest: None,
            platform,
        };
    };

    let (named_version, named_channel) = manifest_identity(&text);
    let version = named_version.unwrap_or_else(|| default_version.to_owned());
    let channel = named_channel.or_else(|| Some(default_channel.to_owned()));

    let verified_digest = manifest_digest(&text).ok().filter(|digest| {
        !has_unsettled_update_state(home) && !activation_blocks_digest(conv_dir, digest)
    });

    PeerRelease {
        version,
        channel,
        manifest_digest: verified_digest,
        platform,
    }
}

/// Refreshes `federation`'s `PeerClaimV2.release` from this host's verified release state,
/// preserving any other `PeerClaimV2` fields.
#[derive(Debug, Clone)]
pub struct PeerReleasePublisher {
    federation: Arc<Federation>,
    home: PathBuf,
    conv_dir: PathBuf,
    default_version: String,
    default_channel: String,
}

impl PeerReleasePublisher {
    pub fn new(
        federation: Arc<Federation>,
        home: PathBuf,
        conv_dir: PathBuf,
        default_version: impl Into<String>,
        default_channel: impl Into<String>,
    ) -> Self {
        Self {
            federation,
            home,
            conv_dir,
            default_version: default_version.into(),
            default_channel: default_channel.into(),
        }
    }

    pub fn publish(&self) {
        let release = current_peer_release(
            &self.home,
            &self.conv_dir,
            &self.default_version,
            &self.default_channel,
        );
        let mut v2 = self.federation.peer_claim_v2();
        if v2.release.as_ref() != Some(&release) {
            v2.release = Some(release);
            self.federation.set_peer_claim_v2(v2);
        }
    }

    pub fn has_in_progress_update_state(&self) -> bool {
        has_in_progress_update_state(&self.home)
    }
}

/// Publishes this host's verified release on `federation`, attaches the publisher to
/// `hooks.state` so the reconnect watcher refreshes it after detached activations settle, and
/// wires `federation` into `hooks.executor` so canary verification polls live peer `/hello`.
pub fn attach(
    hooks: &crate::updates::ConvergenceHooks,
    federation: &Arc<Federation>,
    paths: &crate::serve::Paths,
    config: &sw_config::Config,
    pressure: &Arc<crate::host_pressure::HostPressureTracker>,
) {
    let publisher = PeerReleasePublisher::new(
        federation.clone(),
        paths.home.clone(),
        super::live::state_dir(&paths.home),
        crate::stamp::VERSION,
        config
            .updates
            .channel()
            .unwrap_or(sw_config::updates::DEFAULT_CHANNEL),
    );
    publisher.publish();
    hooks.state.set_peer_release(publisher);
    hooks.executor.attach_federation(federation.clone());
    hooks
        .executor
        .attach_pressure_gate(Arc::new(super::sleeping_sweep::HostPressureGate::new(
            pressure.clone(),
            super::sleeping_sweep::DEFAULT_MIN_AVAILABLE_MIB,
        )));
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests: write temporary manifest and state fixtures"
    )]

    use jiff::Timestamp;

    use super::*;
    use crate::convergence::live::activation::{ACTIVATED, PendingActivation};

    const MANIFEST: &str = r#"{"schema_version":2,"version":"v0.47.0","channel":"beta"}"#;

    fn write_current(home: &Path, text: &str) {
        let dir = home.join(".local/share/somewhere/current");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("release-manifest.json"), text).unwrap();
    }

    fn checkpoint(run: &str, digest: &str, state: &str, secs: i64) -> PendingActivation {
        PendingActivation {
            run: run.into(),
            target: "local".into(),
            version: "v0.47.0".into(),
            release_dir: "/r".into(),
            manifest_digest: digest.into(),
            channel: Some("beta".into()),
            apply_daemon: true,
            state: state.into(),
            recorded_at: Timestamp::from_second(secs).unwrap(),
            log: None,
            detail: None,
        }
    }

    #[test]
    fn publishes_verified_digest_only_when_apply_and_activation_are_settled() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let conv_dir = super::super::live::state_dir(&home);
        std::fs::create_dir_all(&conv_dir).unwrap();

        // Without current/release-manifest.json, advertises version/channel without digest.
        let fallback = current_peer_release(&home, &conv_dir, "0.46.0", "stable");
        assert_eq!(fallback.version, "0.46.0");
        assert_eq!(fallback.channel.as_deref(), Some("stable"));
        assert!(fallback.manifest_digest.is_none());

        // With current/release-manifest.json and clean state, advertises canonical digest.
        write_current(&home, MANIFEST);
        let expected = manifest_digest(MANIFEST).unwrap();
        let clean = current_peer_release(&home, &conv_dir, "0.46.0", "stable");
        assert_eq!(clean.version, "v0.47.0");
        assert_eq!(clean.channel.as_deref(), Some("beta"));
        assert_eq!(clean.manifest_digest.as_deref(), Some(expected.as_str()));

        // While update-state.json reports "applying", omit digest AND arm polling.
        let state_file = home.join(".local/share/somewhere/update-state.json");
        std::fs::write(&state_file, r#"{"state":"applying"}"#).unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );
        assert!(has_in_progress_update_state(&home));

        // Terminal "rolled_back" / "error" blocks digest but does NOT arm idle polling.
        std::fs::write(&state_file, r#"{"state":"rolled_back"}"#).unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );
        assert!(!has_in_progress_update_state(&home));
        std::fs::remove_file(&state_file).unwrap();

        // Malformed update-state.json ({} or {"state":null}) fails closed.
        std::fs::write(&state_file, r#"{}"#).unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );
        std::fs::write(&state_file, r#"{"state":null}"#).unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );
        std::fs::remove_file(&state_file).unwrap();

        // Unreadable update-state.json (directory at file path) fails closed.
        std::fs::create_dir_all(&state_file).unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );
        std::fs::remove_dir(&state_file).unwrap();

        // In-flight checkpoint blocks digest.
        let store = Activations::durable(&conv_dir).unwrap();
        store
            .record(checkpoint("op_1", &expected, SCHEDULED, 10))
            .unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );

        // A failed activation checkpoint ALSO blocks digest even after update-state.json cleared.
        store
            .settle("op_1", "local", ACTIVATION_FAILED, Some("exit 1".into()))
            .unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );

        // A later staged or discarded checkpoint must NOT hide an earlier activation_failed.
        store
            .record(checkpoint(
                "op_1b",
                &expected,
                crate::convergence::live::activation::DISCARDED,
                15,
            ))
            .unwrap();
        assert!(
            current_peer_release(&home, &conv_dir, "0.46.0", "stable")
                .manifest_digest
                .is_none()
        );

        // Once a subsequent retry succeeds (ACTIVATED), manifest_digest is advertised.
        store
            .record(checkpoint("op_2", &expected, ACTIVATED, 20))
            .unwrap();
        let activated = current_peer_release(&home, &conv_dir, "0.46.0", "stable");
        assert_eq!(
            activated.manifest_digest.as_deref(),
            Some(expected.as_str())
        );
    }
}
