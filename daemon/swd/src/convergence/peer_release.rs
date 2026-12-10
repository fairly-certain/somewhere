//! Advertises this host's verified running release on `PeerClaim` v2 (`federation`).
//!
//! A peer coordinator's Wave 1 canary check verifies that a peer actually finished activating
//! its staged release by reading `release.manifest_digest` from the `peers` View. To ensure a
//! canary never advertises an unverified release while `sw update` is still running its health
//! gate (or rolling back), `manifest_digest` is published ONLY when:
//!
//! 1. `~/.local/share/somewhere/current/release-manifest.json` exists and parses cleanly;
//! 2. `~/.local/share/somewhere/update-state.json` is absent or not in an in-progress/failed
//!    state (`applying`, `rolled_back`, `error`); and
//! 3. `<state_dir>/convergence/activations.json` has no unsettled (`launching_detached` or
//!    `scheduled_detached`) checkpoint for that digest.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sw_federation::{Federation, PeerRelease};

use super::live::activation::{Activations, LAUNCHING, SCHEDULED};
use super::live::releases::{manifest_digest, manifest_identity};

/// Updater states during which `current` may still be health-gated or rolled back.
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

/// Whether `update-state.json` under `home` currently reports an in-progress or failed apply.
pub fn has_unsettled_update_state(home: &Path) -> bool {
    let path = home
        .join(".local")
        .join("share")
        .join("somewhere")
        .join("update-state.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        // An unreadable state file fails closed: do not advertise a verified digest.
        return true;
    };
    let state = val.get("state").and_then(Value::as_str).unwrap_or("");
    UNSETTLED_UPDATER_STATES.contains(&state)
}

/// Whether `activations.json` under `state_dir/convergence` still has an in-flight activation
/// checkpoint for `digest`.
fn activation_unsettled_for(state_dir: &Path, digest: &str) -> bool {
    let dir = state_dir.join("convergence");
    let Ok(store) = Activations::durable(&dir) else {
        // Fail closed when activations.json exists but cannot be read.
        return dir.join("activations.json").exists();
    };
    store.in_flight().into_iter().any(|p| {
        (p.state == LAUNCHING || p.state == SCHEDULED)
            && p.manifest_digest.eq_ignore_ascii_case(digest)
    })
}

/// Computes the `PeerRelease` metadata safe to advertise on `PeerClaim` v2 for this host.
pub fn current_peer_release(
    home: &Path,
    state_dir: &Path,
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
        !has_unsettled_update_state(home) && !activation_unsettled_for(state_dir, digest)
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
    state_dir: PathBuf,
    default_version: String,
    default_channel: String,
}

impl PeerReleasePublisher {
    pub fn new(
        federation: Arc<Federation>,
        home: PathBuf,
        state_dir: PathBuf,
        default_version: impl Into<String>,
        default_channel: impl Into<String>,
    ) -> Self {
        Self {
            federation,
            home,
            state_dir,
            default_version: default_version.into(),
            default_channel: default_channel.into(),
        }
    }

    pub fn publish(&self) {
        let release = current_peer_release(
            &self.home,
            &self.state_dir,
            &self.default_version,
            &self.default_channel,
        );
        let mut v2 = self.federation.peer_claim_v2();
        if v2.release.as_ref() != Some(&release) {
            v2.release = Some(release);
            self.federation.set_peer_claim_v2(v2);
        }
    }

    pub fn has_pending_update_state(&self) -> bool {
        has_unsettled_update_state(&self.home)
    }
}

/// Publishes this host's verified release on `federation` and attaches the publisher to
/// `state` so the reconnect watcher refreshes it after detached activations settle.
pub fn attach(
    state: &super::ConvergenceState,
    federation: &Arc<Federation>,
    paths: &crate::serve::Paths,
    config: &sw_config::Config,
) {
    let publisher = PeerReleasePublisher::new(
        federation.clone(),
        paths.home.clone(),
        paths.state.clone(),
        crate::stamp::VERSION,
        config
            .updates
            .channel()
            .unwrap_or(sw_config::updates::DEFAULT_CHANNEL),
    );
    publisher.publish();
    state.set_peer_release(publisher);
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests: write temporary manifest and state fixtures"
    )]

    use super::*;
    use crate::convergence::live::activation::{ACTIVATED, PendingActivation};

    const MANIFEST: &str = r#"{"schema_version":2,"version":"v0.47.0","channel":"beta"}"#;

    fn write_current(home: &Path, text: &str) {
        let dir = home.join(".local/share/somewhere/current");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("release-manifest.json"), text).unwrap();
    }

    #[test]
    fn publishes_verified_digest_only_when_apply_and_activation_are_settled() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();

        // Without current/release-manifest.json, advertises version/channel without digest.
        let fallback = current_peer_release(&home, &state, "0.46.0", "stable");
        assert_eq!(fallback.version, "0.46.0");
        assert_eq!(fallback.channel.as_deref(), Some("stable"));
        assert!(fallback.manifest_digest.is_none());

        // With current/release-manifest.json and clean state, advertises canonical digest.
        write_current(&home, MANIFEST);
        let expected = manifest_digest(MANIFEST).unwrap();
        let clean = current_peer_release(&home, &state, "0.46.0", "stable");
        assert_eq!(clean.version, "v0.47.0");
        assert_eq!(clean.channel.as_deref(), Some("beta"));
        assert_eq!(clean.manifest_digest.as_deref(), Some(expected.as_str()));

        // While update-state.json reports "applying", omit manifest_digest.
        let state_file = home.join(".local/share/somewhere/update-state.json");
        std::fs::write(&state_file, r#"{"state":"applying"}"#).unwrap();
        let applying = current_peer_release(&home, &state, "0.46.0", "stable");
        assert!(applying.manifest_digest.is_none());
        std::fs::remove_file(&state_file).unwrap();

        // While activations.json still has scheduled_detached for this digest, omit digest.
        let conv_dir = state.join("convergence");
        let store = Activations::durable(&conv_dir).unwrap();
        store
            .record(PendingActivation {
                run: "op_1".into(),
                target: "local".into(),
                version: "v0.47.0".into(),
                release_dir: "/r".into(),
                manifest_digest: expected.clone(),
                channel: Some("beta".into()),
                apply_daemon: true,
                state: SCHEDULED.into(),
                recorded_at: jiff::Timestamp::UNIX_EPOCH,
                log: None,
                detail: None,
            })
            .unwrap();
        let in_flight = current_peer_release(&home, &state, "0.46.0", "stable");
        assert!(in_flight.manifest_digest.is_none());

        // Once reconciled to ACTIVATED, manifest_digest is advertised.
        store
            .settle("op_1", "local", ACTIVATED, Some("ok".into()))
            .unwrap();
        let activated = current_peer_release(&home, &state, "0.46.0", "stable");
        assert_eq!(
            activated.manifest_digest.as_deref(),
            Some(expected.as_str())
        );
    }
}
