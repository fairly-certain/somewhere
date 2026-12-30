//! Thin wiring shim re-exporting `sw_updates::convergence` and binding `swd`'s hostname,
//! version, `serve::Paths`, `HostPressureTracker`, and `sw_family_machines` manifest verifier.

use std::sync::Arc;

use sw_compute::Clock;
use sw_core::Composer;

pub use sw_updates::convergence::{
    CONVERGE_EVIDENCE_KIND, ConvergenceExecutor, ConvergenceState, DefaultConvergenceExecutor,
    DeferredTarget, HALTED_RULE, StepContext, TargetOutcome, Woke, context, deferred,
    halted_notification_rule, handlers, live, reason, reconnect, sleeping_sweep, waves,
};

use crate::SwdError;
use crate::updates::{ClientPresenceStore, QuarantineStore};

pub mod peer_release {
    use std::sync::Arc;

    use sw_federation::Federation;

    pub use sw_updates::convergence::peer_release::{
        PeerReleasePublisher, current_peer_release, has_in_progress_update_state,
        has_unsettled_update_state, host_platform,
    };

    /// Publishes this host's verified release on `federation`, attaches the publisher to
    /// `hooks.state`, and wires `federation` and `pressure` into `hooks.executor`.
    pub fn attach(
        hooks: &crate::updates::ConvergenceHooks,
        federation: &Arc<Federation>,
        paths: &crate::serve::Paths,
        config: &sw_config::Config,
        pressure: &Arc<crate::host_pressure::HostPressureTracker>,
    ) {
        let pressure_source: Arc<dyn sw_compute::HostPressureSource> = pressure.clone();
        sw_updates::convergence::peer_release::attach(
            hooks,
            federation,
            &paths.home,
            crate::stamp::VERSION,
            config
                .updates
                .channel()
                .unwrap_or(sw_config::updates::DEFAULT_CHANNEL),
            &pressure_source,
        );
    }
}

fn map_err(err: sw_updates::UpdatesError) -> SwdError {
    match err {
        sw_updates::UpdatesError::Config { reason, message } => {
            SwdError::Config { reason, message }
        }
        sw_updates::UpdatesError::Failed(msg) => SwdError::Failed(msg),
    }
}

/// Registers Stage 7 convergence capabilities and the `fleet.converge.halted` rule.
pub fn register(
    composer: &mut Composer,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
) -> Result<(), SwdError> {
    sw_updates::convergence::register(
        composer,
        quarantines,
        clients,
        clock,
        crate::config::short_host_name(),
    )
    .map_err(map_err)
}

/// Registers Stage 7 convergence capabilities with an injected executor and state.
pub fn register_with(
    composer: &mut Composer,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
) -> Result<(), SwdError> {
    sw_updates::convergence::register_with(
        composer,
        quarantines,
        clients,
        clock,
        executor,
        state,
        crate::config::short_host_name(),
    )
    .map_err(map_err)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests: fixture files are written straight to a temporary directory"
    )]

    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use serde_json::{Value, json};
    use ssh_key::{HashAlg, LineEnding, PrivateKey};
    use sw_compute::{Clock, ManualClock};

    use super::live::ReleaseLocator;
    use super::live::releases::StagedReleaseLocator;

    fn test_manifest(version: &str, channel: &str, security_mandatory: bool) -> String {
        json!({
            "schema_version": 2,
            "version": version,
            "channel": channel,
            "security_mandatory": security_mandatory,
            "platforms": {
                "linux-amd64": {
                    "components": {
                        "sw-guestd": {
                            "binary": "linux-amd64/sw-guestd",
                            "binary_sha256": "a".repeat(64),
                            "size": 4
                        }
                    }
                }
            }
        })
        .to_string()
    }

    fn signing_fixture() -> (PrivateKey, Value, Arc<dyn Clock>) {
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
        let key = PrivateKey::from(kp);
        let pub_openssh = key.public_key().to_openssh().expect("openssh pubkey");
        let roots = json!({
            "schema_version": 1,
            "namespace": "sw-release",
            "rotation_policy": {"min_overlap_days": 30, "revoked_key_ids": []},
            "signers": [{
                "key_id": "test-key-1",
                "principal": "release@fairlycertain.dev",
                "status": "active",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2027-12-31T23:59:59Z",
                "allowed_signer": format!("release@fairlycertain.dev namespaces=\"sw-release\" {pub_openssh}"),
            }]
        });
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
            "2026-12-10T09:00:00Z".parse().expect("ts"),
        ));
        (key, roots, clock)
    }

    fn sign_manifest(key: &PrivateKey, manifest: &str) -> String {
        let canon = sw_digest::canonicalize(manifest).expect("canon");
        key.sign("sw-release", HashAlg::Sha256, canon.as_bytes())
            .expect("sign")
            .to_pem(LineEnding::LF)
            .expect("pem")
    }

    fn release(root: &Path, name: &str, manifest: &str, sig: &str, platforms: &[&str]) -> PathBuf {
        let dir = root.join("releases").join(name);
        for platform in platforms {
            std::fs::create_dir_all(dir.join(platform)).expect("mkdir");
            std::fs::write(dir.join(platform).join("sw-guestd"), b"\x7fELF").expect("write");
        }
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("release-manifest.json"), manifest).expect("write manifest");
        std::fs::write(dir.join("release-manifest.sig"), sig).expect("write sig");
        dir
    }

    #[test]
    fn verified_openssh_manifest_round_trip_and_tamper_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("share");
        let (key, roots, clock) = signing_fixture();
        let original = test_manifest("v0.48.0", "beta", false);
        let sig = sign_manifest(&key, &original);
        release(&root, "v0.48.0-ok", &original, &sig, &["linux-amd64"]);
        let locator = StagedReleaseLocator::at(root.clone())
            .with_verifier(Arc::new(
                sw_family_machines::guest_release::verify_manifest_signature,
            ))
            .with_trust_roots(roots.clone())
            .with_clock(clock.clone());
        let found = locator
            .artifacts("v0.48.0", "linux-amd64", None, Some("beta"))
            .expect("valid signed manifest");
        assert_eq!(
            found.manifest_digest,
            super::live::releases::manifest_digest(&original).unwrap()
        );

        let tampered_root = dir.path().join("tampered");
        let tampered = test_manifest("v0.48.0", "beta", true);
        release(
            &tampered_root,
            "v0.48.0-bad",
            &tampered,
            &sig,
            &["linux-amd64"],
        );
        let tampered_locator = StagedReleaseLocator::at(tampered_root)
            .with_verifier(Arc::new(
                sw_family_machines::guest_release::verify_manifest_signature,
            ))
            .with_trust_roots(roots)
            .with_clock(clock);
        let err = tampered_locator
            .artifacts("v0.48.0", "linux-amd64", None, Some("beta"))
            .expect_err("tampered manifest must fail signature verification");
        assert!(err.contains("unverified"), "{err}");
    }
}
