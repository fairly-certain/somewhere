//! The releases the host updater committed on this host: [`StagedReleaseLocator`] finds a
//! release's signed manifest and the guest agent for a platform, and [`manifest_digest`]
//! hashes a manifest as the host updater does.
//!
//! The digest is never taken on trust from `staged.json` or the updater's answer: it is
//! always hashed from the `release-manifest.json` bytes that are read, on every path
//! (`staged.json`'s, `current`, or a `releases/` scan), so a pinned digest is checked
//! against the manifest the guest is actually sent.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sw_compute::{Clock, SystemClock};

use super::{ReleaseArtifacts, ReleaseLocator};

/// The canonical digest of a `release-manifest.json` text: SHA-256 over its canonical JSON,
/// `sha256:<hex>`, as the Go host updater computes it (`updater.CanonicalizeManifest`, over
/// the kernel's canonical form).
pub fn manifest_digest(text: &str) -> Result<String, String> {
    sw_digest::digest::<sw_digest::Payload>(text)
        .map(|d| d.to_string())
        .map_err(|e| format!("release-manifest.json is not canonical JSON: {e}"))
}

/// The `version` and `channel` a manifest text names.
pub fn manifest_identity(text: &str) -> (Option<String>, Option<String>) {
    let parsed = serde_json::from_str::<Value>(text).ok();
    let member = |k: &str| {
        parsed
            .as_ref()
            .and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    (member("version"), member("channel"))
}

pub(crate) fn same_version(a: &str, b: &str) -> bool {
    a.trim_start_matches('v') == b.trim_start_matches('v')
}

/// The words a locator's refusal names when a staged release is signed for another channel.
pub(crate) const CHANNEL_MISMATCH: &str = "is signed for another channel";

/// Verifies a staged `release-manifest.json` against `release-manifest.sig` and trust roots,
/// returning the verified canonical `sha256:...` digest.
pub trait ManifestVerifier: Send + Sync {
    fn verify(
        &self,
        manifest_json: &str,
        manifest_sig: &str,
        trust_roots: Option<&Value>,
        now: jiff::Timestamp,
    ) -> Result<String, String>;
}

impl<F> ManifestVerifier for F
where
    F: Fn(&str, &str, Option<&Value>, jiff::Timestamp) -> Result<String, String> + Send + Sync,
{
    fn verify(
        &self,
        manifest_json: &str,
        manifest_sig: &str,
        trust_roots: Option<&Value>,
        now: jiff::Timestamp,
    ) -> Result<String, String> {
        self(manifest_json, manifest_sig, trust_roots, now)
    }
}

/// Finds releases the host updater committed under `~/.local/share/somewhere`.
#[derive(Clone)]
pub struct StagedReleaseLocator {
    root: PathBuf,
    trust_roots: Option<Value>,
    clock: Option<Arc<dyn Clock>>,
    verifier: Option<Arc<dyn ManifestVerifier>>,
}

impl std::fmt::Debug for StagedReleaseLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedReleaseLocator")
            .field("root", &self.root)
            .field("custom_trust_roots", &self.trust_roots.is_some())
            .field("has_verifier", &self.verifier.is_some())
            .finish_non_exhaustive()
    }
}

impl StagedReleaseLocator {
    /// Releases under `home`.
    pub fn under(home: &Path) -> Self {
        Self::at(home.join(".local").join("share").join("somewhere"))
    }

    pub fn at(root: PathBuf) -> Self {
        Self {
            root,
            trust_roots: None,
            clock: None,
            verifier: None,
        }
    }

    /// Sets the signature verifier used to authenticate `release-manifest.sig`.
    /// Without one, [`ReleaseLocator::artifacts`] fails closed.
    #[must_use]
    pub fn with_verifier(mut self, verifier: Arc<dyn ManifestVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Overrides the trust roots used to verify `release-manifest.sig` (tests).
    #[must_use]
    pub fn with_trust_roots(mut self, trust_roots: Value) -> Self {
        self.trust_roots = Some(trust_roots);
        self
    }

    /// Sets the clock used to evaluate signing-key validity windows (tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    fn now(&self) -> jiff::Timestamp {
        self.clock
            .as_ref()
            .map_or_else(|| SystemClock.now(), |c| c.now())
    }

    /// The release directories that may hold `version`: `staged.json`'s, `current`, then
    /// every `releases/<version>*` directory, newest name last.
    fn candidates(&self, version: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(text) = std::fs::read_to_string(self.root.join("staged.json"))
            && let Ok(staged) = serde_json::from_str::<Value>(&text)
            && same_version(
                staged.get("version").and_then(Value::as_str).unwrap_or(""),
                version,
            )
            && let Some(path) = staged.get("path").and_then(Value::as_str)
        {
            out.push(PathBuf::from(path));
        }
        out.push(self.root.join("current"));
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
            out.extend(dirs);
        }
        out
    }
}

impl ReleaseLocator for StagedReleaseLocator {
    fn artifacts(
        &self,
        version: &str,
        platform: &str,
        pinned: Option<&str>,
        channel: Option<&str>,
    ) -> Result<ReleaseArtifacts, String> {
        let mut mismatched = Vec::new();
        let mut other_channels = Vec::new();
        let mut unverified = Vec::new();
        let now = self.now();
        for dir in self.candidates(version) {
            let Ok(manifest_json) = std::fs::read_to_string(dir.join("release-manifest.json"))
            else {
                continue;
            };
            let (named, named_channel) = manifest_identity(&manifest_json);
            if !named.is_some_and(|v| same_version(&v, version)) {
                continue;
            }
            if let Some(want) = channel
                && named_channel.as_deref() != Some(want)
            {
                other_channels.push(format!("{} names {named_channel:?}", dir.display()));
                continue;
            }
            let digest = manifest_digest(&manifest_json)?;
            if let Some(expected) = pinned
                && !digest.eq_ignore_ascii_case(expected)
            {
                mismatched.push(format!("{} has {digest}", dir.display()));
                continue;
            }
            let manifest_sig = match std::fs::read_to_string(dir.join("release-manifest.sig")) {
                Ok(s) => s,
                Err(e) => {
                    unverified.push(format!(
                        "{} has no release-manifest.sig: {e}",
                        dir.display()
                    ));
                    continue;
                }
            };
            let Some(verifier) = self.verifier.as_ref() else {
                unverified.push(format!(
                    "{}: no release manifest verifier is configured",
                    dir.display()
                ));
                continue;
            };
            let verified_digest = match verifier.verify(
                &manifest_json,
                &manifest_sig,
                self.trust_roots.as_ref(),
                now,
            ) {
                Ok(d) => d,
                Err(e) => {
                    unverified.push(format!(
                        "{} failed release manifest signature verification: {e}",
                        dir.display()
                    ));
                    continue;
                }
            };
            if !verified_digest.eq_ignore_ascii_case(&digest) {
                unverified.push(format!(
                    "{} verified digest {verified_digest} != {digest}",
                    dir.display()
                ));
                continue;
            }
            let guest_binary = dir.join(platform).join("sw-guestd");
            if !guest_binary.is_file() {
                return Err(format!("{} is missing", guest_binary.display()));
            }
            return Ok(ReleaseArtifacts {
                manifest_json,
                manifest_sig,
                guest_binary,
                manifest_digest: digest,
                platform: platform.to_owned(),
                channel: named_channel,
            });
        }
        if !unverified.is_empty() {
            return Err(format!(
                "staged release {version} manifest is unverified: {}",
                unverified.join("; ")
            ));
        }
        if let Some(expected) = pinned
            && !mismatched.is_empty()
        {
            return Err(format!(
                "no staged release {version} has the pinned manifest digest {expected}: {}",
                mismatched.join("; ")
            ));
        }
        if let Some(want) = channel
            && !other_channels.is_empty()
        {
            return Err(format!(
                "release {version} {CHANNEL_MISMATCH} than the requested {want}: {}",
                other_channels.join("; ")
            ));
        }
        Err(format!(
            "no release {version} under {}",
            self.root.join("releases").display()
        ))
    }

    fn manifest_at(&self, release_dir: &str) -> Result<String, String> {
        let path = Path::new(release_dir).join("release-manifest.json");
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn current_digest(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.root.join("current").join("release-manifest.json"))
            .ok()?;
        manifest_digest(&text).ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests: fixture files are written straight to a temporary directory"
    )]

    use serde_json::json;
    use sw_compute::ManualClock;

    use super::*;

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

    fn fake_verifier() -> (Arc<dyn ManifestVerifier>, Arc<dyn Clock>) {
        let verifier: Arc<dyn ManifestVerifier> = Arc::new(
            |manifest_json: &str, manifest_sig: &str, _roots: Option<&Value>, _now| {
                let expected = format!("fake-sig:{}", manifest_digest(manifest_json)?);
                if manifest_sig.trim() == expected {
                    manifest_digest(manifest_json)
                } else {
                    Err("signature mismatch".into())
                }
            },
        );
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(
            "2026-12-10T09:00:00Z".parse().expect("ts"),
        ));
        (verifier, clock)
    }

    fn sign_manifest(manifest: &str) -> String {
        format!("fake-sig:{}", manifest_digest(manifest).expect("digest"))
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
    fn the_digest_is_hashed_from_the_manifest_bytes_on_every_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("share");
        let (verifier, clock) = fake_verifier();
        let manifest = test_manifest("v0.47.0", "stable", false);
        let sig = sign_manifest(&manifest);
        let staged = release(
            &root,
            "v0.47.0-0123456789ab",
            &manifest,
            &sig,
            &["linux-amd64"],
        );
        let real = manifest_digest(&manifest).expect("digest");
        assert!(real.starts_with("sha256:") && real.len() == 71, "{real}");
        // staged.json claims a digest it does not have: the bytes decide.
        std::fs::write(
            root.join("staged.json"),
            json!({"version": "v0.47.0", "path": staged, "manifest_digest": "sha256:11"})
                .to_string(),
        )
        .expect("staged.json");
        let locator = StagedReleaseLocator::at(root.clone())
            .with_verifier(verifier)
            .with_clock(clock);
        let found = locator
            .artifacts("0.47.0", "linux-amd64", None, Some("stable"))
            .expect("verified artifacts");
        assert_eq!(found.manifest_digest, real);
        assert_eq!(found.platform, "linux-amd64");
        assert_eq!(
            found.guest_binary,
            staged.join("linux-amd64").join("sw-guestd")
        );

        // A scan without staged.json still hashes what it finds and honours a pin.
        std::fs::remove_file(root.join("staged.json")).expect("rm");
        assert_eq!(
            locator
                .artifacts("v0.47.0", "linux-amd64", Some(&real), None)
                .expect("pinned")
                .manifest_digest,
            real
        );
        let other = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let err = locator
            .artifacts("v0.47.0", "linux-amd64", Some(other), None)
            .expect_err("wrong pin");
        assert!(err.contains("pinned manifest digest"), "{err}");

        // The guest agent is chosen by the target's platform, never assumed.
        assert!(
            locator
                .artifacts("v0.47.0", "linux-arm64", None, None)
                .expect_err("missing platform")
                .contains("linux-arm64/sw-guestd")
        );
        assert!(
            locator
                .artifacts("v0.48.0", "linux-amd64", None, None)
                .is_err()
        );
        assert_eq!(found.channel.as_deref(), Some("stable"));
        // The manifest's signed channel must be the requested one.
        let err = locator
            .artifacts("v0.47.0", "linux-amd64", None, Some("beta"))
            .expect_err("wrong channel");
        assert!(err.contains(CHANNEL_MISMATCH), "{err}");
        assert_eq!(
            locator
                .manifest_at(staged.to_str().expect("str"))
                .expect("manifest"),
            manifest
        );
    }

    #[test]
    fn tampered_unsigned_or_unverified_staged_manifest_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("share");
        let (verifier, clock) = fake_verifier();
        let original = test_manifest("v0.48.0", "beta", false);
        let sig = sign_manifest(&original);
        // Flip security_mandatory without re-signing -> signature must fail closed!
        let tampered = test_manifest("v0.48.0", "beta", true);
        release(&root, "v0.48.0-tampered", &tampered, &sig, &["linux-amd64"]);
        let locator = StagedReleaseLocator::at(root.clone())
            .with_verifier(verifier.clone())
            .with_clock(clock.clone());
        let err = locator
            .artifacts("v0.48.0", "linux-amd64", None, Some("beta"))
            .expect_err("tampered manifest must fail signature verification");
        assert!(err.contains("unverified"), "{err}");

        // Unsigned (missing sig) release must also fail closed.
        let unsigned_root = dir.path().join("unsigned");
        let unsigned_dir = release(
            &unsigned_root,
            "v0.48.0-unsigned",
            &original,
            "",
            &["linux-amd64"],
        );
        std::fs::remove_file(unsigned_dir.join("release-manifest.sig")).expect("rm sig");
        let unsigned_locator = StagedReleaseLocator::at(unsigned_root)
            .with_verifier(verifier)
            .with_clock(clock);
        let err = unsigned_locator
            .artifacts("v0.48.0", "linux-amd64", None, Some("beta"))
            .expect_err("unsigned manifest must fail closed");
        assert!(err.contains("unverified"), "{err}");

        // No verifier configured must also fail closed.
        let valid_root = dir.path().join("no_verifier");
        release(&valid_root, "v0.48.0-ok", &original, &sig, &["linux-amd64"]);
        let err = StagedReleaseLocator::at(valid_root)
            .artifacts("v0.48.0", "linux-amd64", None, Some("beta"))
            .expect_err("missing verifier must fail closed");
        assert!(err.contains("no release manifest verifier"), "{err}");
    }

    #[test]
    fn a_manifest_reads_its_version_and_channel() {
        let manifest = test_manifest("v0.47.0", "stable", false);
        assert_eq!(
            manifest_identity(&manifest),
            (Some("v0.47.0".into()), Some("stable".into()))
        );
        assert_eq!(manifest_identity("not json"), (None, None));
        assert!(same_version("v0.47.0", "0.47.0"));
    }
}
