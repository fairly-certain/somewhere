//! The releases the host updater committed on this host: [`StagedReleaseLocator`] finds a
//! release's signed manifest and the guest agent for a platform, and [`manifest_digest`]
//! hashes a manifest as the host updater does.
//!
//! The digest is never taken on trust from `staged.json` or the updater's answer: it is
//! always hashed from the `release-manifest.json` bytes that are read, on every path
//! (`staged.json`'s, `current`, or a `releases/` scan), so a pinned digest is checked
//! against the manifest the guest is actually sent.

use std::path::{Path, PathBuf};

use serde_json::Value;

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

/// Finds releases the host updater committed under `~/.local/share/somewhere`.
#[derive(Debug, Clone)]
pub struct StagedReleaseLocator {
    root: PathBuf,
}

impl StagedReleaseLocator {
    /// Releases under `home`.
    pub fn under(home: &Path) -> Self {
        Self {
            root: home.join(".local").join("share").join("somewhere"),
        }
    }

    pub fn at(root: PathBuf) -> Self {
        Self { root }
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
            let manifest_sig = std::fs::read_to_string(dir.join("release-manifest.sig"))
                .map_err(|e| format!("{} has no release-manifest.sig: {e}", dir.display()))?;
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

    use super::*;

    const MANIFEST: &str = r#"{"schema_version":2,"version":"v0.47.0","channel":"stable"}"#;

    fn release(root: &Path, name: &str, manifest: &str, platforms: &[&str]) -> PathBuf {
        let dir = root.join("releases").join(name);
        for platform in platforms {
            std::fs::create_dir_all(dir.join(platform)).unwrap();
            std::fs::write(dir.join(platform).join("sw-guestd"), b"\x7fELF").unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("release-manifest.json"), manifest).unwrap();
        std::fs::write(dir.join("release-manifest.sig"), "SIG").unwrap();
        dir
    }

    #[test]
    fn the_digest_is_hashed_from_the_manifest_bytes_on_every_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("share");
        let staged = release(&root, "v0.47.0-0123456789ab", MANIFEST, &["linux-amd64"]);
        let real = manifest_digest(MANIFEST).unwrap();
        assert!(real.starts_with("sha256:") && real.len() == 71, "{real}");
        // staged.json claims a digest it does not have: the bytes decide.
        std::fs::write(
            root.join("staged.json"),
            json!({"version": "v0.47.0", "path": staged, "manifest_digest": "sha256:11"})
                .to_string(),
        )
        .unwrap();
        let locator = StagedReleaseLocator::at(root.clone());
        let found = locator
            .artifacts("0.47.0", "linux-amd64", None, Some("stable"))
            .unwrap();
        assert_eq!(found.manifest_digest, real);
        assert_eq!(found.platform, "linux-amd64");
        assert_eq!(
            found.guest_binary,
            staged.join("linux-amd64").join("sw-guestd")
        );

        // A scan without staged.json still hashes what it finds and honours a pin.
        std::fs::remove_file(root.join("staged.json")).unwrap();
        assert_eq!(
            locator
                .artifacts("v0.47.0", "linux-amd64", Some(&real), None)
                .unwrap()
                .manifest_digest,
            real
        );
        let other = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let err = locator
            .artifacts("v0.47.0", "linux-amd64", Some(other), None)
            .unwrap_err();
        assert!(err.contains("pinned manifest digest"), "{err}");

        // The guest agent is chosen by the target's platform, never assumed.
        assert!(
            locator
                .artifacts("v0.47.0", "linux-arm64", None, None)
                .unwrap_err()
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
            .unwrap_err();
        assert!(err.contains(CHANNEL_MISMATCH), "{err}");
        assert_eq!(
            locator.manifest_at(staged.to_str().unwrap()).unwrap(),
            MANIFEST
        );
    }

    #[test]
    fn a_manifest_reads_its_version_and_channel() {
        assert_eq!(
            manifest_identity(MANIFEST),
            (Some("v0.47.0".into()), Some("stable".into()))
        );
        assert_eq!(manifest_identity("not json"), (None, None));
        assert!(same_version("v0.47.0", "0.47.0"));
    }
}
