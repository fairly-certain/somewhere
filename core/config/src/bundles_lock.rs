//! Deterministic canonical `bundles.lock` v1 parser and writer (Stage 3 Contract #2).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ConfigError;
use crate::bundles::BundleTrust;

/// Supported `bundles.lock` schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Default filename beside `forge.yaml`.
pub const FILENAME: &str = "bundles.lock";

/// Canonical `bundles.lock` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundlesLock {
    pub schema_version: u32,
    #[serde(default)]
    pub bundles: BTreeMap<String, LockedBundle>,
}

impl Default for BundlesLock {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            bundles: BTreeMap::new(),
        }
    }
}

/// One locked bundle generation entry in `bundles.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedBundle {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub platform: String,
    pub trust: BundleTrust,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    pub bundle_generation: String,
    pub manifest_digest: String,
    pub schemas_digest: String,
    pub executable_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance_digest: Option<String>,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_sha256_prefixed(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_lower_hex_64)
}

impl LockedBundle {
    /// Validates canonical field formats for one locked bundle entry.
    pub fn validate(&self, id: &str) -> Result<(), ConfigError> {
        if !crate::bundles::valid_id(id) {
            return Err(ConfigError::validation(format!(
                "bundles.lock: invalid bundle ID {id:?}"
            )));
        }
        if self.version.trim().is_empty() {
            return Err(ConfigError::validation(format!(
                "bundles.lock: bundles.{id}.version must not be empty"
            )));
        }
        if self.platform.trim().is_empty() {
            return Err(ConfigError::validation(format!(
                "bundles.lock: bundles.{id}.platform must not be empty"
            )));
        }
        for (field, value) in [
            ("bundle_generation", &self.bundle_generation),
            ("manifest_digest", &self.manifest_digest),
            ("schemas_digest", &self.schemas_digest),
        ] {
            if !is_sha256_prefixed(value) {
                return Err(ConfigError::validation(format!(
                    "bundles.lock: bundles.{id}.{field} {value:?} must be sha256:<64-hex>"
                )));
            }
        }
        if !is_lower_hex_64(&self.executable_sha256) {
            return Err(ConfigError::validation(format!(
                "bundles.lock: bundles.{id}.executable_sha256 {:?} must be 64 lowercase hex characters",
                self.executable_sha256
            )));
        }
        if let Some(conformance) = &self.conformance_digest
            && !is_sha256_prefixed(conformance)
        {
            return Err(ConfigError::validation(format!(
                "bundles.lock: bundles.{id}.conformance_digest {conformance:?} must be sha256:<64-hex>"
            )));
        }
        Ok(())
    }
}

impl BundlesLock {
    /// Validates `schema_version` and every bundle entry.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ConfigError::validation(format!(
                "bundles.lock: unsupported schema_version {} (expected {SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        for (id, entry) in &self.bundles {
            entry.validate(id)?;
        }
        Ok(())
    }

    /// Parses and validates canonical `bundles.lock` JSON.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let lock: Self = serde_json::from_str(text)
            .map_err(|e| ConfigError::validation(format!("bundles.lock: {e}")))?;
        lock.validate()?;
        Ok(lock)
    }

    /// Reads and validates `bundles.lock` from `path`.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Formats the canonical sorted JSON with a single trailing newline.
    pub fn to_canonical_json(&self) -> Result<String, ConfigError> {
        self.validate()?;
        let mut out = serde_json::to_string_pretty(self)
            .map_err(|e| ConfigError::validation(format!("bundles.lock encode: {e}")))?;
        out.push('\n');
        Ok(out)
    }

    /// Atomically writes canonical `bundles.lock` JSON to `path` via a sibling temporary file.
    pub fn write(&self, path: &Path) -> Result<(), ConfigError> {
        let content = self.to_canonical_json()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| ConfigError::validation(format!("{}: {e}", parent.display())))?;
        }
        let tmp = path.with_extension("lock.tmp");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): bundles.lock written via temporary file and rename"
        )]
        std::fs::write(&tmp, content.as_bytes())
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))
    }
}

/// Path to `bundles.lock` beside a `forge.yaml` configuration file.
pub fn path_beside(config_path: &Path) -> std::path::PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(FILENAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn roundtrip_is_deterministic_and_omits_absent_optionals() {
        let mut bundles = BTreeMap::new();
        bundles.insert(
            "zeta".into(),
            LockedBundle {
                version: "0.2.0".into(),
                registry: None,
                reference: None,
                platform: "linux/amd64".into(),
                trust: BundleTrust::Untrusted,
                signer: None,
                bundle_generation: format!("sha256:{}", hex(0xaa)),
                manifest_digest: format!("sha256:{}", hex(0xbb)),
                schemas_digest: format!("sha256:{}", hex(0xcc)),
                executable_sha256: hex(0xdd),
                conformance_digest: None,
            },
        );
        bundles.insert(
            "alpha".into(),
            LockedBundle {
                version: "1.0.0".into(),
                registry: Some("ghcr".into()),
                reference: Some("ghcr.io/forge/bundles/alpha:1.0.0".into()),
                platform: "linux/amd64".into(),
                trust: BundleTrust::Trusted,
                signer: Some("release@fairlycertain.dev".into()),
                bundle_generation: format!("sha256:{}", hex(0x11)),
                manifest_digest: format!("sha256:{}", hex(0x22)),
                schemas_digest: format!("sha256:{}", hex(0x33)),
                executable_sha256: hex(0x44),
                conformance_digest: Some(format!("sha256:{}", hex(0x55))),
            },
        );
        let lock = BundlesLock {
            schema_version: 1,
            bundles,
        };
        let encoded = lock.to_canonical_json().unwrap();
        assert!(encoded.ends_with('\n'));
        assert!(!encoded.ends_with("\n\n"));
        // "alpha" appears before "zeta" in sorted BTreeMap order.
        let alpha_pos = encoded.find("\"alpha\"").unwrap();
        let zeta_pos = encoded.find("\"zeta\"").unwrap();
        assert!(alpha_pos < zeta_pos);
        // Optional absent fields on zeta are omitted.
        let zeta_slice = &encoded[zeta_pos..];
        assert!(!zeta_slice.contains("\"registry\""));
        assert!(!zeta_slice.contains("\"signer\""));
        assert!(!zeta_slice.contains("\"conformance_digest\""));

        let decoded = BundlesLock::parse(&encoded).unwrap();
        assert_eq!(decoded, lock);
        assert_eq!(decoded.to_canonical_json().unwrap(), encoded);
    }

    #[test]
    fn malformed_digests_and_schema_versions_are_rejected() {
        let good = LockedBundle {
            version: "0.1.0".into(),
            registry: None,
            reference: None,
            platform: "linux/amd64".into(),
            trust: BundleTrust::Trusted,
            signer: None,
            bundle_generation: format!("sha256:{}", hex(0x11)),
            manifest_digest: format!("sha256:{}", hex(0x22)),
            schemas_digest: format!("sha256:{}", hex(0x33)),
            executable_sha256: hex(0x44),
            conformance_digest: None,
        };
        for bad in [
            LockedBundle {
                bundle_generation: "sha256:not-hex".into(),
                ..good.clone()
            },
            LockedBundle {
                manifest_digest: hex(0x22), // missing sha256: prefix
                ..good.clone()
            },
            LockedBundle {
                executable_sha256: format!("sha256:{}", hex(0x44)), // unexpected sha256: prefix
                ..good.clone()
            },
            LockedBundle {
                conformance_digest: Some("sha256:ABCD".into()),
                ..good.clone()
            },
        ] {
            let mut lock = BundlesLock::default();
            lock.bundles.insert("forge-doctor".into(), bad);
            let err = lock.to_canonical_json().unwrap_err();
            assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");
        }

        let err = BundlesLock::parse(r#"{"schema_version": 2, "bundles": {}}"#).unwrap_err();
        assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");

        // A bundle ID names a directory: the lock holds the rule `bundles:` holds, so `.`,
        // `..` and control characters are refused here too.
        good.validate("forge-doctor").expect("a plain ID");
        for id in ["", ".", "..", "a/b", "a\\b", "a b", "a\tb", "a\nb"] {
            let err = good.validate(id).expect_err(id);
            assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED", "{id:?}");
        }
    }
}
