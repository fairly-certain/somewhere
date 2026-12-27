//! `updates`: the release channel `forged` checks, the signed manifest it may fetch, how often
//! it checks and whether the host updater may apply a staged release while the daemon is idle.
//! The Go updater stages and applies; `forged` only reads and reports, so a value here never
//! changes a running build by itself.

use std::collections::BTreeSet;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::ConfigError;

/// The release channels, from the most to the least conservative, and `local` for a build of
/// a working tree.
pub const CHANNELS: &[&str] = &["stable", "beta", "canary", "local"];

/// The channel when the configuration names none.
pub const DEFAULT_CHANNEL: &str = "stable";

/// How often the daemon checks for an update when the configuration says nothing.
pub const DEFAULT_CHECK_INTERVAL: SignedDuration = SignedDuration::from_mins(15);

/// The keys of `updates` this build knows.
pub const KEYS: &[&str] = &[
    "channel",
    "manifest_url",
    "check_interval",
    "idle_auto_apply",
    "experimental_convergence",
    "live_convergence",
    "allow_dev_signers",
];

/// `updates`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updates {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_auto_apply: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental_convergence: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_convergence: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_dev_signers: Option<Vec<String>>,
}

impl Updates {
    /// The channel: one of [`CHANNELS`], `stable` when unset.
    pub fn channel(&self) -> Result<&str, ConfigError> {
        let text = self
            .channel
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(DEFAULT_CHANNEL);
        CHANNELS
            .iter()
            .find(|c| **c == text)
            .copied()
            .ok_or_else(|| {
                ConfigError::validation(format!(
                    "updates.channel {text:?} is not one of {}",
                    CHANNELS.join(", ")
                ))
            })
    }

    /// The manifest URL: an `https://` or `file://` URL, or none when unset.
    pub fn manifest_url(&self) -> Result<Option<&str>, ConfigError> {
        let Some(text) = self
            .manifest_url
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        else {
            return Ok(None);
        };
        if text.starts_with("https://") || text.starts_with("file:///") {
            return Ok(Some(text));
        }
        Err(ConfigError::validation(format!(
            "updates.manifest_url {text:?} is neither an https:// nor a file:/// URL"
        )))
    }

    /// `check_interval` as a span: 15 minutes when unset, none when 0. Less than a minute
    /// is refused.
    pub fn check_interval(&self) -> Result<Option<SignedDuration>, ConfigError> {
        let Some(text) = self.check_interval.as_deref().map(str::trim) else {
            return Ok(Some(DEFAULT_CHECK_INTERVAL));
        };
        if text == "0" || text.is_empty() {
            return Ok(None);
        }
        let refused = |detail: String| {
            ConfigError::validation(format!("updates.check_interval {text:?} {detail}"))
        };
        let span = text
            .parse::<SignedDuration>()
            .map_err(|e| refused(format!("is not a duration such as 15m: {e}")))?;
        if span < SignedDuration::from_mins(1) {
            return Err(refused("is shorter than a minute".into()));
        }
        Ok(Some(span))
    }

    /// Whether the host updater may apply a staged release once the daemon is idle; off by
    /// default.
    pub fn idle_auto_apply(&self) -> bool {
        self.idle_auto_apply.unwrap_or(false)
    }

    /// Whether the default local convergence executor is enabled; off by default so
    /// convergence verbs fail closed unless explicitly opted in or backed by a live executor.
    pub fn experimental_convergence(&self) -> bool {
        self.experimental_convergence.unwrap_or(false)
    }

    /// Whether convergence runs live: hosts through the host updater and enrolled peers,
    /// gateways, bundles and sandboxes through their own capabilities. Only together with
    /// [`Self::experimental_convergence`]; on its own it changes nothing, so convergence still
    /// fails closed.
    pub fn live_convergence(&self) -> bool {
        self.experimental_convergence() && self.live_convergence.unwrap_or(false)
    }

    /// Allowed development-signer OpenSSH SHA-256 public key fingerprints; empty by default
    /// (fail-closed). Deduplicates valid entries while preserving order.
    pub fn allow_dev_signers(&self) -> Result<Vec<String>, ConfigError> {
        let Some(entries) = self.allow_dev_signers.as_deref() else {
            return Ok(Vec::new());
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if !is_valid_openssh_sha256_fingerprint(entry) {
                return Err(ConfigError::validation(format!(
                    "updates.allow_dev_signers entry {entry:?} is not a valid OpenSSH SHA256:<43-char base64> fingerprint"
                )));
            }
            if seen.insert(entry.as_str()) {
                out.push(entry.clone());
            }
        }
        Ok(out)
    }

    /// Every value read, so a mistake is refused when the file is loaded.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.channel()?;
        self.manifest_url()?;
        self.check_interval()?;
        self.allow_dev_signers()?;
        Ok(())
    }
}

fn base64_std_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly validates an OpenSSH SHA-256 fingerprint: `"SHA256:"` followed by exactly 43
/// standard unpadded Base64 characters decoding to 32 bytes (trailing 2 padding bits zero).
fn is_valid_openssh_sha256_fingerprint(entry: &str) -> bool {
    let Some(digest) = entry.strip_prefix("SHA256:") else {
        return false;
    };
    let bytes = digest.as_bytes();
    if bytes.len() != 43 {
        return false;
    }
    let mut last_val = 0u8;
    for &b in bytes {
        let Some(val) = base64_std_value(b) else {
            return false;
        };
        last_val = val;
    }
    // 32 bytes (256 bits) occupy 43 * 6 = 258 bits; the final 2 bits must be zero.
    last_val & 0b11 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_stable_every_fifteen_minutes_with_no_manifest_and_no_idle_apply() {
        let updates = Updates::default();
        assert_eq!(updates.channel(), Ok("stable"));
        assert_eq!(updates.manifest_url(), Ok(None));
        assert_eq!(updates.check_interval(), Ok(Some(DEFAULT_CHECK_INTERVAL)));
        assert!(!updates.idle_auto_apply());
        assert!(!updates.experimental_convergence());
        assert_eq!(updates.allow_dev_signers(), Ok(Vec::new()));
    }

    #[test]
    fn allow_dev_signers_defaults_empty_deduplicates_and_loads_from_toml() {
        assert!(KEYS.contains(&"allow_dev_signers"));
        assert_eq!(Updates::default().allow_dev_signers(), Ok(Vec::new()));
        let empty = Updates {
            allow_dev_signers: Some(Vec::new()),
            ..Updates::default()
        };
        assert_eq!(empty.allow_dev_signers(), Ok(Vec::new()));
        assert_eq!(empty.validate(), Ok(()));

        let fp_a = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        let fp_b = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let fp_c = "SHA256://////////////////////////////////////////8";
        let with_dups = Updates {
            allow_dev_signers: Some(vec![
                fp_a.into(),
                fp_b.into(),
                fp_a.into(),
                fp_c.into(),
                fp_b.into(),
            ]),
            ..Updates::default()
        };
        assert_eq!(
            with_dups.allow_dev_signers(),
            Ok(vec![fp_a.into(), fp_b.into(), fp_c.into()])
        );
        assert_eq!(with_dups.validate(), Ok(()));

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            format!(
                "[updates]\nallow_dev_signers = [\n  \"{fp_a}\",\n  \"{fp_b}\",\n  \"{fp_a}\",\n]\n"
            ),
        )
        .expect("write config.toml");
        let cfg = crate::load(&path).expect("load config.toml");
        cfg.validate().expect("validate config.toml");
        assert_eq!(
            cfg.updates.allow_dev_signers(),
            Ok(vec![fp_a.into(), fp_b.into()])
        );
    }

    #[test]
    fn allow_dev_signers_rejects_malformed_fingerprints() {
        let valid = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        let invalid_entries = [
            "",
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", // missing SHA256: prefix
            "sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", // wrong prefix case
            "MD5:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", // wrong algorithm
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF", // 42 chars (too short)
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFUA", // 44 chars (too long)
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF=", // trailing '=' padding
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", // 44 chars with '='
            " SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", // leading space
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU ", // trailing space
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n", // trailing newline
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSu\tU", // embedded tab
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSu\x00U", // control char
            "SHA256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU", // URL-safe base64 chars
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFV", // non-zero low 2 bits (V=21)
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFW", // non-zero low 2 bits (W=22)
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFX", // non-zero low 2 bits (X=23)
            "SHA256://////////////////////////////////////////9", // non-zero low 2 bits (9=61)
            "SHA256:///////////////////////////////////////////", // non-zero low 2 bits (/=63)
        ];
        for bad in invalid_entries {
            let updates = Updates {
                allow_dev_signers: Some(vec![valid.into(), bad.into()]),
                ..Updates::default()
            };
            let err = updates
                .validate()
                .expect_err(&format!("expected rejection for {bad:?}"));
            assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED", "{bad:?}: {err}");
            assert!(
                err.message.contains("updates.allow_dev_signers"),
                "error must name updates.allow_dev_signers for {bad:?}: {err}"
            );
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, "[updates]\nallow_dev_signers = [\"not-a-fp\"]\n")
            .expect("write bad.toml");
        let err = crate::load(&path)
            .expect("load parses shape")
            .validate()
            .expect_err("validate refuses malformed fingerprint");
        assert!(err.message.contains("updates.allow_dev_signers"), "{err}");
    }

    #[test]
    fn experimental_convergence_defaults_off_and_respects_explicit_opt_in() {
        assert!(KEYS.contains(&"experimental_convergence"));
        assert!(!Updates::default().experimental_convergence());
        let disabled = Updates {
            experimental_convergence: Some(false),
            ..Updates::default()
        };
        assert!(!disabled.experimental_convergence());
        let enabled = Updates {
            experimental_convergence: Some(true),
            ..Updates::default()
        };
        assert!(enabled.experimental_convergence());
        assert_eq!(enabled.validate(), Ok(()));
    }

    #[test]
    fn live_convergence_needs_experimental_convergence_too() {
        assert!(KEYS.contains(&"live_convergence"));
        assert!(!Updates::default().live_convergence());
        let alone = Updates {
            live_convergence: Some(true),
            ..Updates::default()
        };
        assert!(
            !alone.live_convergence(),
            "live alone must stay fail-closed"
        );
        let both = Updates {
            experimental_convergence: Some(true),
            live_convergence: Some(true),
            ..Updates::default()
        };
        assert!(both.live_convergence());
        let simulated = Updates {
            experimental_convergence: Some(true),
            live_convergence: Some(false),
            ..Updates::default()
        };
        assert!(!simulated.live_convergence());
        assert_eq!(both.validate(), Ok(()));
    }

    #[test]
    fn zero_turns_the_check_off_and_bad_values_are_named() {
        let off = Updates {
            check_interval: Some("0".into()),
            ..Updates::default()
        };
        assert_eq!(off.check_interval(), Ok(None));
        for (updates, named) in [
            (
                Updates {
                    channel: Some("nightly".into()),
                    ..Updates::default()
                },
                "updates.channel",
            ),
            (
                Updates {
                    manifest_url: Some("http://example.invalid/m.json".into()),
                    ..Updates::default()
                },
                "updates.manifest_url",
            ),
            (
                Updates {
                    check_interval: Some("30s".into()),
                    ..Updates::default()
                },
                "shorter than a minute",
            ),
        ] {
            let refused = updates.validate().expect_err("refused");
            assert!(refused.message.contains(named), "{refused}");
        }
    }
}
