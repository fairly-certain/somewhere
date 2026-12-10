//! `updates`: the release channel `forged` checks, the signed manifest it may fetch, how often
//! it checks and whether the host updater may apply a staged release while the daemon is idle.
//! The Go updater stages and applies; `forged` only reads and reports, so a value here never
//! changes a running build by itself.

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

    /// Every value read, so a mistake is refused when the file is loaded.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.channel()?;
        self.manifest_url()?;
        self.check_interval()?;
        Ok(())
    }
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
