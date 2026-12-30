//! Operator install record (`install.json`) and trust tier for installed subprocess bundles.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::INSTALL;

/// The operator's trust in a bundle, from its install record; a manifest never states its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Trusted,
    Untrusted,
}

/// The operator's install record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    pub executable: String,
    /// The executable's SHA-256 as the operator installed it: 64 lowercase hexadecimal
    /// digits.
    pub executable_sha256: String,
    pub trust: Trust,
    /// The principal whose signature verified at install (K4): required of an untrusted
    /// bundle, whose every start checks it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// The digest of the passing conformance report of this build, kept beside it as
    /// `conformance.json`, when `sw provider install` found one (K3, K4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance: Option<String>,
}

impl Install {
    pub fn parse(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    pub fn render(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec_pretty(self)
    }

    pub(crate) fn with_trust(mut self, trust: Trust) -> Self {
        self.trust = trust;
        self
    }

    pub(crate) fn without_conformance(mut self) -> Self {
        self.conformance = None;
        self
    }

    pub(crate) fn write(&self, dir: &Path) -> Result<(), String> {
        let bytes = self
            .render()
            .map_err(|e| format!("serialize {INSTALL}: {e}"))?;
        let path = dir.join(INSTALL);
        crate::state_file::replace(&path, &bytes)
            .map_err(|e| format!("write {}: {e}", path.display()))
    }

    pub(crate) fn read_from(dir: &Path) -> Result<Self, String> {
        let path = dir.join(INSTALL);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{} invalid: {e}", path.display()))
    }
}
