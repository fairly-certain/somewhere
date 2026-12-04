//! Bundle registries and desired bundles (including schema-validated generic per-bundle
//! `settings`) in `forge.yaml` (Stage 3 Contract #1).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ConfigError;

/// Supported bundle registry kinds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleRegistryKind {
    #[default]
    Oci,
    Https,
    Proget,
    Local,
}

impl BundleRegistryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Https => "https",
            Self::Proget => "proget",
            Self::Local => "local",
        }
    }
}

/// One entry in `bundle_registries`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleRegistryConfig {
    #[serde(default)]
    pub kind: BundleRegistryKind,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_destination: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_signers: Vec<String>,
}

/// Trust tier declared for a desired bundle in `forge.yaml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleTrust {
    Trusted,
    #[default]
    Untrusted,
}

impl BundleTrust {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Untrusted => "untrusted",
        }
    }
}

/// One entry in `bundles` (or `contexts.<ctx>.bundles`), carrying generic per-bundle
/// `settings` validated against the installed bundle's `config_schema`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleDesiredConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub trust: BundleTrust,
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, Value>,
}

/// Whether `id` names a bundle: it is one path component, and neither `.` nor `..`.
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains(['/', '\\', ' '])
        && id != "."
        && id != ".."
        && id.chars().all(|c| !c.is_control() && !c.is_whitespace())
}

fn valid_registry_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://") || trimmed.starts_with("file:///")
}

/// Parses `bundle_registries:` from `document` if present.
pub(crate) fn parse_registries(
    path: &Path,
    document: &Value,
) -> Result<BTreeMap<String, BundleRegistryConfig>, ConfigError> {
    let Some(section) = document.get("bundle_registries").filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let Some(members) = section.as_object() else {
        return Err(ConfigError::validation(format!(
            "{}: bundle_registries must be a mapping",
            path.display()
        )));
    };
    let mut out = BTreeMap::new();
    for (name, value) in members {
        if !valid_id(name) {
            return Err(ConfigError::validation(format!(
                "{}: bundle_registries.{name}: invalid registry name",
                path.display()
            )));
        }
        let reg: BundleRegistryConfig = serde_json::from_value(value.clone()).map_err(|e| {
            ConfigError::validation(format!("{}: bundle_registries.{name}: {e}", path.display()))
        })?;
        out.insert(name.clone(), reg);
    }
    Ok(out)
}

/// Parses `bundles:` from `document` if present.
pub(crate) fn parse_bundles(
    path: &Path,
    document: &Value,
) -> Result<BTreeMap<String, BundleDesiredConfig>, ConfigError> {
    let Some(section) = document.get("bundles").filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let Some(members) = section.as_object() else {
        return Err(ConfigError::validation(format!(
            "{}: bundles must be a mapping",
            path.display()
        )));
    };
    let mut out = BTreeMap::new();
    for (id, value) in members {
        if !valid_id(id) {
            return Err(ConfigError::validation(format!(
                "{}: bundles.{id}: invalid bundle ID",
                path.display()
            )));
        }
        let cfg: BundleDesiredConfig = serde_json::from_value(value.clone()).map_err(|e| {
            ConfigError::validation(format!("{}: bundles.{id}: {e}", path.display()))
        })?;
        out.insert(id.clone(), cfg);
    }
    Ok(out)
}

/// Validates a map of desired bundles under `prefix` (e.g. `"bundles"` or `"contexts.work.bundles"`).
pub(crate) fn validate_bundle_map(
    prefix: &str,
    bundles: &BTreeMap<String, BundleDesiredConfig>,
) -> Result<(), ConfigError> {
    for (id, desired) in bundles {
        if !valid_id(id) {
            return Err(ConfigError::validation(format!(
                "{prefix}.{id}: invalid bundle ID"
            )));
        }
        if let Some(reg) = &desired.registry
            && reg.trim().is_empty()
        {
            return Err(ConfigError::validation(format!(
                "{prefix}.{id}.registry must not be empty"
            )));
        }
    }
    Ok(())
}

/// Validates `bundle_registries` and `bundles`.
pub(crate) fn validate(
    registries: &BTreeMap<String, BundleRegistryConfig>,
    bundles: &BTreeMap<String, BundleDesiredConfig>,
) -> Result<(), ConfigError> {
    for (name, reg) in registries {
        if !valid_id(name) {
            return Err(ConfigError::validation(format!(
                "bundle_registries.{name}: invalid registry name"
            )));
        }
        if !valid_registry_url(&reg.url) {
            return Err(ConfigError::validation(format!(
                "bundle_registries.{name}.url {:?} must start with https:// or file:///",
                reg.url
            )));
        }
    }
    validate_bundle_map("bundles", bundles)
}
