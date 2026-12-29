//! Application base build inputs, delivery modes, manifest verification, and refresh planning
//! (`runtime/internal/baseinputs`).

mod plans;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use sw_machined_core::fs::{sha256_hex, strictfile::validate_relative_name};
use sw_machined_core::{CoreError, CoreResult};

pub use plans::{
    BaseBuildPlan, BaseDataInputs, BaseDataPlan, BuildNetwork, BuildReceipt, BuildTarget,
    DATA_SELECTION_POLICY, DataFetchResult, DataSchemaSnapshot, DataTableResult, RefreshTarget,
    SCHEMA_DEPENDENCY_POLICY, validate_loopback_database_target,
};

use crate::{is_commit_hex, is_sha256_hex};

pub const MANIFEST_NAME: &str = "inputs.json";
pub const PLAN_NAME: &str = "input-plan.json";
pub const PROVISION_NAME: &str = "provision.tar";
pub const MAX_INPUT_FILE_BYTES: i64 = 8 << 30;
pub const MAX_INPUT_TOTAL_BYTES: i64 = 32 << 30;
pub const MAX_METADATA_BYTES: usize = 1 << 20;
pub const MAX_REPOSITORIES: usize = 256;
pub const MAX_PROVISION_ARCHIVE_BYTES: i64 = 64 << 20;

/// Delivery source for base build inputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InputDeliveryMode {
    #[default]
    Local,
    ExternalPack,
}

impl InputDeliveryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::ExternalPack => "external-pack",
        }
    }

    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            "local" => Ok(Self::Local),
            "external-pack" => Ok(Self::ExternalPack),
            other => Err(CoreError::invalid(
                "SW_BASE_DELIVERY_MODE",
                format!("input delivery mode must be local or external-pack, not {other:?}"),
            )),
        }
    }
}

/// How a builder receives pinned repository commits (`baseinputs.Delivery`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    Mirror,
    Bundles,
}

impl Delivery {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mirror => "mirror",
            Self::Bundles => "bundles",
        }
    }

    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            "mirror" => Ok(Self::Mirror),
            "bundles" => Ok(Self::Bundles),
            other => Err(CoreError::invalid(
                "SW_BASE_DELIVERY",
                format!("input delivery must be mirror or bundles, not {other:?}"),
            )),
        }
    }

    /// Formats the canonical `git://<bridge-address>` mirror base URL.
    pub fn mirror_url(bridge_address: &str) -> String {
        format!("git://{bridge_address}")
    }
}

/// Immutable identity of an approved external provisioning pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionPack {
    pub archive_sha256: String,
    pub archive_bytes: i64,
    pub guest_sha256: String,
}

impl ProvisionPack {
    pub fn validate(&self) -> CoreResult<()> {
        if !is_sha256_hex(&self.archive_sha256)
            || self.archive_bytes <= 0
            || self.archive_bytes > MAX_PROVISION_ARCHIVE_BYTES
            || !is_sha256_hex(&self.guest_sha256)
        {
            return Err(CoreError::invalid(
                "SW_BASE_PACK_INVALID",
                "invalid external provisioning pack identity",
            ));
        }
        Ok(())
    }
}

/// One pinned repository revision (`baseinputs.Revision`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    pub path: String,
    pub branch: String,
    pub commit: String,
}

impl Revision {
    pub fn validate(&self) -> CoreResult<()> {
        validate_repo_path(&self.path)?;
        if self.branch.is_empty()
            || self.branch.len() > 200
            || self.branch.contains("..")
            || self.branch.ends_with('/')
            || self.branch.contains(['\\', '\0', ' ', '\t', '\r', '\n'])
        {
            return Err(CoreError::invalid(
                "SW_BASE_BRANCH_INVALID",
                format!("invalid branch name {:?}", self.branch),
            ));
        }
        if !is_commit_hex(&self.commit) {
            return Err(CoreError::invalid(
                "SW_BASE_COMMIT_INVALID",
                format!("invalid commit digest for {}", self.path),
            ));
        }
        Ok(())
    }
}

/// One file entry inside an input manifest (`baseinputs.File`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFile {
    pub name: String,
    pub bytes: i64,
    pub sha256: String,
}

/// Input manifest listing frozen files (`baseinputs.Manifest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputManifest {
    pub schema: u32,
    pub files: Vec<InputFile>,
}

/// Frozen application build inputs (`baseinputs.Plan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseBuildInputs {
    pub schema: u32,
    pub gitlab_base_url: String,
    pub repository_manifest: String,
    pub provision_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_url: Option<String>,
    #[serde(default)]
    pub delivery_mode: InputDeliveryMode,
    pub repositories: Vec<Revision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<ProvisionPack>,
}

impl BaseBuildInputs {
    /// Effective repository delivery (schema 1 defaults to bundles).
    pub fn delivered(&self) -> Option<Delivery> {
        if self.schema == 1 {
            Some(Delivery::Bundles)
        } else {
            self.delivery
        }
    }

    /// Number of repository bundles expected in the manifest.
    pub fn bundle_count(&self) -> usize {
        if self.delivered() == Some(Delivery::Bundles) {
            self.repositories.len()
        } else {
            0
        }
    }

    /// Validates URLs, schema, delivery mode, pack binding, and pinned revisions.
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1 && self.schema != 2 {
            return Err(CoreError::invalid(
                "SW_BASE_INPUTS_SCHEMA",
                format!("unsupported input plan schema {}", self.schema),
            ));
        }
        validate_gitlab_source(&self.gitlab_base_url)?;
        if !is_sha256_hex(&self.provision_sha256) {
            return Err(CoreError::invalid(
                "SW_BASE_INPUTS_DIGEST",
                "provision_sha256 must be 64 lowercase hex characters",
            ));
        }
        self.validate_delivery_and_pack()?;
        self.validate_repositories()
    }

    fn validate_delivery_and_pack(&self) -> CoreResult<()> {
        match self.delivery_mode {
            InputDeliveryMode::ExternalPack => {
                let pack = self.pack.as_ref().ok_or_else(|| {
                    CoreError::invalid(
                        "SW_BASE_PACK_MISSING",
                        "external-pack delivery mode requires a provisioning pack",
                    )
                })?;
                if self.schema != 2 {
                    return Err(CoreError::invalid(
                        "SW_BASE_PACK_SCHEMA",
                        "external provisioning pack requires schema 2 inputs",
                    ));
                }
                pack.validate()?;
                if pack.archive_sha256 != self.provision_sha256 {
                    return Err(CoreError::invalid(
                        "SW_BASE_PACK_MISMATCH",
                        "pack archive_sha256 differs from provision_sha256",
                    ));
                }
            }
            InputDeliveryMode::Local if self.pack.is_some() => {
                return Err(CoreError::invalid(
                    "SW_BASE_PACK_UNEXPECTED",
                    "local delivery mode must not carry an external provisioning pack",
                ));
            }
            InputDeliveryMode::Local => {}
        }
        match (self.schema, self.delivery, self.mirror_url.as_deref()) {
            (1, None, None) | (2, Some(Delivery::Bundles), None) => Ok(()),
            (2, Some(Delivery::Mirror), Some(mirror)) => validate_mirror_url(mirror),
            _ => Err(CoreError::invalid(
                "SW_BASE_DELIVERY_INVALID",
                "input plan must declare bundles without mirror_url, or mirror with mirror_url",
            )),
        }
    }

    fn validate_repositories(&self) -> CoreResult<()> {
        if self.repository_manifest.trim().is_empty() {
            return Err(CoreError::invalid(
                "SW_BASE_CATALOG_EMPTY",
                "repository_manifest must not be empty",
            ));
        }
        if self.repositories.is_empty() || self.repositories.len() > MAX_REPOSITORIES {
            return Err(CoreError::invalid(
                "SW_BASE_REPOS_COUNT",
                format!("repositories must contain 1..={MAX_REPOSITORIES} entries"),
            ));
        }
        let mut seen = BTreeSet::new();
        for rev in &self.repositories {
            rev.validate()?;
            if !seen.insert(rev.path.as_str()) {
                return Err(CoreError::invalid(
                    "SW_BASE_REPO_DUPLICATE",
                    format!("duplicate repository path {}", rev.path),
                ));
            }
            for existing in &seen {
                if *existing != rev.path.as_str()
                    && (rev.path.starts_with(&format!("{existing}/"))
                        || existing.starts_with(&format!("{}/", rev.path)))
                {
                    return Err(CoreError::invalid(
                        "SW_BASE_REPO_OVERLAP",
                        format!(
                            "overlapping repository destinations: {existing} and {}",
                            rev.path
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Computes a deterministic SHA-256 hash over the validated canonical JSON.
    pub fn digest(&self) -> CoreResult<String> {
        self.validate()?;
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }
}

/// Validates a canonical `ssh://git@host[:port]` GitLab base URL.
pub fn validate_gitlab_source(value: &str) -> CoreResult<()> {
    let invalid = || {
        CoreError::invalid(
            "SW_BASE_GITLAB_URL",
            "GitLab base must be a canonical ssh://git@host[:port] URL without credentials",
        )
    };
    let rest = value.strip_prefix("ssh://git@").ok_or_else(invalid)?;
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '\\', '\0', ' ', '\t', '\r', '\n'])
        || rest.starts_with(':')
    {
        return Err(invalid());
    }
    if let Some((host, port)) = rest.split_once(':')
        && (host.is_empty()
            || port.is_empty()
            || port.parse::<u16>().ok().filter(|&p| p > 0).is_none())
    {
        return Err(invalid());
    }
    Ok(())
}

/// Validates a canonical `git://<ipv4>[:port]` mirror URL.
pub fn validate_mirror_url(value: &str) -> CoreResult<()> {
    let invalid = || {
        CoreError::invalid(
            "SW_BASE_MIRROR_URL",
            format!("mirror URL must be git://<IPv4 address>[:port], not {value:?}"),
        )
    };
    let rest = value.strip_prefix("git://").ok_or_else(invalid)?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\', '\0', ' ', '\t', '\r', '\n']) {
        return Err(invalid());
    }
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if host.parse::<Ipv4Addr>().is_err() {
        return Err(invalid());
    }
    if let Some(p) = port {
        let Ok(num) = p.parse::<u16>() else {
            return Err(invalid());
        };
        if num == 0 || num.to_string() != p {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Verifies an input manifest against its expected SHA-256 digest and owning [`BaseBuildInputs`].
pub fn verify_input_manifest(
    manifest_bytes: &[u8],
    expected_sha256: &str,
    inputs: &BaseBuildInputs,
) -> CoreResult<InputManifest> {
    inputs.validate()?;
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_METADATA_BYTES {
        return Err(CoreError::invalid(
            "SW_BASE_MANIFEST_SIZE",
            "input manifest exceeds bounded metadata size",
        ));
    }
    if !is_sha256_hex(expected_sha256) || sha256_hex(manifest_bytes) != expected_sha256 {
        return Err(CoreError::invalid(
            "SW_BASE_MANIFEST_DIGEST",
            "input manifest bytes differ from expected SHA-256",
        ));
    }
    let manifest: InputManifest =
        crate::decode_single_json(manifest_bytes, "SW_BASE_MANIFEST_JSON")?;
    let expected_count = inputs.bundle_count() + 2;
    if manifest.schema != 1 || manifest.files.len() != expected_count {
        return Err(CoreError::invalid(
            "SW_BASE_MANIFEST_FILES",
            format!("input manifest must list {expected_count} files"),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut total = 0i64;
    for file in &manifest.files {
        validate_relative_name(&file.name)?;
        if file.name.contains(['\\', '\0', '\r', '\n'])
            || file.bytes <= 0
            || file.bytes > MAX_INPUT_FILE_BYTES
            || !is_sha256_hex(&file.sha256)
            || !seen.insert(file.name.as_str())
        {
            return Err(CoreError::invalid(
                "SW_BASE_MANIFEST_ENTRY",
                format!("invalid or duplicate manifest entry {:?}", file.name),
            ));
        }
        total = total.saturating_add(file.bytes);
        if total > MAX_INPUT_TOTAL_BYTES {
            return Err(CoreError::invalid(
                "SW_BASE_MANIFEST_TOTAL",
                "input manifest total bytes exceed 32 GiB limit",
            ));
        }
    }
    if manifest.files[0].name != PLAN_NAME
        || manifest.files[1].name != PROVISION_NAME
        || manifest.files[1].sha256 != inputs.provision_sha256
    {
        return Err(CoreError::invalid(
            "SW_BASE_MANIFEST_ORDER",
            "input manifest must begin with input-plan.json and matching provision.tar",
        ));
    }
    Ok(manifest)
}

/// Computes build vs reuse decisions for refresh targets (`baseinputs.PlanRefreshBuildsForTargets`).
pub fn plan_refresh_builds(
    targets: &[RefreshTarget],
    revisions: &[Revision],
    changed: &[String],
    environment: &str,
    previous: &[BuildReceipt],
    outputs: &BTreeMap<String, String>,
) -> Vec<RefreshTarget> {
    let mut planned = Vec::new();
    for target in targets {
        let mut sources = vec![target.repository.as_str()];
        sources.extend(target.libraries.iter().map(String::as_str));
        let prior = previous.iter().find(|r| r.target == target.name);
        let selected = target.always_select
            || sources.iter().any(|s| changed.iter().any(|c| c == s))
            || outputs.get(&target.name).is_some_and(|v| !v.is_empty())
            || prior.is_some();
        if !selected {
            continue;
        }
        let inputs: Vec<&Revision> = revisions
            .iter()
            .filter(|r| sources.contains(&r.path.as_str()))
            .collect();
        let fp_doc = serde_json::json!({
            "Environment": environment,
            "Inputs": inputs,
        });
        let fp = sha256_hex(fp_doc.to_string().as_bytes());
        let observed = outputs.get(&target.name).map(String::as_str).unwrap_or("");
        let mut item = target.clone();
        item.fingerprint = fp.clone();
        if let Some(p) = prior
            && p.fingerprint == fp
            && p.outcome == "ok"
            && !observed.is_empty()
            && p.output == observed
        {
            item.action = "reuse".to_owned();
            item.reason = "matching inputs and observed output digest".to_owned();
        } else {
            item.action = "build".to_owned();
            item.reason = if observed.is_empty() {
                "required output is absent or has not been inspected".to_owned()
            } else {
                "no matching successful receipt".to_owned()
            };
        }
        planned.push(item);
    }
    planned
}

fn validate_repo_path(path: &str) -> CoreResult<()> {
    if path.is_empty() || path.len() > 256 || path.contains(['\\', '\0', ' ', '\t', '\r', '\n']) {
        return Err(CoreError::invalid(
            "SW_BASE_REPO_PATH",
            format!("invalid repository path {path:?}"),
        ));
    }
    validate_relative_name(path)?;
    let first = path.split('/').next().unwrap_or("");
    if !matches!(first, "backends" | "frontends" | "infrastructure") {
        return Err(CoreError::invalid(
            "SW_BASE_REPO_PATH",
            format!(
                "repository path must start under backends/, frontends/, or infrastructure/: {path}"
            ),
        ));
    }
    if path.split('/').any(|seg| seg.starts_with('.')) {
        return Err(CoreError::invalid(
            "SW_BASE_REPO_PATH",
            format!("repository path contains a reserved hidden segment: {path}"),
        ));
    }
    Ok(())
}
