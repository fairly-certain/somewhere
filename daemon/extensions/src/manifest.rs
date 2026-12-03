//! A bundle's manifest (capabilities.md, "Registration and discovery"; the contract's
//! `BundleManifest`), checked before anything is built from it. Unknown optional fields are
//! collected as warnings for forward compatibility while required fields and
//! `required_host_features` are validated strictly; its digest is the RFC 8785 digest of its
//! document, the bundle Generation an Operation pins; and every schema digest it names must be
//! one of the documents beside it, each of which the kernel compiles within its limits.
//!
//! The checks are Go's: an ID and a version, a publisher, a host protocol range that holds
//! this build's, a platform this host is, a capability ID in the global grammar outside the
//! kernel's and a run's namespaces, a summary, a positive result bound, a cancellation that
//! honours a cancel before the effect and during it only for a read, `concurrency` agreeing
//! with the Leases, and no more than three examples, each of which its input schema accepts.
//! Beyond Go's, a declared call limit, `limits.in_flight`, is 1 to 64, and a manifest may
//! declare the provider role (K2): it then provides no capability, its host protocol range
//! holds 2, and its role reads as [`sw_bundle::Provider`] does.

use std::collections::BTreeMap;

use serde_json::Value;
use sw_contract::{
    BundleCapability, BundleCapabilityCancellationItem, BundleCapabilityConcurrency,
    BundleCapabilityWhenBusy, BundleManifest, BundleManifestHost, EffectClass,
};
use sw_digest::{Bundle as BundleKind, Digest, Schema};
use sw_kernel::{CapabilityName, SchemaDoc};

use crate::ExtensionError;

/// The most examples a capability declares.
pub const MAX_EXAMPLES: usize = 3;

/// How many calls a module runs at once when its manifest declares no `limits`, and the
/// most it may declare.
pub const DEFAULT_IN_FLIGHT: usize = 2;
pub const MAX_IN_FLIGHT: usize = 64;

/// The range of each resource limit a manifest may declare (K4).
pub const MEMORY_MIB: std::ops::RangeInclusive<i64> = 16..=4096;
pub const CPU_PERCENT: std::ops::RangeInclusive<i64> = 10..=400;
pub const TASKS: std::ops::RangeInclusive<i64> = 4..=256;

/// Host features supported by this build; a bundle declaring any feature outside this list
/// in `required_host_features` is refused with `SW_MANIFEST_FEATURE_UNSUPPORTED`.
pub const SUPPORTED_HOST_FEATURES: &[&str] = &[
    "broker_destinations",
    "claim_types",
    "named_walks",
    "provider_economics",
    "provider_role",
    "network_role",
    "fold_views",
    "multi_role",
    "reconcilable_write",
    "host_callbacks",
    "vpn_pack_role",
];

/// A checked manifest: the contract's document, its digest, the schema documents its
/// digests name, any claim types or named walks it registers, optional Wave-3 extensions
/// (multi-role declarations, declarative `FoldSpec` views, `CliHint`s, lease metadata,
/// host callback permissions), and non-fatal warnings for ignored unknown optional fields.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub manifest: BundleManifest,
    pub digest: Digest<BundleKind>,
    pub schemas: BTreeMap<String, SchemaDoc>,
    pub claim_types: Vec<sw_claims::ClaimType>,
    pub named_walks: Vec<sw_claims::NamedWalk>,
    pub extensions: crate::manifest_ext::ManifestExtensions,
    pub warnings: Vec<String>,
}

fn refuse(reason: &'static str, message: String) -> ExtensionError {
    ExtensionError::Manifest { reason, message }
}

/// This host as `GOOS/GOARCH`, the spelling manifests and the contract use.
pub fn platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}/{arch}")
}

/// Whether `id` is a globally namespaced capability ID such as `domain.name.v1`.
pub fn valid_id(id: &str) -> bool {
    let Some((rest, version)) = id.rsplit_once(".v") else {
        return false;
    };
    let numbered = !version.is_empty()
        && !version.starts_with('0')
        && version.bytes().all(|b| b.is_ascii_digit());
    let mut parts = rest.split('.');
    let first = parts.next().unwrap_or_default();
    let first_ok = first.starts_with(|c: char| c.is_ascii_lowercase())
        && first
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest: Vec<&str> = parts.collect();
    numbered
        && first_ok
        && !rest.is_empty()
        && rest.iter().all(|p| {
            p.starts_with(|c: char| c.is_ascii_lowercase())
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

impl Manifest {
    /// The manifest in `text` with the schema documents in `schemas` (digest to document),
    /// checked for this host.
    pub fn read(text: &str, schemas: &BTreeMap<String, Value>) -> Result<Manifest, ExtensionError> {
        let mut raw: Value = serde_json::from_str(text)
            .map_err(|e| refuse("SW_MANIFEST_INCOMPLETE", format!("the manifest: {e}")))?;
        if let Some(provides) = raw.get_mut("provides").and_then(Value::as_array_mut) {
            for cap in provides {
                if let Some(prereqs) = cap.get_mut("prerequisites").and_then(Value::as_array_mut) {
                    for prereq in prereqs {
                        if let Some(obj) = prereq.as_object_mut() {
                            obj.entry("holds").or_insert(Value::Bool(false));
                        }
                    }
                }
            }
        }
        let mut ignored = Vec::new();
        let manifest: BundleManifest = serde_ignored::deserialize(raw, |path| {
            let key = path.to_string();
            if !crate::manifest_ext::is_recognized_extension_path(&key) {
                ignored.push(key);
            }
        })
        .map_err(|e| refuse("SW_MANIFEST_INCOMPLETE", format!("the manifest: {e}")))?;
        ignored.sort();
        ignored.dedup();
        if !ignored.is_empty() {
            tracing::warn!(
                bundle = %manifest.bundle.as_str(),
                version = %manifest.version,
                unknown_fields = ?ignored,
                "bundle manifest contains unknown optional fields that this build ignores"
            );
        }
        let reference = format!("{}@{}", manifest.bundle.as_str(), manifest.version);
        let extensions = crate::manifest_ext::parse(manifest.bundle.as_str(), &reference, text)?;
        let digest = sw_digest::digest::<BundleKind>(text)
            .map_err(|e| refuse("SW_MANIFEST_INCOMPLETE", e.to_string()))?;
        let mut parsed = BTreeMap::new();
        for (named, document) in schemas {
            let text = document.to_string();
            let actual = sw_digest::digest::<Schema>(&text)
                .map_err(|e| refuse("SW_MANIFEST_SCHEMA", e.to_string()))?;
            if actual.to_string() != *named {
                return Err(refuse(
                    "SW_MANIFEST_SCHEMA",
                    format!("a schema document under {named} has the digest {actual}"),
                ));
            }
            let doc = SchemaDoc::parse(&text)
                .map_err(|e| refuse("SW_MANIFEST_SCHEMA", format!("the schema {named}: {e}")))?;
            parsed.insert(named.clone(), doc);
        }
        let mut claim_types = Vec::with_capacity(manifest.claim_types.len());
        for raw in &manifest.claim_types {
            let ct: sw_claims::ClaimType = serde_json::from_value(Value::Object(raw.clone()))
                .map_err(|e| {
                    refuse(
                        "SW_MANIFEST_CLAIM_TYPE",
                        format!("invalid claim_types entry: {e}"),
                    )
                })?;
            ct.validate().map_err(|e| {
                refuse(
                    "SW_MANIFEST_CLAIM_TYPE",
                    format!("invalid claim_types entry: {e}"),
                )
            })?;
            claim_types.push(ct);
        }
        let mut named_walks = Vec::with_capacity(manifest.named_walks.len());
        for raw in &manifest.named_walks {
            let walk: sw_claims::NamedWalk = serde_json::from_value(Value::Object(raw.clone()))
                .map_err(|e| {
                    refuse(
                        "SW_MANIFEST_CLAIM_TYPE",
                        format!("invalid named_walks entry: {e}"),
                    )
                })?;
            walk.validate().map_err(|e| {
                refuse(
                    "SW_MANIFEST_CLAIM_TYPE",
                    format!("invalid named_walks entry: {e}"),
                )
            })?;
            named_walks.push(walk);
        }
        let checked = Manifest {
            manifest,
            digest,
            schemas: parsed,
            claim_types,
            named_walks,
            extensions,
            warnings: ignored,
        };
        checked.check(&platform())?;
        Ok(checked)
    }

    /// The bundle as `id@version`.
    pub fn reference(&self) -> String {
        format!(
            "{}@{}",
            self.manifest.bundle.as_str(),
            self.manifest.version
        )
    }

    pub fn id(&self) -> &str {
        self.manifest.bundle.as_str()
    }

    /// The schema document `digest` names.
    pub fn schema(&self, digest: &str) -> Result<&SchemaDoc, ExtensionError> {
        self.schemas.get(digest).ok_or_else(|| {
            refuse(
                "SW_MANIFEST_SCHEMA",
                format!(
                    "{} names the schema {digest}, which no document beside it holds",
                    self.reference()
                ),
            )
        })
    }

    fn check(&self, platform: &str) -> Result<(), ExtensionError> {
        let m = &self.manifest;
        let reference = self.reference();
        let incomplete = |what: String| refuse("SW_MANIFEST_INCOMPLETE", what);
        if m.version.is_empty() || m.version.contains(['@', ' ']) {
            return Err(incomplete(format!(
                "bundle {} names no version, or one with @ or a space",
                m.bundle.as_str()
            )));
        }
        if m.publisher.is_empty() {
            return Err(incomplete(format!("{reference} names no publisher")));
        }
        // A bundle holds no secret (K3, F143): a service that needs one is a destination,
        // whose credential the broker adds.
        if !m.secrets.is_empty() {
            return Err(refuse(
                "SW_MANIFEST_SECRET",
                format!(
                    "{reference} names secrets {:?}; a bundle reaches a service that needs one through a destination, and the broker adds the credential",
                    m.secrets
                ),
            ));
        }
        let oldest = u64::try_from(sw_bundle::frame::MIN_VERSION).unwrap_or(1);
        let newest = u64::try_from(sw_bundle::frame::VERSION).unwrap_or(1);
        let provider = u64::try_from(sw_bundle::wire::PROTOCOL).unwrap_or(2);
        let (min, max) = (m.host_protocol.min.get(), m.host_protocol.max.get());
        if min > newest
            || max < oldest
            || (m.provider.is_some() && !(min..=max).contains(&provider))
        {
            return Err(refuse(
                "SW_MANIFEST_HOST_PROTOCOL",
                format!(
                    "{reference} was built for host protocol {min} to {max}; this build speaks {oldest} to {newest}, and a provider {provider}"
                ),
            ));
        }
        if !m.platforms.iter().any(|p| p == "any" || p == platform) {
            return Err(refuse(
                "SW_MANIFEST_PLATFORM",
                format!(
                    "{reference} runs on {}, not {platform}",
                    m.platforms.join(", ")
                ),
            ));
        }
        for feature in &m.required_host_features {
            if feature.is_empty() || !SUPPORTED_HOST_FEATURES.contains(&feature.as_str()) {
                return Err(refuse(
                    "SW_MANIFEST_FEATURE_UNSUPPORTED",
                    format!(
                        "{reference} requires host feature {feature:?}, which this build does not support"
                    ),
                ));
            }
        }
        let has_role = m.provider.is_some()
            || m.network_role.is_some()
            || self.extensions.ticket_role.is_some()
            || self.extensions.code_role.is_some()
            || self.extensions.registry_role.is_some()
            || self.extensions.ingress_role.is_some()
            || self.extensions.vpn_pack_role.is_some();
        let has_surface = !m.provides.is_empty()
            || !m.claim_types.is_empty()
            || !m.named_walks.is_empty()
            || !self.extensions.views.is_empty();
        if !has_role && !has_surface {
            return Err(incomplete(format!("{reference} provides no capability")));
        }
        crate::network::check_manifest(self)?;
        let mut seen = std::collections::BTreeSet::new();
        for p in &m.provides {
            if !seen.insert(p.capability.as_str()) {
                return Err(incomplete(format!(
                    "{reference} provides {} twice",
                    p.capability.as_str()
                )));
            }
            self.provided(p)?;
        }
        for r in m.requires.iter().chain(&m.optional) {
            if !valid_id(&r.capability) || seen.contains(r.capability.as_str()) {
                return Err(refuse(
                    "SW_MANIFEST_CAPABILITY_ID",
                    format!(
                        "{reference} requires {}, which is not another capability's ID",
                        r.capability.as_str()
                    ),
                ));
            }
        }
        if let Some(limits) = &m.limits {
            if usize::try_from(limits.in_flight.get()).map_or(true, |n| n > MAX_IN_FLIGHT) {
                return Err(incomplete(format!(
                    "{reference} declares limits.in_flight {}; it is 1 to {MAX_IN_FLIGHT}",
                    limits.in_flight
                )));
            }
            for (member, value, range) in [
                ("memory_mib", limits.memory_mib, MEMORY_MIB),
                ("cpu_percent", limits.cpu_percent, CPU_PERCENT),
                ("tasks", limits.tasks, TASKS),
            ] {
                if let Some(value) = value
                    && !range.contains(&value)
                {
                    return Err(incomplete(format!(
                        "{reference} declares limits.{member} {value}; it is {} to {}",
                        range.start(),
                        range.end()
                    )));
                }
            }
        }
        self.schema(&m.configuration)?;
        if m.provider.is_some() {
            self.provider_role()?;
        }
        Ok(())
    }

    /// The provider role the manifest declares, read as the daemon serves it.
    fn provider_role(&self) -> Result<Option<sw_bundle::Provider>, ExtensionError> {
        let Some(member) = &self.manifest.provider else {
            return Ok(None);
        };
        let value = serde_json::to_value(member)
            .map_err(|e| refuse("SW_MANIFEST_PROVIDER", format!("{}: {e}", self.reference())))?;
        let schema = self.schema(&self.manifest.configuration)?.clone();
        sw_bundle::Provider::read(self.id(), &value, schema)
            .map(Some)
            .map_err(|e| refuse("SW_MANIFEST_PROVIDER", format!("{}: {e}", self.reference())))
    }

    /// The provider role the manifest declares, when it declares one. A checked manifest's
    /// role reads.
    pub fn provider(&self) -> Option<sw_bundle::Provider> {
        self.provider_role().ok().flatten()
    }

    /// The network role the manifest declares, when it declares one.
    pub fn network_role(&self) -> Option<sw_bundle::network_role::NetworkRole> {
        crate::network::read_role(self).ok().flatten()
    }

    /// How many calls one module of the bundle runs at once: its `limits.in_flight`, else
    /// [`DEFAULT_IN_FLIGHT`].
    pub fn in_flight(&self) -> usize {
        self.manifest
            .limits
            .as_ref()
            .and_then(|l| usize::try_from(l.in_flight.get()).ok())
            .unwrap_or(DEFAULT_IN_FLIGHT)
    }

    /// The resource limits the manifest declares, each member it leaves out none. A checked
    /// manifest's members are in their ranges.
    pub fn limits(&self) -> crate::scope::Limits {
        let member = |v: Option<i64>| v.and_then(|v| u32::try_from(v).ok());
        self.manifest
            .limits
            .as_ref()
            .map(|l| crate::scope::Limits {
                memory_mib: member(l.memory_mib),
                cpu_percent: member(l.cpu_percent),
                tasks: member(l.tasks),
            })
            .unwrap_or_default()
    }

    fn provided(&self, p: &BundleCapability) -> Result<(), ExtensionError> {
        let reference = self.reference();
        let id = p.capability.as_str();
        if !valid_id(id) || id.starts_with("kernel.") || id.starts_with("run.") {
            return Err(refuse(
                "SW_MANIFEST_CAPABILITY_ID",
                format!(
                    "{reference} provides {id:?}, which is not a capability ID a bundle may register"
                ),
            ));
        }
        let incomplete = |what: &str| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}'s {id} {what}"),
            )
        };
        if p.summary.trim().is_empty() {
            return Err(incomplete("has no summary"));
        }
        if p.examples.len() > MAX_EXAMPLES {
            return Err(incomplete("declares more than three examples"));
        }
        if !p
            .cancellation
            .contains(&BundleCapabilityCancellationItem::BeforeEffect)
        {
            return Err(incomplete("must honour a cancel before its effect"));
        }
        if p.cancellation
            .contains(&BundleCapabilityCancellationItem::DuringEffect)
            && p.effect != EffectClass::RepeatableRead
        {
            return Err(incomplete("cannot be interrupted during its effect"));
        }
        match (p.concurrency, p.leases.is_empty()) {
            (BundleCapabilityConcurrency::Lease, true) => {
                return Err(incomplete("is serialised by its Leases and declares none"));
            }
            (BundleCapabilityConcurrency::None, false) => {
                return Err(incomplete("declares Leases and concurrency none"));
            }
            _ => {}
        }
        match (p.when_busy, p.steerable.is_empty()) {
            (BundleCapabilityWhenBusy::Steer | BundleCapabilityWhenBusy::Queue, true) => {
                return Err(incomplete("takes a steer and names no steerable argument"));
            }
            (BundleCapabilityWhenBusy::Reject, false) => {
                return Err(incomplete("rejects a steer and names steerable arguments"));
            }
            _ => {}
        }
        if let Some(comp) = &p.compensates
            && !valid_id(comp.as_str())
        {
            return Err(refuse(
                "SW_MANIFEST_CAPABILITY_ID",
                format!(
                    "{reference}'s {id} compensates {:?}, which is not a valid capability ID",
                    comp.as_str()
                ),
            ));
        }
        let input = self.schema(&p.schema_in)?;
        self.schema(&p.schema_out)?;
        self.schema(&p.error_schema)?;
        for example in &p.examples {
            input
                .check(&Value::Object(example.arguments.clone()))
                .map_err(|why| {
                    refuse(
                        "SW_MANIFEST_EXAMPLE",
                        format!(
                            "{reference}'s {id} has an example its input schema refuses: {why}"
                        ),
                    )
                })?;
        }
        Ok(())
    }

    /// The host kind the manifest names.
    pub fn host(&self) -> sw_kernel::Host {
        match self.manifest.host {
            BundleManifestHost::Compiled => sw_kernel::Host::Compiled,
            BundleManifestHost::Subprocess => sw_kernel::Host::Subprocess,
            BundleManifestHost::Component => sw_kernel::Host::Component,
        }
    }

    /// The capabilities the bundle requires to be ready.
    pub fn requires(&self) -> Result<Vec<CapabilityName>, ExtensionError> {
        self.manifest
            .requires
            .iter()
            .map(|r| {
                CapabilityName::new(r.capability.as_str())
                    .map_err(|e| refuse("SW_MANIFEST_CAPABILITY_ID", e.to_string()))
            })
            .collect()
    }

    /// Validates this manifest's checked `claim_types` and `named_walks` against `registry`
    /// without mutating it.
    pub fn validate_claims(
        &self,
        registry: Option<&sw_claims::ClaimTypeRegistry>,
        digest: &Digest<BundleKind>,
    ) -> Result<(), ExtensionError> {
        let Some(reg) = registry else {
            return Ok(());
        };
        if self.claim_types.is_empty() && self.named_walks.is_empty() {
            return Ok(());
        }
        reg.validate_bundle(
            &digest.to_string(),
            self.claim_types.clone(),
            self.named_walks.clone(),
        )
        .map_err(|e| ExtensionError::Manifest {
            reason: "SW_MANIFEST_CLAIM_TYPE",
            message: format!("{}: {e}", self.reference()),
        })
    }

    /// Registers this manifest's checked `claim_types` and `named_walks` into `registry` under
    /// `owner`, if present. Pre-existing types/walks keep their earlier owner via `.or_insert`.
    pub fn register_claims_with_owner(
        &self,
        registry: Option<&sw_claims::ClaimTypeRegistry>,
        owner: &str,
    ) -> Result<(), ExtensionError> {
        let Some(reg) = registry else {
            return Ok(());
        };
        if self.claim_types.is_empty() && self.named_walks.is_empty() {
            return Ok(());
        }
        reg.register_bundle(owner, self.claim_types.clone(), self.named_walks.clone())
            .map_err(|e| ExtensionError::Manifest {
                reason: "SW_MANIFEST_CLAIM_TYPE",
                message: format!("{}: {e}", self.reference()),
            })
    }

    /// Registers this manifest's checked `claim_types` and `named_walks` into `registry`, if present.
    pub fn register_claims(
        &self,
        registry: Option<&sw_claims::ClaimTypeRegistry>,
        digest: &Digest<BundleKind>,
    ) -> Result<(), ExtensionError> {
        self.register_claims_with_owner(registry, &digest.to_string())
    }

    /// Removes claim types and named walks owned exclusively by `owner` from `registry`, if
    /// present (used to undo uncommitted candidate registrations when publishing `.current` fails).
    pub fn unregister_claims_by_owner(
        registry: Option<&sw_claims::ClaimTypeRegistry>,
        owner: &str,
    ) {
        if let Some(reg) = registry {
            reg.unregister_bundle(owner);
        }
    }

    /// Removes claim types and named walks owned exclusively by `digest` from `registry`, if
    /// present.
    pub fn unregister_claims(
        registry: Option<&sw_claims::ClaimTypeRegistry>,
        digest: &Digest<BundleKind>,
    ) {
        Self::unregister_claims_by_owner(registry, &digest.to_string());
    }

    /// Each capability's renderer, where it names one.
    pub fn renderers(&self) -> BTreeMap<CapabilityName, String> {
        self.manifest
            .provides
            .iter()
            .filter_map(|p| {
                let renderer = p.presentation.renderer.clone()?;
                let name = CapabilityName::new(p.capability.as_str()).ok()?;
                Some((name, renderer))
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;
