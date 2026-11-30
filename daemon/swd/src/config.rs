//! Daemon-side configuration adapters over [`sw_config`]: converts placement terms and
//! untrusted bundle ceilings to the daemon crates' types while keeping `forge-config`
//! standalone for the thin CLI (`sw config validate|show`).

pub use sw_config::{
    Accounts, Aws, ComputeAllowanceConfig, Config, ConfigError, Cost, DEFAULT_MIRROR_REFRESH,
    Extensions, Fleet, HOST_INSTANCE, HostPressureConfig, InstanceSpec, Machines, OWNED,
    PlacementConfig, PlacementTerms, SkippedKey, Untrusted, Vpn, generation, load, path,
};

/// The ceilings an untrusted bundle is held to, from `extensions.untrusted`.
pub fn ceilings(extensions: &Extensions) -> sw_extensions::scope::Ceilings {
    let defaults = sw_extensions::scope::Ceilings::default();
    let set = extensions.untrusted.clone().unwrap_or_default();
    sw_extensions::scope::Ceilings {
        memory_mib: set
            .memory_mib
            .filter(|v| *v > 0)
            .unwrap_or(defaults.memory_mib),
        cpu_percent: set
            .cpu_percent
            .filter(|v| *v > 0)
            .unwrap_or(defaults.cpu_percent),
        tasks: set.tasks.filter(|v| *v > 0).unwrap_or(defaults.tasks),
    }
}

/// Converts `forge-config`'s placement terms to `forge-compute`'s.
pub fn placement_terms(terms: &PlacementTerms) -> sw_compute::PlacementTerms {
    let locality = sw_compute::DataLocality {
        region: terms.region.clone(),
        residency: terms
            .residency
            .as_deref()
            .and_then(sw_compute::DataResidency::parse),
        jurisdiction: terms
            .jurisdiction
            .as_deref()
            .and_then(sw_compute::DataJurisdiction::parse),
    };
    sw_compute::PlacementTerms {
        capacity_mib: terms.capacity_mib,
        cost: terms.cost.as_ref().map(|c| sw_compute::Cost {
            per_hour: c.per_hour,
            currency: c.currency.clone(),
        }),
        data_locality: (!locality.is_empty()).then_some(locality),
        idle_action: terms
            .idle_action
            .as_deref()
            .and_then(sw_compute::IdleAction::parse)
            .unwrap_or_default(),
        tags: terms.tags.clone(),
        catalog_only: terms.catalog_only,
    }
}

/// Converts an instance specification's placement terms, deriving fallback tags from the
/// instance ID and snapshot/image configuration when `placement.tags` is omitted.
pub fn placement_terms_for(spec: &InstanceSpec) -> sw_compute::PlacementTerms {
    let mut terms = placement_terms(&spec.placement);
    if terms.tags.is_empty() {
        terms.tags = derive_fallback_tags(spec);
    }
    terms
}

fn push_unique_tag(tags: &mut Vec<String>, raw: &str) {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() || matches!(normalized.as_str(), "latest" | "default") {
        return;
    }
    if !tags.iter().any(|existing| existing == &normalized) {
        tags.push(normalized);
    }
}

fn derive_fallback_tags(spec: &InstanceSpec) -> Vec<String> {
    let mut tags = Vec::new();
    let kind_prefix = format!("{}-", spec.kind.trim().to_ascii_lowercase());
    let id_lower = spec.id.trim().to_ascii_lowercase();
    if let Some(suffix) = id_lower.strip_prefix(&kind_prefix) {
        push_unique_tag(&mut tags, suffix);
    }
    for key in ["from", "snapshot", "image"] {
        if let Some(val) = spec.configuration.get(key).and_then(|v| v.as_str()) {
            let base = val.rsplit('/').next().unwrap_or(val);
            let stem = base.split(':').next().unwrap_or(base).trim();
            let stripped = stem
                .to_ascii_lowercase()
                .strip_prefix(&kind_prefix)
                .map(str::to_owned)
                .unwrap_or_else(|| stem.to_ascii_lowercase());
            push_unique_tag(&mut tags, &stripped);
        }
    }
    tags
}

/// This host's short name, in lower case.
pub(crate) fn short_host_name() -> String {
    let name = rustix::system::uname();
    name.nodename()
        .to_str()
        .unwrap_or("localhost")
        .trim()
        .split('.')
        .next()
        .unwrap_or("localhost")
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn placement_terms_for_derives_fallback_tags_when_omitted_and_respects_explicit_tags() {
        let derived = placement_terms_for(&InstanceSpec {
            id: "boat-android".into(),
            kind: "boat".into(),
            configuration: json!({ "from": "snapshots/android-sdk:v2" }),
            placement: PlacementTerms::default(),
        });
        assert_eq!(derived.tags, vec!["android", "android-sdk"]);
        assert!(!derived.catalog_only);

        let explicit = placement_terms_for(&InstanceSpec {
            id: "boat-forge-dev".into(),
            kind: "boat".into(),
            configuration: json!({ "from": "snapshots/forge-dev:2026" }),
            placement: PlacementTerms {
                tags: vec!["forge-dev".into(), "rust".into()],
                catalog_only: true,
                ..PlacementTerms::default()
            },
        });
        assert_eq!(explicit.tags, vec!["forge-dev", "rust"]);
        assert!(explicit.catalog_only);
    }
}
