//! Network role bundle alignment (Stage 3 Contract #5): validates `network_role` manifest
//! declarations via [`sw_bundle::network_role::NetworkRole::read`] and provides helpers
//! for probing network-role subprocess bundles during startup and hot-swap.

use serde_json::Value;
use sw_bundle::network_role::NetworkRole;

use crate::ExtensionError;
use crate::manifest::Manifest;

fn refuse(reason: &'static str, message: String) -> ExtensionError {
    ExtensionError::Manifest { reason, message }
}

/// Validates a manifest's `network_role` declaration through [`NetworkRole::read`].
/// Multi-role org packs may declare `network_role` alongside `provides` capabilities.
pub(crate) fn check_manifest(manifest: &Manifest) -> Result<(), ExtensionError> {
    if manifest.manifest.network_role.is_some() {
        let _ = read_role(manifest)?;
    }
    Ok(())
}

/// Parses and validates `manifest.manifest.network_role` when present.
pub fn read_role(manifest: &Manifest) -> Result<Option<NetworkRole>, ExtensionError> {
    let Some(member) = &manifest.manifest.network_role else {
        return Ok(None);
    };
    let value: Value = serde_json::to_value(member).map_err(|e| {
        refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!("{}: network_role: {e}", manifest.reference()),
        )
    })?;
    NetworkRole::read(manifest.id(), &value)
        .map(Some)
        .map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{}: network_role: {e}", manifest.reference()),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn schemas_for_empty_config() -> (String, BTreeMap<String, Value>) {
        let schema = serde_json::json!({"type": "object"});
        let digest = sw_digest::digest::<sw_digest::Schema>(&schema.to_string())
            .unwrap()
            .to_string();
        let mut schemas = BTreeMap::new();
        schemas.insert(digest.clone(), schema);
        (digest, schemas)
    }

    #[test]
    fn accepts_network_role_bundle_and_rejects_conflicting_roles() {
        let (cfg_digest, schemas) = schemas_for_empty_config();
        let valid = serde_json::json!({
            "bundle": "net-wireguard",
            "version": "0.1.0",
            "publisher": "forge",
            "host": "subprocess",
            "host_protocol": { "min": 2, "max": 2 },
            "platforms": ["any"],
            "configuration": cfg_digest,
            "provides": [],
            "requires": [],
            "optional": [],
            "secrets": [],
            "network": [],
            "devices": [],
            "permissions": [],
            "required_host_features": ["network_role"],
            "network_role": {
                "kind": "wireguard-userspace",
                "verbs": ["inspect", "establish", "verify", "release", "lookup"],
                "class": "evidence_only",
                "uses": [],
                "carries": { "protocols": ["tcp"], "dns": ["private"] },
                "owns": ["wg-iface"],
                "offers": []
            }
        });
        let manifest = Manifest::read(&valid.to_string(), &schemas).expect("network_role accepted");
        let role = manifest.network_role().expect("network_role present");
        assert_eq!(role.describe.kind, "wireguard-userspace");

        let mut invalid_role = valid.clone();
        invalid_role["network_role"]["verbs"] = serde_json::json!([]);
        let err = Manifest::read(&invalid_role.to_string(), &schemas).unwrap_err();
        assert!(err.to_string().contains("SW_MANIFEST_INCOMPLETE"), "{err}");
    }
}
