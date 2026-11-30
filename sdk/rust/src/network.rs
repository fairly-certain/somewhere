//! Network path role SDK re-exports and manifest builder (facts-and-offers.md, F2).

use serde_json::{Value, json};
pub use sw_bundle::network_role::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkRole, NetworkVerb, NetworkVerifyRequest, OwnedResource,
    ServiceTarget, VerifyRow, validate_network_describe,
};
pub use sw_conditions::{Carries, ConditionClause, Offer};

use crate::SdkError;
use crate::manifest::Package;

/// Builds a `BundleManifest` JSON document for a [`NetworkKind`] bundle.
pub fn network_manifest<K: NetworkKind>(kind: &K, pkg: &Package) -> Result<Value, SdkError> {
    let describe = kind.describe();
    let role = NetworkRole {
        bundle: pkg.bundle.to_owned(),
        describe,
    };
    let member = role
        .to_manifest_member()
        .map_err(|e| SdkError::Role(e.to_string()))?;
    Ok(json!({
        "bundle": pkg.bundle,
        "version": pkg.version,
        "publisher": pkg.publisher(),
        "host_protocol": {"min": 2, "max": 2},
        "platforms": ["any"],
        "host": "subprocess",
        "provides": [],
        "requires": [],
        "optional": [],
        "configuration": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        "permissions": [],
        "network": [],
        "secrets": [],
        "devices": [],
        "network_role": member,
    }))
}
