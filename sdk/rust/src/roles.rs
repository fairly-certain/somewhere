//! SDK re-exports and manifest builders for the `code`, `tickets`, and `registry` bundle roles
//! (docs/proposals/forge/core-platform/facts-and-offers.md, F5 and F7).

use serde_json::{Value, json};
pub use sw_bundle::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind, CodeLookupResult,
    CodeRole, CodeVerb, DynCodeHost, PipelineRun, ProposeRequest, RepositoryRef,
    validate_code_describe,
};
pub use sw_bundle::registry_role::{
    ArtifactLocation, DynArtifactRegistry, PublishRequest, PublishedVersion, RegistryDescribe,
    RegistryKind, RegistryLookupResult, RegistryRole, RegistryVerb, validate_registry_describe,
};
pub use sw_bundle::ticket_role::{
    DynTicketSource, TicketDescribe, TicketKind, TicketLink, TicketLookupResult, TicketRecord,
    TicketRef, TicketRole, TicketSearchQuery, TicketVerb, validate_ticket_describe,
};

use crate::SdkError;
use crate::manifest::Package;

fn base_manifest(pkg: &Package, role_key: &str, member: Value) -> Value {
    let mut doc = json!({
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
    });
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(role_key.to_owned(), member);
    }
    doc
}

/// Builds a `BundleManifest` JSON document for a [`CodeKind`] bundle.
pub fn code_manifest<K: CodeKind>(kind: &K, pkg: &Package) -> Result<Value, SdkError> {
    let role = CodeRole {
        bundle: pkg.bundle.to_owned(),
        describe: kind.describe(),
    };
    let member = role
        .to_manifest_member()
        .map_err(|e| SdkError::Role(e.to_string()))?;
    Ok(base_manifest(pkg, "code_role", member))
}

/// Builds a `BundleManifest` JSON document for a [`TicketKind`] bundle.
pub fn ticket_manifest<K: TicketKind>(kind: &K, pkg: &Package) -> Result<Value, SdkError> {
    let role = TicketRole {
        bundle: pkg.bundle.to_owned(),
        describe: kind.describe(),
    };
    let member = role
        .to_manifest_member()
        .map_err(|e| SdkError::Role(e.to_string()))?;
    Ok(base_manifest(pkg, "ticket_role", member))
}

/// Builds a `BundleManifest` JSON document for a [`RegistryKind`] bundle.
pub fn registry_manifest<K: RegistryKind>(kind: &K, pkg: &Package) -> Result<Value, SdkError> {
    let role = RegistryRole {
        bundle: pkg.bundle.to_owned(),
        describe: kind.describe(),
    };
    let member = role
        .to_manifest_member()
        .map_err(|e| SdkError::Role(e.to_string()))?;
    Ok(base_manifest(pkg, "registry_role", member))
}
