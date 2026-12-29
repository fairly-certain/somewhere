//! Base image inputs, refresh, sealing, verification, and build-work logic for `sw-machined`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

pub mod assets;
pub mod inputs;
pub mod refresh;
pub mod seal;
pub mod verify;
pub mod work;

pub use assets::{
    ALL_ASSETS, BASE_INSPECTION_DELIVERY_PY, BUILDER_APPLICATION_DELIVERY_PY, BUILDER_PREPARE_PY,
    BUILDER_STORAGE_PY, CLONE_STORAGE_PY, EmbeddedAsset, GUEST_IDENTITY_PY, GUEST_SERVICES_PY,
    ISOLATED_IDENTITY_PY, ISOLATED_STORAGE_CHECK_PY, PUBLIC_BUILD_DELIVERY_PY, SEED_GUEST_PY,
    STORAGE_PROFILE_JSON,
};
pub use inputs::{
    BaseBuildInputs, BaseBuildPlan, BaseDataInputs, BaseDataPlan, BuildNetwork, BuildReceipt,
    BuildTarget, DataFetchResult, DataSchemaSnapshot, DataTableResult, Delivery, InputDeliveryMode,
    InputFile, InputManifest, ProvisionPack, RefreshTarget, Revision, SCHEMA_DEPENDENCY_POLICY,
    plan_refresh_builds, verify_input_manifest,
};
pub use refresh::{
    CAMPAIGN_FULL, CAMPAIGN_LOCAL, DatabaseProvenance, RefreshManifest, RefreshOptions,
    RefreshPhase, RefreshState, RefreshSummary, RemoteObservation, VerificationGate,
    parse_campaign,
};
pub use seal::{
    MAX_SEALING_PAYLOAD_BYTES, SealingBinding, SealingInputs, SealingManifest, SealingReceipt,
    SealingReview, inspect_sealing_inputs, match_retained_sealing_provenance,
    validate_sealing_inputs, verify_sealing_data,
};
pub use verify::{
    COMPLETE_VOLUME_POLICY, InspectionBinding, InspectionEnvelope, InspectionReceipt,
    InspectionRecipe, LocalGateDecision, PROBE_RECEIPT_SCHEMA, ProbeChallenge, ProbeClone,
    ProbeReceipt, ProbeSpec, StorageLayout, StorageProfile, StorageVolume, VolumeMarker,
    VolumeProof, evaluate_local_gate, storage_profile, verify_probe_receipt,
    verify_storage_profile, volume_markers,
};
pub use work::{
    BUILDER_PROFILE, BuildWorkFile, BuildWorkInputs, BuildWorkManifest, BuildWorkResult,
    BuildWorkReview, BuildWorkTarget, inspect_build_work, review_build_work, verify_work_files,
};

use serde::de::DeserializeOwned;
use sw_machined_core::{CoreError, CoreResult};

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_id32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_uuid_lower(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
    }
    true
}

pub(crate) fn is_positive_u64_str(value: &str) -> bool {
    match value.parse::<u64>() {
        Ok(num) => num > 0 && num.to_string() == value,
        Err(_) => false,
    }
}

pub(crate) fn is_decimal_u20(value: &str) -> bool {
    !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn is_guest_user(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 || value == "root" {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(crate) fn is_platform(value: &str) -> bool {
    matches!(value, "linux-amd64" | "linux-arm64")
}

pub(crate) fn is_safe_kernel_release(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b' ' | b'\t' | b'\r' | b'\n' | 0))
}

pub(crate) fn is_commit_hex(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_resource_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn is_url_host(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 || value.contains("..") || value.ends_with('.') {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

pub(crate) fn is_global_unicast_ipv4(value: &str) -> bool {
    let Ok(addr) = value.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_multicast()
        && !addr.is_broadcast()
        && !addr.is_link_local()
}

pub(crate) fn decode_single_json<T: DeserializeOwned>(bytes: &[u8], code: &str) -> CoreResult<T> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = T::deserialize(&mut de)
        .map_err(|err| CoreError::invalid(code, format!("invalid JSON document: {err}")))?;
    de.end().map_err(|err| {
        CoreError::invalid(code, format!("trailing data after JSON document: {err}"))
    })?;
    Ok(value)
}
