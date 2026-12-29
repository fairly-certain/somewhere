//! Embedded guest helper scripts and storage profile catalog copied from Go.

use std::collections::BTreeMap;

use sw_machined_core::fs::sha256_hex;

/// Embedded `clone_storage.py` script.
pub const CLONE_STORAGE_PY: &str = include_str!("../assets/clone_storage.py");

/// Embedded `seed_guest.py` script.
pub const SEED_GUEST_PY: &str = include_str!("../assets/seed_guest.py");

/// Embedded `storage_profile.json` catalog shared by builder preparation and verification.
pub const STORAGE_PROFILE_JSON: &str = include_str!("../assets/storage_profile.json");

/// Embedded `base_inspection_delivery.py` script.
pub const BASE_INSPECTION_DELIVERY_PY: &str = include_str!("../assets/base_inspection_delivery.py");

/// Embedded `builder_application_delivery.py` script.
pub const BUILDER_APPLICATION_DELIVERY_PY: &str =
    include_str!("../assets/builder_application_delivery.py");

/// Embedded `builder_prepare.py` script.
pub const BUILDER_PREPARE_PY: &str = include_str!("../assets/builder_prepare.py");

/// Embedded `builder_storage.py` script.
pub const BUILDER_STORAGE_PY: &str = include_str!("../assets/builder_storage.py");

/// Embedded `guest_identity.py` script.
pub const GUEST_IDENTITY_PY: &str = include_str!("../assets/guest_identity.py");

/// Embedded `guest_services.py` script.
pub const GUEST_SERVICES_PY: &str = include_str!("../assets/guest_services.py");

/// Embedded `isolated_identity.py` script.
pub const ISOLATED_IDENTITY_PY: &str = include_str!("../assets/isolated_identity.py");

/// Embedded `isolated_storage_check.py` script.
pub const ISOLATED_STORAGE_CHECK_PY: &str = include_str!("../assets/isolated_storage_check.py");

/// Embedded `public_build_delivery.py` script.
pub const PUBLIC_BUILD_DELIVERY_PY: &str = include_str!("../assets/public_build_delivery.py");

/// One embedded asset file with its canonical filename and UTF-8 contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedAsset {
    pub name: &'static str,
    pub contents: &'static str,
}

/// All 12 embedded base scripts and catalogs in stable sorted order.
pub const ALL_ASSETS: &[EmbeddedAsset] = &[
    EmbeddedAsset {
        name: "base_inspection_delivery.py",
        contents: BASE_INSPECTION_DELIVERY_PY,
    },
    EmbeddedAsset {
        name: "builder_application_delivery.py",
        contents: BUILDER_APPLICATION_DELIVERY_PY,
    },
    EmbeddedAsset {
        name: "builder_prepare.py",
        contents: BUILDER_PREPARE_PY,
    },
    EmbeddedAsset {
        name: "builder_storage.py",
        contents: BUILDER_STORAGE_PY,
    },
    EmbeddedAsset {
        name: "clone_storage.py",
        contents: CLONE_STORAGE_PY,
    },
    EmbeddedAsset {
        name: "guest_identity.py",
        contents: GUEST_IDENTITY_PY,
    },
    EmbeddedAsset {
        name: "guest_services.py",
        contents: GUEST_SERVICES_PY,
    },
    EmbeddedAsset {
        name: "isolated_identity.py",
        contents: ISOLATED_IDENTITY_PY,
    },
    EmbeddedAsset {
        name: "isolated_storage_check.py",
        contents: ISOLATED_STORAGE_CHECK_PY,
    },
    EmbeddedAsset {
        name: "public_build_delivery.py",
        contents: PUBLIC_BUILD_DELIVERY_PY,
    },
    EmbeddedAsset {
        name: "seed_guest.py",
        contents: SEED_GUEST_PY,
    },
    EmbeddedAsset {
        name: "storage_profile.json",
        contents: STORAGE_PROFILE_JSON,
    },
];

/// Looks up an embedded asset's exact contents by filename.
pub fn get(name: &str) -> Option<&'static str> {
    ALL_ASSETS
        .iter()
        .find(|asset| asset.name == name)
        .map(|asset| asset.contents)
}

/// Returns the lowercase hex SHA-256 digest of `name` when present in [`ALL_ASSETS`].
pub fn sha256(name: &str) -> Option<String> {
    get(name).map(digest_of)
}

/// Computes the lowercase hex SHA-256 digest of an asset's UTF-8 contents.
pub fn digest_of(contents: &str) -> String {
    sha256_hex(contents.as_bytes())
}

/// Computes lowercase hex SHA-256 digests for all 12 embedded assets.
pub fn all_digests() -> BTreeMap<&'static str, String> {
    ALL_ASSETS
        .iter()
        .map(|asset| (asset.name, digest_of(asset.contents)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_twelve_assets_are_non_empty_and_unique() {
        assert_eq!(ALL_ASSETS.len(), 12);
        let digests = all_digests();
        assert_eq!(digests.len(), 12);
        for asset in ALL_ASSETS {
            assert!(!asset.contents.is_empty(), "{} is empty", asset.name);
            assert_eq!(get(asset.name), Some(asset.contents));
            let d = sha256(asset.name).expect("digest present");
            assert_eq!(d.len(), 64);
            assert_eq!(
                digests.get(asset.name).map(String::as_str),
                Some(d.as_str())
            );
            assert!(crate::is_sha256_hex(&d));
        }
        assert_eq!(get("missing.py"), None);
        assert_eq!(sha256("missing.py"), None);
    }
}
