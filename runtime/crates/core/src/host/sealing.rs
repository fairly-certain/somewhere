//! Sealing state path guards, manifest digests, and stage transitions
//! (`runtime/internal/sealingstate`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::fs;

/// Fixed namespaces under `/var/lib`.
pub const SEALING_NAMESPACE: &str = "forge-sealing";
pub const INSPECTION_NAMESPACE: &str = "forge-verification";
pub const PUBLIC_BUILD_NAMESPACE: &str = "forge-base-build";

/// Sealing workflow stages in strict forward order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SealingStage {
    Reserved,
    Preparing,
    Prepared,
    Capturing,
    Captured,
    Verified,
    Published,
}

impl SealingStage {
    /// Checks whether transitioning `self -> next` is valid.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Reserved, Self::Preparing)
                | (Self::Preparing, Self::Prepared)
                | (Self::Prepared, Self::Capturing)
                | (Self::Capturing, Self::Captured)
                | (Self::Captured, Self::Verified)
                | (Self::Verified, Self::Published)
        )
    }

    /// Validates a transition, failing loudly on invalid stage jumps.
    pub fn transition(self, next: Self) -> CoreResult<Self> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(CoreError::invalid(
                "SW_SEALING_STAGE_INVALID",
                format!("cannot transition sealing stage from {self:?} to {next:?}"),
            ))
        }
    }
}

/// Sealing manifest metadata with SHA-256 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingManifest {
    pub reservation_id: String,
    pub namespace: String,
    pub stage: SealingStage,
    pub recipe_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_sha256: Option<String>,
}

impl SealingManifest {
    /// Validates reservation ID, namespace, and recipe digest format.
    pub fn validate(&self) -> CoreResult<()> {
        validate_reservation_id(&self.reservation_id)?;
        if !matches!(
            self.namespace.as_str(),
            SEALING_NAMESPACE | INSPECTION_NAMESPACE | PUBLIC_BUILD_NAMESPACE
        ) {
            return Err(CoreError::invalid(
                "SW_SEALING_NAMESPACE",
                format!("unsupported sealing namespace {:?}", self.namespace),
            ));
        }
        if !is_hex_digest(&self.recipe_sha256) {
            return Err(CoreError::invalid(
                "SW_SEALING_DIGEST",
                "recipe_sha256 must be 64 lowercase hex characters",
            ));
        }
        if let Some(storage) = &self.storage_sha256
            && !is_hex_digest(storage)
        {
            return Err(CoreError::invalid(
                "SW_SEALING_DIGEST",
                "storage_sha256 must be 64 lowercase hex characters",
            ));
        }
        Ok(())
    }

    /// Computes canonical SHA-256 over the JSON manifest bytes.
    pub fn digest(&self) -> CoreResult<String> {
        self.validate()?;
        Ok(fs::sha256_hex(&serde_json::to_vec(self)?))
    }
}

/// Validates a 32-character lowercase hexadecimal reservation ID.
pub fn validate_reservation_id(id: &str) -> CoreResult<()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CoreError::invalid(
            "SW_SEALING_RESERVATION_INVALID",
            "invalid guest sealing reservation",
        ));
    }
    Ok(())
}

/// Computes the fixed root-owned directory path for a sealing namespace and reservation ID.
pub fn namespace_dir(namespace: &str, id: &str) -> CoreResult<PathBuf> {
    validate_reservation_id(id)?;
    if !matches!(
        namespace,
        SEALING_NAMESPACE | INSPECTION_NAMESPACE | PUBLIC_BUILD_NAMESPACE
    ) {
        return Err(CoreError::invalid(
            "SW_SEALING_NAMESPACE",
            format!("unsupported sealing namespace {namespace:?}"),
        ));
    }
    Ok(Path::new("/var/lib").join(namespace).join(id))
}

/// Verifies ownership and `0700` mode of an existing sealing directory (root-owned on Linux).
pub fn verify_sealing_dir(dir: &Path, expected_uid: u32) -> CoreResult<()> {
    fs::check_private_dir(dir, 0o700, Some(expected_uid))
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
