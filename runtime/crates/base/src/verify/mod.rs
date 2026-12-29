//! Storage profile parsing and clone inspection contracts (`runtime/internal/baseverify`).

mod probe;

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::{CoreError, CoreResult};

pub use probe::{
    COMPLETE_VOLUME_POLICY, LocalGateDecision, PROBE_RECEIPT_SCHEMA, ProbeChallenge, ProbeClone,
    ProbeReceipt, ProbeSpec, VolumeMarker, VolumeProof, evaluate_local_gate, verify_probe_receipt,
    volume_markers,
};

use crate::assets::STORAGE_PROFILE_JSON;
use crate::seal::{SealingBinding, SealingInputs, SealingReview, validate_sealing_inputs};
use crate::{is_decimal_u20, is_id32, is_resource_name, is_sha256_hex};

/// Parsed contents of embedded `storage_profile.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageProfile {
    pub roles: BTreeMap<String, String>,
    pub masked_units: Vec<String>,
    pub writer_names: Vec<String>,
}

/// Parses and validates the embedded [`STORAGE_PROFILE_JSON`] catalog.
pub fn storage_profile() -> CoreResult<StorageProfile> {
    let profile: StorageProfile =
        crate::decode_single_json(STORAGE_PROFILE_JSON.as_bytes(), "SW_STORAGE_PROFILE_JSON")?;
    verify_storage_profile(&profile)?;
    Ok(profile)
}

/// Validates a [`StorageProfile`]'s role mounts, masked systemd units, and writer names.
pub fn verify_storage_profile(profile: &StorageProfile) -> CoreResult<()> {
    if profile.roles.is_empty()
        || profile.masked_units.is_empty()
        || profile.writer_names.is_empty()
    {
        return Err(CoreError::invalid(
            "SW_STORAGE_PROFILE_INVALID",
            "storage profile must declare roles, masked_units, and writer_names",
        ));
    }
    let mut targets = BTreeSet::new();
    for (role, target) in &profile.roles {
        if role.is_empty()
            || role == "root"
            || !target.starts_with('/')
            || target == "/"
            || target.contains("..")
            || !targets.insert(target.as_str())
        {
            return Err(CoreError::invalid(
                "SW_STORAGE_PROFILE_ROLE",
                format!("invalid storage profile role {role:?} -> {target:?}"),
            ));
        }
    }
    Ok(())
}

/// One persistent block device in a clone boot binding (`baseverify.StorageVolume`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageVolume {
    pub id: String,
    pub guid: String,
    pub key: String,
    pub bytes: i64,
    pub uuid: String,
    pub path: String,
    pub serial: String,
    pub target: String,
}

/// Clone storage layout binding (`baseverify.Storage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLayout {
    pub layout_id: String,
    pub layout_sha256: String,
    pub volumes: Vec<StorageVolume>,
}

impl StorageLayout {
    pub fn validate(&self, profile: &StorageProfile) -> CoreResult<()> {
        verify_storage_profile(profile)?;
        if !is_id32(&self.layout_id)
            || !is_sha256_hex(&self.layout_sha256)
            || self.volumes.is_empty()
            || self.volumes.len() > 1 + profile.roles.len()
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_STORAGE_INVALID",
                "invalid storage layout identity or volume count",
            ));
        }
        let (mut ids, mut guids, mut keys, mut uuids, mut serials) = (
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        for (idx, vol) in self.volumes.iter().enumerate() {
            let expected_target = if vol.key == "root" {
                Some("/")
            } else {
                profile.roles.get(&vol.key).map(String::as_str)
            };
            let expected_dev = format!(
                "/dev/vd{}",
                char::from(b'a' + u8::try_from(idx).unwrap_or(25))
            );
            let is_root = idx == 0;
            if !is_id32(&vol.id)
                || !is_decimal_u20(&vol.guid)
                || vol.guid == "0"
                || !is_id32(&vol.uuid)
                || vol.uuid == "00000000000000000000000000000000"
                || !is_decimal_u20(&vol.serial)
                || vol.bytes <= 0
                || vol.path != expected_dev
                || expected_target != Some(vol.target.as_str())
                || is_root != (vol.key == "root")
                || !ids.insert(vol.id.as_str())
                || !guids.insert(vol.guid.as_str())
                || !keys.insert(vol.key.as_str())
                || !uuids.insert(vol.uuid.as_str())
                || !serials.insert(vol.serial.as_str())
            {
                return Err(CoreError::invalid(
                    "SW_VERIFY_VOLUME_INVALID",
                    format!("invalid or duplicate storage volume {:?}", vol.key),
                ));
            }
        }
        Ok(())
    }
}

/// Clone inspection binding (`baseverify.Binding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageLayout>,
    pub current: SealingBinding,
    pub step_id: String,
    pub plan_id: String,
    pub generation_id: String,
    pub name: String,
    pub guest_machine_id: String,
    pub public_keys: BTreeMap<String, String>,
    pub recipe_sha256: String,
}

impl InspectionBinding {
    pub fn validate(&self, profile: &StorageProfile) -> CoreResult<()> {
        if let Some(storage) = &self.storage {
            storage.validate(profile)?;
        }
        self.current.validate()?;
        if !is_id32(&self.step_id)
            || !is_id32(&self.plan_id)
            || !is_id32(&self.generation_id)
            || !is_resource_name(&self.name)
            || !is_id32(&self.guest_machine_id)
            || !is_sha256_hex(&self.recipe_sha256)
            || self.public_keys.len() != 3
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_BINDING_INVALID",
                "invalid clone inspection binding",
            ));
        }
        for key in ["rsa", "ecdsa", "ed25519"] {
            if !self.public_keys.get(key).is_some_and(|v| is_sha256_hex(v)) {
                return Err(CoreError::invalid(
                    "SW_VERIFY_KEYS_INVALID",
                    format!("missing or malformed {key} host key fingerprint"),
                ));
            }
        }
        Ok(())
    }
}

/// Clone inspection recipe bound to one verifier (`baseverify.Recipe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionRecipe {
    pub tools_sha256: String,
    pub data: SealingReview,
    pub inputs_sha256: String,
    pub verifier_sha256: String,
    pub recipe_sha256: String,
}

impl InspectionRecipe {
    pub fn new(
        data: SealingReview,
        inputs_sha256: String,
        tools_sha256: String,
        verifier_sha256: String,
    ) -> CoreResult<Self> {
        let mut recipe = Self {
            tools_sha256,
            data,
            inputs_sha256,
            verifier_sha256,
            recipe_sha256: String::new(),
        };
        recipe.recipe_sha256 = recipe.compute_digest()?;
        recipe.validate()?;
        Ok(recipe)
    }

    pub fn compute_digest(&self) -> CoreResult<String> {
        let doc = serde_json::json!({
            "schema": 1,
            "kind": "initial-clone-inspection",
            "data": self.data,
            "inputs_sha256": self.inputs_sha256,
            "tools_sha256": self.tools_sha256,
            "verifier_sha256": self.verifier_sha256,
        });
        Ok(sha256_hex(&serde_json::to_vec(&doc)?))
    }

    pub fn validate(&self) -> CoreResult<()> {
        self.data.validate()?;
        if !is_sha256_hex(&self.tools_sha256)
            || !is_sha256_hex(&self.inputs_sha256)
            || !is_sha256_hex(&self.verifier_sha256)
            || !is_sha256_hex(&self.recipe_sha256)
            || self.recipe_sha256 != self.compute_digest()?
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_RECIPE_INVALID",
                "invalid or tampered clone inspection recipe",
            ));
        }
        Ok(())
    }
}

/// Complete clone inspection envelope (`baseverify.Envelope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionEnvelope {
    pub binding: InspectionBinding,
    pub inputs: SealingInputs,
    pub recipe: InspectionRecipe,
}

impl InspectionEnvelope {
    pub fn validate(&self, profile: &StorageProfile) -> CoreResult<()> {
        self.binding.validate(profile)?;
        self.recipe.validate()?;
        validate_sealing_inputs(&self.inputs)?;
        let b = &self.binding;
        let r = &self.recipe;
        if self.inputs.sha256 != b.current.sealing_sha256
            || r.data.sealing_sha256 != self.inputs.sha256
            || r.data.guest_user != b.current.guest_user
            || r.verifier_sha256 != b.current.verifier_sha256
            || r.recipe_sha256 != b.recipe_sha256
            || r.data.machine_id == b.current.machine_id
            || r.data.root_id == b.current.root_id
            || r.data.root_guid == b.current.root_guid
            || r.data.guest_machine_id == b.guest_machine_id
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_ENVELOPE_INVALID",
                "clone inspection envelope identity mismatch or source/clone collision",
            ));
        }
        Ok(())
    }
}

/// Clone inspection receipt (`baseverify.Receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionReceipt {
    pub schema: u32,
    pub binding: InspectionBinding,
    pub inputs_sha256: String,
    pub data_plan_sha256: String,
    pub data_result_sha256: String,
    pub local_version: String,
    pub tools_sha256: String,
    pub checked_at: Timestamp,
}

impl InspectionReceipt {
    pub fn validate(&self, env: &InspectionEnvelope, profile: &StorageProfile) -> CoreResult<()> {
        env.validate(profile)?;
        if self.schema != 1
            || self.binding != env.binding
            || self.inputs_sha256 != env.recipe.inputs_sha256
            || self.data_plan_sha256 != env.recipe.data.data_plan_sha256
            || self.data_result_sha256 != env.recipe.data.data_result_sha256
            || self.local_version != env.recipe.data.local_version
            || self.tools_sha256 != env.recipe.tools_sha256
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_RECEIPT_INVALID",
                "clone inspection receipt differs from envelope",
            ));
        }
        Ok(())
    }
}
