//! Probe challenge, volume markers, schema-2 receipt verification, and local gate decisions.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::{CoreError, CoreResult};

use super::{InspectionEnvelope, InspectionReceipt, StorageProfile, storage_profile};
use crate::{is_id32, is_positive_u64_str, is_sha256_hex};

pub const COMPLETE_VOLUME_POLICY: &str = "complete-volumes-v1";
pub const PROBE_RECEIPT_SCHEMA: u32 = 2;

/// Independent persistent root bound to a probe challenge (`baseverify.ProbeClone`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeClone {
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub nonce: String,
}

/// Probe challenge covering 1 clone (local gate) or 2 distinct clones (`baseverify.Challenge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeChallenge {
    pub schema: u32,
    pub plan_id: String,
    pub generation_id: String,
    pub sealing_sha256: String,
    pub clones: Vec<ProbeClone>,
}

impl ProbeChallenge {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_id32(&self.plan_id)
            || !is_id32(&self.generation_id)
            || !is_sha256_hex(&self.sealing_sha256)
            || self.clones.is_empty()
            || self.clones.len() > 2
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_CHALLENGE_INVALID",
                "invalid probe challenge",
            ));
        }
        for c in &self.clones {
            if !is_id32(&c.machine_id)
                || !is_id32(&c.root_id)
                || !is_id32(&c.nonce)
                || !is_positive_u64_str(&c.root_guid)
            {
                return Err(CoreError::invalid(
                    "SW_VERIFY_CHALLENGE_CLONE",
                    "invalid clone entry in probe challenge",
                ));
            }
        }
        if self.clones.len() == 2 {
            let (a, b) = (&self.clones[0], &self.clones[1]);
            if a.machine_id == b.machine_id
                || a.root_id == b.root_id
                || a.root_guid == b.root_guid
                || a.nonce == b.nonce
            {
                return Err(CoreError::invalid(
                    "SW_VERIFY_CHALLENGE_DUPLICATE",
                    "complete campaign clones must be distinct",
                ));
            }
        }
        Ok(())
    }

    pub fn clone_for(&self, machine_id: &str) -> CoreResult<&ProbeClone> {
        self.validate()?;
        self.clones
            .iter()
            .find(|c| c.machine_id == machine_id)
            .ok_or_else(|| {
                CoreError::invalid(
                    "SW_VERIFY_CHALLENGE_CLONE_MISSING",
                    "probe challenge does not cover this machine",
                )
            })
    }
}

/// Probe specification (`baseverify.ProbeSpec`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub volume_policy: String,
    pub challenge: ProbeChallenge,
    pub phase: String,
    pub write_step_id: String,
}

impl ProbeSpec {
    pub fn sha256(&self) -> CoreResult<String> {
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }

    pub fn validate(&self, env: &InspectionEnvelope, profile: &StorageProfile) -> CoreResult<()> {
        env.validate(profile)?;
        self.challenge.validate()?;
        if self.volume_policy != COMPLETE_VOLUME_POLICY
            || env.binding.storage.is_none()
            || !matches!(self.phase.as_str(), "write" | "persist")
            || !is_id32(&self.write_step_id)
            || self.challenge.plan_id != env.binding.plan_id
            || self.challenge.generation_id != env.binding.generation_id
            || self.challenge.sealing_sha256 != env.inputs.sha256
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_PROBE_SPEC",
                "invalid probe spec or unsupported volume_policy",
            ));
        }
        let own = self.challenge.clone_for(&env.binding.current.machine_id)?;
        if own.root_id != env.binding.current.root_id
            || own.root_guid != env.binding.current.root_guid
        {
            return Err(CoreError::invalid(
                "SW_VERIFY_PROBE_ROOT",
                "probe clone binding differs from current root",
            ));
        }
        if (self.phase == "write") != (self.write_step_id == env.binding.step_id) {
            return Err(CoreError::invalid(
                "SW_VERIFY_PROBE_PHASE",
                "probe phase does not match write_step_id binding",
            ));
        }
        Ok(())
    }
}

/// Per-volume proof embedded in a schema-2 [`ProbeReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeProof {
    pub volume_id: String,
    pub volume_guid: String,
    pub key: String,
    pub uuid: String,
    pub marker_sha256: String,
}

/// Expected write challenge marker and proof for one logical filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMarker {
    pub payload: Vec<u8>,
    pub proof: VolumeProof,
}

/// Combined schema-2 SQL, Git, and volume probe receipt (`baseverify.ProbeReceipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReceipt {
    #[serde(default)]
    pub volumes: Vec<VolumeProof>,
    pub schema: u32,
    pub inspection: InspectionReceipt,
    pub spec_sha256: String,
    pub repositories_sha256: String,
    pub database_oid: u32,
    pub database_sha256: String,
    pub checked_at: Timestamp,
}

/// Decision returned by [`evaluate_local_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "kebab-case")]
pub enum LocalGateDecision {
    Allowed {
        verified_volumes: usize,
        receipt_spec_sha256: String,
    },
    Denied {
        reason: String,
    },
}

impl LocalGateDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }
}

/// Computes deterministic per-volume marker payloads and expected [`VolumeProof`]s.
pub fn volume_markers(env: &InspectionEnvelope, spec: &ProbeSpec) -> CoreResult<Vec<VolumeMarker>> {
    let profile = storage_profile()?;
    spec.validate(env, &profile)?;
    let storage = env.binding.storage.as_ref().ok_or_else(|| {
        CoreError::invalid(
            "SW_VERIFY_STORAGE_MISSING",
            "complete-volumes-v1 requires bound storage layout",
        )
    })?;
    let challenge_sha = sha256_hex(&serde_json::to_vec(&spec.challenge)?);
    let mut markers = Vec::with_capacity(storage.volumes.len());
    for vol in &storage.volumes {
        let payload = serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "challenge_sha256": challenge_sha,
            "write_step_id": spec.write_step_id,
            "machine_id": env.binding.current.machine_id,
            "layout_id": storage.layout_id,
            "layout_sha256": storage.layout_sha256,
            "volume_id": vol.id,
            "volume_guid": vol.guid,
            "key": vol.key,
            "bytes": vol.bytes,
            "uuid": vol.uuid,
            "target": vol.target,
        }))?;
        let marker_sha256 = sha256_hex(&payload);
        markers.push(VolumeMarker {
            payload,
            proof: VolumeProof {
                volume_id: vol.id.clone(),
                volume_guid: vol.guid.clone(),
                key: vol.key.clone(),
                uuid: vol.uuid.clone(),
                marker_sha256,
            },
        });
    }
    Ok(markers)
}

/// Strictly verifies a schema-2 `complete-volumes-v1` [`ProbeReceipt`].
pub fn verify_probe_receipt(
    env: &InspectionEnvelope,
    spec: &ProbeSpec,
    receipt: &ProbeReceipt,
) -> CoreResult<()> {
    let profile = storage_profile()?;
    spec.validate(env, &profile)?;
    receipt.inspection.validate(env, &profile)?;
    if receipt.schema != PROBE_RECEIPT_SCHEMA {
        return Err(CoreError::invalid(
            "SW_VERIFY_PROBE_SCHEMA",
            format!(
                "probe receipt schema must be {PROBE_RECEIPT_SCHEMA}, got {}",
                receipt.schema
            ),
        ));
    }
    if spec.volume_policy != COMPLETE_VOLUME_POLICY {
        return Err(CoreError::invalid(
            "SW_VERIFY_VOLUME_POLICY",
            format!("probe volume_policy must be {COMPLETE_VOLUME_POLICY}"),
        ));
    }
    let expected_spec_sha = spec.sha256()?;
    if receipt.spec_sha256 != expected_spec_sha
        || !is_sha256_hex(&receipt.repositories_sha256)
        || receipt.database_oid == 0
        || !is_sha256_hex(&receipt.database_sha256)
    {
        return Err(CoreError::invalid(
            "SW_VERIFY_PROBE_RECEIPT",
            "probe receipt digests or database_oid are invalid",
        ));
    }
    let expected_markers = volume_markers(env, spec)?;
    if expected_markers.len() != receipt.volumes.len() {
        return Err(CoreError::invalid(
            "SW_VERIFY_VOLUMES_COUNT",
            "probe receipt volume proof count differs from storage layout",
        ));
    }
    for (marker, proof) in expected_markers.iter().zip(&receipt.volumes) {
        if &marker.proof != proof {
            return Err(CoreError::invalid(
                "SW_VERIFY_VOLUME_PROOF",
                format!("volume proof mismatch for {:?}", marker.proof.key),
            ));
        }
    }
    Ok(())
}

/// Evaluates whether a schema-2 probe receipt satisfies the one-clone local gate.
pub fn evaluate_local_gate(
    env: &InspectionEnvelope,
    spec: &ProbeSpec,
    receipt: &ProbeReceipt,
) -> LocalGateDecision {
    if spec.challenge.clones.len() != 1 || spec.phase != "write" {
        return LocalGateDecision::Denied {
            reason: "local gate requires a single-clone write probe".to_owned(),
        };
    }
    match verify_probe_receipt(env, spec, receipt) {
        Ok(()) => LocalGateDecision::Allowed {
            verified_volumes: receipt.volumes.len(),
            receipt_spec_sha256: receipt.spec_sha256.clone(),
        },
        Err(err) => LocalGateDecision::Denied {
            reason: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::seal::SealingManifest;
    use crate::verify::{InspectionBinding, InspectionRecipe, StorageLayout, StorageVolume};

    fn id(ch: char) -> String {
        ch.to_string().repeat(32)
    }

    fn digest(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    fn sample_fixture() -> (InspectionEnvelope, ProbeSpec, ProbeReceipt) {
        let manifest = SealingManifest {
            schema: 1,
            data_plan_sha256: digest('1'),
            data_result_sha256: digest('2'),
            routing_sha256: digest('3'),
            machine_id: id('1'),
            root_id: id('2'),
            root_guid: "10".to_owned(),
            guest_user: "builder".to_owned(),
            guest_machine_id: id('3'),
            kernel_release: "6.8.0-generic".to_owned(),
            platform: "linux-amd64".to_owned(),
            local_version: "16.4".to_owned(),
            local_port: 5432,
        };
        let inputs = manifest.into_inputs().unwrap();
        let review = crate::seal::inspect_sealing_inputs(&inputs).unwrap();
        let verifier = digest('9');
        let recipe =
            InspectionRecipe::new(review, digest('4'), digest('5'), verifier.clone()).unwrap();
        let storage = StorageLayout {
            layout_id: id('a'),
            layout_sha256: digest('a'),
            volumes: vec![
                StorageVolume {
                    id: id('b'),
                    guid: "101".to_owned(),
                    key: "root".to_owned(),
                    bytes: 1024,
                    uuid: id('c'),
                    path: "/dev/vda".to_owned(),
                    serial: "1".to_owned(),
                    target: "/".to_owned(),
                },
                StorageVolume {
                    id: id('d'),
                    guid: "102".to_owned(),
                    key: "database".to_owned(),
                    bytes: 2048,
                    uuid: id('e'),
                    path: "/dev/vdb".to_owned(),
                    serial: "2".to_owned(),
                    target: "/var/lib/postgresql".to_owned(),
                },
            ],
        };
        let mut keys = BTreeMap::new();
        keys.insert("rsa".to_owned(), digest('6'));
        keys.insert("ecdsa".to_owned(), digest('7'));
        keys.insert("ed25519".to_owned(), digest('8'));
        let binding = InspectionBinding {
            storage: Some(storage),
            current: crate::seal::SealingBinding {
                schema: 1,
                reservation_id: id('f'),
                machine_id: id('4'),
                root_id: id('5'),
                root_guid: "20".to_owned(),
                guest_boot_id: "11111111-2222-3333-4444-555555555555".to_owned(),
                guest_user: "builder".to_owned(),
                sealing_sha256: inputs.sha256.clone(),
                verifier_sha256: verifier,
            },
            step_id: id('6'),
            plan_id: id('7'),
            generation_id: id('8'),
            name: "verify-clone-0".to_owned(),
            guest_machine_id: id('9'),
            public_keys: keys,
            recipe_sha256: recipe.recipe_sha256.clone(),
        };
        let env = InspectionEnvelope {
            binding: binding.clone(),
            inputs: inputs.clone(),
            recipe: recipe.clone(),
        };
        let spec = ProbeSpec {
            volume_policy: COMPLETE_VOLUME_POLICY.to_owned(),
            challenge: ProbeChallenge {
                schema: 1,
                plan_id: id('7'),
                generation_id: id('8'),
                sealing_sha256: inputs.sha256,
                clones: vec![ProbeClone {
                    machine_id: id('4'),
                    root_id: id('5'),
                    root_guid: "20".to_owned(),
                    nonce: id('0'),
                }],
            },
            phase: "write".to_owned(),
            write_step_id: id('6'),
        };
        let markers = volume_markers(&env, &spec).unwrap();
        let receipt = ProbeReceipt {
            volumes: markers.into_iter().map(|m| m.proof).collect(),
            schema: PROBE_RECEIPT_SCHEMA,
            inspection: InspectionReceipt {
                schema: 1,
                binding,
                inputs_sha256: recipe.inputs_sha256,
                data_plan_sha256: recipe.data.data_plan_sha256,
                data_result_sha256: recipe.data.data_result_sha256,
                local_version: recipe.data.local_version,
                tools_sha256: recipe.tools_sha256,
                checked_at: "2026-12-29T10:00:00Z".parse().unwrap(),
            },
            spec_sha256: spec.sha256().unwrap(),
            repositories_sha256: digest('c'),
            database_oid: 16384,
            database_sha256: digest('d'),
            checked_at: "2026-12-29T10:01:00Z".parse().unwrap(),
        };
        (env, spec, receipt)
    }

    #[test]
    fn embedded_storage_profile_parses_and_validates() {
        let profile = storage_profile().unwrap();
        assert_eq!(
            profile.roles.get("database").map(String::as_str),
            Some("/var/lib/postgresql")
        );
        assert_eq!(
            profile.roles.get("containers").map(String::as_str),
            Some("/var/lib/docker")
        );
        assert!(!profile.masked_units.is_empty());
        assert!(!profile.writer_names.is_empty());
    }

    #[test]
    fn probe_receipt_v2_verifies_and_refuses_tampering() {
        let (env, spec, receipt) = sample_fixture();
        verify_probe_receipt(&env, &spec, &receipt).unwrap();
        assert!(evaluate_local_gate(&env, &spec, &receipt).is_allowed());

        let mut wrong_schema = receipt.clone();
        wrong_schema.schema = 1;
        assert!(verify_probe_receipt(&env, &spec, &wrong_schema).is_err());

        let mut wrong_policy = spec.clone();
        wrong_policy.volume_policy = "legacy".to_owned();
        assert!(verify_probe_receipt(&env, &wrong_policy, &receipt).is_err());

        let mut tampered_proof = receipt;
        tampered_proof.volumes[1].marker_sha256 = digest('f');
        assert!(!evaluate_local_gate(&env, &spec, &tampered_proof).is_allowed());
    }
}
