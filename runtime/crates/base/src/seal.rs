//! Application base sealing inputs, manifest validation, provenance checks, and receipts
//! (`runtime/internal/baseseal` and `runtime/internal/baseinputs/public_sealing.go`).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::{CoreError, CoreResult};

use crate::{
    is_guest_user, is_id32, is_platform, is_positive_u64_str, is_safe_kernel_release,
    is_sha256_hex, is_uuid_lower,
};

pub const MAX_SEALING_PAYLOAD_BYTES: usize = 1 << 20;

/// Canonical approval bytes and SHA-256 digest (`baseseal.Inputs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingInputs {
    pub sha256: String,
    pub payload: Vec<u8>,
}

impl SealingInputs {
    /// Builds validated sealing inputs from exact payload bytes.
    pub fn from_payload(payload: Vec<u8>) -> CoreResult<Self> {
        let sha256 = sha256_hex(&payload);
        let inputs = Self { sha256, payload };
        validate_sealing_inputs(&inputs)?;
        Ok(inputs)
    }
}

/// Sealing manifest document carried inside [`SealingInputs::payload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingManifest {
    pub schema: u32,
    pub data_plan_sha256: String,
    pub data_result_sha256: String,
    pub routing_sha256: String,
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub guest_user: String,
    pub guest_machine_id: String,
    pub kernel_release: String,
    pub platform: String,
    pub local_version: String,
    pub local_port: u16,
}

impl SealingManifest {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_sha256_hex(&self.data_plan_sha256)
            || !is_sha256_hex(&self.data_result_sha256)
            || !is_sha256_hex(&self.routing_sha256)
            || !is_id32(&self.machine_id)
            || !is_id32(&self.root_id)
            || !is_positive_u64_str(&self.root_guid)
            || !is_guest_user(&self.guest_user)
            || !is_id32(&self.guest_machine_id)
            || !is_safe_kernel_release(&self.kernel_release)
            || !is_platform(&self.platform)
            || self.local_version.is_empty()
            || self.local_version.len() > 256
            || self.local_port == 0
        {
            return Err(CoreError::invalid(
                "SW_SEALING_MANIFEST_INVALID",
                "invalid application sealing manifest",
            ));
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> CoreResult<Vec<u8>> {
        self.validate()?;
        let mut raw = serde_json::to_vec_pretty(self)?;
        raw.push(b'\n');
        Ok(raw)
    }

    pub fn digest(&self) -> CoreResult<String> {
        Ok(sha256_hex(&self.canonical_json()?))
    }

    /// Wraps this canonical manifest into validated [`SealingInputs`].
    pub fn into_inputs(&self) -> CoreResult<SealingInputs> {
        SealingInputs::from_payload(self.canonical_json()?)
    }
}

/// Public sealing metadata review emitted by the pinned owner (`baseseal.Review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingReview {
    pub local_version: String,
    pub schema: u32,
    pub sealing_sha256: String,
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub guest_user: String,
    pub guest_machine_id: String,
    pub kernel_release: String,
    pub platform: String,
    pub data_plan_sha256: String,
    pub data_result_sha256: String,
    pub routing_sha256: String,
    pub local_port: u16,
}

impl SealingReview {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_sha256_hex(&self.sealing_sha256)
            || !is_id32(&self.machine_id)
            || !is_id32(&self.root_id)
            || !is_positive_u64_str(&self.root_guid)
            || !is_guest_user(&self.guest_user)
            || !is_id32(&self.guest_machine_id)
            || !is_safe_kernel_release(&self.kernel_release)
            || !is_platform(&self.platform)
            || !is_sha256_hex(&self.data_plan_sha256)
            || !is_sha256_hex(&self.data_result_sha256)
            || !is_sha256_hex(&self.routing_sha256)
            || self.local_version.is_empty()
            || self.local_version.len() > 256
            || self.local_port == 0
        {
            return Err(CoreError::invalid(
                "SW_SEALING_REVIEW_INVALID",
                "invalid pinned application sealing review",
            ));
        }
        Ok(())
    }
}

/// Boot binding shared between the sealing owner and verifier (`baseseal.Binding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingBinding {
    pub schema: u32,
    pub reservation_id: String,
    pub machine_id: String,
    pub root_id: String,
    pub root_guid: String,
    pub guest_boot_id: String,
    pub guest_user: String,
    pub sealing_sha256: String,
    pub verifier_sha256: String,
}

impl SealingBinding {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_id32(&self.reservation_id)
            || !is_id32(&self.machine_id)
            || !is_id32(&self.root_id)
            || !is_positive_u64_str(&self.root_guid)
            || !is_uuid_lower(&self.guest_boot_id)
            || !is_guest_user(&self.guest_user)
            || !is_sha256_hex(&self.sealing_sha256)
            || !is_sha256_hex(&self.verifier_sha256)
        {
            return Err(CoreError::invalid(
                "SW_SEALING_BINDING_INVALID",
                "invalid application sealing binding",
            ));
        }
        Ok(())
    }
}

/// Local sealing observation receipt under a retained workspace lease (`baseseal.Receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingReceipt {
    pub schema: u32,
    pub binding: SealingBinding,
    pub data_plan_sha256: String,
    pub data_result_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_sha256: Option<String>,
    pub local_version: String,
    pub checked_at: Timestamp,
}

impl SealingReceipt {
    pub fn validate(&self, review: &SealingReview) -> CoreResult<()> {
        review.validate()?;
        self.binding.validate()?;
        if self.schema != 1
            || self.binding.sealing_sha256 != review.sealing_sha256
            || self.binding.guest_user != review.guest_user
            || self.data_plan_sha256 != review.data_plan_sha256
            || self.data_result_sha256 != review.data_result_sha256
            || self.local_version != review.local_version
        {
            return Err(CoreError::invalid(
                "SW_SEALING_RECEIPT_MISMATCH",
                "sealing receipt does not match pinned sealing review",
            ));
        }
        if let Some(routing) = &self.routing_sha256
            && routing != &review.routing_sha256
        {
            return Err(CoreError::invalid(
                "SW_SEALING_ROUTING_MISMATCH",
                "sealing receipt routing digest differs from review",
            ));
        }
        Ok(())
    }
}

/// Validates bounded payload length and exact SHA-256 digest (`baseseal.Inputs.Validate`).
pub fn validate_sealing_inputs(inputs: &SealingInputs) -> CoreResult<()> {
    if inputs.payload.is_empty()
        || inputs.payload.len() > MAX_SEALING_PAYLOAD_BYTES
        || !is_sha256_hex(&inputs.sha256)
        || sha256_hex(&inputs.payload) != inputs.sha256
    {
        return Err(CoreError::invalid(
            "SW_SEALING_INPUTS_INVALID",
            "sealing input bytes differ from their bounded approval",
        ));
    }
    Ok(())
}

/// Pure metadata inspection producing a validated [`SealingReview`] from [`SealingInputs`].
pub fn inspect_sealing_inputs(inputs: &SealingInputs) -> CoreResult<SealingReview> {
    validate_sealing_inputs(inputs)?;
    let manifest: SealingManifest =
        crate::decode_single_json(&inputs.payload, "SW_SEALING_MANIFEST_JSON")?;
    manifest.validate()?;
    let canonical = manifest.canonical_json()?;
    if canonical != inputs.payload {
        return Err(CoreError::invalid(
            "SW_SEALING_NOT_CANONICAL",
            "sealing inputs payload is not a canonical manifest document",
        ));
    }
    let review = SealingReview {
        local_version: manifest.local_version,
        schema: 1,
        sealing_sha256: inputs.sha256.clone(),
        machine_id: manifest.machine_id,
        root_id: manifest.root_id,
        root_guid: manifest.root_guid,
        guest_user: manifest.guest_user,
        guest_machine_id: manifest.guest_machine_id,
        kernel_release: manifest.kernel_release,
        platform: manifest.platform,
        data_plan_sha256: manifest.data_plan_sha256,
        data_result_sha256: manifest.data_result_sha256,
        routing_sha256: manifest.routing_sha256,
        local_port: manifest.local_port,
    };
    review.validate()?;
    Ok(review)
}

/// Verifies sealing inputs, manifest provenance, and a sealing receipt together.
pub fn verify_sealing_data(
    inputs: &SealingInputs,
    expected_manifest: &SealingManifest,
    receipt: &SealingReceipt,
) -> CoreResult<SealingReview> {
    let review = inspect_sealing_inputs(inputs)?;
    expected_manifest.validate()?;
    if inputs.payload != expected_manifest.canonical_json()? {
        return Err(CoreError::invalid(
            "SW_SEALING_PROVENANCE_MISMATCH",
            "sealing inputs differ from expected sealing manifest",
        ));
    }
    receipt.validate(&review)?;
    Ok(review)
}

/// Checks retained public sealing provenance against raw data plan and result receipt bytes
/// (`baseinputs.MatchRetainedPublicSealingInputs`).
pub fn match_retained_sealing_provenance(
    inputs: &SealingInputs,
    data_inputs_sha256: &str,
    data_plan_bytes: &[u8],
    result_bytes: &[u8],
    result_sha256: &str,
) -> CoreResult<()> {
    validate_sealing_inputs(inputs)?;
    if data_plan_bytes.is_empty()
        || !is_sha256_hex(data_inputs_sha256)
        || sha256_hex(data_plan_bytes) != data_inputs_sha256
        || result_bytes.is_empty()
        || result_bytes.len() > MAX_SEALING_PAYLOAD_BYTES
        || !is_sha256_hex(result_sha256)
        || sha256_hex(result_bytes) != result_sha256
    {
        return Err(CoreError::invalid(
            "SW_SEALING_PROVENANCE_INVALID",
            "retained data plan or result receipt differs from declared SHA-256",
        ));
    }
    let plan_val: serde_json::Value =
        crate::decode_single_json(data_plan_bytes, "SW_SEALING_DATA_PLAN_JSON")?;
    let result_val: serde_json::Value =
        crate::decode_single_json(result_bytes, "SW_SEALING_RESULT_JSON")?;
    let expected = serde_json::json!({
        "schema": 1,
        "data": {
            "sha256": data_inputs_sha256,
            "plan": plan_val,
        },
        "result": result_val,
        "result_sha256": result_sha256,
    });
    let mut encoded = serde_json::to_vec_pretty(&expected)?;
    encoded.push(b'\n');
    if encoded != inputs.payload {
        return Err(CoreError::invalid(
            "SW_SEALING_PROVENANCE_MISMATCH",
            "retained sealing input bytes do not match canonical provenance document",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ch: char) -> String {
        ch.to_string().repeat(32)
    }

    fn digest(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    fn sample_manifest() -> SealingManifest {
        SealingManifest {
            schema: 1,
            data_plan_sha256: digest('1'),
            data_result_sha256: digest('2'),
            routing_sha256: digest('3'),
            machine_id: id('a'),
            root_id: id('b'),
            root_guid: "99".to_owned(),
            guest_user: "builder".to_owned(),
            guest_machine_id: id('c'),
            kernel_release: "6.8.0-generic".to_owned(),
            platform: "linux-amd64".to_owned(),
            local_version: "16.4".to_owned(),
            local_port: 5432,
        }
    }

    #[test]
    fn sealing_inputs_review_and_receipt_verify_end_to_end() {
        let manifest = sample_manifest();
        let inputs = manifest.into_inputs().unwrap();
        let receipt = SealingReceipt {
            schema: 1,
            binding: SealingBinding {
                schema: 1,
                reservation_id: id('d'),
                machine_id: id('e'),
                root_id: id('f'),
                root_guid: "100".to_owned(),
                guest_boot_id: "11111111-2222-3333-4444-555555555555".to_owned(),
                guest_user: "builder".to_owned(),
                sealing_sha256: inputs.sha256.clone(),
                verifier_sha256: digest('9'),
            },
            data_plan_sha256: digest('1'),
            data_result_sha256: digest('2'),
            routing_sha256: Some(digest('3')),
            local_version: "16.4".to_owned(),
            checked_at: "2026-12-29T10:00:00Z".parse().unwrap(),
        };
        let review = verify_sealing_data(&inputs, &manifest, &receipt).unwrap();
        assert_eq!(review.sealing_sha256, inputs.sha256);

        let mut tampered_inputs = inputs;
        tampered_inputs.payload[0] = b' ';
        assert!(validate_sealing_inputs(&tampered_inputs).is_err());

        let mut root_manifest = manifest;
        root_manifest.guest_user = "root".to_owned();
        assert!(root_manifest.validate().is_err());
    }

    #[test]
    fn retained_provenance_matches_exact_bytes_and_refuses_tampering() {
        let data_plan = br#"{"env":"qa"}"#;
        let result = br#"{"rows":10}"#;
        let data_sha = sha256_hex(data_plan);
        let result_sha = sha256_hex(result);
        let expected = serde_json::json!({
            "schema": 1,
            "data": { "sha256": data_sha, "plan": { "env": "qa" } },
            "result": { "rows": 10 },
            "result_sha256": result_sha,
        });
        let mut payload = serde_json::to_vec_pretty(&expected).unwrap();
        payload.push(b'\n');
        let inputs = SealingInputs::from_payload(payload).unwrap();
        match_retained_sealing_provenance(&inputs, &data_sha, data_plan, result, &result_sha)
            .unwrap();
        assert!(
            match_retained_sealing_provenance(
                &inputs,
                &data_sha,
                br#"{"env":"prod"}"#,
                result,
                &result_sha,
            )
            .is_err()
        );
    }
}
