//! Base generation, verification, probe, campaign, publication, and public build wire structs.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::machine::Machine;
use super::ops::GuestInstanceIdentity;
use super::storage::RootDiskRecord;

/// Base generation candidate record (`machined.BaseGeneration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseGenerationRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_generation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_set_sha256: Option<String>,
    pub id: String,
    pub capture_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_guid: Option<String>,
    pub actor_uid: u32,
    pub request_id: String,
    pub created_at: Timestamp,
}

/// Verification clone entry (`machined.BaseVerificationClone`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseVerificationClone {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<Value>,
    pub machine: Machine,
    pub root: RootDiskRecord,
}

/// Base verification plan record (`machined.BaseVerificationPlan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseVerificationRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_layout_id: Option<String>,
    pub id: String,
    pub source: BaseGenerationRecord,
    pub source_machine: Machine,
    pub sealing_sha256: String,
    pub data_result_sha256: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub clones: Vec<BaseVerificationClone>,
    pub actor_uid: u32,
    pub request_id: String,
    pub stage: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Base verification boot record (`machined.BaseVerificationBoot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseVerificationBootRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<String>,
    pub id: String,
    pub plan_id: String,
    pub clone: BaseVerificationClone,
    pub attempt_id: String,
    pub host_boot_id: String,
    pub guest_boot_id: String,
    pub invocation_id: String,
    pub identity: GuestInstanceIdentity,
    pub actor_uid: u32,
    pub request_id: String,
    pub stage: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Base clone inspection record (`machined.BaseInspection`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseInspectionRecord {
    pub id: String,
    pub boot_id: String,
    pub actor_uid: u32,
    pub envelope: Value,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Base probe challenge record (`machined.BaseProbeChallenge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseProbeChallengeRecord {
    pub challenge: Value,
    pub actor_uid: u32,
    pub created_at: Timestamp,
}

/// Base probe record (`machined.BaseProbe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseProbeRecord {
    pub id: String,
    pub boot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_id: Option<String>,
    pub actor_uid: u32,
    pub envelope: Value,
    pub spec: Value,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Base verification release record (`machined.BaseVerificationRelease`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseVerificationReleaseRecord {
    pub id: String,
    pub boot_id: String,
    pub probe_id: String,
    pub actor_uid: u32,
    pub attempt_id: String,
    pub root_guid: String,
    pub checked_at: Timestamp,
}

/// Base campaign member (`machined.BaseCampaignMember`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseCampaignMember {
    pub machine_id: String,
    pub layout_id: String,
    pub write_probe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_probe_id: Option<String>,
    pub write_release_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_release_id: Option<String>,
    pub evidence_sha256: String,
}

/// Base campaign certificate (`machined.BaseCampaignCertificate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseCampaignRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    pub id: String,
    pub plan_id: String,
    pub candidate_id: String,
    pub storage_layout_id: String,
    pub plan_sha256: String,
    pub snapshot_set_sha256: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub members: Vec<BaseCampaignMember>,
    pub actor_uid: u32,
    pub request_id: String,
    pub checked_at: Timestamp,
}

/// Request body for `POST /v1/application-bases` (`machined.BasePublicationRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasePublicationRequest {
    pub request_id: String,
    pub candidate_id: String,
    pub campaign_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_publication_id: Option<String>,
}

/// Published application base record (`machined.BasePublication`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasePublication {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<BasePublicationRequest>,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub actor_uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<Timestamp>,
}

/// Response body for `GET /v1/application-base` (`machined.ApplicationBaseHead`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationBaseHead {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<BasePublication>,
}

/// `POST /v1/application-bases/{id}/clones` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationCloneRequest {
    pub publication_id: String,
    pub request_id: String,
    pub name: String,
    pub cpus: u32,
    pub memory_mib: u32,
}

/// Public base build record (`machined.PublicBuild`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicBaseBuildRecord {
    pub id: String,
    pub builder_id: String,
    pub layout_id: String,
    pub layout_sha256: String,
    pub actor_uid: u32,
    pub request_id: String,
    pub inputs: Value,
    pub review: Value,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Public base data record (`machined.PublicData`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicBaseDataRecord {
    pub id: String,
    pub build_id: String,
    pub actor_uid: u32,
    pub request_id: String,
    pub inputs: Value,
    pub review: Value,
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}
