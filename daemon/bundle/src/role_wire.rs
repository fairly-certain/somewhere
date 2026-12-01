//! Protocol 2 JSON-RPC wire methods and typed request/response envelopes for the
//! `ticket_role`, `code_role`, and `registry_role` subprocess adapters.
//!
//! Every request envelope carries optional [`WireClock`] and [`WireTrace`] fields (omitted on
//! the wire when `None`), and every write request carries its idempotent `attempt_key`. Large
//! artifact payloads in `registry.publish` travel either inline as base64 [`Bytes`] (up to
//! [`crate::wire::PART`]) or streamed in `registry.publish.part` notifications with SHA-256
//! verification, keeping every frame strictly below [`crate::frame::MAX_FRAME`].

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use sw_kernel_types::OperationId;

use crate::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeLookupResult, PipelineRun, ProposeRequest,
    RepositoryRef,
};
use crate::registry_role::{ArtifactLocation, PublishedVersion, RegistryLookupResult};
use crate::ticket_role::{
    TicketLink, TicketLookupResult, TicketRecord, TicketRef, TicketSearchQuery,
};
use crate::wire::{Bytes, WireClock, WireTrace};

/// Protocol 2 JSON-RPC method names for `ticket_role`, `code_role`, and `registry_role`.
pub mod method {
    pub const TICKET_RESOLVE: &str = "ticket.resolve";
    pub const TICKET_READ: &str = "ticket.read";
    pub const TICKET_SEARCH: &str = "ticket.search";
    pub const TICKET_LINK: &str = "ticket.link";
    pub const TICKET_LOOKUP: &str = "ticket.lookup";

    pub const CODE_RESOLVE: &str = "code.resolve";
    pub const CODE_BRANCH: &str = "code.branch";
    pub const CODE_PROPOSE: &str = "code.propose";
    pub const CODE_CHANGES: &str = "code.changes";
    pub const CODE_PIPELINES: &str = "code.pipelines";
    pub const CODE_LOOKUP: &str = "code.lookup";

    pub const REGISTRY_RESOLVE: &str = "registry.resolve";
    pub const REGISTRY_OBSERVE: &str = "registry.observe";
    pub const REGISTRY_PUBLISH: &str = "registry.publish";
    pub const REGISTRY_PUBLISH_PART: &str = "registry.publish.part";
    pub const REGISTRY_LOOKUP: &str = "registry.lookup";

    pub const INGRESS_INSPECT: &str = "ingress.inspect";
    pub const INGRESS_EXPOSE: &str = "ingress.expose";
    pub const INGRESS_VERIFY: &str = "ingress.verify";
    pub const INGRESS_REVOKE: &str = "ingress.revoke";
    pub const INGRESS_LOOKUP: &str = "ingress.lookup";

    /// The five request methods of `ingress_role`.
    pub const INGRESS_METHODS: [&str; 5] = [
        INGRESS_INSPECT,
        INGRESS_EXPOSE,
        INGRESS_VERIFY,
        INGRESS_REVOKE,
        INGRESS_LOOKUP,
    ];

    /// The five request methods of `ticket_role`.
    pub const TICKET_METHODS: [&str; 5] = [
        TICKET_RESOLVE,
        TICKET_READ,
        TICKET_SEARCH,
        TICKET_LINK,
        TICKET_LOOKUP,
    ];

    /// The six request methods of `code_role`.
    pub const CODE_METHODS: [&str; 6] = [
        CODE_RESOLVE,
        CODE_BRANCH,
        CODE_PROPOSE,
        CODE_CHANGES,
        CODE_PIPELINES,
        CODE_LOOKUP,
    ];

    /// The five wire methods (four requests + one streaming notification) of `registry_role`.
    pub const REGISTRY_METHODS: [&str; 5] = [
        REGISTRY_RESOLVE,
        REGISTRY_OBSERVE,
        REGISTRY_PUBLISH,
        REGISTRY_PUBLISH_PART,
        REGISTRY_LOOKUP,
    ];
}

/// Derives a deterministic [`OperationId`] for a role write's `attempt_key` (used for
/// [`WireTrace`] propagation and [`sw_compute::ProviderError::OutcomeUnknown`]).
///
/// If `attempt_key` itself or a `:`-delimited segment parses as an [`OperationId`], that
/// Operation ID is preserved verbatim; otherwise a deterministic ID is derived from
/// `SHA-256(attempt_key)`.
pub fn role_operation_id(attempt_key: &str) -> OperationId {
    if let Ok(op) = attempt_key.parse::<OperationId>() {
        return op;
    }
    for segment in attempt_key.split([':', '/']) {
        if let Ok(op) = segment.parse::<OperationId>() {
            return op;
        }
    }
    let digest = sha2::Sha256::digest(attempt_key.as_bytes());
    let mut random = [0u8; 16];
    random.copy_from_slice(&digest[..16]);
    OperationId::from_parts(Timestamp::UNIX_EPOCH, u128::from_be_bytes(random))
}

// ---------------------------------------------------------------------------
// ticket_role envelopes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketResolveRequest {
    pub key_or_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketResolveResponse {
    pub ticket: TicketRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketReadRequest {
    pub ticket_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketReadResponse {
    pub ticket: TicketRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketSearchRequest {
    pub query: TicketSearchQuery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketSearchResponse {
    pub tickets: Vec<TicketRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketLinkRequest {
    pub attempt_key: String,
    pub ticket_id: String,
    pub link: TicketLink,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketLinkResponse {
    pub link: TicketLink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketLookupRequest {
    pub ticket_id: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketLookupResponse {
    pub result: TicketLookupResult,
}

// ---------------------------------------------------------------------------
// code_role envelopes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeResolveRequest {
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeResolveResponse {
    pub repository: RepositoryRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeBranchRequest {
    pub attempt_key: String,
    pub request: BranchRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeBranchResponse {
    pub receipt: BranchReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeProposeRequest {
    pub attempt_key: String,
    pub request: ProposeRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeProposeResponse {
    pub change: ChangeRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeChangesRequest {
    pub repository: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeChangesResponse {
    pub changes: Vec<ChangeRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodePipelinesRequest {
    pub repository: String,
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodePipelinesResponse {
    pub pipelines: Vec<PipelineRun>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeLookupRequest {
    pub attempt_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeLookupResponse {
    pub result: CodeLookupResult,
}

// ---------------------------------------------------------------------------
// registry_role envelopes
// ---------------------------------------------------------------------------

/// An artifact payload on the wire: inline base64 up to [`crate::wire::PART`] raw bytes, or
/// streamed before `registry.publish` in `registry.publish.part` notifications under a stream
/// token, verified by total byte length and SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireArtifactBytes {
    Inline(Bytes),
    Streamed {
        stream: String,
        bytes: u64,
        sha256: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryResolveRequest {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryResolveResponse {
    pub artifact: ArtifactLocation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryObserveRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryObserveResponse {
    pub versions: Vec<PublishedVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryPublishRequest {
    pub attempt_key: String,
    pub name: String,
    pub version: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    pub payload: WireArtifactBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryPublishResponse {
    pub artifact: ArtifactLocation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryLookupRequest {
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryLookupResponse {
    pub result: RegistryLookupResult,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_wire_fields_omit_none_and_operation_id_is_deterministic() {
        let req = TicketResolveRequest {
            key_or_url: "INT-42".into(),
            clock: None,
            trace: None,
        };
        let encoded = serde_json::to_value(&req).expect("encode");
        assert!(encoded.get("clock").is_none());
        assert!(encoded.get("trace").is_none());

        let pub_req = RegistryPublishRequest {
            attempt_key: "attempt-1".into(),
            name: "pkg".into(),
            version: "1.0.0".into(),
            digest: "sha256:abcd".into(),
            source_ref: None,
            payload: WireArtifactBytes::Inline(Bytes(b"hello".to_vec())),
            clock: None,
            trace: None,
        };
        let encoded = serde_json::to_value(&pub_req).expect("encode publish");
        assert!(encoded.get("source_ref").is_none());
        assert!(encoded.get("clock").is_none());
        assert!(encoded.get("trace").is_none());
        assert_eq!(encoded["payload"]["inline"], "aGVsbG8=");

        let op_id: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().expect("op");
        assert_eq!(role_operation_id(&format!("{op_id}:0:1")), op_id);
        assert_eq!(role_operation_id("same-key"), role_operation_id("same-key"));
        assert_ne!(role_operation_id("key-a"), role_operation_id("key-b"));
    }
}
