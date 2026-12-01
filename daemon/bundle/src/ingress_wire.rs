//! Protocol 2 JSON-RPC wire envelopes for `ingress_role` subprocess adapters.

use serde::{Deserialize, Serialize};

use crate::ingress_role::{
    IngressExposeRequest, IngressExposure, IngressLookupResult, IngressRevokeRequest,
    IngressRevokeResult, IngressVerifyRequest, IngressVerifyResult,
};
use crate::wire::{WireClock, WireTrace};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressInspectWireRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressInspectWireResponse {
    pub exposures: Vec<IngressExposure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressExposeWireRequest {
    pub attempt_key: String,
    pub request: IngressExposeRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressExposeWireResponse {
    pub exposure: IngressExposure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressVerifyWireRequest {
    pub request: IngressVerifyRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressVerifyWireResponse {
    pub result: IngressVerifyResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressRevokeWireRequest {
    pub attempt_key: String,
    pub request: IngressRevokeRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressRevokeWireResponse {
    pub result: IngressRevokeResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressLookupWireRequest {
    pub attempt_key: String,
    pub share_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WireClock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<WireTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressLookupWireResponse {
    pub result: IngressLookupResult,
}
