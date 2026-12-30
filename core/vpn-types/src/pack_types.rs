//! Wire-safe BP2 VPN pack summary types and host trait (`VpnPackSource`).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// One domain rule supplied by an enrolled BP2 VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackRuleSummary {
    pub domain: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One VPN profile template supplied by an enrolled BP2 VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackProfileSummary {
    pub id: String,
    pub label: String,
    pub driver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
}

/// Non-secret status of one recommended secret binding declared by an enrolled BP2 VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackBindingStatus {
    pub name: String,
    pub kind: String,
    pub purpose: String,
    /// True when the binding exists in the active Context's secret registry.
    pub configured: bool,
}

/// Wire-safe summary of one enrolled BP2 VPN pack in the active Context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackSummary {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<VpnPackRuleSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<VpnPackProfileSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_bindings: Vec<VpnPackBindingStatus>,
}

impl VpnPackSummary {
    /// Wraps this pack summary as a `sw://views/vpn` fold row keyed by `kind: "vpn_pack:<bundle>"`.
    #[must_use]
    pub fn to_view_row(&self) -> Value {
        json!({
            "kind": format!("vpn_pack:{}", self.bundle),
            "vpn_pack": self,
        })
    }
}

/// Composition-root seam supplying Context-scoped BP2 `vpn_pack_role` summaries.
pub trait VpnPackSource: Send + Sync + fmt::Debug {
    fn packs_for_context(&self, context: &str) -> Vec<VpnPackSummary>;
}
