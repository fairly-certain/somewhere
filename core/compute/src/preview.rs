//! Provider-resolved HTTP/HTTPS preview endpoints and in-memory authentication headers.
//!
//! Remote compute providers (Boat.dev, Daytona, E2B, Vercel Sandbox, Modal) expose guest
//! TCP ports over edge HTTPS proxies that may require short-lived tokens or custom headers
//! (`X-Daytona-Preview-Token`, `e2b-traffic-access-token`, or a cookie-exchange URL).
//! Providers implementing [`Preview`] resolve these strictly in memory inside `forged`
//! (via `forge-broker` when API calls are needed) so `machine.forward.v1` can proxy
//! loopback traffic without ever writing preview tokens to the journal or reading
//! provider secrets from the CLI.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;

use crate::error::ProviderError;

/// Resolved preview access for one guest TCP port on a running machine.
///
/// Callers MUST keep `launch_url` and `headers` strictly in memory and never persist
/// them to the Operation journal, Views, receipts, or logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewAccess {
    /// Clean upstream HTTP(S) base URL (never carrying secret query tokens).
    pub url: String,
    /// Whether the upstream preview requires token/header authentication.
    #[serde(default)]
    pub token_protected: bool,
    /// Optional tokenized URL used once to exchange for session cookies (e.g. Boat `?_token=...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_url: Option<String>,
    /// Optional authentication headers injected on proxied HTTP and WebSocket requests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

/// Optional auxiliary trait for compute providers that expose guest ports via HTTP(S) previews.
pub trait Preview: Send + Sync {
    /// Resolves the upstream URL and any in-memory auth material for `port` on `machine`.
    fn resolve<'a>(
        &'a self,
        machine: &'a str,
        port: u16,
    ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>>;
}
