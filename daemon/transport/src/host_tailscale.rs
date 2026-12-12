//! Non-journaled host Tailscale status & LocalAPI re-authentication routes (`/v1/host/tailscale/*`).
//!
//! Ephemeral interactive Tailscale `AuthURL` values are returned strictly in memory to the
//! direct socket owner and never written to the SQLite Operation journal. Delegated agent
//! runs are refused before reaching the host's `tailscaled` LocalAPI.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::{Code, EffectError, EffectFuture, Reason, Refusal};

use crate::errors;
use crate::server::Transport;

/// Composition-root hook backing `/v1/host/tailscale/*`.
pub trait HostTailscale: Send + Sync + std::fmt::Debug {
    fn status(
        &self,
        daemon: Daemon,
        scope: sw_kernel::Scope,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;
    fn reauth(&self) -> EffectFuture<'_, Result<Value, EffectError>>;
}

impl Transport {
    /// Attaches the non-journaled host Tailscale LocalAPI adapter for `/v1/host/tailscale/*`.
    #[must_use]
    pub fn with_host_tailscale(mut self, host_tailscale: Arc<dyn HostTailscale>) -> Self {
        self.host_tailscale = Some(host_tailscale);
        self
    }
}

#[derive(Debug)]
struct Routes {
    daemon: Daemon,
    host_tailscale: Arc<dyn HostTailscale>,
}

fn refusal_response(daemon: &Daemon, error: EffectError) -> Response {
    let hint = daemon.hints().get(error.reason.as_str()).map(str::to_owned);
    let refusal = Refusal::new(error.code, error.reason, error.message);
    let refusal = match hint {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    };
    errors::raw(errors::status_of(&refusal), &refusal)
}

fn refuse_if_delegated(headers: &HeaderMap) -> Option<Response> {
    if headers.contains_key(crate::mcp::HEADER_DELEGATION) {
        let refusal = Refusal::new(
            Code::DecisionDenied,
            Reason::new("SW_HOST_TAILSCALE_DELEGATION_FORBIDDEN"),
            "delegated agent runs cannot inspect or re-authenticate the host Tailscale node",
        );
        return Some(errors::raw(StatusCode::FORBIDDEN, &refusal));
    }
    None
}

fn ok_json(mut val: Value) -> Response {
    match val.as_object_mut() {
        Some(obj) => {
            let _ = obj.insert(
                "contract_version".to_owned(),
                json!(sw_contract::CONTRACT_VERSION),
            );
            (StatusCode::OK, axum::Json(val)).into_response()
        }
        None => (
            StatusCode::OK,
            axum::Json(json!({
                "contract_version": sw_contract::CONTRACT_VERSION,
                "value": val,
            })),
        )
            .into_response(),
    }
}

async fn get_status(
    State(routes): State<Arc<Routes>>,
    axum::Extension(caller): axum::Extension<crate::Caller>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let scope = sw_kernel::Scope::root_in(caller.context, caller.principal);
    match routes
        .host_tailscale
        .status(routes.daemon.clone(), scope)
        .await
    {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_reauth(State(routes): State<Arc<Routes>>, headers: HeaderMap) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match routes.host_tailscale.reauth().await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn not_configured() -> Response {
    let refusal = Refusal::new(
        Code::Failed,
        Reason::new("SW_TAILSCALE_UNAVAILABLE"),
        "this daemon has no host Tailscale LocalAPI adapter attached",
    );
    errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal)
}

/// The routes, every one refused to a remote client device: they act on this host alone.
pub(crate) fn router(daemon: Daemon, host_tailscale: Option<Arc<dyn HostTailscale>>) -> Router {
    local_routes(daemon, host_tailscale).route_layer(axum::middleware::from_fn(
        crate::client_devices::refuse_remote_clients,
    ))
}

fn local_routes(daemon: Daemon, host_tailscale: Option<Arc<dyn HostTailscale>>) -> Router {
    let Some(host_tailscale) = host_tailscale else {
        return Router::new()
            .route("/v1/host/tailscale/status", get(not_configured))
            .route("/v1/host/tailscale/reauth", post(not_configured));
    };
    let state = Arc::new(Routes {
        daemon,
        host_tailscale,
    });
    Router::new()
        .route("/v1/host/tailscale/status", get(get_status))
        .route("/v1/host/tailscale/reauth", post(post_reauth))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn ok_json_stamps_contract_version_on_tailscale_payload() {
        let resp = ok_json(json!({
            "backend_state": "NeedsLogin",
            "auth_url": "https://login.tailscale.com/a/test123",
        }));
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 16 * 1024).await.expect("bytes");
        let parsed: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            parsed.get("contract_version").and_then(Value::as_u64),
            Some(u64::from(sw_contract::CONTRACT_VERSION))
        );
        assert_eq!(
            parsed.get("auth_url").and_then(Value::as_str),
            Some("https://login.tailscale.com/a/test123")
        );
    }

    #[test]
    fn delegated_header_is_refused() {
        let mut headers = HeaderMap::new();
        assert!(refuse_if_delegated(&headers).is_none());
        let _ = headers.insert(
            crate::mcp::HEADER_DELEGATION,
            axum::http::HeaderValue::from_static("del_01"),
        );
        let resp = refuse_if_delegated(&headers).expect("delegated must be refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}
