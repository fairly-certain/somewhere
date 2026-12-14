//! `POST /v1/devices/screen/replace` (D-022): the local viewer asks the host of the screen
//! session it views to replace the session's transport pair, with fresh viewer pins, a fresh
//! binding token and fresh candidates, without a new offer.
//!
//! The route is local-socket-only: an enrolled remote client device and a delegated run are
//! refused. The body is never logged, because it carries the `session_binding_token`.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::post;
use serde::Deserialize;
use serde_json::Value;
use sw_core::Daemon;

use crate::devices::{DeviceSeats, bad_request, not_configured, ok_json, refusal_response};
use crate::devices_auth::refuse_if_delegated;

/// The local route a desktop viewer calls.
pub const SCREEN_REPLACE_PATH: &str = "/v1/devices/screen/replace";

/// `POST /v1/devices/screen/replace` arguments. `session_binding_token` is a secret: the
/// [`std::fmt::Debug`] form redacts it, and nothing writes it to disk.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenReplaceParams {
    /// The host daemon of the viewed session, or `local` for this host's own screen.
    pub peer: String,
    pub session_id: String,
    /// The replacement pair's generation: the initial pair is `1`, so the first replacement
    /// is `2` and each later one rises (as in `plugged-in-seat`).
    pub pair_generation: u64,
    pub viewer_node_id: String,
    pub viewer_media_node_id: String,
    pub session_binding_token: String,
    #[serde(default)]
    pub pin_scheme: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub control_candidates: Vec<Value>,
    #[serde(default)]
    pub media_candidates: Vec<Value>,
    /// The seat asked for: `host` (the default) or `machine:<provider>/<name>`.
    #[serde(default)]
    pub seat: Option<String>,
}

impl std::fmt::Debug for ScreenReplaceParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScreenReplaceParams")
            .field("peer", &self.peer)
            .field("session_id", &self.session_id)
            .field("pair_generation", &self.pair_generation)
            .field("viewer_node_id", &self.viewer_node_id)
            .field("viewer_media_node_id", &self.viewer_media_node_id)
            .field("session_binding_token", &"<redacted>")
            .field("pin_scheme", &self.pin_scheme)
            .field("direction", &self.direction)
            .field("seat", &self.seat)
            .finish_non_exhaustive()
    }
}

/// The initial pair is generation 1; a replacement is generation 2 or more.
const MIN_PAIR_GENERATION: u64 = 2;

/// Refuses a generation that names the initial pair or none, before swd is asked.
fn check_pair_generation(params: &ScreenReplaceParams) -> Result<(), String> {
    if params.pair_generation < MIN_PAIR_GENERATION {
        return Err(format!(
            "invalid device screen replace request: pair_generation must be \
             {MIN_PAIR_GENERATION} or more (the initial pair is generation 1)"
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct ReplaceRoutes {
    daemon: Daemon,
    device_seats: Option<Arc<dyn DeviceSeats>>,
}

async fn post_screen_replace(
    State(routes): State<Arc<ReplaceRoutes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let params: ScreenReplaceParams = match serde_json::from_slice(&body) {
        Ok(p) => p,
        // serde names the field at fault, never the value, so the token stays out of it.
        Err(e) => return bad_request(format!("invalid device screen replace request: {e}")),
    };
    if let Err(message) = check_pair_generation(&params) {
        return bad_request(message);
    }
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    match device_seats.screen_replace(params).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

pub(crate) fn router(daemon: &Daemon, device_seats: &Option<Arc<dyn DeviceSeats>>) -> Router {
    let routes = Arc::new(ReplaceRoutes {
        daemon: daemon.clone(),
        device_seats: device_seats.clone(),
    });
    Router::new()
        .route(SCREEN_REPLACE_PATH, post(post_screen_replace))
        .with_state(routes)
        .route_layer(axum::middleware::from_fn(
            crate::client_devices::refuse_remote_clients,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body() -> Value {
        json!({
            "peer": "dmn_host",
            "session_id": "screen-1",
            "pair_generation": 2,
            "viewer_node_id": "a".repeat(64),
            "viewer_media_node_id": "b".repeat(64),
            "session_binding_token": "c".repeat(32),
            "direction": "viewer_dials_host",
        })
    }

    #[test]
    fn replace_params_parse_and_default_optional_fields() {
        let params: ScreenReplaceParams = serde_json::from_value(body()).expect("params");
        assert_eq!(params.pair_generation, 2);
        assert!(params.control_candidates.is_empty());
        assert!(params.pin_scheme.is_none());
        assert!(params.seat.is_none());
    }

    #[test]
    fn replace_params_reject_unknown_fields_and_missing_pins() {
        let mut extra = body();
        extra["offer"] = json!({});
        assert!(serde_json::from_value::<ScreenReplaceParams>(extra).is_err());
        let mut missing = body();
        let _ = missing
            .as_object_mut()
            .unwrap()
            .remove("viewer_media_node_id");
        assert!(serde_json::from_value::<ScreenReplaceParams>(missing).is_err());
    }

    #[test]
    fn replace_params_need_a_replacement_generation() {
        let params: ScreenReplaceParams = serde_json::from_value(body()).expect("params");
        assert!(check_pair_generation(&params).is_ok());
        for generation in [0, 1] {
            let mut initial = body();
            initial["pair_generation"] = json!(generation);
            let params: ScreenReplaceParams = serde_json::from_value(initial).expect("params");
            let err = check_pair_generation(&params).expect_err("initial pair refused");
            assert!(err.contains("pair_generation must be 2 or more"), "{err}");
        }
    }

    #[test]
    fn replace_params_debug_redacts_the_binding_token() {
        let params: ScreenReplaceParams = serde_json::from_value(body()).expect("params");
        let shown = format!("{params:?}");
        assert!(!shown.contains(&"c".repeat(32)));
        assert!(shown.contains("<redacted>"));
    }
}
