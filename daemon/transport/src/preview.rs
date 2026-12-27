//! Non-journaled ephemeral preview URL resolution (`POST /v1/preview/url`).
//!
//! Resolves a running machine's preview URL for one guest port through the composition root's
//! [`PreviewUrls`] provider without writing anything to the Operation journal or SQLite store.
//! Every request still passes the Unix-socket peer guard and `Daemon::preview` against
//! `machine.url.v1` (schema, policy, and delegation ceiling). For delegated runs, `launch_url`
//! is stripped so short-lived browser cookie tokens never reach automated agents.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::policy::Effect;
use sw_kernel::{
    Budget, CapabilityName, Code, ContextId, DaemonId, DaemonIdentity, EffectClass, EffectError,
    EffectFuture, Reason, Refusal, ViewRequest,
};

use crate::errors;
use crate::guard::Caller;
use crate::server::Transport;
use crate::views;

/// Resolved preview URL answer returned by `POST /v1/preview/url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreviewUrlAnswer {
    pub machine: String,
    pub provider: String,
    pub provider_instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub port: u16,
    /// Clean non-secret HTTP(S) URL.
    pub url: String,
    /// Optional ephemeral tokenized browser launch URL (e.g. Boat `?_token=...`); strictly
    /// in-memory, never persisted, and stripped for delegated runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_url: Option<String>,
    pub token_protected: bool,
    pub requires_forward: bool,
    pub access: String,
}

/// Composition-root hook backing `POST /v1/preview/url`.
pub trait PreviewUrls: Send + Sync + std::fmt::Debug {
    fn resolve(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        peer: Option<DaemonId>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> EffectFuture<'_, Result<PreviewUrlAnswer, EffectError>>;
}

impl Transport {
    /// Attaches the non-journaled preview URL resolver for `POST /v1/preview/url`.
    #[must_use]
    pub fn with_preview_urls(mut self, preview_urls: Arc<dyn PreviewUrls>) -> Self {
        self.preview_urls = Some(preview_urls);
        self
    }
}

#[derive(Debug)]
struct Routes {
    daemon: Daemon,
    preview_urls: Arc<dyn PreviewUrls>,
    view_policy: Option<Arc<dyn views::ContextViewPolicy>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    machine: String,
    port: u16,
    #[serde(default)]
    instance: Option<String>,
    /// An owner selected from the machines View. Omission retains local resolution.
    #[serde(default)]
    owner: Option<DaemonId>,
}

/// Never infer a different owner from a failed local lookup. The catalogue can change
/// between the client's host selection and this read, and two hosts may have the same VM.
async fn selected_peer(
    daemon: &Daemon,
    reader: &views::Reader,
    context: &ContextId,
    view_policy: Option<&dyn views::ContextViewPolicy>,
    req: &PreviewRequest,
) -> Result<Option<DaemonId>, Refusal> {
    let Some(owner) = req.owner else {
        return Ok(None);
    };
    let mut page = daemon
        .catalogue_view(ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: Some(reader.principal.clone()),
            delegation: reader.delegation.clone(),
            arguments: Default::default(),
            context: context.clone(),
        })
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    views::filter_rows_for_context_with_policy(
        &mut page.rows,
        context,
        reader.delegation.is_some(),
        view_policy,
    );
    let local = daemon.info().id;
    let owner_id = owner.to_string();
    let matches = page.rows.iter().filter(|row| {
        let current = &row["current"];
        row.get("owner")
            .or_else(|| current.get("owner"))
            .map_or(owner == local, |id| id.as_str() == Some(owner_id.as_str()))
            && current["machine"].as_str() == Some(req.machine.as_str())
            && current["provider_instance"].as_str() == req.instance.as_deref()
    });
    if matches.take(2).count() != 1 {
        return Err(Refusal::new(
            Code::Failed,
            sw_core::reason::SW_TARGET_UNKNOWN,
            "The selected host and machine no longer match the fleet. Refresh the fleet and try again.",
        ));
    }
    Ok((owner != local).then_some(owner))
}

fn refusal_of(daemon: &Daemon, error: EffectError) -> Refusal {
    let hint = daemon.hints().get(error.reason.as_str()).map(str::to_owned);
    let refusal = Refusal::new(error.code, error.reason, error.message);
    match hint {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    }
}

async fn post_preview_url(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut arguments: Value = match serde_json::from_slice(&body) {
        Ok(value @ Value::Object(_)) => value,
        _ => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new("SW_INTENT_ARGUMENTS"),
                "the body must be a JSON object with machine and port",
            );
            return errors::raw(StatusCode::BAD_REQUEST, &refusal);
        }
    };
    let req: PreviewRequest = match serde_json::from_value(arguments.clone()) {
        Ok(parsed) => parsed,
        Err(err) => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new("SW_INTENT_ARGUMENTS"),
                format!("invalid preview URL request: {err}"),
            );
            return errors::raw(StatusCode::BAD_REQUEST, &refusal);
        }
    };
    // The owner is routing metadata. Preserve the exact arguments the capability checks.
    if let Value::Object(map) = &mut arguments {
        map.remove("owner");
    }
    let delegation = headers
        .get(crate::mcp::HEADER_DELEGATION)
        .and_then(|v| v.to_str().ok());
    let reader = match views::reader(&routes.daemon, &caller, delegation).await {
        Ok(reader) => reader,
        Err(refusal) => return errors::raw(errors::status_of(&refusal), &refusal),
    };
    let cap_name = match CapabilityName::new(sw_names::MACHINE_URL_V1) {
        Ok(c) => c,
        Err(err) => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new("SW_DAEMON_ERROR"),
                err.to_string(),
            );
            return errors::raw(StatusCode::INTERNAL_SERVER_ERROR, &refusal);
        }
    };
    match routes
        .daemon
        .preview_in(
            reader.principal.clone(),
            reader.delegation.clone(),
            cap_name,
            arguments,
            caller.context.clone(),
        )
        .await
    {
        Ok((Effect::Allow, EffectClass::RepeatableRead)) => {}
        Ok(_) => {
            let refusal = Refusal::new(
                Code::DecisionDenied,
                Reason::new("SW_DECISION_DENIED"),
                "policy does not allow direct preview URL resolution; submit machine.url.v1",
            );
            return errors::raw(StatusCode::FORBIDDEN, &refusal);
        }
        Err(error) => {
            let refusal = errors::refusal_of(&error);
            return errors::raw(errors::status_of(&refusal), &refusal);
        }
    }

    let peer = match selected_peer(
        &routes.daemon,
        &reader,
        &caller.context,
        routes.view_policy.as_deref(),
        &req,
    )
    .await
    {
        Ok(peer) => peer,
        Err(refusal) => return errors::raw(StatusCode::UNPROCESSABLE_ENTITY, &refusal),
    };
    let daemon_id = DaemonIdentity::alone(routes.daemon.info().id);
    let now = routes.daemon.now();
    match routes
        .preview_urls
        .resolve(req.machine, req.port, req.instance, peer, daemon_id, now)
        .await
    {
        Ok(mut answer) => {
            // Never return short-lived browser launch tokens to delegated agents.
            if reader.delegation.is_some() {
                answer.launch_url = None;
            }
            (
                StatusCode::OK,
                axum::Json(json!({
                    "contract_version": sw_contract::CONTRACT_VERSION,
                    "preview": answer,
                })),
            )
                .into_response()
        }
        Err(error) => {
            let refusal = refusal_of(&routes.daemon, error);
            errors::raw(StatusCode::UNPROCESSABLE_ENTITY, &refusal)
        }
    }
}

pub(crate) fn router(
    daemon: Daemon,
    preview_urls: Option<Arc<dyn PreviewUrls>>,
    view_policy: Option<Arc<dyn views::ContextViewPolicy>>,
) -> Router {
    let Some(preview_urls) = preview_urls else {
        return Router::new();
    };
    let state = Arc::new(Routes {
        daemon,
        preview_urls,
        view_policy,
    });
    Router::new()
        .route("/v1/preview/url", post(post_preview_url))
        .with_state(state)
}
