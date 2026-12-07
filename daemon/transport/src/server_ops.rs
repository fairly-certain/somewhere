//! Operation-response helpers extracted from [`crate::server`] to keep it within its
//! file-size limit.

use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde_json::{Map, Value, json};
use sw_core::{Daemon, OperationRead};
use sw_kernel::{Intent, Scope};

use crate::errors::unmapped;
use crate::routes::SubmitIntentResponse;
use crate::server::Transport;

impl Transport {
    /// The input schema digest the registry View names for a capability a loaded bundle
    /// provides.
    pub(crate) async fn loaded_schema(
        &self,
        capability: &sw_kernel::CapabilityName,
    ) -> Option<String> {
        let page = self
            .daemon
            .view(sw_kernel::ViewRequest {
                view: sw_kernel::describe::VIEW.into(),
                arguments: [("capability".to_owned(), capability.to_string())].into(),
                ..sw_kernel::ViewRequest::default()
            })
            .await
            .ok()?;
        page.rows
            .first()?
            .get("schema_in")?
            .as_str()
            .map(str::to_owned)
    }

    /// Applies bounded server-side output hydration to `read` when `max_bytes` is `Some`.
    pub(crate) async fn hydrate_if(&self, read: &mut OperationRead, max_bytes: Option<usize>) {
        if let Some(limit) = max_bytes {
            let _ = self.daemon.hydrate_operation_result(read, limit).await;
        }
    }

    /// The answer to a retry the authority cannot settle by key, because its receipt expired
    /// or it was accepted at an earlier epoch: 200 with the Operation and the dedupe outcome
    /// `reconciliation_required` in `Sw-Intent-Outcome`, as the Go daemon answers. The
    /// contract does not declare the header, so this answer is written here.
    pub(crate) async fn reconcile(
        &self,
        mut read: OperationRead,
        hydrate_max_bytes: Option<usize>,
    ) -> SubmitIntentResponse {
        self.hydrate_if(&mut read, hydrate_max_bytes).await;
        match self.wire(&read) {
            Ok(wire) => SubmitIntentResponse::Raw(Box::new(
                (
                    StatusCode::OK,
                    [("Sw-Intent-Outcome", "reconciliation_required")],
                    axum::Json(wire),
                )
                    .into_response(),
            )),
            Err(error) => SubmitIntentResponse::Raw(Box::new(unmapped(error))),
        }
    }
}

/// The detail of an intent conflict: the key, the Operation it names and both digests.
pub(crate) async fn intent_conflict(daemon: &Daemon, intent: &Intent) -> Map<String, Value> {
    let mut extra = Map::new();
    let Ok(Some(existing)) = daemon.by_key(Scope::of(intent), intent.key.clone()).await else {
        return extra;
    };
    let Ok(Some(read)) = daemon.operation(existing).await else {
        return extra;
    };
    let received = intent
        .payload_digest()
        .map(|d| d.to_string())
        .unwrap_or_default();
    extra.insert(
        "intent".into(),
        json!({
            "key": intent.key,
            "existing_operation": existing.to_string(),
            "existing_digest": read.record.payload_digest.to_string(),
            "received_digest": received,
        }),
    );
    extra
}
