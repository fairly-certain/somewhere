//! Host-callback support methods on [`Daemon`]: durable monotonic consumer cursors
//! (`host.cursor.read` / `host.cursor.ack`) and leaf write-Lease checks for `host.invoke`.

use serde_json::Value;
use sw_kernel::{
    CapabilityName, ConsumerCursor, ContextId, NotificationRule, OperationId, Principal, ViewDecl,
};

use crate::daemon::Daemon;
use crate::error::{CoreError, from_kernel};

impl Daemon {
    /// Reads the durable monotonic consumer cursor for `(context, bundle, stream)`.
    pub async fn read_consumer_cursor(
        &self,
        context: ContextId,
        bundle: String,
        stream: String,
    ) -> Result<Option<ConsumerCursor>, CoreError> {
        self.call(move |kernel, _| kernel.read_consumer_cursor(&context, &bundle, &stream))
            .await?
            .map_err(from_kernel)
    }

    /// Atomically advances the durable monotonic consumer cursor for `(context, bundle, stream)`
    /// to `seq`, refusing regressions unless `reset` is `true`.
    pub async fn ack_consumer_cursor(
        &self,
        context: ContextId,
        bundle: String,
        stream: String,
        seq: u64,
        cursor: Option<String>,
        reset: bool,
    ) -> Result<ConsumerCursor, CoreError> {
        let outcome = self
            .call(move |kernel, now| {
                kernel.ack_consumer_cursor(&context, &bundle, &stream, seq, cursor, reset, now)
            })
            .await?
            .map_err(from_kernel)?;
        outcome.map_err(|r| self.refused(r))
    }

    /// Enforces the leaf write-Lease rule before a subprocess `host.invoke` submits an
    /// effectful child capability under `parent`.
    pub async fn check_host_invoke_lease(
        &self,
        parent: OperationId,
        capability: CapabilityName,
        arguments: Value,
        context: ContextId,
        principal: Principal,
    ) -> Result<(), String> {
        self.call(move |kernel, _| {
            kernel.check_host_invoke_lease(parent, &capability, &arguments, &context, &principal)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Registers or replaces a declarative `FoldSpec` View on the live kernel (e.g. during
    /// `kernel.module.upgrade.v1`).
    pub async fn upsert_view(&self, decl: ViewDecl) -> Result<(), CoreError> {
        self.call(move |kernel, _| kernel.upsert_view(decl))
            .await?
            .map_err(from_kernel)
    }

    /// Registers or replaces declarative notification rules on the live kernel (e.g. during
    /// `kernel.module.upgrade.v1`).
    pub async fn upsert_notification_rules(
        &self,
        rules: Vec<NotificationRule>,
    ) -> Result<(), CoreError> {
        self.call(move |kernel, _| kernel.upsert_notification_rules(rules))
            .await?
            .map_err(from_kernel)
    }

    /// Atomically replaces every `FoldSpec` View and [`NotificationRule`] owned by `bundle`
    /// on the live kernel, removing any Views or rules dropped by the upgraded generation.
    pub async fn replace_bundle_declarations(
        &self,
        bundle: String,
        views: Vec<ViewDecl>,
        rules: Vec<NotificationRule>,
    ) -> Result<(), CoreError> {
        self.call(move |kernel, _| kernel.replace_bundle_declarations(&bundle, views, rules))
            .await?
            .map_err(from_kernel)
    }
}
