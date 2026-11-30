//! Bundle Protocol 2 durable consumer-cursor callbacks (`host.cursor.read`, `host.cursor.ack`),
//! invocation cleanup guard (`CancelOnDrop`), and host-callback RPC error helpers.

use std::sync::{Arc, PoisonError};

use serde_json::{Value, json};
use sw_bundle::frame::{self as protocol, Detail, RpcError};
use sw_bundle::host_wire::{
    HostCursorAckRequest, HostCursorAckResponse, HostCursorReadRequest, HostCursorReadResponse,
    HostInvokeResponse,
};
use sw_bundle::limit::Slot;
use sw_core::{CoreError, Daemon};
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{
    Attempt, Code, ContextId, IntentKey, OperationId, OperationIntent, Principal, Reason,
    Submitted, reason,
};

use crate::host::{self, Process};
use crate::host_callbacks::{
    ActiveCall, CallbackKind, check_no_spoof, mint_call_token, resolve_authority,
};
use crate::installed::Installed;
use crate::modules::{Modules, ProcessKey};

/// A subprocess callback tried to read a View, invoke a capability, spoof authority, or
/// violate the leaf write-Lease rule outside its manifest's `host_permissions`.
pub(crate) const HOST_PERMISSION_DENIED: Reason = Reason::new("SW_HOST_PERMISSION_DENIED");

/// What a process is asked: an ask it raised, waiting for its Operation's answer.
#[derive(Debug)]
pub(crate) struct Asked {
    pub(crate) id: i64,
    pub(crate) params: Value,
}

/// Sends a cancel for the invocation of an Operation when its future is dropped mid-call,
/// and cleans up the invocation's active authority token and concurrency slot unless
/// transferred into [`crate::host::Parked`].
pub(crate) struct CancelOnDrop {
    pub(crate) conn: Option<protocol::Conn>,
    pub(crate) operation: OperationId,
    pub(crate) process: Option<Arc<Process>>,
    pub(crate) call_token: Option<String>,
    pub(crate) slot: Option<Arc<Slot>>,
}

impl CancelOnDrop {
    pub(crate) fn disarm_cancel(&mut self) {
        self.conn = None;
    }

    pub(crate) fn disarm_all(&mut self) {
        self.conn = None;
        self.process = None;
        self.call_token = None;
        self.slot = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = conn.notify(
                protocol::CANCEL,
                json!({"operation": self.operation.to_string()}),
            );
        }
        if let Some(process) = self.process.take() {
            process
                .asking
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.operation);
            if let Some(token) = self.call_token.take() {
                process
                    .active_calls
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&token);
            }
        }
        if let Some(slot) = self.slot.take() {
            slot.release();
        }
    }
}

/// Mints a per-invocation `call_token` and registers its host-bound [`ActiveCall`] on `process`.
/// Fails closed if the daemon slot or Operation record is unavailable (never falls back to
/// `Principal::Daemon`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn register_active_call(
    modules: &Modules,
    process: &Process,
    installed: &Installed,
    bundle: &str,
    digest: Digest<BundleKind>,
    operation: OperationId,
    attempt: Attempt,
    context: &ContextId,
    slot: &Arc<Slot>,
    deadline: tokio::time::Instant,
) -> Result<String, sw_kernel::EffectError> {
    let daemon = modules.slot.get().ok_or_else(|| {
        crate::modules::failed(
            host::NOT_RUNNING,
            "the daemon is not open to bind invocation authority",
        )
    })?;
    let epoch = daemon.info().epoch.get();
    let read = daemon
        .operation(operation)
        .await
        .map_err(|e| {
            crate::modules::failed(
                host::NOT_RUNNING,
                format!("could not read operation {operation} to bind invocation authority: {e}"),
            )
        })?
        .ok_or_else(|| {
            crate::modules::failed(
                host::NOT_RUNNING,
                format!(
                    "operation {operation} is not recorded; refusing to bind invocation authority"
                ),
            )
        })?;
    let call_token = mint_call_token();
    process
        .active_calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            call_token.clone(),
            Arc::new(ActiveCall {
                session_epoch: epoch,
                parent_op: operation,
                attempt,
                context: context.clone(),
                principal: read.record.principal,
                delegation: read.record.delegation,
                bundle_id: bundle.to_owned(),
                bundle_digest: digest,
                host_permissions: installed
                    .manifest
                    .host_permissions()
                    .cloned()
                    .unwrap_or_default(),
                slot: Arc::clone(slot),
                deadline,
            }),
        );
    Ok(call_token)
}

pub(crate) async fn handle_cursor_read(
    modules: &Modules,
    process: &Process,
    key: &ProcessKey,
    bundle: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let req: HostCursorReadRequest = serde_json::from_value(params).map_err(|e| {
        typed_error(
            "failed",
            reason::SW_ARGUMENTS_INVALID,
            format!("invalid host.cursor.read params: {e}"),
            None,
        )
    })?;
    let daemon = modules.slot.get().ok_or_else(|| {
        typed_error(
            "failed",
            host::NOT_RUNNING,
            "the daemon is not open for host callbacks",
            None,
        )
    })?;
    let auth = resolve_authority(
        modules,
        daemon,
        process,
        key,
        bundle,
        req.call_token.as_deref(),
        CallbackKind::Cursor,
    )?;
    check_no_spoof(&auth.context, None, req.context.as_deref(), None)?;
    let stored = daemon
        .read_consumer_cursor(
            auth.context.clone(),
            auth.bundle_id.clone(),
            req.stream.clone(),
        )
        .await
        .map_err(core_error_to_rpc)?;
    let response = match stored {
        Some(c) => HostCursorReadResponse {
            context: c.context.to_string(),
            bundle: c.bundle,
            stream: c.stream,
            seq: c.seq,
            cursor: c.cursor,
            updated_at: Some(c.updated_at.to_string()),
        },
        None => HostCursorReadResponse {
            context: auth.context.to_string(),
            bundle: auth.bundle_id,
            stream: req.stream,
            seq: 0,
            cursor: None,
            updated_at: None,
        },
    };
    serde_json::to_value(&response).map_err(|e| {
        typed_error(
            "failed",
            host::PROTOCOL,
            format!("encoding HostCursorReadResponse: {e}"),
            None,
        )
    })
}

pub(crate) async fn handle_cursor_ack(
    modules: &Modules,
    process: &Process,
    key: &ProcessKey,
    bundle: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let req: HostCursorAckRequest = serde_json::from_value(params).map_err(|e| {
        typed_error(
            "failed",
            reason::SW_ARGUMENTS_INVALID,
            format!("invalid host.cursor.ack params: {e}"),
            None,
        )
    })?;
    let daemon = modules.slot.get().ok_or_else(|| {
        typed_error(
            "failed",
            host::NOT_RUNNING,
            "the daemon is not open for host callbacks",
            None,
        )
    })?;
    let auth = resolve_authority(
        modules,
        daemon,
        process,
        key,
        bundle,
        req.call_token.as_deref(),
        CallbackKind::Cursor,
    )?;
    check_no_spoof(&auth.context, None, req.context.as_deref(), None)?;
    let saved = daemon
        .ack_consumer_cursor(
            auth.context,
            auth.bundle_id,
            req.stream,
            req.seq,
            req.cursor,
            req.reset,
        )
        .await
        .map_err(core_error_to_rpc)?;
    let response = HostCursorAckResponse {
        context: saved.context.to_string(),
        bundle: saved.bundle,
        stream: saved.stream,
        seq: saved.seq,
        cursor: saved.cursor,
        updated_at: saved.updated_at.to_string(),
    };
    serde_json::to_value(&response).map_err(|e| {
        typed_error(
            "failed",
            host::PROTOCOL,
            format!("encoding HostCursorAckResponse: {e}"),
            None,
        )
    })
}

/// Delivers a `kernel.operation.note.v1` OperationIntent on behalf of an authorized bundle
/// process, enforcing same-Context target isolation before calling [`Daemon::deliver`].
pub(crate) async fn deliver_note_invoke(
    daemon: &Daemon,
    context: &ContextId,
    principal: Principal,
    intent_key: IntentKey,
    arguments: &Value,
) -> Result<Value, RpcError> {
    let op_str = arguments
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            typed_error(
                "failed",
                reason::SW_INTENT_ARGUMENTS,
                "kernel.operation.note.v1 requires a string `operation` argument",
                None,
            )
        })?;
    let target_op: OperationId = op_str.parse().map_err(|e| {
        typed_error(
            "failed",
            reason::SW_INTENT_ARGUMENTS,
            format!("invalid target operation {op_str:?}: {e}"),
            None,
        )
    })?;
    let text = arguments
        .get("text")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty() && s.len() <= 2048)
        .ok_or_else(|| {
            typed_error(
                "failed",
                reason::SW_INTENT_ARGUMENTS,
                "kernel.operation.note.v1 requires a non-empty `text` argument <= 2048 bytes",
                None,
            )
        })?;
    let target = daemon
        .operation(target_op)
        .await
        .map_err(core_error_to_rpc)?
        .filter(|read| read.record.context == *context)
        .ok_or_else(|| {
            typed_error(
                "refused",
                reason::SW_OPERATION_UNKNOWN,
                format!("operation {target_op} is not present in context {context}"),
                None,
            )
        })?;
    let revision: u32 = match arguments.get("revision") {
        None | Some(Value::Null) => target.record.notes,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                typed_error(
                    "failed",
                    reason::SW_INTENT_ARGUMENTS,
                    "kernel.operation.note.v1 `revision` must be a non-negative 32-bit integer",
                    None,
                )
            })?,
    };
    let submitted = daemon
        .deliver(
            target_op,
            OperationIntent::Note {
                key: intent_key,
                text,
                revision,
            },
            principal,
        )
        .await
        .map_err(core_error_to_rpc)?;
    let (operation, existing) = match submitted {
        Submitted::Delivered { operation } => (operation, false),
        Submitted::Existing { operation } => (operation, true),
        other => {
            return Err(typed_error(
                "failed",
                reason::SW_EFFECT_FAILED,
                format!("unexpected note delivery outcome: {other:?}"),
                None,
            ));
        }
    };
    let response = HostInvokeResponse {
        operation,
        state: "succeeded".into(),
        existing,
        summary: Some("note recorded".into()),
        output: None,
        error: None,
    };
    serde_json::to_value(&response).map_err(|e| {
        typed_error(
            "failed",
            host::PROTOCOL,
            format!("encoding HostInvokeResponse: {e}"),
            None,
        )
    })
}

pub(crate) fn permission_denied(message: impl Into<String>) -> RpcError {
    typed_error(
        "refused",
        HOST_PERMISSION_DENIED,
        message,
        Some(
            "Read the modules View for the bundle's declared host_permissions; add the required view or capability to the manifest and install it again."
                .into(),
        ),
    )
}

pub(crate) fn typed_error(
    code: &str,
    reason: Reason,
    message: impl Into<String>,
    hint: Option<String>,
) -> RpcError {
    let message = message.into();
    RpcError {
        code: protocol::FAILED,
        message: message.clone(),
        data: Some(Box::new(Detail {
            code: code.to_owned(),
            reason: reason.to_string(),
            message,
            hint,
            ..Detail::default()
        })),
    }
}

pub(crate) fn code_text(code: Code) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "failed".into())
}

pub(crate) fn core_error_to_rpc(error: CoreError) -> RpcError {
    match error {
        CoreError::Refused(refusal) => RpcError {
            code: protocol::FAILED,
            message: refusal.message.clone(),
            data: Some(Box::new(Detail {
                code: code_text(refusal.code),
                reason: refusal.reason.to_string(),
                message: refusal.message,
                hint: refusal.hint,
                ..Detail::default()
            })),
        },
        CoreError::Failed { reason, message } => RpcError {
            code: protocol::FAILED,
            message: message.clone(),
            data: Some(Box::new(Detail {
                code: "failed".into(),
                reason,
                message,
                ..Detail::default()
            })),
        },
    }
}
