//! Async, deadlock-free Bundle Protocol 2 host callbacks: `host.view`, `host.invoke`,
//! `host.cursor.read`, and `host.cursor.ack`.
//!
//! All host callbacks are dispatched off `supervise()`'s `tokio::select!` loop via
//! `modules.spawn_task(...)` so a subprocess can issue concurrent or nested callbacks while
//! the supervisor keeps servicing frames. Authority is strictly bound to an unforgeable
//! per-invocation `call_token` (or the supervised `ProcessKey` for background observers with
//! no active invocation), intersected with `Manifest.host_permissions`, and `host.invoke`
//! suspends the caller's concurrency [`Slot`] before awaiting child settlement so
//! `limits.in_flight = 1` bundles never self-deadlock.

use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use serde_json::{Value, json};
use sw_bundle::frame::{self as protocol, Detail, Incoming, RpcError};
use sw_bundle::host_wire::{HostInvokeRequest, HostInvokeResponse, HostViewRequest};
use sw_bundle::limit::Slot;
use sw_core::Daemon;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{
    Attempt, Budget, CapabilityName, ContextId, Delegation, IdSource, Intent, IntentKey,
    OperationId, Principal, RngIds, Submitted, ViewRequest, reason,
};

use crate::host::{self, Process};
use crate::host_callbacks_cursor::{
    code_text, core_error_to_rpc, handle_cursor_ack, handle_cursor_read, permission_denied,
    typed_error,
};
use crate::manifest_ext::HostPermissions;
use crate::modules::{Modules, ProcessKey};
use crate::modules_invoke::now_instant;

/// Default settlement wait ceiling for background-observer `host.invoke` calls that specify
/// no `timeout_ms`.
const DEFAULT_WAIT: Duration = Duration::from_secs(60);

/// Authority and concurrency slot bound to one live capability invocation on a subprocess.
#[derive(Debug)]
pub(crate) struct ActiveCall {
    pub(crate) session_epoch: u64,
    pub(crate) parent_op: OperationId,
    pub(crate) attempt: Attempt,
    pub(crate) context: ContextId,
    pub(crate) principal: Principal,
    pub(crate) delegation: Option<Delegation>,
    pub(crate) bundle_id: String,
    pub(crate) bundle_digest: Digest<BundleKind>,
    pub(crate) host_permissions: HostPermissions,
    pub(crate) slot: Arc<Slot>,
    pub(crate) deadline: tokio::time::Instant,
}

/// Resolved host-callback authority: either invocation-scoped (from a verified `call_token`)
/// or background-observer-scoped (from the supervised `ProcessKey`).
pub(crate) struct BoundAuthority {
    pub(crate) context: ContextId,
    pub(crate) principal: Principal,
    pub(crate) delegation: Option<Delegation>,
    pub(crate) parent_op: Option<OperationId>,
    pub(crate) bundle_id: String,
    pub(crate) host_permissions: HostPermissions,
    pub(crate) slot: Option<Arc<Slot>>,
    pub(crate) deadline: Option<tokio::time::Instant>,
}

/// Mints an unforgeable 256-bit OS-CSPRNG invocation authority handle.
pub(crate) fn mint_call_token() -> String {
    let mut rng = RngIds::from_system();
    let hi = rng.random();
    let lo = rng.random();
    format!("ct_{hi:032x}{lo:032x}")
}

/// Dispatches Protocol 2 host-callback methods (`host.view`, `host.invoke`,
/// `host.cursor.read`, `host.cursor.ack`) asynchronously onto `modules.spawn_task(...)`
/// without ever awaiting inside `supervise()`. Returns `true` if `request` was a host
/// callback and has been taken for async handling.
pub(crate) fn dispatch(
    modules: &Weak<Modules>,
    process: &Arc<Process>,
    key: &ProcessKey,
    bundle: &str,
    request: &Incoming,
) -> bool {
    let method = request.method.as_str();
    if !matches!(
        method,
        protocol::HOST_VIEW
            | protocol::HOST_INVOKE
            | protocol::HOST_CURSOR_READ
            | protocol::HOST_CURSOR_ACK
    ) {
        return false;
    }
    let Some(modules_arc) = modules.upgrade() else {
        let _ = process.conn.answer(
            request.id,
            Err(typed_error(
                "failed",
                host::NOT_RUNNING,
                "the module host is gone",
                None,
            )),
        );
        return true;
    };
    let process = Arc::clone(process);
    let key = key.clone();
    let bundle = bundle.to_owned();
    let request = request.clone();
    let modules_task = Arc::clone(&modules_arc);
    modules_arc.spawn_task(async move {
        let answer = match request.method.as_str() {
            protocol::HOST_VIEW => {
                handle_view(&modules_task, &process, &key, &bundle, request.params).await
            }
            protocol::HOST_INVOKE => {
                handle_invoke(&modules_task, &process, &key, &bundle, request.params).await
            }
            protocol::HOST_CURSOR_READ => {
                handle_cursor_read(&modules_task, &process, &key, &bundle, request.params).await
            }
            protocol::HOST_CURSOR_ACK => {
                handle_cursor_ack(&modules_task, &process, &key, &bundle, request.params).await
            }
            other => Err(RpcError {
                code: protocol::METHOD_NOT_FOUND,
                message: format!("{other} is not served by this host"),
                data: None,
            }),
        };
        let was_ok = answer.is_ok();
        if let Err(err) = process.conn.answer(request.id, answer)
            && was_ok
        {
            let _ = process.conn.answer(
                request.id,
                Err(RpcError {
                    code: -32603,
                    message: format!("host callback response failed to frame: {err}"),
                    data: None,
                }),
            );
        }
    });
    true
}

/// Non-daemon principal assigned to background bundle callbacks when no active invocation
/// `call_token` or bound delegated authority is in scope. Never matches `dmn_*` policy rules.
pub(crate) fn background_bundle_principal(bundle: &str) -> Principal {
    Principal::Agent {
        harness: "bundle".into(),
        run: bundle.to_owned(),
    }
}

/// Which host callback surface is resolving caller authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CallbackKind {
    View,
    Invoke,
    Cursor,
}

pub(crate) fn resolve_authority(
    modules: &Modules,
    daemon: &Daemon,
    process: &Process,
    key: &ProcessKey,
    bundle: &str,
    call_token: Option<&str>,
    kind: CallbackKind,
) -> Result<BoundAuthority, RpcError> {
    let active = process
        .active_calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(token) = call_token {
        let Some(call) = active.get(token).cloned() else {
            return Err(permission_denied(
                "invalid or expired call_token: authority must come from an active host invocation",
            ));
        };
        if call.bundle_digest != key.digest
            || call.session_epoch != daemon.info().epoch.get()
            || call.attempt.operation != call.parent_op
        {
            return Err(permission_denied(
                "call_token does not match this process generation or daemon epoch",
            ));
        }
        return Ok(BoundAuthority {
            context: call.context.clone(),
            principal: call.principal.clone(),
            delegation: call.delegation.clone(),
            parent_op: Some(call.parent_op),
            bundle_id: call.bundle_id.clone(),
            host_permissions: call.host_permissions.clone(),
            slot: Some(Arc::clone(&call.slot)),
            deadline: Some(call.deadline),
        });
    }
    if !matches!(kind, CallbackKind::Cursor) && !active.is_empty() {
        return Err(permission_denied(
            "call_token is required on host.view / host.invoke during an active invocation",
        ));
    }
    drop(active);
    let context = key.context.clone().unwrap_or_default();
    let (host_permissions, is_untrusted) = {
        let offered = modules.offered_read();
        match offered.get(&key.digest) {
            Some(offer) => {
                let untrusted = matches!(
                    &offer.code,
                    crate::modules::Behind::Installed(inst)
                        if inst.trust == crate::installed::Trust::Untrusted
                );
                (
                    offer
                        .manifest
                        .host_permissions()
                        .cloned()
                        .unwrap_or_default(),
                    untrusted,
                )
            }
            None => (HostPermissions::default(), true),
        }
    };
    if matches!(kind, CallbackKind::Invoke) && is_untrusted {
        return Err(permission_denied(format!(
            "untrusted (Tier 2) bundle {bundle} may not invoke host capabilities without an active call_token"
        )));
    }
    let bound = process
        .bound_authority
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let (principal, delegation) = match bound {
        Some((principal, delegation)) => (principal, Some(delegation)),
        None if key.authority.is_some() => {
            return Err(permission_denied(
                "delegated bundle process has no bound authority for background callback",
            ));
        }
        None => (background_bundle_principal(bundle), None),
    };
    Ok(BoundAuthority {
        context,
        principal,
        delegation,
        parent_op: None,
        bundle_id: bundle.to_owned(),
        host_permissions,
        slot: None,
        deadline: None,
    })
}

pub(crate) fn check_no_spoof(
    bound_context: &ContextId,
    bound_principal: Option<&Principal>,
    supplied_context: Option<&str>,
    supplied_principal: Option<&str>,
) -> Result<(), RpcError> {
    if let Some(ctx) = supplied_context
        && ctx != bound_context.as_str()
    {
        return Err(permission_denied(format!(
            "cannot override bound context {:?} with {ctx:?}",
            bound_context.as_str()
        )));
    }
    if let (Some(bound), Some(supplied)) = (bound_principal, supplied_principal)
        && supplied != bound.to_string()
    {
        return Err(permission_denied(format!(
            "cannot override bound principal {:?} with {supplied:?}",
            bound.to_string()
        )));
    }
    Ok(())
}

async fn handle_view(
    modules: &Modules,
    process: &Process,
    key: &ProcessKey,
    bundle: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let req: HostViewRequest = serde_json::from_value(params).map_err(|e| {
        typed_error(
            "failed",
            reason::SW_ARGUMENTS_INVALID,
            format!("invalid host.view params: {e}"),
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
        CallbackKind::View,
    )?;
    check_no_spoof(
        &auth.context,
        Some(&auth.principal),
        req.context.as_deref(),
        req.principal.as_deref(),
    )?;
    if !auth.host_permissions.views.iter().any(|v| v == &req.view) {
        return Err(permission_denied(format!(
            "bundle {} is not permitted to read host View {:?} (undeclared in host_permissions.views)",
            auth.bundle_id, req.view
        )));
    }
    let page = daemon
        .view(ViewRequest {
            view: req.view,
            operation: req.operation,
            budget: Budget {
                rows: req.rows,
                bytes: req.bytes,
            },
            offset: req.offset,
            principal: Some(auth.principal),
            delegation: auth.delegation,
            arguments: req.arguments,
            context: auth.context,
        })
        .await
        .map_err(core_error_to_rpc)?;
    serde_json::to_value(&page).map_err(|e| {
        typed_error(
            "failed",
            host::PROTOCOL,
            format!("encoding ViewPage: {e}"),
            None,
        )
    })
}

async fn handle_invoke(
    modules: &Modules,
    process: &Process,
    key: &ProcessKey,
    bundle: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let req: HostInvokeRequest = serde_json::from_value(params).map_err(|e| {
        typed_error(
            "failed",
            reason::SW_ARGUMENTS_INVALID,
            format!("invalid host.invoke params: {e}"),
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
        CallbackKind::Invoke,
    )?;
    check_no_spoof(
        &auth.context,
        Some(&auth.principal),
        req.context.as_deref(),
        req.principal.as_deref(),
    )?;
    if !auth
        .host_permissions
        .capabilities
        .iter()
        .any(|c| c == &req.capability)
    {
        return Err(permission_denied(format!(
            "bundle {} is not permitted to invoke capability {:?} (undeclared in host_permissions.capabilities)",
            auth.bundle_id, req.capability
        )));
    }
    let capability = CapabilityName::new(&req.capability)
        .map_err(|e| typed_error("failed", reason::SW_ARGUMENTS_INVALID, e.to_string(), None))?;
    let intent_key = IntentKey::new(req.key)
        .map_err(|e| typed_error("failed", reason::SW_ARGUMENTS_INVALID, e.to_string(), None))?;
    let arguments = if req.arguments.is_null() {
        json!({})
    } else {
        req.arguments
    };
    if capability.as_str() == sw_kernel::describe::NOTE {
        return crate::host_callbacks_cursor::deliver_note_invoke(
            daemon,
            &auth.context,
            auth.principal,
            intent_key,
            &arguments,
        )
        .await;
    }
    if let Some(parent) = auth.parent_op
        && let Err(why) = daemon
            .check_host_invoke_lease(
                parent,
                capability.clone(),
                arguments.clone(),
                auth.context.clone(),
                auth.principal.clone(),
            )
            .await
    {
        return Err(permission_denied(why));
    }

    // Suspend the caller's concurrency place BEFORE submitting and awaiting the child so
    // `limits.in_flight = 1` bundles calling sibling/recursive capabilities never deadlock.
    let suspended = auth.slot.as_ref().map(Slot::suspend);
    let wait_deadline = {
        let base = auth
            .deadline
            .unwrap_or_else(|| now_instant() + DEFAULT_WAIT);
        match req.timeout_ms {
            Some(ms) => base.min(now_instant() + Duration::from_millis(ms.max(1))),
            None => base,
        }
    };

    let outcome = submit_and_maybe_wait(
        daemon,
        Intent {
            principal: auth.principal,
            delegation: auth.delegation,
            parent: auth.parent_op,
            key: intent_key,
            capability,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: auth.context,
        },
        req.wait,
        wait_deadline,
    )
    .await;

    if let Some(suspended) = suspended {
        let resume_until = auth
            .deadline
            .unwrap_or_else(|| now_instant() + DEFAULT_WAIT);
        if let Err(busy) = suspended.resume(resume_until).await {
            return Err(typed_error(
                "failed",
                host::BUSY,
                format!("could not re-acquire invocation slot after host.invoke: {busy}"),
                None,
            ));
        }
    }

    let response = outcome?;
    serde_json::to_value(&response).map_err(|e| {
        typed_error(
            "failed",
            host::PROTOCOL,
            format!("encoding HostInvokeResponse: {e}"),
            None,
        )
    })
}

async fn submit_and_maybe_wait(
    daemon: &Daemon,
    intent: Intent,
    wait: bool,
    deadline: tokio::time::Instant,
) -> Result<HostInvokeResponse, RpcError> {
    let mut changes = daemon.feed().changes();
    let submitted = daemon.submit(intent).await.map_err(core_error_to_rpc)?;
    let (operation, existing) = match submitted {
        Submitted::Accepted { operation, .. } | Submitted::Asked { operation, .. } => {
            (operation, false)
        }
        Submitted::Existing { operation } => (operation, true),
        other => {
            return Err(typed_error(
                "failed",
                reason::SW_EFFECT_FAILED,
                format!("unexpected submit outcome: {other:?}"),
                None,
            ));
        }
    };
    if !wait {
        let state = daemon
            .operation(operation)
            .await
            .map_err(core_error_to_rpc)?
            .map_or_else(|| "accepted".into(), |r| r.record.state.as_str().to_owned());
        return Ok(HostInvokeResponse {
            operation,
            state,
            existing,
            summary: None,
            output: None,
            error: None,
        });
    }
    let settled = tokio::time::timeout_at(deadline, async {
        loop {
            changes.borrow_and_update();
            if let Some(read) = daemon
                .operation(operation)
                .await
                .map_err(core_error_to_rpc)?
                && read.record.settled()
            {
                return Ok(read);
            }
            if daemon.feed().is_closed() || changes.changed().await.is_err() {
                if let Some(read) = daemon
                    .operation(operation)
                    .await
                    .map_err(core_error_to_rpc)?
                    && read.record.settled()
                {
                    return Ok(read);
                }
                return Err(typed_error(
                    "failed",
                    host::NOT_RUNNING,
                    format!("{operation} did not settle before daemon stopped"),
                    None,
                ));
            }
        }
    })
    .await;
    let read = match settled {
        Ok(res) => res?,
        Err(_) => {
            return Err(typed_error(
                "failed",
                host::TIMEOUT,
                format!("child operation {operation} did not settle before deadline"),
                None,
            ));
        }
    };
    let result = read.record.result.as_ref();
    let summary = result.map(|r| r.summary.clone());
    let output = result.map(|r| Value::Object(r.output.clone()));
    let error = result.and_then(|r| r.error.as_ref()).map(|e| Detail {
        code: code_text(e.code),
        reason: e.reason.to_string(),
        message: e.message.clone(),
        hint: e.chain.first().cloned(),
        ..Detail::default()
    });
    Ok(HostInvokeResponse {
        operation,
        state: read.record.state.as_str().to_owned(),
        existing,
        summary,
        output,
        error,
    })
}
