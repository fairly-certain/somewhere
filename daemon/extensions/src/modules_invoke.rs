//! Subprocess and compiled bundle capability execution, including JSON-RPC `"reconcile"`
//! support for `EffectClass::ReconcilableWrite`.

use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_bundle::frame::{self as protocol, CallError, Detail, RpcError};
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::{
    Attempt, Await, CapabilityName, Checked, Code, Delegation, Disposition, EffectCall,
    EffectError, EffectFuture, Execute, Interacted, InteractionKind, InteractionReply,
    InteractionRequest, Observation, OperationId, Place, Reason, Receipt, Reconcilable, SecretPath,
    bundle, enter_wait_if_active, reason,
};

pub(crate) use crate::availability::now_instant;
use crate::availability::resolve_invoke_deadline;

use crate::compiled::{Answer, Call};
use crate::host::{self, Asked, Parked, Process, Supervision};
use crate::host_callbacks_cursor::{CancelOnDrop, register_active_call};
use crate::installed::Installed;
use crate::modules::{Behind, Modules, POLL, ProcessKey, failed};
use crate::modules_decl::{apply_spill, parse_reconcile_disposition};

/// JSON-RPC method invoked on a subprocess bundle to reconcile an interrupted
/// `EffectClass::ReconcilableWrite` attempt.
pub(crate) const RECONCILE_METHOD: &str = "reconcile";

/// A bundle capability's handler: its compiled code, or an invocation of its process.
#[derive(Debug)]
pub(crate) struct Invoke {
    pub(crate) modules: Weak<Modules>,
    pub(crate) digest: Digest<BundleKind>,
    pub(crate) bundle: String,
    pub(crate) capability: CapabilityName,
    pub(crate) timeout: Duration,
    pub(crate) during_effect: bool,
    /// A repeatable read, whose wait for a place is bounded by [`sw_bundle::limit::READ_WAIT`].
    pub(crate) read: bool,
    /// Effect class declared by the bundle manifest (`NonReplayable` / `ReconcilableWrite`
    /// map mid-effect subprocess death or timeout to `Code::OutcomeUnknown` for F192).
    pub(crate) effect: sw_kernel::EffectClass,
    pub(crate) spilled: Vec<String>,
}

impl Execute for Invoke {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(failed(
                reason::SW_EFFECT_FAILED,
                "a bundle's capability answers through interact",
            ))
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let attempt = *call.attempt;
        let operation = attempt.operation;
        let missing = call.missing.to_vec();
        let key = call.key.to_string();
        let capability = call.capability.clone();
        let arguments = call.arguments.clone();
        let accepted = call.accepted;
        let context = call.context.clone();
        let delegation = call.delegation.cloned();
        let authority = delegation.as_ref().map(|d| d.granted_by.to_string());
        let latest = latest.cloned();
        Box::pin(async move {
            let modules = self
                .modules
                .upgrade()
                .ok_or_else(|| failed(host::NOT_RUNNING, "the module host is gone"))?;
            let now = (modules.settings.now)();
            if let Some(first) = missing.first() {
                let on = bundle::ready_subject(first)
                    .map_err(|e| failed(reason::SW_EFFECT_FAILED, e.to_string()))?;
                return Ok(Interacted::Await(Await {
                    on,
                    until: now
                        .checked_add(SignedDuration::try_from(POLL).unwrap_or_default())
                        .unwrap_or(now),
                    purpose: Some(format!("requires {first}, which is not ready")),
                }));
            }
            let Some(offer) = modules.offered_read().get(&self.digest).cloned() else {
                return Err(failed(
                    host::NOT_RUNNING,
                    format!("{} is not offered", self.bundle),
                ));
            };
            let proc_key =
                ProcessKey::for_manifest(self.digest, &offer.manifest, &context, authority);
            let owned = Call {
                operation,
                key,
                capability,
                arguments,
                accepted,
                now,
                missing,
            };
            match &offer.code {
                Behind::Compiled { runs, .. } => {
                    if offer.holds() && !modules.compiled_running(&proc_key) {
                        return Err(failed(
                            host::NOT_RUNNING,
                            format!(
                                "{} is not running: its module was not started in this process",
                                self.bundle
                            ),
                        ));
                    }
                    let Some(runs) = runs.get(self.capability.as_str()) else {
                        return Err(failed(
                            host::NOT_RUNNING,
                            format!("{} has no code for {}", self.bundle, self.capability),
                        ));
                    };
                    match runs.run(owned).await? {
                        Answer::Done { output, summary } => {
                            Ok(Interacted::Checked(Checked { output, summary }))
                        }
                        Answer::Await(wait) => Ok(Interacted::Await(wait)),
                    }
                }
                Behind::Installed(installed) => {
                    let process = match modules.process(&proc_key) {
                        Some(p) => p,
                        None if offer.manifest.is_context_isolated()
                            && modules.has_any_running(&self.digest) =>
                        {
                            let _ = {
                                let _w =
                                    self.wait_stage(&modules, self.capability.as_str(), "start");
                                modules
                                    .start(proc_key.clone(), &offer, operation, None)
                                    .await
                            }?;
                            let started_proc = modules.process(&proc_key).ok_or_else(|| {
                                failed(
                                    host::NOT_RUNNING,
                                    format!(
                                        "{} has no process for context {}",
                                        installed.manifest.reference(),
                                        context.as_str()
                                    ),
                                )
                            })?;
                            if let Some(d) = delegation.clone()
                                && let Some(daemon) = modules.slot.get()
                                && let Ok(Some(read)) = daemon.operation(operation).await
                            {
                                *started_proc
                                    .bound_authority
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner) =
                                    Some((read.record.principal, d));
                            }
                            started_proc
                        }
                        None => {
                            if let Some(failure) = modules.last_failure(&self.bundle, &context) {
                                return Err(failed(
                                    host::NOT_RUNNING,
                                    format!(
                                        "{} did not start ({}): {}",
                                        installed.manifest.reference(),
                                        failure.reason,
                                        failure.detail
                                    ),
                                ));
                            }
                            return Err(failed(
                                host::NOT_RUNNING,
                                format!(
                                    "{} has no process: start its module",
                                    installed.manifest.reference()
                                ),
                            ));
                        }
                    };
                    self.invoke(
                        &modules, &process, installed, owned, attempt, delegation, &context, latest,
                    )
                    .await
                }
            }
        })
    }
}

impl Reconcilable for Invoke {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let attempt = *call.attempt;
        let operation = attempt.operation;
        let arguments = call.arguments.clone();
        let context = call.context.clone();
        let authority = call.delegation.map(|d| d.granted_by.to_string());
        Box::pin(async move {
            let unknown = |detail: Value| Disposition::Unknown {
                observation: Observation {
                    provider: self.bundle.clone(),
                    native: detail,
                },
            };
            let Some(modules) = self.modules.upgrade() else {
                return Ok(unknown(json!({"status": "host_gone"})));
            };
            let Some(offer) = modules.offered_read().get(&self.digest).cloned() else {
                return Ok(unknown(json!({"status": "not_offered"})));
            };
            let Behind::Installed(installed) = &offer.code else {
                return Ok(unknown(json!({"status": "compiled_reconcile_unsupported"})));
            };
            let proc_key =
                ProcessKey::for_manifest(self.digest, &offer.manifest, &context, authority);
            let Some(process) = modules.process(&proc_key) else {
                // Process died mid-write or is not running: never re-send a write.
                return Ok(unknown(json!({"status": "process_unavailable"})));
            };
            let now = (modules.settings.now)();
            let (deadline, deadline_at) = resolve_invoke_deadline(self.timeout, now);
            let permit_res = {
                let _w = self.wait_stage(&modules, RECONCILE_METHOD, "permit");
                process
                    .limit
                    .place(sw_bundle::limit::Calls::Verb, deadline)
                    .await
            };
            let Ok(_permit) = permit_res else {
                return Ok(unknown(json!({"status": "busy"})));
            };
            let params = json!({
                "operation": operation.to_string(),
                "attempt": {
                    "operation": attempt.operation.to_string(),
                    "restart": attempt.restart.get(),
                    "fence": attempt.fence.get(),
                },
                "capability": self.capability.as_str(),
                "arguments": arguments,
                "context": context.as_str(),
                "deadline": deadline_at.to_string(),
            });
            let answer = {
                let _w = self.wait_stage(&modules, RECONCILE_METHOD, "reconcile");
                tokio::time::timeout_at(deadline, process.conn.call(RECONCILE_METHOD, params)).await
            };
            match answer {
                Ok(Ok(val)) => Ok(parse_reconcile_disposition(
                    &self.bundle,
                    &installed.manifest.reference(),
                    operation,
                    &self.spilled,
                    val,
                )),
                Ok(Err(CallError::Ended(_))) => {
                    let exit = process.exited(host::STOP_GRACE).await;
                    Ok(unknown(json!({"status": "process_exited", "detail": exit})))
                }
                Ok(Err(CallError::Answered(err))) => Ok(unknown(json!({
                    "status": "rpc_error",
                    "code": err.code,
                    "message": err.message,
                }))),
                Ok(Err(other)) => Ok(unknown(json!({
                    "status": "call_error",
                    "detail": other.to_string(),
                }))),
                Err(_) => Ok(unknown(json!({"status": "timeout"}))),
            }
        })
    }
}

impl Invoke {
    fn wait_stage(&self, modules: &Modules, method: &str, stage: &str) -> sw_kernel::WaitGuard {
        enter_wait_if_active(&self.bundle, "capability", method, stage, || {
            (modules.settings.now)()
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke(
        &self,
        modules: &Arc<Modules>,
        process: &Arc<Process>,
        installed: &Installed,
        call: Call,
        attempt: Attempt,
        _delegation: Option<Delegation>,
        context: &sw_kernel::ContextId,
        latest: Option<InteractionReply>,
    ) -> Result<Interacted, EffectError> {
        let operation = call.operation;
        let parked = process
            .parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&operation);
        let (mut pending, mut asks, deadline, deadline_at, slot, call_token) = match parked {
            Some(parked) => {
                let attempt_key = latest.as_ref().map(|r| r.attempt.key()).unwrap_or_default();
                let answered = latest.as_ref().is_some_and(|r| r.answered);
                let outcome = if answered { "answered" } else { "failed" };
                let _ = process.conn.answer(
                    parked.ask,
                    Ok(json!({"outcome": outcome, "attempt": attempt_key})),
                );
                (
                    parked.call,
                    parked.asks,
                    parked.deadline,
                    parked.deadline_at,
                    parked.slot,
                    parked.call_token,
                )
            }
            None => {
                let began = now_instant();
                let (deadline, deadline_at) = resolve_invoke_deadline(self.timeout, call.now);
                let until = if self.read {
                    deadline.min(began + sw_bundle::limit::READ_WAIT)
                } else {
                    deadline
                };
                let slot = {
                    let _w = self.wait_stage(modules, self.capability.as_str(), "permit");
                    process
                        .limit
                        .slot(sw_bundle::limit::Calls::Verb, until)
                        .await
                }
                .map_err(|busy| {
                    failed(
                        host::BUSY,
                        format!(
                            "{} runs {} invocations at once, and {busy}; nothing ran",
                            installed.manifest.reference(),
                            process.limit.in_flight()
                        ),
                    )
                })?;
                let call_token = register_active_call(
                    modules,
                    process,
                    installed,
                    &self.bundle,
                    self.digest,
                    operation,
                    attempt,
                    context,
                    &slot,
                    deadline,
                )
                .await?;
                let (asks_tx, asks) = tokio::sync::mpsc::unbounded_channel();
                process
                    .asking
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(operation, asks_tx);
                let mut params = json!({
                    "operation": operation.to_string(),
                    "capability": self.capability.as_str(),
                    "arguments": call.arguments,
                    "pinned": {},
                    "deadline": deadline_at.to_string(),
                });
                if installed.manifest.manifest.host_protocol.max.get() >= 2 {
                    params["call_token"] = json!(call_token);
                }
                if installed.manifest.is_context_isolated()
                    || (!context.is_default()
                        && installed.manifest.manifest.host_protocol.max.get() >= 2)
                {
                    params["context"] = json!(context.as_str());
                }
                if let Some(settings) = modules.settings_for(&self.bundle, context) {
                    params["settings"] = settings;
                }
                let pending: std::pin::Pin<
                    Box<dyn Future<Output = Result<Value, CallError>> + Send>,
                > = Box::pin(process.conn.call(protocol::INVOKE, params));
                (pending, asks, deadline, deadline_at, slot, call_token)
            }
        };
        let mut guard = CancelOnDrop {
            conn: self.during_effect.then(|| process.conn.clone()),
            operation,
            process: Some(Arc::clone(process)),
            call_token: Some(call_token.clone()),
            slot: Some(Arc::clone(&slot)),
        };
        let outcome = {
            let _w = self.wait_stage(modules, self.capability.as_str(), "reply");
            tokio::time::timeout_at(deadline, async {
                loop {
                    tokio::select! {
                        answer = &mut pending => return Ok(answer),
                        asked = asks.recv() => {
                            let Some(asked) = asked else { continue };
                            match self.request(&asked, deadline_at, (modules.settings.now)()) {
                                Ok(request) => return Err((asked.id, request)),
                                Err(why) => {
                                    let _ = process.conn.answer(asked.id, Err(invalid(&why)));
                                }
                            }
                        }
                    }
                }
            })
            .await
        };
        match outcome {
            Ok(Ok(answer)) => {
                guard.disarm_cancel();
                drop(guard);
                self.answered(process, installed, operation, answer).await
            }
            Ok(Err((ask, request))) => {
                guard.disarm_all();
                let (resumed_tx, resumed_rx) = tokio::sync::oneshot::channel();
                process
                    .parked
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(
                        operation,
                        Parked {
                            call: pending,
                            asks,
                            ask,
                            deadline,
                            deadline_at,
                            slot,
                            call_token,
                            _resumed: resumed_tx,
                        },
                    );
                process.spawn_task(crate::parked::watch(
                    modules.me.clone(),
                    Arc::downgrade(process),
                    process.conn.clone(),
                    operation,
                    resumed_rx,
                ));
                Ok(Interacted::Ask(request))
            }
            Err(_) => {
                process.transition(Supervision::timed_out);
                drop(guard);
                let code = match self.effect {
                    sw_kernel::EffectClass::NonReplayable
                    | sw_kernel::EffectClass::ReconcilableWrite => Code::OutcomeUnknown,
                    sw_kernel::EffectClass::RepeatableRead
                    | sw_kernel::EffectClass::IdempotentWrite => Code::Failed,
                };
                Err(EffectError::new(
                    code,
                    host::TIMEOUT,
                    format!(
                        "{} of {} ran past its {} s timeout",
                        self.capability,
                        installed.manifest.reference(),
                        self.timeout.as_secs()
                    ),
                ))
            }
        }
    }

    fn request(
        &self,
        asked: &Asked,
        deadline_at: jiff::Timestamp,
        now: jiff::Timestamp,
    ) -> Result<InteractionRequest, String> {
        let p = &asked.params;
        let parse = |name: &str| serde_json::from_value::<Value>(p[name].clone()).ok();
        let kind: InteractionKind = parse("kind")
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or("an ask names a kind the contract has")?;
        let place: Place = parse("place")
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or("an ask names a place the contract has")?;
        let secret_path: SecretPath = parse("secret_path")
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or("an ask names its secret path")?;
        if secret_path.carries_code()
            || matches!(kind, InteractionKind::Input | InteractionKind::Select)
        {
            return Err("an ask's answer carries no value: its kind is the person acting".into());
        }
        let remaining = Duration::try_from(deadline_at.duration_since(now)).unwrap_or_default();
        let asked_for = Duration::from_secs(p["expiry_seconds"].as_u64().unwrap_or(300));
        Ok(InteractionRequest {
            kind,
            subject: p["subject"].as_str().unwrap_or_default().to_owned(),
            account: p["account"]
                .as_str()
                .filter(|a| !a.is_empty())
                .map(str::to_owned),
            purpose: p["purpose"].as_str().unwrap_or_default().to_owned(),
            place,
            consumer: None,
            secret_path,
            request: None,
            expiry: SignedDuration::try_from(asked_for.min(remaining)).unwrap_or_default(),
            check: None,
        })
    }

    async fn answered(
        &self,
        process: &Process,
        installed: &Installed,
        operation: OperationId,
        answer: Result<Value, CallError>,
    ) -> Result<Interacted, EffectError> {
        let reference = installed.manifest.reference();
        match answer {
            Ok(result) => {
                process.transition(Supervision::served);
                let mut output = result["data"].as_object().cloned().unwrap_or_default();
                apply_spill(&mut output, &result, &self.spilled);
                Ok(Interacted::Done(Receipt {
                    provider: self.bundle.clone(),
                    native: json!({"operation": operation.to_string(), "bundle": reference}),
                    output,
                    summary: result["summary"].as_str().unwrap_or_default().to_owned(),
                    resource_generation: None,
                }))
            }
            Err(CallError::Answered(error)) => Err(typed(&error)),
            Err(CallError::Ended(ended)) => {
                let exit = process.exited(host::STOP_GRACE).await;
                let reason = if ended.violated() {
                    host::PROTOCOL
                } else {
                    host::EXITED
                };
                let code = match self.effect {
                    sw_kernel::EffectClass::NonReplayable
                    | sw_kernel::EffectClass::ReconcilableWrite => Code::OutcomeUnknown,
                    sw_kernel::EffectClass::RepeatableRead
                    | sw_kernel::EffectClass::IdempotentWrite => Code::Failed,
                };
                Err(EffectError::new(
                    code,
                    reason,
                    format!(
                        "{reference}'s process ended while it ran {}: {exit}",
                        self.capability
                    ),
                ))
            }
            Err(e) => Err(failed(host::PROTOCOL, format!("{reference}: {e}"))),
        }
    }
}

fn typed(error: &RpcError) -> EffectError {
    match &error.data {
        Some(detail) => {
            let code = serde_json::from_value::<Code>(json!(detail.code)).unwrap_or(Code::Failed);
            let mut e = EffectError::new(
                code,
                Reason::read(detail.reason.clone()),
                detail.message.clone(),
            );
            if let Some(hint) = &detail.hint {
                e.chain.push(hint.clone());
            }
            e
        }
        None => failed(host::PROTOCOL, error.message.clone()),
    }
}

pub(crate) fn invalid(why: &str) -> RpcError {
    RpcError {
        code: protocol::FAILED,
        message: why.to_owned(),
        data: Some(Box::new(Detail {
            code: "failed".into(),
            reason: host::ASK_INVALID.to_string(),
            message: why.to_owned(),
            ..Detail::default()
        })),
    }
}
