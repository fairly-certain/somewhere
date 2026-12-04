//! Root Intents and the Operation Intents a client sends, as the client-runtime contract
//! keeps them (core-and-federation.md, "Clients"; kernel.md, "Intent").
//!
//! Before a root Intent is sent it is persisted as `sent` with the accepting authority and
//! epoch from the daemon View, the capability, the input schema digest negotiated from the
//! registry View, the payload digest and an expiry `receipt_ttl` on. An answer records what
//! it said. A lost answer leaves the row `sent` and reports `unknown_acceptance`; the row is
//! then reconciled by key at its recorded authority only, and nothing is ever resent by
//! reconciliation.
//!
//! The readings picked where the plan is open:
//!
//!   - A daemon that cannot be reached when the host submits, or a connection that is never
//!     made, sent nothing: the row is a `draft`, reported `not_submitted`, and is never sent
//!     later unless the host submits it again.
//!   - A key the authority does not hold is proof that nothing ran only while the receipt
//!     would still be held and the epoch is the one the Intent was sent at. Otherwise it is
//!     `reconciliation_required` and the row becomes `unknown`.
//!   - Submitting a key the store already holds, for the same capability and payload, is a
//!     retry: the persisted Intent is sent unchanged to its recorded authority, which
//!     answers with the existing Operation or `reconciliation_required` (the
//!     `Sw-Intent-Outcome` header). Another daemon on the socket is
//!     `reconciliation_required` and nothing is sent. Another payload under the key is
//!     refused locally.
//!   - The kernel's Operation Intents (cancel, answer) are capabilities like any other
//!     (fixtures decision 17): their input schema digests come from the registry View and
//!     their schema documents are checked the same way.
//!   - A schema document is fixed API. It must name this core's `contract_version`, as
//!     `forged` always writes it; one that names another or none is refused.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use crate::core::{
    Inner, OperationRecord, Outcome, ReconcileReason, ReconcileResult, RegistryCache, Submission,
    decode, operation_record, rfc3339, valid_key,
};
use crate::error::{CoreError, Result};
use crate::http::{HttpError, Response, escape};
use crate::session::refusal;
use crate::store::{DaemonInfo, IntentRecord, IntentState};
use sw_contract::{CapabilityDescriptor, SchemaDocument};
use sw_digest::{Payload, Schema, digest};

/// The header naming the dedupe outcome of a submission.
const OUTCOME_HEADER: &str = "Sw-Intent-Outcome";

fn parse_arguments(arguments: &str) -> Result<Value> {
    let value: Value = serde_json::from_str(arguments).map_err(|e| CoreError::Invalid {
        detail: format!("the arguments are not JSON: {e}"),
    })?;
    if !value.is_object() {
        return Err(CoreError::Invalid {
            detail: "the arguments are a JSON object".into(),
        });
    }
    Ok(value)
}

/// RAII guard marking an Intent key as actively in flight while its POST is underway so
/// concurrent `reconcile()` calls never race with a live submission.
struct InFlightGuard<'a> {
    inner: &'a Inner,
    key: String,
}

impl<'a> InFlightGuard<'a> {
    fn acquire(inner: &'a Inner, key: &str) -> Self {
        inner
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string());
        Self {
            inner,
            key: key.to_string(),
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.inner
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

impl Inner {
    /// Submits a root Intent, persisting it first.
    pub fn submit(
        &self,
        capability: &str,
        arguments: &str,
        key: Option<String>,
    ) -> Result<Submission> {
        let parsed = parse_arguments(arguments)?;
        let payload = digest::<Payload>(arguments)?.to_string();
        let key = key.unwrap_or_else(|| self.new_key());
        if !valid_key(&key) {
            return Err(CoreError::Invalid {
                detail: format!("{key:?} is not an Intent key"),
            });
        }
        let existing = self.store().get(None, &key)?;
        let created = match existing {
            Some(r) if r.capability != capability || r.payload_digest != payload => {
                return Err(CoreError::KeyReused {
                    key,
                    capability: r.capability,
                });
            }
            Some(r) if !matches!(r.state, IntentState::Draft | IntentState::Refused) => {
                return self.retry_root(r);
            }
            Some(r) => r.created_ms,
            None => self.now(),
        };
        let now = self.now();
        let negotiated = self.session.daemon(now).and_then(|daemon| {
            self.schema_in(&daemon, capability, &parsed)
                .map(|schema| (daemon, schema))
        });
        let (daemon, schema) = match negotiated {
            Ok(n) => n,
            Err(e @ CoreError::Unreachable { .. }) => {
                // Nothing was sent: what the host asked for stays a draft, not an Intent.
                self.retry.failed();
                let mut draft = self.save_draft(capability, arguments, Some(key))?;
                draft.created_ms = created;
                let detail = format!("not sent: {e}");
                return Ok(self.finish(
                    draft,
                    IntentState::Draft,
                    None,
                    Some(detail),
                    Outcome::NotSubmitted,
                    None,
                ));
            }
            Err(e) => return Err(e),
        };
        let record = IntentRecord {
            key,
            parent: None,
            capability: capability.to_string(),
            authority: daemon.id.clone(),
            epoch: daemon.epoch,
            payload_digest: payload,
            schema,
            arguments: arguments.to_string(),
            state: IntentState::Sent,
            operation: None,
            created_ms: created,
            sent_ms: Some(now),
            expires_ms: Some(now.saturating_add(self.cfg.receipt_ttl_ms as i64)),
            detail: None,
        };
        let _in_flight = InFlightGuard::acquire(self, &record.key);
        self.store().put(&record)?;
        tracing::info!(key = %record.key, capability, authority = %record.authority, "persisted the Intent; sending");
        Ok(self.send(record, true))
    }

    /// Saves a draft: not an Intent, never sent by reconciliation.
    pub fn save_draft(
        &self,
        capability: &str,
        arguments: &str,
        key: Option<String>,
    ) -> Result<IntentRecord> {
        parse_arguments(arguments)?;
        let key = key.unwrap_or_else(|| self.new_key());
        if !valid_key(&key) {
            return Err(CoreError::Invalid {
                detail: format!("{key:?} is not an Intent key"),
            });
        }
        if let Some(existing) = self.store().get(None, &key)?
            && !matches!(existing.state, IntentState::Draft | IntentState::Refused)
        {
            return Err(CoreError::KeyReused {
                key,
                capability: existing.capability,
            });
        }
        let record = IntentRecord {
            key,
            parent: None,
            capability: capability.to_string(),
            authority: String::new(),
            epoch: None,
            payload_digest: digest::<Payload>(arguments)?.to_string(),
            schema: String::new(),
            arguments: arguments.to_string(),
            state: IntentState::Draft,
            operation: None,
            created_ms: self.now(),
            sent_ms: None,
            expires_ms: None,
            detail: None,
        };
        self.store().put(&record)?;
        Ok(record)
    }

    /// The Intent as the contract sends it, with `arguments` in place of the record's when
    /// the store keeps less than the request carries.
    fn body(&self, r: &IntentRecord, arguments: Option<&str>) -> Vec<u8> {
        let mut body = json!({
            "contract_version": crate::session::CONTRACT_VERSION,
            "key": r.key,
            "capability": r.capability,
            "schema": r.schema,
            "authority": r.authority,
            "arguments": serde_json::from_str::<Value>(arguments.unwrap_or(&r.arguments)).unwrap_or(Value::Null),
            "payload_digest": r.payload_digest,
        });
        if let Some(expires) = r.expires_ms {
            body["expires"] = rfc3339(expires).into();
        }
        if let Some(principal) = &self.cfg.principal {
            body["principal"] = principal.clone().into();
        }
        body.to_string().into_bytes()
    }

    /// Sends a persisted Intent and records its answer. `first` says nothing was sent under
    /// it before, so a connection never made returns it to a draft.
    pub fn send(&self, record: IntentRecord, first: bool) -> Submission {
        self.send_with(record, first, None)
    }

    /// As `send`, with the request's arguments when the store keeps less of them.
    pub fn send_with(
        &self,
        record: IntentRecord,
        first: bool,
        arguments: Option<&str>,
    ) -> Submission {
        let _in_flight = InFlightGuard::acquire(self, &record.key);
        let target = match &record.parent {
            None => "/v1/intents".to_string(),
            Some(op) => format!("/v1/operations/{}/intents", escape(op)),
        };
        let result = self
            .session
            .raw("POST", &target, Some(&self.body(&record, arguments)));
        match result {
            Err(HttpError::Connect(e)) => {
                self.retry.failed();
                let (state, outcome) = if first {
                    (IntentState::Draft, Outcome::NotSubmitted)
                } else {
                    (record.state, Outcome::UnknownAcceptance)
                };
                let detail = format!("not sent: {e}");
                self.finish(record, state, None, Some(detail), outcome, None)
            }
            Err(e) => {
                tracing::warn!(key = %record.key, error = %e, "the Intent's answer was lost");
                self.retry.failed();
                let state = if record.state == IntentState::Draft {
                    IntentState::Sent
                } else {
                    record.state
                };
                self.finish(
                    record,
                    state,
                    None,
                    Some(e.to_string()),
                    Outcome::UnknownAcceptance,
                    None,
                )
            }
            Ok(response) => {
                self.answered();
                self.record_answer(record, &response)
            }
        }
    }

    fn finish(
        &self,
        mut record: IntentRecord,
        state: IntentState,
        operation: Option<OperationRecord>,
        detail: Option<String>,
        outcome: Outcome,
        reason: Option<ReconcileReason>,
    ) -> Submission {
        self.finish_with(&mut record, state, operation.as_ref(), detail);
        Submission {
            intent: record,
            outcome,
            new_operation: false,
            reason,
            operation,
            refusal: None,
        }
    }

    /// Writes a row's new state, keeping the record in step.
    fn finish_with(
        &self,
        record: &mut IntentRecord,
        state: IntentState,
        operation: Option<&OperationRecord>,
        detail: Option<String>,
    ) {
        record.state = state;
        if let Some(op) = operation {
            record.operation = Some(op.id.clone());
        }
        record.detail = detail;
        if let Err(e) = self.store().set_state(
            record.parent.as_deref(),
            &record.key,
            state,
            record.operation.as_deref(),
            record.detail.as_deref(),
        ) {
            tracing::error!(key = %record.key, error = %e, "cannot record the Intent's state");
        }
    }

    fn record_answer(&self, record: IntentRecord, response: &Response) -> Submission {
        match crate::session::answer(response) {
            Ok(_) => {}
            Err(e @ CoreError::Refused { status, .. }) if status < 500 => {
                let mut record = record;
                let detail = e.to_string();
                self.finish_with(&mut record, IntentState::Refused, None, Some(detail));
                return Submission {
                    intent: record,
                    outcome: Outcome::Refused,
                    new_operation: false,
                    reason: None,
                    operation: None,
                    refusal: e.into_refusal(),
                };
            }
            Err(e) => {
                // A 5xx, or an answer the core cannot read: the daemon may have admitted it.
                let state = record.state.max_sent();
                let refusal = e.clone().into_refusal();
                let mut out = self.finish(
                    record,
                    state,
                    None,
                    Some(e.to_string()),
                    Outcome::UnknownAcceptance,
                    None,
                );
                out.refusal = refusal;
                return out;
            }
        };
        let op = match operation_record(String::from_utf8_lossy(&response.body).into_owned()) {
            Ok(op) => op,
            Err(e) => {
                let state = record.state.max_sent();
                return self.finish(
                    record,
                    state,
                    None,
                    Some(e.to_string()),
                    Outcome::UnknownAcceptance,
                    None,
                );
            }
        };
        let said = response
            .header(OUTCOME_HEADER)
            .unwrap_or_default()
            .to_string();
        if response.status == 200 && said == "reconciliation_required" {
            let reason = self.reason_for(&record);
            let state = if record.operation.is_some() || record.state == IntentState::Accepted {
                record.state
            } else {
                IntentState::Unknown
            };
            let detail = format!(
                "the authority cannot settle {} by key; reconcile {}",
                record.key, op.id
            );
            return self.finish(
                record,
                state,
                Some(op),
                Some(detail),
                Outcome::ReconciliationRequired,
                Some(reason),
            );
        }
        let state = if op.terminal {
            IntentState::Settled
        } else {
            IntentState::Accepted
        };
        let detail = op.terminal.then(|| op.state.clone());
        let mut out = self.finish(record, state, Some(op), detail, Outcome::Accepted, None);
        out.new_operation = response.status == 202;
        out
    }

    /// Why the authority asked for reconciliation: its epoch moved, or else the receipt aged.
    fn reason_for(&self, record: &IntentRecord) -> ReconcileReason {
        match (self.session.current().and_then(|d| d.epoch), record.epoch) {
            (Some(now), Some(then)) if now != then => ReconcileReason::EpochChanged,
            _ => ReconcileReason::ReceiptExpired,
        }
    }

    /// A retry of a persisted Intent: sent unchanged, to its recorded authority only.
    fn retry_root(&self, record: IntentRecord) -> Result<Submission> {
        let now = self.now();
        let daemon = match self.session.negotiate(now) {
            Ok(d) => d,
            Err(e @ CoreError::Unreachable { .. }) => {
                if record.state != IntentState::Sent {
                    return Err(e);
                }
                let detail = e.to_string();
                return Ok(self.finish(
                    record,
                    IntentState::Sent,
                    None,
                    Some(detail),
                    Outcome::UnknownAcceptance,
                    None,
                ));
            }
            Err(e) => return Err(e),
        };
        self.remember_daemon(&daemon);
        if daemon.id != record.authority {
            let state = record.state;
            let detail = format!(
                "{} belongs to {}, and {} answers on the socket",
                record.key, record.authority, daemon.id
            );
            return Ok(self.finish(
                record,
                state,
                None,
                Some(detail),
                Outcome::ReconciliationRequired,
                Some(ReconcileReason::OtherAuthority),
            ));
        }
        Ok(self.send(record, false))
    }

    pub fn remember_daemon(&self, daemon: &DaemonInfo) {
        if let Err(e) = self.store().put_daemon(&self.cfg.socket_path, daemon) {
            tracing::warn!(error = %e, "cannot record the negotiated daemon");
        }
    }

    /// The capability's input schema digest from the registry View, its schema document
    /// checked against the digest and the arguments.
    pub fn schema_in(
        &self,
        daemon: &DaemonInfo,
        capability: &str,
        arguments: &Value,
    ) -> Result<String> {
        let cached = {
            let registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            registry
                .as_ref()
                .filter(|r| r.daemon == daemon.id && r.epoch == daemon.epoch)
                .map(|r| r.schema_in.get(capability).cloned())
        };
        let digest = match cached {
            Some(d) => d,
            None => {
                let rows = self.view_rows(crate::views::REGISTRY)?;
                let mut schema_in = std::collections::HashMap::new();
                for row in rows {
                    let row: CapabilityDescriptor = serde_json::from_value(Value::Object(row))
                        .map_err(|e| CoreError::Protocol {
                            detail: format!(
                                "a registry row that is not a CapabilityDescriptor: {e}"
                            ),
                        })?;
                    schema_in.insert(row.capability.into(), row.schema_in.into());
                }
                let found = schema_in.get(capability).cloned();
                *self.registry.lock().unwrap_or_else(|e| e.into_inner()) = Some(RegistryCache {
                    daemon: daemon.id.clone(),
                    epoch: daemon.epoch,
                    schema_in,
                });
                found
            }
        };
        let digest = digest.ok_or_else(|| CoreError::UnknownCapability {
            capability: capability.to_string(),
        })?;
        let schema = self.schema_document(&digest)?;
        check_schema(capability, &schema, arguments)?;
        Ok(digest)
    }

    /// A schema document by digest, fetched once and checked against the digest.
    fn schema_document(&self, digest: &str) -> Result<Value> {
        if let Some(s) = self
            .schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(digest)
        {
            return Ok(s.clone());
        }
        // Schema documents are fixed API, cacheable by digest, in this core's contract version.
        let response = self
            .session
            .raw("GET", &format!("/v1/schemas/{}", escape(digest)), None)
            .map_err(|e| self.session.unreachable(&e))?;
        if response.status != 200 {
            return Err(refusal(&response));
        }
        let value: Value =
            serde_json::from_slice(&response.body).map_err(|e| CoreError::Protocol {
                detail: format!("a schema document that is not JSON: {e}"),
            })?;
        crate::session::check_contract(&value)?;
        let document: SchemaDocument = decode("SchemaDocument", &response.body)?;
        let schema = Value::Object(document.schema);
        let sum = sw_digest::digest::<Schema>(&schema.to_string())?.to_string();
        if sum != digest || *document.digest != digest {
            return Err(CoreError::SchemaMismatch {
                capability: digest.to_string(),
                detail: format!("the schema document served for {digest} digests to {sum}"),
            });
        }
        self.schemas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest.to_string(), schema.clone());
        Ok(schema)
    }

    /// Reconciles every `sent` Intent by key at its recorded authority. It sends nothing.
    pub fn reconcile(&self) -> Result<Vec<ReconcileResult>> {
        let outer = self.reconciling.swap(true, Ordering::SeqCst);
        let result = self.reconcile_sent();
        self.reconciling.store(outer, Ordering::SeqCst);
        result
    }

    fn reconcile_sent(&self) -> Result<Vec<ReconcileResult>> {
        let sent: Vec<IntentRecord> = {
            let in_flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            self.store()
                .in_state(IntentState::Sent)?
                .into_iter()
                .filter(|record| !in_flight.contains(&record.key))
                .collect()
        };
        if sent.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.now();
        let daemon = match self.session.negotiate(now) {
            Ok(d) => Some(d),
            Err(CoreError::Unreachable { .. }) => None,
            Err(e) => return Err(e),
        };
        if let Some(d) = &daemon {
            self.remember_daemon(d);
        }
        let mut out = Vec::new();
        for record in sent {
            out.push(self.reconcile_one(record, daemon.as_ref(), now));
        }
        Ok(out)
    }

    /// One persisted Intent, reconciled if it is `sent`.
    pub fn lookup(&self, key: &str) -> Result<Option<IntentRecord>> {
        let Some(record) = self.store().get(None, key)? else {
            return Ok(None);
        };
        if record.state != IntentState::Sent {
            return Ok(Some(record));
        }
        let now = self.now();
        let daemon = match self.session.negotiate(now) {
            Ok(d) => Some(d),
            Err(CoreError::Unreachable { .. }) => None,
            Err(e) => return Err(e),
        };
        Ok(Some(
            self.reconcile_one(record, daemon.as_ref(), now).intent,
        ))
    }

    fn reconcile_one(
        &self,
        record: IntentRecord,
        daemon: Option<&DaemonInfo>,
        now: i64,
    ) -> ReconcileResult {
        let result = |intent, outcome, reason| ReconcileResult {
            intent,
            outcome,
            reason,
        };
        let Some(daemon) = daemon else {
            return result(record, Outcome::UnknownAcceptance, None);
        };
        if daemon.id != record.authority {
            tracing::warn!(key = %record.key, authority = %record.authority, answering = %daemon.id, "reconciliation_required: another daemon answers");
            let mut record = record;
            let detail = format!(
                "{} belongs to {}, and {} answers on the socket",
                record.key, record.authority, daemon.id
            );
            self.finish_with(&mut record, IntentState::Sent, None, Some(detail));
            return result(
                record,
                Outcome::ReconciliationRequired,
                Some(ReconcileReason::OtherAuthority),
            );
        }
        let target = match &record.parent {
            None => format!("/v1/intents/{}", escape(&record.key)),
            Some(op) => format!("/v1/operations/{}", escape(op)),
        };
        let response = match self.session.raw("GET", &target, None) {
            Ok(r) => r,
            Err(e) => {
                self.retry.failed();
                tracing::info!(key = %record.key, error = %e, "the authority did not answer the lookup");
                return result(record, Outcome::UnknownAcceptance, None);
            }
        };
        self.answered();
        let value: Option<Value> = serde_json::from_slice(&response.body).ok();
        let mut record = record;
        match response.status {
            200 => {
                let value = value.unwrap_or(Value::Null);
                if let Err(e) = crate::session::check_contract(&value) {
                    self.finish_with(&mut record, IntentState::Sent, None, Some(e.to_string()));
                    return result(record, Outcome::UnknownAcceptance, None);
                }
                let Ok(op) = operation_record(String::from_utf8_lossy(&response.body).into_owned())
                else {
                    return result(record, Outcome::UnknownAcceptance, None);
                };
                if record.parent.is_some() {
                    return self.reconcile_operation_intent(record, op);
                }
                let state = if op.terminal {
                    IntentState::Settled
                } else {
                    IntentState::Accepted
                };
                let detail = op.terminal.then(|| op.state.clone());
                self.finish_with(&mut record, state, Some(&op), detail);
                result(record, Outcome::Accepted, None)
            }
            404 if record.parent.is_none() => {
                let epoch_changed =
                    matches!((daemon.epoch, record.epoch), (Some(a), Some(b)) if a != b);
                let expired = record.expires_ms.is_some_and(|e| now >= e);
                if epoch_changed || expired {
                    let reason = if epoch_changed {
                        ReconcileReason::EpochChanged
                    } else {
                        ReconcileReason::ReceiptExpired
                    };
                    let detail = format!(
                        "{} holds no key {}, and that is no proof nothing ran: {reason:?}",
                        daemon.id, record.key
                    );
                    self.finish_with(&mut record, IntentState::Unknown, None, Some(detail));
                    return result(record, Outcome::ReconciliationRequired, Some(reason));
                }
                let detail = format!("never accepted by {}; not sent again", daemon.id);
                self.finish_with(&mut record, IntentState::Refused, None, Some(detail));
                result(record, Outcome::Refused, None)
            }
            _ => {
                let detail = refusal(&response).to_string();
                self.finish_with(&mut record, IntentState::Sent, None, Some(detail));
                result(record, Outcome::UnknownAcceptance, None)
            }
        }
    }

    /// An Operation Intent is reconciled from its Operation's record: a cancel stands once
    /// the record shows it requested, and any Intent under a terminal Operation is settled.
    fn reconcile_operation_intent(
        &self,
        mut record: IntentRecord,
        op: OperationRecord,
    ) -> ReconcileResult {
        let cancel = record.capability == crate::operations::CANCEL;
        let (state, outcome) = if op.terminal {
            (IntentState::Settled, Outcome::Accepted)
        } else if cancel && op.cancel_requested {
            (IntentState::Accepted, Outcome::Accepted)
        } else {
            (IntentState::Sent, Outcome::UnknownAcceptance)
        };
        let detail = op.terminal.then(|| op.state.clone());
        self.finish_with(&mut record, state, Some(&op), detail);
        ReconcileResult {
            intent: record,
            outcome,
            reason: None,
        }
    }

    /// Settles every Intent naming a terminal Operation, and the cancels under it.
    pub fn note_operation(&self, op: &OperationRecord) {
        if !op.terminal {
            return;
        }
        let rows = match self.store().all() {
            Ok(rows) => rows,
            Err(_) => return,
        };
        for mut row in rows {
            let names = row.operation.as_deref() == Some(op.id.as_str())
                || row.parent.as_deref() == Some(op.id.as_str());
            if names && matches!(row.state, IntentState::Accepted | IntentState::Sent) {
                self.finish_with(
                    &mut row,
                    IntentState::Settled,
                    Some(op),
                    Some(op.state.clone()),
                );
            }
        }
    }
}

impl IntentState {
    /// A row that was sent stays where it is; a draft that left the client becomes sent.
    fn max_sent(self) -> IntentState {
        if self == IntentState::Draft {
            IntentState::Sent
        } else {
            self
        }
    }
}

/// Checks the arguments against a schema document as the Go CLI does: every argument is
/// a declared property and every required member is present. Full validation is the
/// daemon's.
pub fn check_schema(capability: &str, schema: &Value, arguments: &Value) -> Result<()> {
    let empty = serde_json::Map::new();
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let members = arguments.as_object().unwrap_or(&empty);
    let mismatch = |detail: String| CoreError::SchemaMismatch {
        capability: capability.to_string(),
        detail,
    };
    if let Some(name) = members.keys().find(|n| !properties.contains_key(*n)) {
        return Err(mismatch(format!("the input schema declares no {name}")));
    }
    for required in schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = required.as_str()
            && !members.contains_key(name)
        {
            return Err(mismatch(format!("the input schema requires {name}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemas_check_declared_and_required_members() {
        let schema =
            json!({"properties": {"machine": {}, "instance": {}}, "required": ["machine"]});
        check_schema("c", &schema, &json!({"machine": "m"})).unwrap();
        assert!(check_schema("c", &schema, &json!({"instance": "i"})).is_err());
        assert!(check_schema("c", &schema, &json!({"machine": "m", "force": true})).is_err());
    }
}
