//! Stage 8, Settle: releasing Leases, appending `Body::Settled`, waking owners and
//! resource waiters, and triggering recurring reads fixed by the settled capability.

use jiff::Timestamp;
use serde_json::Value;
use sw_store::{Full, Txn};

use crate::entry::{
    Admitted as Admitted_, ArtifactRef, Body, EntryKind, EntryRef, NewEntry, ReceiptRecorded,
    ResultRecorded,
};
use crate::error::{Code, Refusal};
use crate::id::{LeaseId, OperationId};
use crate::kernel::{Abort, Core};
use crate::pipeline::{Conclusion, Published, ResourceDisposition};
use crate::state::{EffectClass, TerminalKind, WaitPolicy, WaitSubject};
use sw_kernel_types::Mode;

/// The wait on a holder's release: `lease:<id>:released`, which the holder's settled entry
/// delivers (crate::wake).
pub(crate) fn lease_wait(
    operation: OperationId,
    lease: LeaseId,
    now: Timestamp,
) -> Result<NewEntry, Abort> {
    Ok(NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted_::Wait {
            subjects: vec![WaitSubject::LeaseReleased(lease)],
            policy: WaitPolicy::Any,
            until: None,
            ask: None,
            interaction: None,
            deadline: None,
            purpose: None,
        }),
    )?)
}

/// `value` as an entry carries it: itself when it is small, otherwise a reference to the
/// artifact that retains it, which the result lists.
pub(crate) fn retained(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    value: Value,
    artifacts: &mut Vec<crate::entry::ArtifactRef>,
    now: Timestamp,
) -> Result<Value, Abort> {
    if value.to_string().len() <= crate::entry::MAX_PAYLOAD / 2 {
        return Ok(value);
    }
    let id = core.new_id(now);
    let reference = core.writer.retain(tx, id, operation, now, &value)?;
    let pointer = serde_json::json!({
        "artifact": reference.reference.to_string(),
        "content": reference.content.to_string(),
        "bytes": reference.bytes,
    });
    artifacts.push(reference);
    Ok(pointer)
}

/// Retains a whole capability output JSON object as an artifact and returns its [`EvidenceId`].
pub(crate) fn retain_output_object(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    whole: Value,
    artifacts: &mut Vec<crate::entry::ArtifactRef>,
    now: Timestamp,
) -> Result<crate::id::EvidenceId, Abort> {
    let id = core.new_id(now);
    let reference = core.writer.retain(tx, id, operation, now, &whole)?;
    let ev_id = reference.reference;
    artifacts.push(reference);
    Ok(ev_id)
}

/// Truncates `text` to at most `max_bytes` on a valid UTF-8 character boundary.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Builds a `Body::Receipt` entry guaranteed to fit `<= MAX_PAYLOAD`. When `native`,
/// `provider`, or `observation.revision` push the entry past 4 KiB, retains the full
/// receipt payload as an artifact and shrinks inline fields without losing evidence.
pub(crate) fn bounded_receipt_entry(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    now: Timestamp,
    mut receipt: ReceiptRecorded,
    artifacts: &mut Vec<ArtifactRef>,
) -> Result<NewEntry, Abort> {
    if let Ok(entry) = NewEntry::new(operation, now, Body::Receipt(receipt.clone())) {
        return Ok(entry);
    }
    let full = serde_json::json!({
        "provider": receipt.provider,
        "native": receipt.native,
        "disposition": receipt.disposition,
        "observation": receipt.observation,
    });
    let id = core.new_id(now);
    let reference = core.writer.retain(tx, id, operation, now, &full)?;
    receipt.native = serde_json::json!({
        "artifact": reference.reference.to_string(),
        "content": reference.content.to_string(),
        "bytes": reference.bytes,
    });
    artifacts.push(reference);
    if receipt.provider.len() > 256 {
        receipt.provider = truncate_utf8(&receipt.provider, 256).to_owned();
    }
    if let Some(obs) = &mut receipt.observation
        && let Some(rev) = &mut obs.revision
        && rev.len() > 256
    {
        *rev = truncate_utf8(rev, 256).to_owned();
    }
    Ok(NewEntry::new(operation, now, Body::Receipt(receipt))?)
}

/// Builds a `Body::Result` entry guaranteed to fit `<= MAX_PAYLOAD`. When `summary`,
/// `error.message`, `error.chain`, `output` (including `keeps_evidence` briefs), or
/// `artifacts` exceed 4 KiB, retains the full diagnostic payload as an artifact first and
/// truncates inline strings on UTF-8 boundaries pointing to that artifact.
pub(crate) fn bounded_result_entry(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    now: Timestamp,
    mut result: ResultRecorded,
    keeps_evidence: bool,
) -> Result<(NewEntry, ResultRecorded), Abort> {
    if let Ok(entry) = NewEntry::new(operation, now, Body::Result(result.clone())) {
        return Ok((entry, result));
    }
    let full = serde_json::json!({
        "state": result.state,
        "summary": result.summary,
        "output": result.output,
        "error": result.error,
        "artifacts": result.artifacts,
    });
    let out_ref = if !result.output.is_empty()
        && !(keeps_evidence
            && result.state == crate::state::TerminalKind::Succeeded
            && !result.artifacts.is_empty())
    {
        let out_id = core.new_id(now);
        let out_val = serde_json::Value::Object(std::mem::take(&mut result.output));
        let out_artifact = core.writer.retain(tx, out_id, operation, now, &out_val)?;
        result.output_artifact = Some(out_artifact.reference);
        result.artifacts.push(out_artifact.clone());
        Some(out_artifact)
    } else {
        result.output.clear();
        None
    };
    let diag_id = core.new_id(now);
    let diag_ref = core.writer.retain(tx, diag_id, operation, now, &full)?;
    let ev_ref = diag_ref.reference.to_string();
    let suffix = format!(" [truncated; see artifact {ev_ref}]");
    result.diagnostic_artifact = Some(diag_ref.reference);
    result.artifacts.push(diag_ref.clone());
    if let Some(err) = &mut result.error {
        err.chain.clear();
        if err.message.len() > 768 {
            let head = truncate_utf8(&err.message, 768).to_owned();
            err.message = format!("{head}{suffix}");
        }
    }
    if result.summary.len() > 768 {
        let head = truncate_utf8(&result.summary, 768).to_owned();
        result.summary = format!("{head}{suffix}");
    }
    if let Ok(entry) = NewEntry::new(operation, now, Body::Result(result.clone())) {
        return Ok((entry, result));
    }
    if let Some(err) = &mut result.error
        && err.message.len() > 192
    {
        let head = truncate_utf8(&err.message, 192).to_owned();
        err.message = format!("{head}{suffix}");
    }
    if result.summary.len() > 192 {
        let head = truncate_utf8(&result.summary, 192).to_owned();
        result.summary = format!("{head}{suffix}");
    }
    if let Ok(entry) = NewEntry::new(operation, now, Body::Result(result.clone())) {
        return Ok((entry, result));
    }
    let mut kept = Vec::new();
    if keeps_evidence && let Some(first) = result.artifacts.first().cloned() {
        kept.push(first);
    }
    if let Some(out) = out_ref
        && !kept.iter().any(|a| a.reference == out.reference)
    {
        kept.push(out);
    } else if let Some(out_ev) = result.output_artifact
        && !kept.iter().any(|a| a.reference == out_ev)
        && let Some(found) = result
            .artifacts
            .iter()
            .find(|a| a.reference == out_ev)
            .cloned()
    {
        kept.push(found);
    }
    if !kept.iter().any(|a| a.reference == diag_ref.reference) {
        kept.push(diag_ref);
    }
    result.artifacts = kept;
    let entry = NewEntry::new(operation, now, Body::Result(result.clone()))?;
    Ok((entry, result))
}

/// Defense-in-depth fallback conclusion when `Kernel::effect_done`'s primary transaction is
/// refused (e.g. a non-transient refusal rather than `StoreError`): settles `operation` with
/// a bounded `< 256 B` message so `core.running` never diverges from `Driver.running` and
/// `give_way` never blocks on a zombie.
pub(crate) fn fallback_conclude_refused_effect(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    last_entry: Option<EntryRef>,
    refusal: &Refusal,
    now: Timestamp,
) -> Result<(), Abort> {
    let Some(effect) = core
        .records
        .get(&operation)
        .filter(|r| !r.settled())
        .map(|r| r.effect)
    else {
        return Ok(());
    };
    let raw = format!(
        "effect answer refused ({}): {}",
        refusal.reason, refusal.message
    );
    let message = truncate_utf8(&raw, 220).to_owned();
    let mut conclusion = match effect {
        EffectClass::NonReplayable | EffectClass::ReconcilableWrite => {
            let mut c = Conclusion::failed(
                TerminalKind::OutcomeUnknown,
                Code::OutcomeUnknown,
                crate::reason::SW_OUTCOME_UNKNOWN,
                message,
            );
            c.resource = ResourceDisposition::Keep;
            c
        }
        EffectClass::RepeatableRead | EffectClass::IdempotentWrite => Conclusion::failed(
            TerminalKind::Failed,
            refusal.code,
            refusal.reason.clone(),
            message,
        ),
    };
    conclusion.last_entry = last_entry.or_else(|| {
        core.retention
            .last_begun
            .get(&operation)
            .map(|&seq| EntryRef {
                seq,
                kind: EntryKind::EffectBegun,
            })
    });
    crate::pipeline::conclude_or_defer_for_children(core, tx, operation, conclusion, now)
}

/// Timing context supplied when an attempt expired at the driver's awake deadline.
#[derive(Debug, Clone)]
pub(crate) struct TimeoutDetail {
    pub(crate) waited: jiff::SignedDuration,
    pub(crate) evidence: Option<sw_kernel_types::WaitEvidence>,
    pub(crate) now: Timestamp,
}

/// Fences and releases the `Mode::Busy` claim matching `attempt.fence` (unless the planted
/// `lost_worker_unfenced` fault is active), and for timed-out `RepeatableRead` attempts
/// concludes the read atomically in the same transaction.
pub(crate) fn apply_interrupted_attempt(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    attempt: crate::attempt::Attempt,
    class: EffectClass,
    last_entry: Option<EntryRef>,
    timeout: Option<&TimeoutDetail>,
    unfenced: bool,
) -> Result<(), Abort> {
    let claim = core
        .leases
        .holder(
            crate::lease::ResourceKind::Busy,
            &attempt.operation.to_string(),
        )
        .filter(|l| l.fence == attempt.fence)
        .map(|l| l.id);
    if let Some(claim) = claim
        && !unfenced
    {
        core.leases.fence(tx, claim)?;
        core.leases
            .release(tx, claim, attempt.operation)?
            .map_err(|e| Abort::Refused(Box::new(e.into())))?;
    }
    if let Some(t) = timeout
        && class == EffectClass::RepeatableRead
    {
        conclude_timed_out_read(
            core,
            tx,
            attempt.operation,
            last_entry,
            t.waited,
            t.evidence.as_ref(),
            t.now,
        )?;
    }
    Ok(())
}

/// Concludes a timed-out `RepeatableRead` attempt as `Failed` with `SW_EFFECT_TIMEOUT`
/// without entering restart recovery. Recurring reads classify the timeout as transient
/// and schedule their next sample via `schedule::conclude_read`.
pub(crate) fn conclude_timed_out_read(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    last_entry: Option<EntryRef>,
    waited: jiff::SignedDuration,
    wait_evidence: Option<&sw_kernel_types::WaitEvidence>,
    now: Timestamp,
) -> Result<(), Abort> {
    let waited_ms = waited.as_millis().max(0);
    let raw = match wait_evidence {
        Some(ev) => format!(
            "read timed out after {waited_ms}ms while waiting on {}:{}:{} ({})",
            ev.bundle, ev.role, ev.method, ev.stage
        ),
        None => format!("read timed out after {waited_ms}ms"),
    };
    let message = truncate_utf8(&raw, 512).to_owned();
    let mut conclusion = Conclusion::failed(
        TerminalKind::Failed,
        Code::Failed,
        crate::reason::SW_EFFECT_TIMEOUT,
        message,
    );
    conclusion.last_entry = last_entry.or_else(|| {
        core.retention
            .last_begun
            .get(&operation)
            .map(|&seq| EntryRef {
                seq,
                kind: EntryKind::EffectBegun,
            })
    });
    if let Some(record) = core.records.get(&operation).cloned()
        && crate::schedule::recurs(&record)
    {
        let conclusion = crate::schedule::classify(core, conclusion);
        if crate::schedule::read_outcome(conclusion.state, conclusion.error.as_ref()) {
            return crate::schedule::conclude_read(core, tx, &record, conclusion, now);
        }
        return crate::pipeline::conclude_or_defer_for_children(
            core, tx, operation, conclusion, now,
        );
    }
    crate::pipeline::conclude_or_defer_for_children(core, tx, operation, conclusion, now)
}

impl Published {
    /// Stage 8, Settle: the Leases released and the settled entry. Every waiter on the
    /// settlement or on a released Lease is woken by an admitted entry the next step
    /// appends.
    pub(crate) fn settle(
        self,
        core: &mut Core,
        tx: &mut Txn<'_, Full>,
        now: Timestamp,
    ) -> Result<(), Abort> {
        let held: Vec<(LeaseId, Mode, bool)> = core
            .leases
            .all()
            .filter(|l| l.holder == self.operation)
            .map(|l| (l.id, l.mode, l.under.is_some()))
            .collect();
        let mut released = Vec::new();
        for (lease, mode, sub) in held {
            // An unknown outcome (of this Operation or any borrowing descendant, F192) keeps
            // the resource: its own Lease, or, for owned work, its owner's, so the sub-Lease
            // goes whatever the outcome.
            let keep_unknown = self.resource.is_keep()
                || crate::pipeline::has_unresolved_unknown_borrower(core, lease);
            if keep_unknown && mode != Mode::Busy && !sub {
                continue;
            }
            core.leases
                .release(tx, lease, self.operation)?
                .map_err(|e| Abort::Refused(Box::new(e.into())))?;
            // The busy claim is the daemon's, not one of the Leases the intent recorded.
            if mode != Mode::Busy {
                released.push(lease);
            }
        }
        // If this child borrowed an ancestor Lease and advanced a resource Generation, advance
        // ONLY the borrowed Lease matching the child's unambiguous write target monotonically.
        if let Some(generation) = self.resource_generation {
            let to_advance = crate::pipeline::scoped_borrowed_advances(
                core,
                self.operation,
                generation,
                self.stepped_workspace.as_deref(),
            );
            for lease_id in to_advance {
                core.leases.advance(tx, lease_id, generation)?;
            }
        }
        // An Operation that settles waits for nothing: it is taken off every Lease it
        // waited for, so it never makes an expired holder fenced.
        core.leases.forget(tx, self.operation)?;
        // The waiters on the settlement and on each released Lease are told by the next
        // step, which reads what happened from the wake index's fold of this entry.
        let mut entries = vec![NewEntry::new(
            self.operation,
            now,
            Body::Settled(crate::entry::Settled {
                leases_released: released,
                resource_generation: self.resource_generation,
            }),
        )?];
        // A releasing capability that succeeded wakes its resource's owner in the same
        // transaction, so the owner's release is never lost between the two.
        // So does owned work that failed with nothing else of its owner's ever done, unless
        // its own outcome is unknown: then its owner keeps the resource (F192).
        if let Some(record) = core.records.get(&self.operation)
            && ((core.decl_for(record).is_some_and(|d| d.releases)
                && crate::owner::releases(record, self.state, self.answered))
                || (!self.resource.is_keep() && crate::owner::abandoned(core, record, self.state)))
            && let Some(wake) = crate::owner::release(core, record, now)?
        {
            entries.push(wake);
        }
        #[cfg(feature = "faults")]
        if core.config.faults.planted.release_owner_on_unknown
            && self.resource.is_keep()
            && let Some(record) = core.records.get(&self.operation)
            && let Some(wake) = crate::owner::release(core, record, now)?
        {
            entries.push(wake);
        }
        entries.extend(crate::wake::settled_resource_wakes(
            core,
            self.operation,
            self.state,
            now,
        )?);
        core.append(tx, entries)?;
        // A recurring read that this Operation's capability fixes reads again at once,
        // scoped to the settling Operation's Context (P4).
        if let Some((cap, settled_ctx)) = core
            .records
            .get(&self.operation)
            .map(|r| (r.capability.clone(), r.context.clone()))
        {
            crate::schedule::fixed_by(core, tx, &cap, &settled_ctx, now)?;
        }
        Ok(())
    }
}

/// Maximum number of live unredacted `redact_result_journal` outputs kept in RAM per process.
const EPHEMERAL_RESULTS_CAP: usize = 64;

/// When `decl` declares `redact_result_journal`, stages the unredacted `output` for RAM-only
/// live reads and scrubs `output` in place before any SQLite entry or artifact is written.
pub(crate) fn redact_result_for_journal(
    core: &mut Core,
    operation: OperationId,
    decl: Option<&crate::registry::CapabilityDecl>,
    output: &mut serde_json::Map<String, Value>,
) {
    let Some(redact) = decl.and_then(|d| d.redact_result_journal.as_ref()) else {
        return;
    };
    if output.is_empty() {
        return;
    }
    core.pending_ephemeral_results
        .push((operation, output.clone()));
    let mut scrubbed = Value::Object(std::mem::take(output));
    (redact.0)(&mut scrubbed);
    if let Value::Object(map) = scrubbed {
        *output = map;
    }
}

/// Commits staged ephemeral results into `core.ephemeral_results`, bounded to
/// [`EPHEMERAL_RESULTS_CAP`] recent entries.
pub(crate) fn commit_ephemeral_results(
    core: &mut Core,
    staged: Vec<(OperationId, serde_json::Map<String, Value>)>,
) {
    for (op_id, output) in staged {
        core.ephemeral_results.insert(op_id, output);
        while core.ephemeral_results.len() > EPHEMERAL_RESULTS_CAP {
            let _ = core.ephemeral_results.pop_first();
        }
    }
}

/// Returns `record.result` with any live ephemeral result output merged in for single-Operation
/// in-memory reads, clearing `output_artifact` so CLI hydration never overwrites live fields with
/// the journal-scrubbed spilled artifact.
pub(crate) fn result_with_ephemeral(
    core: &Core,
    record: &crate::operation::Operation,
) -> Option<ResultRecorded> {
    let mut result = record.result.clone()?;
    if let Some(ephemeral) = core.ephemeral_results.get(&record.id) {
        result.output = ephemeral.clone();
        result.output_artifact = None;
    }
    Some(result)
}
