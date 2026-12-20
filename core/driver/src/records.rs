//! Operation records a family folds a View from, read on the driver's thread, and the
//! [`sw_compose::DaemonHandle`] implementation that lets families query the daemon
//! without depending on `forge-core` or `forge-kernel`.

use std::sync::Arc;

use jiff::Timestamp;
use sw_compose::{ComposeFuture, DaemonHandle, DaemonInfo, FamilyDaemon, OperationSummary};
use sw_kernel::{
    Body, CapabilityName, ClockGap, DecisionId, IntentKey, Operation, OperationId,
    RecordedClockGap, Scope, ViewPage, ViewRequest,
};

use crate::Daemon;
use crate::daemon::OperationRead;
use crate::error::CoreError;

/// One Operation as the log holds it now, with any live ephemeral result output merged in RAM
/// for capabilities that redact sensitive fields from the SQLite journal.
pub(crate) fn read_operation(
    kernel: &sw_kernel::Kernel,
    id: OperationId,
) -> Option<Box<OperationRead>> {
    let (mut record, journal) = match kernel.operation(id) {
        Some(record) => (record.clone(), kernel.journal(id).to_vec()),
        None => kernel.operation_from_store(id)?,
    };
    if let Some(output) = kernel.ephemeral_result(id)
        && let Some(result) = record.result.as_mut()
    {
        result.output = output.clone();
        result.output_artifact = None;
    }
    Some(Box::new(OperationRead {
        record,
        journal,
        decisions: kernel.decisions(id).unwrap_or_default(),
    }))
}

fn summarize(op: &Operation, sealed: Option<sw_kernel::checkpoint::Seal>) -> OperationSummary {
    OperationSummary {
        id: op.id,
        parent: op.parent,
        context: op.context.clone(),
        capability: op.capability.clone(),
        principal: op.principal.clone(),
        delegation: op.delegation.clone(),
        arguments: op.arguments.clone(),
        accepted_at: op.accepted_at,
        state: op.state.clone(),
        result_output: op.result.as_ref().map(|r| r.output.clone()),
        sealed,
    }
}

impl Daemon {
    /// Hydrates a settled Operation's output (top-level `output_artifact`/evidence and any
    /// spilled bulk members) when total artifact bytes fit within `max_bytes` (clamped to
    /// [`sw_kernel::MAX_HYDRATE_BYTES`]).
    pub async fn hydrate_result_bounded(
        &self,
        record: &Operation,
        max_bytes: usize,
    ) -> sw_kernel::HydratedOutput {
        let Some(result) = record.result.as_ref() else {
            return sw_kernel::HydratedOutput::Unavailable;
        };
        let keeps_evidence = self
            .registry()
            .get(&record.capability)
            .is_some_and(|d| d.evidence);
        let native_ref = record
            .receipts
            .last()
            .and_then(|r| r.native.get("artifact"))
            .and_then(serde_json::Value::as_str);
        let Ok(log) = self.log_reader().await else {
            return sw_kernel::HydratedOutput::Unavailable;
        };
        log.hydrate_result_output_bounded(result, keeps_evidence, native_ref, max_bytes)
    }

    /// Hydrates a settled Operation's `result` in place when total artifact bytes fit within
    /// `max_bytes` (clamped to [`sw_kernel::MAX_HYDRATE_BYTES`]). Clears `output_artifact` on
    /// hydration and leaves `result` untouched when oversized or unavailable.
    pub async fn hydrate_operation_result(
        &self,
        read: &mut OperationRead,
        max_bytes: usize,
    ) -> sw_kernel::HydratedOutput {
        let outcome = self.hydrate_result_bounded(&read.record, max_bytes).await;
        if let sw_kernel::HydratedOutput::Hydrated { ref output, .. } = outcome
            && let Some(result) = read.record.result.as_mut()
        {
            result.output = output.clone();
            result.output_artifact = None;
        }
        outcome
    }

    /// The family-facing read handle backed by this daemon.
    pub fn family_handle(&self) -> FamilyDaemon {
        FamilyDaemon::new(Arc::new(self.clone()))
    }

    /// The record of every Operation of `capabilities`, in the order each was accepted: the
    /// pools family folds each member's standing from its fills, borrows, returns and resets
    /// (checkpoints-grants-pools.md, "Phase D3: pools").
    pub async fn operations_of(
        &self,
        capabilities: Vec<CapabilityName>,
    ) -> Result<Vec<Operation>, CoreError> {
        self.read_call(move |kernel, _| {
            let mut found: Vec<Operation> = kernel
                .operations()
                .filter(|op| capabilities.contains(&op.capability))
                .cloned()
                .collect();
            found.sort_by_key(|op| op.cursor);
            found
        })
        .await
    }

    /// The most recently reported wall-clock / sleep gap in this daemon epoch, if any.
    pub async fn last_clock_gap(&self) -> Result<Option<ClockGap>, CoreError> {
        self.read_call(|kernel, _| kernel.last_clock_gap()).await
    }

    /// Every timestamped clock gap observed at or after `since` in this daemon epoch.
    pub async fn clock_gaps_since(
        &self,
        since: Timestamp,
    ) -> Result<Vec<RecordedClockGap>, CoreError> {
        self.read_call(move |kernel, _| kernel.clock_gaps_since(since))
            .await
    }

    /// What keeps the world from rest at the driver's now ([`sw_kernel::Kernel::restless`]):
    /// every Operation the kernel holds, its own included, and the wakes it owes, read in
    /// one call on the driver's thread. Test support for a class law's rest
    /// (sw_verb::laws::come_to_rest), built with the `faults` feature only. It reads and
    /// never writes.
    #[cfg(feature = "faults")]
    pub async fn restless(&self) -> Result<Vec<sw_kernel::Restless>, CoreError> {
        self.call(|kernel, now| kernel.restless(now)).await
    }
}

impl DaemonHandle for Daemon {
    fn info(&self) -> &DaemonInfo {
        Daemon::info(self)
    }

    fn now(&self) -> Timestamp {
        Daemon::now(self)
    }

    fn view<'a>(&'a self, request: ViewRequest) -> ComposeFuture<'a, Result<ViewPage, CoreError>> {
        Box::pin(Daemon::view(self, request))
    }

    fn catalogue_view<'a>(
        &'a self,
        request: ViewRequest,
    ) -> ComposeFuture<'a, Result<ViewPage, CoreError>> {
        Box::pin(Daemon::catalogue_view(self, request))
    }

    fn peer_owned_resources(&self) -> std::collections::BTreeMap<String, String> {
        Daemon::peer_owned_resources(self)
    }

    fn by_key<'a>(
        &'a self,
        scope: Scope,
        key: IntentKey,
    ) -> ComposeFuture<'a, Result<Option<OperationId>, CoreError>> {
        Box::pin(Daemon::by_key(self, scope, key))
    }

    fn operation_summary<'a>(
        &'a self,
        id: OperationId,
    ) -> ComposeFuture<'a, Result<Option<OperationSummary>, CoreError>> {
        Box::pin(async move {
            let Some(read) = Daemon::operation(self, id).await? else {
                return Ok(None);
            };
            let sealed = read
                .journal
                .iter()
                .rev()
                .find_map(|entry| match &entry.body {
                    Body::Result(result) => result.sealed.clone(),
                    Body::Accepted(_)
                    | Body::Intent(_)
                    | Body::Admitted(_)
                    | Body::EffectBegun(_)
                    | Body::Receipt(_)
                    | Body::Published(_)
                    | Body::Settled(_)
                    | Body::Note(_)
                    | Body::Resnapshot(_) => None,
                });
            let mut summary = summarize(&read.record, sealed);
            if let Some(reference) = summary
                .arguments
                .get("_arguments_artifact")
                .and_then(|v| v.get("artifact"))
                .and_then(serde_json::Value::as_str)
                && let Ok(eid) = reference.parse::<sw_kernel::EvidenceId>()
                && let Ok(Ok(Some(hydrated))) = self
                    .read_call(move |kernel, _| kernel.reader().and_then(|r| r.artifact(eid)))
                    .await
            {
                summary.arguments = hydrated;
            }
            Ok(Some(summary))
        })
    }

    fn operations_of<'a>(
        &'a self,
        capabilities: Vec<CapabilityName>,
    ) -> ComposeFuture<'a, Result<Vec<OperationSummary>, CoreError>> {
        Box::pin(async move {
            let ops = Daemon::operations_of(self, capabilities).await?;
            Ok(ops.iter().map(|op| summarize(op, None)).collect())
        })
    }

    fn grant_holds<'a>(
        &'a self,
        granted_by: DecisionId,
    ) -> ComposeFuture<'a, Result<bool, CoreError>> {
        Box::pin(async move {
            let grant = Daemon::grant(self, granted_by).await?;
            Ok(grant.at.holds())
        })
    }

    fn checkpoint<'a>(
        &'a self,
        resource: &'a str,
    ) -> ComposeFuture<'a, Result<Option<sw_compose::CheckpointSummary>, CoreError>> {
        Box::pin(async move {
            let sealed = Daemon::checkpoint(self, resource).await?;
            Ok(sealed.map(|last| sw_compose::CheckpointSummary {
                checkpoint: last.checkpoint,
                resource: last.resource,
                boundary: last.boundary,
                capture: last.capture,
            }))
        })
    }

    fn snapshot_store_into<'a>(
        &'a self,
        path: &'a std::path::Path,
    ) -> ComposeFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let reader = Daemon::log_reader(self)
                .await
                .map_err(|e| format!("reading the store: {e}"))?;
            reader
                .snapshot_into(path)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }

    fn last_clock_gap<'a>(&'a self) -> ComposeFuture<'a, Result<Option<ClockGap>, CoreError>> {
        Box::pin(Daemon::last_clock_gap(self))
    }

    fn clock_gaps_since<'a>(
        &'a self,
        since: Timestamp,
    ) -> ComposeFuture<'a, Result<Vec<RecordedClockGap>, CoreError>> {
        Box::pin(Daemon::clock_gaps_since(self, since))
    }
}
