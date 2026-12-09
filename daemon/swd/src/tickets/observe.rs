//! Fair, Context-scoped `tickets.snapshots.observe.v1` execution (Phase 5 / P4):
//! - Paginates through all `claims` View pages in `call.context` (lifting the offset-0 ceiling).
//! - Maintains a per-Context round-robin fairness cursor so >32 referenced tickets all get
//!   refreshed across runs instead of starving tickets 33+.
//! - Enforces a host-wide admission concurrency cap across Contexts.
//! - Short-circuits broken/unavailable sources (`SW_EXTENSION_NOT_RUNNING`, digest/signature
//!   refusals, stopped) per source without aborting healthy sibling sources in the same Context.
//! - Preserves last-known cached entries on source failure (per `ObservationFlow.tla`) and
//!   reports truthful `coverage`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_claims::{ClaimObject, ClaimRow, Reference};
use sw_compute::{Clock, ProviderError, SystemClock};
use sw_core::DaemonSlot;
use sw_family_claims::ReferenceSnapshot;
use sw_kernel::{
    Budget, ContextId, EffectCall, EffectError, EffectFuture, Execute, Receipt, ViewRequest,
};
use tokio::sync::Semaphore;

use super::resolve::{
    CachedTicketSnapshot, TicketCoverage, TicketSnapshots, read_stage_budget,
    remaining_effect_budget, resolve_stage_budget,
};
use super::{ADAPTER, MAX_TICKETS_PER_RUN, SNAPSHOTS_OBSERVE_CAPABILITY};
use crate::error::err_failed;

/// Host-wide maximum concurrent `tickets.snapshots.observe.v1` refreshes across all Contexts.
const HOST_SNAPSHOT_CONCURRENCY: usize = 3;
/// Safety cap on `claims` View pages walked per run.
const MAX_CLAIMS_PAGES: usize = 200;
const PER_TICKET_MAX_BUDGET: Duration = Duration::from_secs(6);

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveArgs {
    #[serde(default)]
    tickets: Vec<String>,
}

pub(super) struct TicketSnapshotsObserve {
    pub(super) daemon: DaemonSlot,
    pub(super) snapshots: Arc<TicketSnapshots>,
    pub(super) roles: Option<sw_extensions::Roles>,
    /// Per-Context round-robin fairness cursor (last canonical ticket key refreshed).
    pub(super) cursors: Mutex<BTreeMap<ContextId, String>>,
    /// Host-wide admission cap preventing multi-Context refresh storms.
    pub(super) admission: Arc<Semaphore>,
}

impl TicketSnapshotsObserve {
    pub(super) fn new(
        daemon: DaemonSlot,
        snapshots: Arc<TicketSnapshots>,
        roles: Option<sw_extensions::Roles>,
    ) -> Self {
        Self {
            daemon,
            snapshots,
            roles,
            cursors: Mutex::new(BTreeMap::new()),
            admission: Arc::new(Semaphore::new(HOST_SNAPSHOT_CONCURRENCY)),
        }
    }

    async fn collect_referenced_tickets(
        &self,
        context: &ContextId,
        explicit: &[String],
    ) -> BTreeSet<String> {
        let mut inputs = BTreeSet::new();
        if !explicit.is_empty() {
            for raw in explicit {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    inputs.insert(trimmed.to_owned());
                }
            }
            return inputs;
        }
        let Some(daemon) = self.daemon.get() else {
            return inputs;
        };
        let mut offset = 0usize;
        for _ in 0..MAX_CLAIMS_PAGES {
            let Ok(page) = daemon
                .view(ViewRequest {
                    view: "claims".into(),
                    operation: None,
                    budget: Budget::default(),
                    offset,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: context.clone(),
                })
                .await
            else {
                break;
            };
            for row in &page.rows {
                let Some(current) = row.get("current") else {
                    continue;
                };
                if let Ok(claim) = serde_json::from_value::<ClaimRow>(current.clone())
                    && claim.is_live()
                    && let ClaimObject::Reference(reference) = claim.object
                {
                    inputs.insert(reference.canonical());
                }
            }
            match page.omissions.continuation {
                Some(cont) if cont.offset > offset => offset = cont.offset,
                _ => break,
            }
        }
        inputs
    }

    fn select_fair_window(&self, context: &ContextId, all: &BTreeSet<String>) -> Vec<String> {
        select_round_robin_window(
            all,
            self.cursors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(context)
                .map(String::as_str),
            MAX_TICKETS_PER_RUN,
        )
    }

    fn advance_cursor(&self, context: &ContextId, window: &[String]) {
        if let Some(last) = window.last() {
            self.cursors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(context.clone(), last.clone());
        }
    }
}

/// Selects up to `limit` items from sorted `all`, starting strictly after `cursor` and wrapping
/// around to the start so large sets (>32 tickets) make steady fair progress across runs.
pub(super) fn select_round_robin_window(
    all: &BTreeSet<String>,
    cursor: Option<&str>,
    limit: usize,
) -> Vec<String> {
    if all.is_empty() || limit == 0 {
        return Vec::new();
    }
    let items: Vec<&String> = all.iter().collect();
    let start = match cursor {
        Some(prev) => items.iter().position(|k| k.as_str() > prev).unwrap_or(0),
        None => 0,
    };
    let take = limit.min(items.len());
    let mut out = Vec::with_capacity(take);
    for i in 0..take {
        out.push(items[(start + i) % items.len()].clone());
    }
    out
}

fn should_short_circuit_source(err: &ProviderError) -> bool {
    let text = err.to_string();
    text.contains("SW_EXTENSION_NOT_RUNNING")
        || text.contains("SW_EXTENSION_DIGEST")
        || text.contains("SW_EXTENSION_SIGNATURE")
        || text.contains("explicitly stopped")
}

impl Execute for TicketSnapshotsObserve {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ObserveArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    err_failed(
                        sw_kernel::reason::SW_INTENT_ARGUMENTS,
                        format!("invalid {SNAPSHOTS_OBSERVE_CAPABILITY} arguments: {e}"),
                    )
                })?;

            // Enforce host-wide admission cap across concurrent Context schedules.
            let _permit = self.admission.acquire().await.map_err(|_| {
                err_failed(
                    sw_kernel::reason::SW_EFFECT_FAILED,
                    "ticket snapshot admission semaphore closed".to_string(),
                )
            })?;

            let inputs = self
                .collect_referenced_tickets(call.context, &args.tickets)
                .await;
            let referenced = inputs.len();
            let window = self.select_fair_window(call.context, &inputs);
            let mut fetched = 0usize;
            let mut failed = 0usize;
            let mut short_circuited = 0usize;
            let mut snapshots_out = Vec::new();
            let mut broken_sources: BTreeSet<String> = BTreeSet::new();

            if let Some(roles) = self.roles.as_ref() {
                for raw in &window {
                    let ticket_budget = remaining_effect_budget().min(PER_TICKET_MAX_BUDGET);
                    let resolve_budget = resolve_stage_budget(ticket_budget);
                    let routed = match roles.route_ticket_sources_in(call.context, raw) {
                        Ok(list) => list,
                        Err(_) => {
                            failed += 1;
                            continue;
                        }
                    };
                    if routed.is_empty() {
                        continue;
                    }
                    let mut answered = false;
                    let mut tried_any = false;
                    for source in routed {
                        let source_key = source
                            .bundle_id()
                            .unwrap_or_else(|| source.kind())
                            .to_owned();
                        if broken_sources.contains(&source_key) {
                            short_circuited += 1;
                            continue;
                        }
                        tried_any = true;
                        let ticket_ref = match source
                            .resolve_with_provenance_budget(raw, resolve_budget)
                            .await
                        {
                            Ok((r, _)) => r,
                            Err(err) => {
                                if should_short_circuit_source(&err) {
                                    broken_sources.insert(source_key);
                                }
                                continue;
                            }
                        };
                        let Ok(reference) =
                            Reference::new(ticket_ref.source.clone(), ticket_ref.id.clone())
                        else {
                            failed += 1;
                            answered = true;
                            break;
                        };
                        let read_budget =
                            read_stage_budget(remaining_effect_budget().min(PER_TICKET_MAX_BUDGET));
                        match source
                            .read_with_provenance_budget(&ticket_ref.id, read_budget)
                            .await
                        {
                            Ok((rec, read_prov)) => {
                                let canonical = reference.canonical();
                                let snap = ReferenceSnapshot {
                                    title: Some(rec.title),
                                    state: Some(rec.state),
                                    summary: None,
                                    url: rec.web_url.or(ticket_ref.web_url),
                                };
                                let entry = CachedTicketSnapshot::from_snapshot(
                                    snap.clone(),
                                    read_prov,
                                    SystemClock.now(),
                                );
                                self.snapshots.insert_entry_in(
                                    call.context,
                                    canonical.clone(),
                                    entry,
                                );
                                fetched += 1;
                                snapshots_out.push(json!({
                                    "ref": canonical,
                                    "title": snap.title,
                                    "state": snap.state,
                                    "url": snap.url,
                                    "content": "external",
                                }));
                                answered = true;
                                break;
                            }
                            Err(err) => {
                                if should_short_circuit_source(&err) {
                                    broken_sources.insert(source_key);
                                }
                            }
                        }
                    }
                    if !answered && (tried_any || short_circuited > 0) {
                        failed += 1;
                    }
                }
            }

            self.advance_cursor(call.context, &window);
            let coverage = if referenced == 0 || (failed == 0 && broken_sources.is_empty()) {
                TicketCoverage::Checked
            } else if fetched > 0 {
                TicketCoverage::Partial
            } else {
                TicketCoverage::Unavailable
            };

            let mut output = Map::new();
            output.insert("referenced".into(), json!(referenced));
            output.insert("fetched".into(), json!(fetched));
            output.insert("failed".into(), json!(failed));
            output.insert("coverage".into(), json!(coverage.as_str()));
            output.insert("snapshots".into(), Value::Array(snapshots_out));
            if short_circuited > 0 {
                output.insert("short_circuited".into(), json!(short_circuited));
            }
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({
                    "referenced": referenced,
                    "fetched": fetched,
                    "failed": failed,
                    "coverage": coverage.as_str(),
                    "short_circuited": short_circuited,
                }),
                output,
                summary: format!(
                    "Refreshed {fetched} of {referenced} referenced ticket snapshot(s) ({failed} failed)."
                ),
                resource_generation: None,
            })
        })
    }
}
