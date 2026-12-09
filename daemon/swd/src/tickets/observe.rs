//! Fair, Context-scoped `tickets.snapshots.observe.v1` execution (Phase 5 / P4):
//! - Paginates through bounded `claims` View pages in `call.context` (lifting the offset-0
//!   ceiling without unbounded page materialization).
//! - Maintains a per-Context round-robin fairness cursor checkpointed incrementally per
//!   attempted ticket, and yields a clean `partial` result before operation deadline expiry so
//!   slow sources never starve later tickets.
//! - Enforces a host-wide admission concurrency cap across Contexts.
//! - Short-circuits broken/unavailable sources by typed `ProviderError::reason()` without
//!   aborting healthy sibling sources in the same Context.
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

pub(super) struct StageBudget {
    budget: Duration,
    start_remaining: Option<Duration>,
    started_at: jiff::Timestamp,
}

impl StageBudget {
    fn raw_remaining() -> Option<Duration> {
        sw_kernel::current_attempt_budget().map(|b| {
            b.remaining_now()
                .unwrap_or_else(|| b.remaining_duration(SystemClock.now()))
        })
    }

    pub(super) fn start(budget: Duration) -> Self {
        Self {
            budget,
            start_remaining: Self::raw_remaining(),
            started_at: SystemClock.now(),
        }
    }

    pub(super) fn remaining(&self) -> Duration {
        let elapsed = match (self.start_remaining, Self::raw_remaining()) {
            (Some(start), Some(cur)) => start.saturating_sub(cur),
            _ => Duration::from_millis(
                SystemClock
                    .now()
                    .duration_since(self.started_at)
                    .as_millis()
                    .max(0) as u64,
            ),
        };
        self.budget.saturating_sub(elapsed)
    }
}
use super::{ADAPTER, MAX_TICKETS_PER_RUN, SNAPSHOTS_OBSERVE_CAPABILITY, TicketContextStore};
use crate::error::err_failed;

/// Host-wide maximum concurrent `tickets.snapshots.observe.v1` refreshes across all Contexts.
const HOST_SNAPSHOT_CONCURRENCY: usize = 3;
/// Safety cap on `claims` View pages walked per run.
const MAX_CLAIMS_PAGES: usize = 200;
/// Bounded `claims` View page size so multi-tenant claim tables paginate instead of materializing
/// everything in one call.
const CLAIMS_PAGE_ROWS: usize = 256;
const CLAIMS_PAGE_BYTES: usize = 512 * 1024;
const PER_TICKET_MAX_BUDGET: Duration = Duration::from_secs(6);
/// Reserve before operation deadline so a slow window yields cleanly and preserves cursor progress.
const YIELD_SAFETY_MARGIN: Duration = Duration::from_secs(3);

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveArgs {
    #[serde(default)]
    tickets: Vec<String>,
}

pub(super) struct TicketSnapshotsObserve {
    pub(super) daemon: DaemonSlot,
    pub(super) snapshots: Arc<TicketSnapshots>,
    pub(super) contexts: TicketContextStore,
    pub(super) roles: Option<sw_extensions::Roles>,
    /// Per-Context round-robin fairness cursor (last canonical ticket key attempted).
    pub(super) cursors: Mutex<BTreeMap<ContextId, String>>,
    /// Per-Context claims-View discovery offset cursor so large claim sets (>200 pages or
    /// budget-yielded discovery) advance instead of restarting from offset 0 every run.
    pub(super) discovery_offsets: Mutex<BTreeMap<ContextId, usize>>,
    /// Per-Context in-memory queue of discovered-but-unprocessed canonical ticket keys so
    /// repeated discovery yields or 200-page caps never rescan page 0 or drop discovered tickets.
    pub(super) pending_queue: Mutex<BTreeMap<ContextId, std::collections::VecDeque<String>>>,
    /// Maximum claims pages walked per observe run (defaults to `MAX_CLAIMS_PAGES`).
    pub(super) max_claims_pages: usize,
    /// Rows requested per claims View page (defaults to `CLAIMS_PAGE_ROWS`).
    pub(super) claims_page_rows: usize,
    /// Host-wide admission cap preventing multi-Context refresh storms.
    pub(super) admission: Arc<Semaphore>,
}

impl TicketSnapshotsObserve {
    pub(super) fn new(
        daemon: DaemonSlot,
        snapshots: Arc<TicketSnapshots>,
        contexts: TicketContextStore,
        roles: Option<sw_extensions::Roles>,
    ) -> Self {
        Self {
            daemon,
            snapshots,
            contexts,
            roles,
            cursors: Mutex::new(BTreeMap::new()),
            discovery_offsets: Mutex::new(BTreeMap::new()),
            pending_queue: Mutex::new(BTreeMap::new()),
            max_claims_pages: MAX_CLAIMS_PAGES,
            claims_page_rows: CLAIMS_PAGE_ROWS,
            admission: Arc::new(Semaphore::new(HOST_SNAPSHOT_CONCURRENCY)),
        }
    }

    async fn collect_referenced_tickets(
        &self,
        context: &ContextId,
        explicit: &[String],
    ) -> (BTreeSet<String>, bool, Option<usize>, bool) {
        let mut inputs = BTreeSet::new();
        if !explicit.is_empty() {
            for raw in explicit {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    inputs.insert(trimmed.to_owned());
                }
            }
            return (inputs, true, None, false);
        }
        let Some(daemon) = self.daemon.get() else {
            return (inputs, false, None, false);
        };
        let mut offset = self
            .discovery_offsets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(context)
            .copied()
            .unwrap_or(0);
        for _ in 0..self.max_claims_pages {
            if remaining_effect_budget() <= YIELD_SAFETY_MARGIN {
                // Do NOT advance `discovery_offsets` yet — caller only commits `Some(offset)`
                // if the already-collected `inputs` are actually processed.
                return (inputs, false, Some(offset), true);
            }
            let Ok(page) = daemon
                .view(ViewRequest {
                    view: "claims".into(),
                    operation: None,
                    budget: Budget {
                        rows: Some(self.claims_page_rows),
                        bytes: Some(CLAIMS_PAGE_BYTES),
                    },
                    offset,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: context.clone(),
                })
                .await
            else {
                return (inputs, false, None, false);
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
                _ => {
                    return (inputs, true, None, false);
                }
            }
        }
        (inputs, false, Some(offset), false)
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

    fn checkpoint_cursor(&self, context: &ContextId, key: &str) {
        self.cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(context.clone(), key.to_owned());
    }

    fn pop_pending_window(&self, context: &ContextId, limit: usize) -> Vec<String> {
        let mut guard = self
            .pending_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(q) = guard.get_mut(context) else {
            return Vec::new();
        };
        let take = limit.min(q.len());
        let out: Vec<String> = q.drain(..take).collect();
        if q.is_empty() {
            guard.remove(context);
        }
        out
    }

    fn pending_len(&self, context: &ContextId) -> usize {
        self.pending_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(context)
            .map_or(0, std::collections::VecDeque::len)
    }

    fn requeue_front(&self, context: &ContextId, items: &[String]) {
        if items.is_empty() {
            return;
        }
        let mut guard = self
            .pending_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let q = guard.entry(context.clone()).or_default();
        for item in items.iter().rev() {
            q.push_front(item.clone());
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

fn explicit_source_prefix(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once(':')?;
    let s = scheme.trim();
    if s.is_empty()
        || rest.trim().is_empty()
        || s.eq_ignore_ascii_case("http")
        || s.eq_ignore_ascii_case("https")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(s)
}

/// Matches ONLY typed `ProviderError::reason()` codes so incidental error messages from a
/// healthy source can never suppress subsequent tickets.
fn should_short_circuit_source(err: &ProviderError) -> bool {
    matches!(
        err.reason().as_str(),
        "SW_EXTENSION_NOT_RUNNING"
            | "SW_EXTENSION_DIGEST"
            | "SW_EXTENSION_SIGNATURE"
            | "SW_MODULE_STOPPED"
            | "SW_MODULE_FAILED"
    )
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
            self.run_observe(call.context, args).await
        })
    }
}

impl TicketSnapshotsObserve {
    async fn run_observe(
        &self,
        context: &ContextId,
        args: ObserveArgs,
    ) -> Result<Receipt, EffectError> {
        // If this Context was removed via live config reload before its schedule cancelled,
        // skip immediately without fetching or repopulating cached snapshots.
        if !self.contexts.is_active_context(context) {
            self.pending_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(context);
            self.discovery_offsets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(context);
            let mut output = Map::new();
            output.insert("referenced".into(), json!(0));
            output.insert("fetched".into(), json!(0));
            output.insert("failed".into(), json!(0));
            output.insert("coverage".into(), json!(TicketCoverage::Checked.as_str()));
            output.insert("snapshots".into(), Value::Array(Vec::new()));
            output.insert("skipped_removed_context".into(), json!(true));
            return Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"skipped_removed_context": true}),
                output,
                summary: format!(
                    "Skipped ticket snapshot refresh for removed context {:?}.",
                    context.as_str()
                ),
                resource_generation: None,
            });
        }

        // Collect claims BEFORE acquiring the host-wide tracker refresh permit so slow
        // local View walks never hold an external-tracker admission slot.
        // Drain any already-queued discovered tickets first so repeated discovery yields or
        // 200-page caps make guaranteed forward progress without rescanning offset 0.
        let (window, referenced, discovery_complete, mut budget_yielded, from_queue) =
            if !args.tickets.is_empty() {
                let (inputs, complete, _, yielded) = self
                    .collect_referenced_tickets(context, &args.tickets)
                    .await;
                let total = inputs.len();
                let win = self.select_fair_window(context, &inputs);
                (win, total, complete, yielded, false)
            } else {
                let queued_batch = self.pop_pending_window(context, MAX_TICKETS_PER_RUN);
                if !queued_batch.is_empty() {
                    let remaining_queued = self.pending_len(context);
                    let has_more_pages = self
                        .discovery_offsets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains_key(context);
                    let total = queued_batch.len() + remaining_queued;
                    (queued_batch, total, !has_more_pages, false, true)
                } else {
                    let (inputs, complete, next_off, yielded) =
                        self.collect_referenced_tickets(context, &[]).await;
                    if complete {
                        self.discovery_offsets
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(context);
                    } else if let Some(off) = next_off {
                        self.discovery_offsets
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(context.clone(), off);
                    }
                    let total = inputs.len();
                    let mut all: std::collections::VecDeque<String> = inputs.into_iter().collect();
                    let take = MAX_TICKETS_PER_RUN.min(all.len());
                    let win: Vec<String> = all.drain(..take).collect();
                    if !all.is_empty() {
                        self.pending_queue
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(context.clone(), all);
                    }
                    (win, total, complete, yielded, true)
                }
            };
        let truncated_window = window.len() < referenced;

        let wait_budget = remaining_effect_budget().saturating_sub(YIELD_SAFETY_MARGIN);
        let mut semaphore_timed_out = false;
        let permit = if wait_budget.is_zero() || budget_yielded {
            budget_yielded = true;
            None
        } else {
            match tokio::time::timeout(wait_budget, self.admission.acquire()).await {
                Ok(Ok(p)) => Some(p),
                Ok(Err(_)) => {
                    return Err(err_failed(
                        sw_kernel::reason::SW_EFFECT_FAILED,
                        "ticket snapshot admission semaphore closed".to_string(),
                    ));
                }
                Err(_) => {
                    budget_yielded = true;
                    semaphore_timed_out = true;
                    None
                }
            }
        };

        let mut fetched = 0usize;
        let mut failed = 0usize;
        let mut unrouted = 0usize;
        let mut partial_records = 0usize;
        let mut short_circuited = 0usize;
        let mut attempted = 0usize;
        let mut snapshots_out = Vec::new();
        let mut broken_sources: BTreeSet<String> = BTreeSet::new();

        if let (Some(_permit), Some(roles)) = (permit, self.roles.as_ref()) {
            for (idx, raw) in window.iter().enumerate() {
                if !self.contexts.is_active_context(context) {
                    break;
                }
                let rem_total = remaining_effect_budget();
                if rem_total <= YIELD_SAFETY_MARGIN {
                    budget_yielded = true;
                    if from_queue {
                        self.requeue_front(context, &window[idx..]);
                    }
                    break;
                }
                attempted += 1;
                let ticket_budget = rem_total
                    .saturating_sub(YIELD_SAFETY_MARGIN)
                    .min(PER_TICKET_MAX_BUDGET);
                let resolve_stage = StageBudget::start(resolve_stage_budget(ticket_budget));

                let routed = match roles.route_ticket_sources_in(context, raw) {
                    Ok(list) => list,
                    Err(_) => {
                        failed += 1;
                        self.checkpoint_cursor(context, raw);
                        continue;
                    }
                };
                if routed.is_empty() {
                    unrouted += 1;
                    self.checkpoint_cursor(context, raw);
                    continue;
                }
                let expected_source = explicit_source_prefix(raw);
                let mut answered = false;
                let mut tried_any = false;
                let mut saw_short_circuit = false;
                for source in routed {
                    let stage_left = resolve_stage.remaining();
                    if stage_left.is_zero() {
                        break;
                    }
                    let source_key = source
                        .bundle_id()
                        .unwrap_or_else(|| source.kind())
                        .to_owned();
                    if broken_sources.contains(&source_key) {
                        short_circuited += 1;
                        saw_short_circuit = true;
                        continue;
                    }
                    tried_any = true;
                    let (ticket_ref, resolve_prov) =
                        match source.resolve_with_provenance_budget(raw, stage_left).await {
                            Ok(pair) => pair,
                            Err(err) => {
                                if should_short_circuit_source(&err) {
                                    broken_sources.insert(source_key);
                                }
                                continue;
                            }
                        };
                    if let Some(want_src) = expected_source
                        && !ticket_ref.source.eq_ignore_ascii_case(want_src)
                    {
                        continue;
                    }
                    let Ok(reference) =
                        Reference::new(ticket_ref.source.clone(), ticket_ref.id.clone())
                    else {
                        failed += 1;
                        answered = true;
                        break;
                    };
                    let read_budget = read_stage_budget(
                        remaining_effect_budget()
                            .saturating_sub(YIELD_SAFETY_MARGIN)
                            .min(PER_TICKET_MAX_BUDGET),
                    );
                    match source
                        .read_with_provenance_budget(&ticket_ref.id, read_budget)
                        .await
                    {
                        Ok((rec, read_prov)) => {
                            let observed_at = SystemClock.now();
                            let canonical = reference.canonical();
                            let cov = if rec.title.trim().is_empty() || rec.state.trim().is_empty()
                            {
                                partial_records += 1;
                                TicketCoverage::Partial
                            } else {
                                TicketCoverage::Checked
                            };
                            let (url, url_prov) = match rec.web_url {
                                Some(u) if !u.trim().is_empty() => (Some(u), read_prov.clone()),
                                _ => (ticket_ref.web_url.clone(), resolve_prov.clone()),
                            };
                            let snap = ReferenceSnapshot {
                                title: Some(rec.title),
                                state: Some(rec.state),
                                summary: None,
                                url,
                            };
                            let entry = CachedTicketSnapshot::from_live_read(
                                snap.clone(),
                                read_prov,
                                url_prov,
                                cov,
                                observed_at,
                            );
                            if !self.contexts.insert_snapshot_if_active(
                                &self.snapshots,
                                context,
                                canonical.clone(),
                                entry,
                            ) {
                                break;
                            }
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
                if !answered && (tried_any || saw_short_circuit) {
                    failed += 1;
                }
                // Checkpoint per attempted ticket so mid-window yields or timeouts never
                // restart from ticket 0 and starve later tickets.
                self.checkpoint_cursor(context, raw);
            }
        } else if budget_yielded {
            if from_queue && !window.is_empty() {
                self.requeue_front(context, &window);
            }
        } else {
            unrouted = window.len();
        }
        let _ = attempted;

        let coverage = if !discovery_complete {
            if fetched > 0 {
                TicketCoverage::Partial
            } else {
                TicketCoverage::Unavailable
            }
        } else if referenced == 0
            || (fetched == referenced
                && failed == 0
                && unrouted == 0
                && !truncated_window
                && !budget_yielded
                && partial_records == 0
                && broken_sources.is_empty())
        {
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
                "unrouted": unrouted,
                "discovery_complete": discovery_complete,
                "budget_yielded": budget_yielded,
                "semaphore_timed_out": semaphore_timed_out,
                "coverage": coverage.as_str(),
                "short_circuited": short_circuited,
            }),
            output,
            summary: format!(
                "Refreshed {fetched} of {referenced} referenced ticket snapshot(s) ({failed} failed)."
            ),
            resource_generation: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel::{AttemptBudget, with_attempt_budget};

    #[tokio::test]
    async fn tight_budget_yields_cleanly_before_semaphore_or_source_timeout() {
        let store = TicketContextStore::default();
        let obs = TicketSnapshotsObserve::new(
            DaemonSlot::default(),
            Arc::new(TicketSnapshots::default()),
            store,
            None,
        );
        // Exhaust all semaphore permits so an unbounded acquire() would hang forever.
        let _held = obs
            .admission
            .acquire_many(HOST_SNAPSHOT_CONCURRENCY as u32)
            .await
            .expect("hold permits");
        // Use a budget > SAFETY_HEADROOM (1s) + YIELD_SAFETY_MARGIN (3s) so wait_budget is
        // positive (~120ms) and run_observe actually enters tokio::time::timeout(admission.acquire()).
        let budget =
            AttemptBudget::new(SystemClock.now(), jiff::SignedDuration::from_millis(4_120));
        let args = ObserveArgs {
            tickets: vec!["youtrack:INT-1".into(), "youtrack:INT-2".into()],
        };
        let receipt = with_attempt_budget(budget, obs.run_observe(&ContextId::default(), args))
            .await
            .expect("budget yield must return clean receipt");
        assert_eq!(receipt.native["budget_yielded"], json!(true));
        assert_eq!(receipt.native["semaphore_timed_out"], json!(true));
        assert_eq!(receipt.output["coverage"], json!("unavailable"));
    }

    #[tokio::test]
    async fn removed_context_skips_observe_without_repopulating_snapshots() {
        let mut cfg = sw_config::Config::default();
        cfg.contexts
            .insert("kept".into(), sw_config::ContextConfig::default());
        let store = TicketContextStore::new(super::super::TicketContextMap::from_config(&cfg));
        let snapshots = Arc::new(TicketSnapshots::default());
        let obs =
            TicketSnapshotsObserve::new(DaemonSlot::default(), snapshots.clone(), store, None);
        let args = ObserveArgs {
            tickets: vec!["youtrack:INT-42".into()],
        };
        let removed_ctx: ContextId = "removed".parse().expect("ctx");
        let receipt = obs
            .run_observe(&removed_ctx, args)
            .await
            .expect("skip removed context");
        assert_eq!(receipt.output["skipped_removed_context"], json!(true));
        assert_eq!(receipt.output["fetched"], json!(0));
        assert!(snapshots.get_in(&removed_ctx, "youtrack:INT-42").is_none());
    }

    #[tokio::test]
    async fn pending_queue_drains_all_tickets_across_runs_without_starving_on_yield() {
        let store = TicketContextStore::default();
        let obs = TicketSnapshotsObserve::new(
            DaemonSlot::default(),
            Arc::new(TicketSnapshots::default()),
            store,
            None,
        );
        let ctx = ContextId::default();
        let seeded: std::collections::VecDeque<String> =
            (1..=70).map(|i| format!("youtrack:INT-{i:03}")).collect();
        obs.pending_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ctx.clone(), seeded);
        // Simulate tight-budget yield before acquiring permit: popped 32 must be requeued at front.
        let tight = AttemptBudget::new(SystemClock.now(), jiff::SignedDuration::from_secs(2));
        let yielded = with_attempt_budget(
            tight,
            obs.run_observe(&ctx, ObserveArgs { tickets: vec![] }),
        )
        .await
        .expect("yield");
        assert_eq!(yielded.native["budget_yielded"], json!(true));
        assert_eq!(
            obs.pending_len(&ctx),
            70,
            "yield before permit must requeue popped window without dropping tickets"
        );
        // Now drain all 70 across 3 runs (32 + 32 + 6 = 70) without rescanning offset 0.
        let r1 = obs
            .run_observe(&ctx, ObserveArgs { tickets: vec![] })
            .await
            .expect("r1");
        assert_eq!(r1.native["unrouted"], json!(32));
        assert_eq!(obs.pending_len(&ctx), 38);
        let r2 = obs
            .run_observe(&ctx, ObserveArgs { tickets: vec![] })
            .await
            .expect("r2");
        assert_eq!(r2.native["unrouted"], json!(32));
        assert_eq!(obs.pending_len(&ctx), 6);
        let r3 = obs
            .run_observe(&ctx, ObserveArgs { tickets: vec![] })
            .await
            .expect("r3");
        assert_eq!(r3.native["unrouted"], json!(6));
        assert_eq!(obs.pending_len(&ctx), 0);
    }

    #[test]
    fn reload_and_prune_fences_in_flight_snapshot_insert() {
        let mut cfg = sw_config::Config::default();
        cfg.contexts
            .insert("kept".into(), sw_config::ContextConfig::default());
        cfg.contexts
            .insert("gone".into(), sw_config::ContextConfig::default());
        let store = TicketContextStore::new(super::super::TicketContextMap::from_config(&cfg));
        let snapshots = TicketSnapshots::default();
        let gone: ContextId = "gone".parse().expect("ctx");
        let entry = CachedTicketSnapshot::from_live_read(
            ReferenceSnapshot {
                title: Some("T".into()),
                state: Some("Open".into()),
                summary: None,
                url: None,
            },
            None,
            None,
            TicketCoverage::Checked,
            SystemClock.now(),
        );
        assert!(store.insert_snapshot_if_active(
            &snapshots,
            &gone,
            "youtrack:INT-1".into(),
            entry.clone()
        ));
        assert!(snapshots.get_in(&gone, "youtrack:INT-1").is_some());

        cfg.contexts.remove("gone");
        let next_map = super::super::TicketContextMap::from_config(&cfg);
        let active: BTreeSet<ContextId> = ["kept".parse().expect("ctx")].into_iter().collect();
        store.reload_and_prune(next_map, &snapshots, &active);
        assert!(snapshots.get_in(&gone, "youtrack:INT-1").is_none());
        assert!(!store.insert_snapshot_if_active(
            &snapshots,
            &gone,
            "youtrack:INT-1".into(),
            entry
        ));
        assert!(snapshots.get_in(&gone, "youtrack:INT-1").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_filtered_discovery_window_advances_offset_and_discovers_later_page_tickets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut composer = sw_core::Composer::new();
        let slot = composer.daemon();
        let claim_types = sw_claims::ClaimTypeRegistry::new();
        claim_types
            .register_type(sw_claims::ClaimType {
                name: "note".into(),
                version: 1,
                subject_kind: "resource".into(),
                object: sw_claims::ObjectKind::Value {
                    schema: json!({"type": "string"}),
                },
                cardinality: sw_claims::Cardinality::Many,
                role: sw_claims::Role::About,
                derived: false,
                corroborates: None,
                stale: sw_claims::StaleRule::Never,
                display: sw_claims::DisplayHint::default(),
                arguments_schema: None,
            })
            .expect("note type");
        claim_types
            .register_type(sw_claims::ClaimType {
                name: "implements".into(),
                version: 1,
                subject_kind: "resource".into(),
                object: sw_claims::ObjectKind::Reference { source: None },
                cardinality: sw_claims::Cardinality::Many,
                role: sw_claims::Role::About,
                derived: false,
                corroborates: None,
                stale: sw_claims::StaleRule::Never,
                display: sw_claims::DisplayHint::default(),
                arguments_schema: None,
            })
            .expect("implements type");
        let snapshots = Arc::new(TicketSnapshots::default());
        sw_family_claims::register(&mut composer, claim_types, snapshots.clone()).expect("claims");
        let comp = composer.compose(1).expect("compose");
        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
        let policy = sw_kernel::policy::Policy {
            layers: vec![sw_kernel::policy::Layer::parse("test", yaml).expect("policy")],
            ceilings: BTreeMap::new(),
            saved: sw_kernel::policy::Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"observe-empty-window"}"#)
                .expect("digest"),
        };
        let started = sw_core::driver::open(
            &comp,
            sw_core::driver::Open {
                path: &dir.path().join("swd.db"),
                policy,
                kernel: sw_kernel::KernelConfig::default(),
                driver: sw_core::DriverConfig::default(),
                ids: Box::new(sw_kernel::RngIds::from_system()),
                clock: Arc::new(SystemClock),
                runtime: tokio::runtime::Handle::current(),
            },
        )
        .expect("open daemon");

        let caller: sw_kernel::Principal = "obs@host".parse().expect("principal");
        let ctx = ContextId::default();
        // Assert 25 non-reference claims (filling page 1 of 20 rows completely with 0 tickets)
        // followed by 3 real ticket reference claims on page 2.
        for i in 0..25 {
            let sub = started
                .daemon
                .submit(sw_kernel::Intent {
                    principal: caller.clone(),
                    delegation: None,
                    parent: None,
                    key: sw_kernel::IntentKey::new(format!("nonref-{i:03}")).expect("key"),
                    capability: sw_kernel::CapabilityName::new("claims.assert.v1").expect("cap"),
                    arguments: json!({
                        "subject": format!("res_000_{i:03}"),
                        "type": "note",
                        "object": {"kind": "value", "value": format!("note-{i}")}
                    }),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ctx.clone(),
                })
                .await
                .expect("submit nonref");
            let op_id = match sub {
                sw_kernel::Submitted::Accepted { operation, .. }
                | sw_kernel::Submitted::Existing { operation } => operation,
                other => panic!("unexpected submit: {other:?}"),
            };
            let mut changes = started.daemon.feed().changes();
            loop {
                changes.borrow_and_update();
                if let Some(op) = started.daemon.operation(op_id).await.expect("op")
                    && op.record.settled()
                {
                    break;
                }
                changes.changed().await.expect("feed");
            }
        }
        for i in 1..=3 {
            let sub = started
                .daemon
                .submit(sw_kernel::Intent {
                    principal: caller.clone(),
                    delegation: None,
                    parent: None,
                    key: sw_kernel::IntentKey::new(format!("ref-{i:03}")).expect("key"),
                    capability: sw_kernel::CapabilityName::new("claims.assert.v1").expect("cap"),
                    arguments: json!({
                        "subject": format!("zzz_ref_{i:03}"),
                        "type": "implements",
                        "object": {"kind": "reference", "source": "youtrack", "id": format!("EMP-{i}")}
                    }),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ctx.clone(),
                })
                .await
                .expect("submit ref");
            let op_id = match sub {
                sw_kernel::Submitted::Accepted { operation, .. }
                | sw_kernel::Submitted::Existing { operation } => operation,
                other => panic!("unexpected submit: {other:?}"),
            };
            let mut changes = started.daemon.feed().changes();
            loop {
                changes.borrow_and_update();
                if let Some(op) = started.daemon.operation(op_id).await.expect("op")
                    && op.record.settled()
                {
                    break;
                }
                changes.changed().await.expect("feed");
            }
        }

        let mut obs =
            TicketSnapshotsObserve::new(slot, snapshots, TicketContextStore::default(), None);
        // Cap to 1 claims page of 20 rows per run so run 1 walks ONLY non-reference rows on page 1.
        obs.max_claims_pages = 1;
        obs.claims_page_rows = 20;

        let run1 = obs
            .run_observe(&ctx, ObserveArgs { tickets: vec![] })
            .await
            .expect("run 1");
        assert_eq!(
            run1.output["referenced"],
            json!(0),
            "page 1 has 0 reference claims"
        );
        let saved_off = obs
            .discovery_offsets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ctx)
            .copied();
        assert!(
            saved_off.is_some_and(|off| off >= 20),
            "empty filtered claims window MUST advance discovery_offsets instead of repeating offset 0: {saved_off:?}"
        );

        // Run 2 MUST resume at offset >= 20, discover all 3 reference claims on page 2, and
        // clear discovery_offsets on completion!
        let run2 = obs
            .run_observe(&ctx, ObserveArgs { tickets: vec![] })
            .await
            .expect("run 2");
        assert_eq!(
            run2.output["referenced"],
            json!(3),
            "run 2 must discover all 3 page-2 tickets after empty page-1 window"
        );
        assert!(
            !obs.discovery_offsets
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&ctx),
            "completed discovery must clear discovery_offsets"
        );

        started.daemon.stop();
        let _ = started.thread.join();
    }
}
