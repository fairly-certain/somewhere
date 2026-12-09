//! Single-owner idle wake and identity-fenced availability propagation for [`Modules`].
//!
//! Shares one wake/failure propagation mechanism across compute provider [`sw_bundle::Session`],
//! role [`sw_bundle::RoleSession`], and capability [`crate::modules_invoke::Invoke`] surfaces.

use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_bundle::AvailabilityHandle;
use sw_core::Daemon;
use sw_kernel::{ContextId, EffectError, Reason, bundle, current_attempt_budget};

use crate::lifecycle_ext::scoped_start_key;
use crate::modules::{Modules, ProcessKey};
use crate::modules_submit::{SettledOutcome, submit_settled_outcome_in_context};

pub(crate) fn now_instant() -> tokio::time::Instant {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(time): an invocation's deadline on tokio's real clock"
    )]
    tokio::time::Instant::now()
}

/// Computes `(instant_deadline, wall_deadline)` from the same clamped remaining awake duration
/// so the local timeout and wire `"deadline"` always agree.
pub(crate) fn resolve_invoke_deadline(
    fallback: Duration,
    fallback_now: Timestamp,
) -> (tokio::time::Instant, Timestamp) {
    let began = now_instant();
    let (now, rem) = if let Some(budget) = current_attempt_budget() {
        let now = budget.now().unwrap_or(fallback_now);
        (now, budget.remaining_duration(now).min(fallback))
    } else {
        (fallback_now, fallback)
    };
    let deadline_at = now
        .checked_add(SignedDuration::try_from(rem).unwrap_or_default())
        .unwrap_or(now);
    (began + rem, deadline_at)
}

/// Last start or runtime failure recorded for a `(bundle, ContextId)` pair, read by
/// capability [`crate::modules_invoke::Invoke`] and newly created cold role sessions.
#[derive(Debug, Clone)]
pub(crate) struct StartFailure {
    pub(crate) reason: Reason,
    pub(crate) detail: Arc<str>,
    pub(crate) generation: Option<String>,
    pub(crate) since: Timestamp,
}

const WAKE_SETTLE_WAIT: Duration = Duration::from_secs(130);

impl Modules {
    /// Returns the per-`ProcessKey` lock serializing isolated lazy starts in `Invoke`.
    pub(crate) fn lazy_start_lock(&self, key: &ProcessKey) -> Arc<tokio::sync::Mutex<()>> {
        self.lazy_starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Resolves (or safely lazy-starts for isolated siblings) the subprocess backing `Invoke`.
    /// Never restarts an explicitly stopped Context or a previously failed Context, and
    /// serializes concurrent lazy starts per `ProcessKey`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve_process_for_invoke(
        &self,
        bundle: &str,
        digest: sw_digest::Digest<sw_digest::Bundle>,
        offer: &crate::modules::Offer,
        installed: &crate::installed::Installed,
        proc_key: &ProcessKey,
        context: &ContextId,
        operation: sw_kernel::OperationId,
        delegation: Option<sw_kernel::Delegation>,
        capability: &str,
    ) -> Result<Arc<crate::host::Process>, EffectError> {
        let isolated = offer.manifest.is_context_isolated();
        if let Some(p) = self.process(proc_key) {
            return Ok(p);
        }
        if self.is_stopped(bundle, context) {
            return Err(crate::modules::failed(
                crate::host::NOT_RUNNING,
                format!(
                    "{} is stopped in context {}; start its module explicitly",
                    installed.manifest.reference(),
                    context.as_str()
                ),
            ));
        }
        if let Some(failure) = self.last_failure(bundle, context, isolated) {
            return Err(crate::modules::failed(
                crate::host::NOT_RUNNING,
                format!(
                    "{} did not start ({}): {}",
                    installed.manifest.reference(),
                    failure.reason,
                    failure.detail
                ),
            ));
        }
        if isolated && self.has_any_running(&digest) {
            let start_lock = self.lazy_start_lock(proc_key);
            let _start_guard = start_lock.lock().await;
            if let Some(existing) = self.process(proc_key) {
                return Ok(existing);
            }
            if self.is_stopped(bundle, context) {
                return Err(crate::modules::failed(
                    crate::host::NOT_RUNNING,
                    format!(
                        "{} is stopped in context {}; start its module explicitly",
                        installed.manifest.reference(),
                        context.as_str()
                    ),
                ));
            }
            let _ = {
                let _w = sw_kernel::enter_wait_if_active(
                    bundle,
                    "capability",
                    capability,
                    "start",
                    || (self.settings.now)(),
                );
                self.start(proc_key.clone(), offer, operation, None).await
            }?;
            let started_proc = self.process(proc_key).ok_or_else(|| {
                crate::modules::failed(
                    crate::host::NOT_RUNNING,
                    format!(
                        "{} has no process for context {}",
                        installed.manifest.reference(),
                        context.as_str()
                    ),
                )
            })?;
            if let Some(d) = delegation
                && let Some(daemon) = self.slot.get()
                && let Ok(Some(read)) = daemon.operation(operation).await
            {
                *started_proc
                    .bound_authority
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some((read.record.principal, d));
            }
            return Ok(started_proc);
        }
        Err(crate::modules::failed(
            crate::host::NOT_RUNNING,
            format!(
                "{} has no process: start its module",
                installed.manifest.reference()
            ),
        ))
    }

    /// Whether `(bundle, context)` was explicitly stopped by an operator and has not since
    /// received an explicit `kernel.module.start.v1`.
    pub(crate) fn is_stopped(&self, bundle: &str, context: &ContextId) -> bool {
        self.stopped_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(bundle.to_owned(), context.clone()))
    }

    fn is_serving_in_context(&self, bundle: &str, context: &ContextId) -> bool {
        self.roles.is_serving_in(bundle, context)
            || self
                .settings
                .providers
                .session_in(bundle, context)
                .is_some_and(|s| s.serving())
    }

    /// Records a start failure for `(bundle, context)` and propagates `Unavailable` to any
    /// matching role or compute session (epoch-fenced so a late failure never clobbers a
    /// serving process or explicit operator stop).
    pub(crate) fn record_start_failure(
        &self,
        bundle: &str,
        context: &ContextId,
        generation: Option<String>,
        reason: Reason,
        detail: impl Into<Arc<str>>,
        fenced_epoch: Option<u64>,
    ) {
        if fenced_epoch.is_none()
            && (self.is_serving_in_context(bundle, context) || self.is_stopped(bundle, context))
        {
            return;
        }
        let detail: Arc<str> = detail.into();
        let since = (self.settings.now)();
        self.record_failed_input_fingerprint(
            bundle,
            context,
            generation.clone(),
            reason.as_str(),
            &detail,
            since,
        );
        {
            let mut failures = self
                .last_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            failures.entry(context.clone()).or_default().insert(
                bundle.to_owned(),
                StartFailure {
                    reason: reason.clone(),
                    detail: Arc::clone(&detail),
                    generation: generation.clone(),
                    since,
                },
            );
        }
        self.roles.mark_unavailable_in(
            bundle,
            context,
            reason.clone(),
            Arc::clone(&detail),
            generation.clone(),
            since,
            fenced_epoch,
        );
        if let Some(session) = self.settings.providers.session_in(bundle, context) {
            session.availability().mark_unavailable(
                reason,
                detail,
                generation,
                since,
                fenced_epoch,
            );
        }
    }

    /// Records a failed `EffectError` from `kernel.module.start.v1`.
    pub(crate) fn record_start_error(
        &self,
        bundle: &str,
        context: &ContextId,
        generation: Option<String>,
        error: &EffectError,
    ) {
        self.record_start_failure(
            bundle,
            context,
            generation,
            error.reason.clone(),
            error.message.as_str(),
            None,
        );
    }

    /// Clears any recorded start failure for `(bundle, context)` once a process is serving.
    pub(crate) fn clear_start_failure(&self, bundle: &str, context: &ContextId) {
        let mut guard = self
            .last_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(by_bundle) = guard.get_mut(context) {
            by_bundle.remove(bundle);
            if by_bundle.is_empty() {
                guard.remove(context);
            }
        }
        drop(guard);
        self.repair.failed_inputs.clear(bundle, context);
    }

    /// Returns the last recorded start failure for `(bundle, context)`. Isolated bundles never
    /// fall back to the default Context's failure record.
    pub(crate) fn last_failure(
        &self,
        bundle: &str,
        context: &ContextId,
        context_isolated: bool,
    ) -> Option<StartFailure> {
        let failures = self
            .last_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(hit) = failures.get(context).and_then(|m| m.get(bundle)) {
            return Some(hit.clone());
        }
        if !context_isolated {
            return failures
                .get(&ContextId::default())
                .and_then(|m| m.get(bundle))
                .cloned();
        }
        None
    }

    /// O(log C) snapshot of active start failures for `filter_ctx` (or all Contexts when `None`).
    pub(crate) fn snapshot_failures_for(
        &self,
        filter_ctx: Option<&ContextId>,
    ) -> Vec<((String, ContextId), StartFailure)> {
        let guard = self
            .last_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match filter_ctx {
            Some(want) => guard
                .get(want)
                .map(|m| {
                    m.iter()
                        .map(|(b, f)| ((b.clone(), want.clone()), f.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            None => guard
                .iter()
                .flat_map(|(c, m)| {
                    m.iter()
                        .map(move |(b, f)| ((b.clone(), c.clone()), f.clone()))
                })
                .collect(),
        }
    }

    /// Executes a `kernel.module.start.v1` lifecycle transition with start-failure recording
    /// and availability propagation. Only explicit start clears an operator `Stopped` state.
    pub(crate) async fn run_start_lifecycle(
        &self,
        arguments: &sw_kernel::bundle::Arguments,
        start: sw_kernel::OperationId,
        context: &ContextId,
        authority: Option<String>,
        row: &mut serde_json::Map<String, serde_json::Value>,
    ) -> Result<&'static str, EffectError> {
        self.stopped_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(arguments.bundle.clone(), context.clone()));
        let unpinned = arguments.digest.is_none();
        let (digest, offer) = match self.offer_of(arguments) {
            Ok(found) => found,
            Err(err) => {
                self.record_start_error(&arguments.bundle, context, arguments.digest.clone(), &err);
                return Err(err);
            }
        };
        if !self.has_any_running(&digest) {
            self.stopped_contexts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(b, _)| b != &arguments.bundle);
        }
        let (digest, offer, isolation) = match self
            .start_with_reload(digest, offer, start, context, authority, unpinned)
            .await
        {
            Ok(started) => {
                self.clear_start_failure(&arguments.bundle, context);
                started
            }
            Err(err) => {
                self.record_start_error(&arguments.bundle, context, Some(digest.to_string()), &err);
                return Err(err);
            }
        };
        row.insert("version".into(), json!(offer.manifest.manifest.version));
        row.insert("digest".into(), json!(digest.to_string()));
        row.insert("host".into(), json!(offer.manifest.host().as_str()));
        if let Some(isolation) = isolation {
            row.insert("isolation".into(), isolation);
        }
        Ok("ready")
    }

    /// Marks `(bundle, context)` explicitly stopped by an operator so callers refuse
    /// immediately and never auto-wake it (including isolated capability invocations).
    pub(crate) fn mark_stopped_in_context(&self, bundle: &str, context: &ContextId) {
        self.stopped_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((bundle.to_owned(), context.clone()));
        self.roles.mark_stopped_in(bundle, context);
        if let Some(session) = self.settings.providers.session_in(bundle, context) {
            session.availability().mark_stopped();
        }
    }

    fn session_handles(&self, bundle: &str, context: &ContextId) -> Vec<AvailabilityHandle> {
        let mut handles = Vec::new();
        if let Some(role_avail) = self.roles.availability_in(bundle, context) {
            handles.push(role_avail);
        }
        if let Some(session) = self.settings.providers.session_in(bundle, context) {
            handles.push(session.availability());
        }
        handles
    }

    /// Binds the single-owner idle wake callback onto every existing and future
    /// [`sw_bundle::RoleSession`] managed by `self.roles`, seeding cold sessions from any
    /// already-recorded stop or failure state.
    pub(crate) fn bind_role_wakes(self: &Arc<Self>) {
        let weak: Weak<Modules> = Arc::downgrade(self);
        self.roles
            .set_wake_binder(Arc::new(move |bundle, ctx, session| {
                let Some(modules) = weak.upgrade() else {
                    return;
                };
                let avail = session.availability();
                if modules.is_stopped(bundle, ctx) {
                    avail.mark_stopped();
                } else if let Some(failure) = modules.last_failure(bundle, ctx, true) {
                    avail.mark_unavailable(
                        failure.reason,
                        failure.detail,
                        failure.generation,
                        failure.since,
                        None,
                    );
                }
                let bundle_id = bundle.to_owned();
                let context = ctx.clone();
                let me = Arc::downgrade(&modules);
                session.on_idle(Arc::new(move || {
                    trigger_single_owner_wake(&me, &avail, &bundle_id, &context);
                }));
            }));
    }

    /// Registers a single-owner idle wake on a compute provider [`sw_bundle::Session`].
    pub(crate) fn register_single_owner_provider_wake(
        &self,
        session: &sw_bundle::Session,
        daemon: &Daemon,
        id: &str,
        context: &ContextId,
    ) {
        let _ = daemon;
        let avail = session.availability();
        if self.is_stopped(id, context) {
            avail.mark_stopped();
        } else if let Some(failure) = self.last_failure(id, context, true) {
            avail.mark_unavailable(
                failure.reason,
                failure.detail,
                failure.generation,
                failure.since,
                None,
            );
        }
        let bundle_id = id.to_owned();
        let ctx = context.clone();
        let me = self.me.clone();
        session.on_idle(Arc::new(move || {
            trigger_single_owner_wake(&me, &avail, &bundle_id, &ctx);
        }));
    }
}

/// Atomically claims the single in-flight wake slot shared across all surfaces for
/// `(bundle_id, ctx)` and submits one `kernel.module.start.v1`, settling with an owner check so
/// a stale wake never overwrites a newer start or explicit stop.
fn trigger_single_owner_wake(
    me: &Weak<Modules>,
    primary_avail: &AvailabilityHandle,
    bundle_id: &str,
    ctx: &ContextId,
) {
    let Some(modules) = me.upgrade() else {
        return;
    };
    if modules.is_stopped(bundle_id, ctx) {
        primary_avail.mark_stopped();
        return;
    }
    let Some(daemon) = modules.slot.get().cloned() else {
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let owner_key = (bundle_id.to_owned(), ctx.clone());
    let seq = modules.wake_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let epoch = daemon.info().epoch.get();
    let key = scoped_start_key(&format!("wake-{seq}"), bundle_id, ctx, epoch);
    {
        let mut wakes = modules
            .in_flight_wakes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if wakes.contains_key(&owner_key) {
            return;
        }
        if !primary_avail.try_begin_start(Some(key.clone())) {
            return;
        }
        for handle in modules.session_handles(bundle_id, ctx) {
            let _ = handle.try_begin_start(Some(key.clone()));
        }
        wakes.insert(owner_key.clone(), key.clone());
    }
    // Pass an explicit digest ONLY for a genuine Context pin; unpinned wakes omit `digest` so
    // `offer_of` and `reload_installed(unpinned = true)` always check live on-disk `.current`
    // (failing closed if `.current` was corrupted after boot).
    let digest = modules
        .context_generation(bundle_id, ctx)
        .filter(|d| modules.offered_read().contains_key(d))
        .map(|d| d.to_string());
    let arguments = match &digest {
        Some(digest) => json!({"bundle": bundle_id, "digest": digest}),
        None => json!({"bundle": bundle_id}),
    };
    let primary_avail = primary_avail.clone();
    let bundle_id = bundle_id.to_owned();
    let ctx = ctx.clone();
    let weak = me.clone();
    modules.spawn_task_on(&runtime, async move {
        let outcome = submit_settled_outcome_in_context(
            &daemon,
            &key,
            bundle::START,
            arguments,
            WAKE_SETTLE_WAIT,
            ctx.clone(),
        )
        .await;
        let still_owner = weak.upgrade().is_some_and(|m| {
            let mut wakes = m
                .in_flight_wakes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if wakes.get(&owner_key).is_some_and(|cur| cur == &key) {
                wakes.remove(&owner_key);
                true
            } else {
                false
            }
        });
        let all_handles = weak
            .upgrade()
            .map(|m| m.session_handles(&bundle_id, &ctx))
            .unwrap_or_default();
        if !still_owner {
            return;
        }
        match outcome {
            SettledOutcome::Succeeded => {
                // Only clear Starting if we are still the active owner (never clobber a newer start).
                primary_avail.try_clear_starting(&key);
                for h in &all_handles {
                    h.try_clear_starting(&key);
                }
            }
            SettledOutcome::GivingWay => {
                tracing::info!(
                    bundle = %bundle_id,
                    "the daemon gives way: calls waiting for the bundle answer that it is not running"
                );
                primary_avail.mark_giving_way();
                for h in &all_handles {
                    h.mark_giving_way();
                }
            }
            SettledOutcome::Failed { reason, message } => {
                tracing::warn!(
                    bundle = %bundle_id,
                    %reason,
                    %message,
                    "the bundle's wake start failed; unblocking waiting calls"
                );
                let now = weak
                    .upgrade()
                    .map(|m| (m.settings.now)())
                    .unwrap_or(Timestamp::UNIX_EPOCH);
                let updated = primary_avail.mark_unavailable_if_owner(
                    &key,
                    reason.clone(),
                    message.as_str(),
                    digest.clone(),
                    now,
                );
                for h in &all_handles {
                    h.mark_unavailable_if_owner(
                        &key,
                        reason.clone(),
                        message.as_str(),
                        digest.clone(),
                        now,
                    );
                }
                if updated && let Some(m) = weak.upgrade() {
                    m.record_start_failure(&bundle_id, &ctx, digest, reason, message, None);
                }
            }
            SettledOutcome::TimedOut(message) => {
                tracing::warn!(
                    bundle = %bundle_id,
                    %message,
                    "the bundle's wake start did not settle in time; clearing Starting owner"
                );
                primary_avail.try_clear_starting(&key);
                for h in &all_handles {
                    h.try_clear_starting(&key);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn p2_resolve_invoke_deadline_uses_attempt_budget_and_clamps_to_fallback() {
        let base = Timestamp::from_second(1_700_000_000).expect("ts");
        let after_bulkhead = Timestamp::from_second(1_700_000_004).expect("ts");

        // Outside any AttemptBudget, falls back to declared timeout from fallback_now.
        let (inst_fb, wall_fb) = resolve_invoke_deadline(Duration::from_secs(15), base);
        assert_eq!(wall_fb, Timestamp::from_second(1_700_000_015).expect("ts"));
        let delta_fb = inst_fb.saturating_duration_since(now_instant());
        assert!(
            delta_fb >= Duration::from_secs(14) && delta_fb <= Duration::from_secs(15),
            "expected ~15s fallback, got {delta_fb:?}"
        );

        // Inside a 45 s driver budget (manifest 15 s + 30 s grace) where 4 s elapsed in the
        // bulkhead, remaining is 41 s clamped to manifest 15 s -> BOTH inst and wall agree on 15 s!
        let budget_grace = sw_kernel::AttemptBudget::with_clock(
            base,
            SignedDuration::from_secs(45),
            Arc::new(move || after_bulkhead),
        );
        let (inst_g, wall_g) = sw_kernel::with_attempt_budget(budget_grace, async {
            resolve_invoke_deadline(Duration::from_secs(15), base)
        })
        .await;
        assert_eq!(
            wall_g,
            Timestamp::from_second(1_700_000_019).expect("ts"),
            "wall deadline must match clamped 15 s remaining from after_bulkhead, not 45 s"
        );
        let delta_g = inst_g.saturating_duration_since(now_instant());
        assert!(delta_g >= Duration::from_secs(14) && delta_g <= Duration::from_secs(15));

        // Inside a 15 s AttemptBudget where 4 s elapsed in the bulkhead, both inst and wall
        // reflect the 11 s remaining!
        let budget = sw_kernel::AttemptBudget::with_clock(
            base,
            SignedDuration::from_secs(15),
            Arc::new(move || after_bulkhead),
        );
        let (inst_b, wall_b) = sw_kernel::with_attempt_budget(budget, async {
            resolve_invoke_deadline(Duration::from_secs(15), base)
        })
        .await;
        assert_eq!(wall_b, Timestamp::from_second(1_700_000_015).expect("ts"));
        let delta = inst_b.saturating_duration_since(now_instant());
        assert!(
            delta >= Duration::from_secs(10) && delta <= Duration::from_secs(11),
            "expected ~11s remaining after 4s bulkhead wait, got {delta:?}"
        );
    }
}
