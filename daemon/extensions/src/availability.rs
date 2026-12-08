//! Single-owner idle wake and identity-fenced availability propagation for [`Modules`].
//!
//! Shares one wake/failure propagation mechanism across compute provider [`sw_bundle::Session`],
//! role [`sw_bundle::RoleSession`], and capability [`crate::modules_invoke::Invoke`] surfaces.

use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_bundle::AvailabilityHandle;
use sw_core::Daemon;
use sw_kernel::{ContextId, EffectError, Reason, bundle, current_attempt_budget};

use crate::lifecycle_ext::scoped_start_key;
use crate::modules::Modules;
use crate::modules_submit::{SettledOutcome, submit_settled_outcome_in_context};

pub(crate) fn now_instant() -> tokio::time::Instant {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(time): an invocation's deadline on tokio's real clock"
    )]
    tokio::time::Instant::now()
}

/// Computes `(instant_deadline, wall_deadline)` from the active driver [`sw_kernel::AttemptBudget`]
/// when present (so bulkhead wait and host-sleep shifts apply), falling back to `fallback`
/// outside a driver.
pub(crate) fn resolve_invoke_deadline(
    fallback: Duration,
    fallback_now: Timestamp,
) -> (tokio::time::Instant, Timestamp) {
    let began = now_instant();
    if let Some(budget) = current_attempt_budget() {
        let now = budget.now().unwrap_or(fallback_now);
        let rem = budget.remaining_duration(now).min(fallback);
        return (began + rem, budget.deadline());
    }
    let deadline_at = fallback_now
        .checked_add(SignedDuration::try_from(fallback).unwrap_or_default())
        .unwrap_or(fallback_now);
    (began + fallback, deadline_at)
}

/// Last start or runtime failure recorded for a `(bundle, ContextId)` pair, read by
/// capability [`crate::modules_invoke::Invoke`] when no live process exists.
#[derive(Debug, Clone)]
pub(crate) struct StartFailure {
    pub(crate) reason: Reason,
    pub(crate) detail: Arc<str>,
}

const WAKE_SETTLE_WAIT: Duration = Duration::from_secs(130);

impl Modules {
    /// Records a start failure for `(bundle, context)` and propagates `Unavailable` to any
    /// matching role or compute session (epoch-fenced so a late failure never clobbers a
    /// serving process).
    pub(crate) fn record_start_failure(
        &self,
        bundle: &str,
        context: &ContextId,
        generation: Option<String>,
        reason: Reason,
        detail: impl Into<Arc<str>>,
        fenced_epoch: Option<u64>,
    ) {
        let detail: Arc<str> = detail.into();
        let since = (self.settings.now)();
        {
            let mut failures = self
                .last_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            failures.insert(
                (bundle.to_owned(), context.clone()),
                StartFailure {
                    reason: reason.clone(),
                    detail: Arc::clone(&detail),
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
        self.last_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(bundle.to_owned(), context.clone()));
    }

    /// Returns the last recorded start failure for `(bundle, context)`, falling back to the
    /// default Context for non-isolated bundles.
    pub(crate) fn last_failure(&self, bundle: &str, context: &ContextId) -> Option<StartFailure> {
        let failures = self
            .last_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        failures
            .get(&(bundle.to_owned(), context.clone()))
            .or_else(|| failures.get(&(bundle.to_owned(), ContextId::default())))
            .cloned()
    }

    /// Executes a `kernel.module.start.v1` lifecycle transition with start-failure recording
    /// and availability propagation.
    pub(crate) async fn run_start_lifecycle(
        &self,
        arguments: &sw_kernel::bundle::Arguments,
        start: sw_kernel::OperationId,
        context: &ContextId,
        authority: Option<String>,
        row: &mut serde_json::Map<String, serde_json::Value>,
    ) -> Result<&'static str, EffectError> {
        let unpinned = arguments.digest.is_none();
        let (digest, offer) = match self.offer_of(arguments) {
            Ok(found) => found,
            Err(err) => {
                self.record_start_error(&arguments.bundle, context, arguments.digest.clone(), &err);
                return Err(err);
            }
        };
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
    /// immediately and never auto-wake it.
    pub(crate) fn mark_stopped_in_context(&self, bundle: &str, context: &ContextId) {
        self.roles.mark_stopped_in(bundle, context);
        if let Some(session) = self.settings.providers.session_in(bundle, context) {
            session.availability().mark_stopped();
        }
    }

    /// Binds the single-owner idle wake callback onto every existing and future
    /// [`sw_bundle::RoleSession`] managed by `self.roles`.
    pub(crate) fn bind_role_wakes(self: &Arc<Self>) {
        let weak: Weak<Modules> = Arc::downgrade(self);
        self.roles
            .set_wake_binder(Arc::new(move |bundle, ctx, session| {
                let Some(modules) = weak.upgrade() else {
                    return;
                };
                let avail = session.availability();
                let bundle_id = bundle.to_owned();
                let context = ctx.clone();
                let me = Arc::downgrade(&modules);
                let wake_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
                session.on_idle(Arc::new(move || {
                    trigger_single_owner_wake(&me, &avail, &bundle_id, &context, &wake_seq);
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
        let bundle_id = id.to_owned();
        let ctx = context.clone();
        let me = self.me.clone();
        let wake_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        session.on_idle(Arc::new(move || {
            trigger_single_owner_wake(&me, &avail, &bundle_id, &ctx, &wake_seq);
        }));
    }
}

/// Atomically claims the single in-flight wake slot for `(bundle_id, ctx)` and submits one
/// `kernel.module.start.v1`, tracking its `OperationId` through settlement so failures and
/// refusals immediately unblock every waiting call with the real reason.
fn trigger_single_owner_wake(
    me: &Weak<Modules>,
    avail: &AvailabilityHandle,
    bundle_id: &str,
    ctx: &ContextId,
    wake_seq: &Arc<std::sync::atomic::AtomicU64>,
) {
    let Some(modules) = me.upgrade() else {
        return;
    };
    let Some(daemon) = modules.slot.get().cloned() else {
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let seq = wake_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let epoch = daemon.info().epoch.get();
    let key = scoped_start_key(&format!("wake-{seq}"), bundle_id, ctx, epoch);
    if !avail.try_begin_start(Some(key.clone())) {
        return;
    }
    let digest = modules
        .context_generation(bundle_id, ctx)
        .filter(|d| modules.offered_read().contains_key(d))
        .or_else(|| modules.active_digest(bundle_id))
        .map(|d| d.to_string());
    let arguments = match &digest {
        Some(digest) => json!({"bundle": bundle_id, "digest": digest}),
        None => json!({"bundle": bundle_id}),
    };
    let avail = avail.clone();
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
        match outcome {
            SettledOutcome::Succeeded => {
                // If attach did not occur (e.g. non-role compiled start), do not leave Starting.
                if matches!(avail.state(), sw_bundle::BundleAvailability::Starting { .. }) {
                    avail.mark_idle();
                }
            }
            SettledOutcome::GivingWay => {
                tracing::info!(
                    bundle = %bundle_id,
                    "the daemon gives way: calls waiting for the bundle answer that it is not running"
                );
                avail.mark_giving_way();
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
                avail.mark_unavailable(reason.clone(), message.as_str(), digest.clone(), now, None);
                if let Some(m) = weak.upgrade() {
                    m.record_start_failure(&bundle_id, &ctx, digest, reason, message, None);
                }
            }
            SettledOutcome::TimedOut(message) => {
                tracing::warn!(
                    bundle = %bundle_id,
                    %message,
                    "the bundle's wake start did not settle in time"
                );
                let now = weak
                    .upgrade()
                    .map(|m| (m.settings.now)())
                    .unwrap_or(Timestamp::UNIX_EPOCH);
                avail.mark_unavailable(
                    Reason::new("SW_MODULE_START_FAILED"),
                    message,
                    digest,
                    now,
                    None,
                );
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

        // Inside an AttemptBudget where 4 s of a 15 s timeout elapsed in the bulkhead,
        // remaining invoke budget is ~11 s and wall deadline matches the budget's deadline.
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
