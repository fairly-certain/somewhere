//! What stops a convergence Operation from leaving children behind when it does not return
//! normally: [`HaltOnDrop`], which halts the run when its future is dropped (the driver aborts
//! an effect past its capability's bound, or cancels it), and [`within`], the run's own
//! deadline inside that bound, so it halts and answers why before the driver gives up on it.

use std::future::Future;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::Clock;

use super::{ConvergenceExecutor, ConvergenceState, StepContext};

/// Halts `ctx`'s run when dropped while armed: its children still running are cancelled
/// (durably recorded, so a crash leaves them to the next start's recovery), the activations
/// it staged are discarded, and its held deferrals dropped.
pub(crate) struct HaltOnDrop {
    executor: Arc<dyn ConvergenceExecutor>,
    ctx: StepContext,
    state: Option<Arc<ConvergenceState>>,
    armed: bool,
}

impl HaltOnDrop {
    pub(crate) fn new(
        executor: Arc<dyn ConvergenceExecutor>,
        ctx: StepContext,
        state: Option<Arc<ConvergenceState>>,
    ) -> Self {
        Self {
            executor,
            ctx,
            state,
            armed: true,
        }
    }

    /// The run returned on its own: it settled its children itself.
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }

    /// Halts the run now, awaited, and disarms.
    pub(crate) async fn halt(mut self) -> serde_json::Value {
        self.armed = false;
        if let Some(state) = &self.state
            && let Err(e) = state.discard_run(&self.ctx.run)
        {
            tracing::warn!(%e, "fleet.converge: a stopped run's deferrals were not discarded");
        }
        self.executor.halt(&self.ctx).await
    }
}

impl Drop for HaltOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(run = %self.ctx.run, "fleet.converge: a dropped run could not be halted; the next start recovers its children");
            return;
        };
        let executor = self.executor.clone();
        let ctx = self.ctx.clone();
        let state = self.state.clone();
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): a dropped run's halt outlives the future that owned it; it only cancels and discards"
        )]
        runtime.spawn(async move {
            if let Some(state) = &state
                && let Err(e) = state.discard_run(&ctx.run)
            {
                tracing::warn!(%e, "fleet.converge: a dropped run's deferrals were not discarded");
            }
            let halted = executor.halt(&ctx).await;
            tracing::warn!(run = %ctx.run, %halted, "fleet.converge: a run stopped before it returned was halted");
        });
    }
}

/// `work`'s answer when it comes within `bound` on `clock`; none when the bound passed first.
pub(crate) async fn within<T>(
    clock: &dyn Clock,
    bound: SignedDuration,
    work: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        done = work => Some(done),
        () = clock.sleep(bound) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::{Value, json};
    use sw_compute::ManualClock;
    use sw_kernel::EffectFuture;

    use super::*;
    use crate::convergence::context::test_context;
    use crate::convergence::{DeferredTarget, TargetOutcome};

    /// Records the runs it halted.
    #[derive(Debug, Default)]
    struct Halts(Mutex<Vec<String>>);

    impl ConvergenceExecutor for Halts {
        fn upgrade_host<'a>(
            &'a self,
            _: &'a StepContext,
            _: &'a str,
            _: &'a str,
            _: Option<&'a str>,
            _: bool,
        ) -> EffectFuture<'a, TargetOutcome> {
            Box::pin(std::future::pending())
        }
        fn upgrade_gateway<'a>(
            &'a self,
            _: &'a StepContext,
            _: &'a str,
            _: &'a str,
            _: Option<&'a str>,
        ) -> EffectFuture<'a, TargetOutcome> {
            Box::pin(std::future::pending())
        }
        fn sync_bundle<'a>(
            &'a self,
            _: &'a StepContext,
            _: &'a str,
            _: Option<&'a str>,
            _: Option<&'a str>,
            _: Option<&'a str>,
            _: Option<&'a str>,
            _: bool,
        ) -> EffectFuture<'a, TargetOutcome> {
            Box::pin(std::future::pending())
        }
        fn upgrade_sandbox<'a>(
            &'a self,
            _: &'a StepContext,
            _: &'a str,
            _: &'a str,
            _: Option<&'a str>,
        ) -> EffectFuture<'a, TargetOutcome> {
            Box::pin(std::future::pending())
        }
        fn rollback_target<'a>(
            &'a self,
            _: &'a StepContext,
            _: &'a str,
            _: &'a str,
            _: &'a str,
        ) -> EffectFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn halt<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Value> {
            self.0.lock().unwrap().push(ctx.run.clone());
            Box::pin(async { json!({"cancelled": []}) })
        }
    }

    fn held(run: &str) -> DeferredTarget {
        DeferredTarget {
            key: DeferredTarget::key_of(run, "hosts_bundles", "host-3"),
            wave: "hosts_bundles".into(),
            target: "host-3".into(),
            target_version: "v0.47.0".into(),
            manifest_digest: None,
            wake_on_reconnect: true,
            reason: "asleep".into(),
            deferred_at: "2026-12-10T09:00:00Z".parse().unwrap(),
            step: None,
            run: run.into(),
            held: true,
            executor: "simulated".into(),
        }
    }

    /// A run whose future is dropped mid-step (the driver's abort at its bound) is halted:
    /// its children cancelled and its held deferrals dropped.
    #[tokio::test]
    async fn a_dropped_run_is_halted() {
        let halts = Arc::new(Halts::default());
        let state = Arc::new(ConvergenceState::new());
        let ctx = test_context();
        state.defer(held(&ctx.run)).unwrap();
        let executor: Arc<dyn ConvergenceExecutor> = halts.clone();
        let run = {
            let executor = executor.clone();
            let ctx = ctx.clone();
            let state = state.clone();
            async move {
                let _guard = HaltOnDrop::new(executor.clone(), ctx.clone(), Some(state));
                executor
                    .upgrade_host(&ctx, "host-2", "v0.47.0", None, false)
                    .await
            }
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): the test aborts the run as the driver does"
        )]
        let task = tokio::spawn(run);
        tokio::task::yield_now().await;
        task.abort();
        let _ = task.await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(*halts.0.lock().unwrap(), vec![ctx.run.clone()]);
        assert!(state.deferred_list().is_empty());

        // A run that returned on its own is not halted again.
        let guard = HaltOnDrop::new(executor, ctx, None);
        guard.disarm();
        tokio::task::yield_now().await;
        assert_eq!(halts.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_deadline_answers_none_once_its_bound_passed() {
        let clock = ManualClock::new("2026-12-10T09:00:00Z".parse().unwrap());
        assert_eq!(
            within(&clock, SignedDuration::from_mins(1), async { 7 }).await,
            Some(7)
        );
        let bound = SignedDuration::from_mins(1);
        let waiting = within(&clock, bound, std::future::pending::<()>());
        tokio::pin!(waiting);
        // Polled once, so its sleep starts on the clock, then the clock passes the bound.
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("the bound has not passed"),
            () = std::future::ready(()) => {}
        }
        clock.advance(SignedDuration::from_mins(2));
        assert_eq!(waiting.await, None);
    }
}
