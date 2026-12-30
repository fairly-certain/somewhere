//! What stops a convergence Operation from leaving children behind when it does not return
//! normally: [`HaltOnDrop`], which asks for the run's halt when its future is dropped (the
//! driver aborts an effect past its capability's bound, or cancels it), and [`within`], the
//! run's own deadline inside that bound, so it halts and answers why before the driver gives
//! up on it.

use std::future::Future;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::Clock;

use super::{ConvergenceExecutor, ConvergenceState, StepContext};

/// Halts `ctx`'s run unless disarmed. Dropped while armed, it drops the run's held deferrals
/// at once and queues its halt on the [`ConvergenceState`], which the daemon's reconnect
/// watcher runs: its children still running are cancelled (each recorded durably, so a crash
/// first leaves them to the next start's recovery) and the activations it staged discarded.
pub(crate) struct HaltOnDrop {
    executor: Arc<dyn ConvergenceExecutor>,
    ctx: StepContext,
    state: Arc<ConvergenceState>,
    armed: bool,
}

impl HaltOnDrop {
    pub(crate) fn new(
        executor: Arc<dyn ConvergenceExecutor>,
        ctx: StepContext,
        state: Arc<ConvergenceState>,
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

    fn discard_deferrals(&self) {
        if let Err(e) = self.state.discard_run(&self.ctx.run) {
            tracing::warn!(%e, "fleet.converge: a stopped run's deferrals were not discarded");
        }
    }

    /// Halts the run now, awaited, and disarms only once the halt finished: a halt the
    /// driver aborts part way (its bound passed while the halt still cancels children) drops
    /// the guard armed, so the unfinished halt is queued for the reconnect task.
    pub(crate) async fn halt(mut self) -> serde_json::Value {
        self.discard_deferrals();
        let answer = self.executor.halt(&self.ctx).await;
        self.armed = false;
        answer
    }
}

impl Drop for HaltOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.discard_deferrals();
        self.state.request_halt(self.ctx.clone());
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

    /// Records the runs it halted; a slow one never finishes a halt.
    #[derive(Debug, Default)]
    struct Halts(Mutex<Vec<String>>, bool);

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
            if self.1 {
                return Box::pin(std::future::pending());
            }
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
    /// its held deferrals dropped at once, its children cancelled by the queued halt.
    #[tokio::test]
    async fn a_dropped_run_is_halted() {
        let halts = Arc::new(Halts::default());
        let state = Arc::new(ConvergenceState::new());
        let ctx = test_context();
        state.defer(held(&ctx.run)).unwrap();
        let executor: Arc<dyn ConvergenceExecutor> = halts.clone();
        {
            let run = async {
                let _guard = HaltOnDrop::new(executor.clone(), ctx.clone(), state.clone());
                executor
                    .upgrade_host(&ctx, "host-2", "v0.47.0", None, false)
                    .await
            };
            tokio::pin!(run);
            // Polled once, so it stands inside its step, then dropped as the driver does.
            tokio::select! {
                biased;
                _ = &mut run => panic!("the step never answers"),
                () = std::future::ready(()) => {}
            }
        }
        assert!(state.deferred_list().is_empty());
        tokio::select! {
            biased;
            () = state.halt_requested() => {}
            () = std::future::ready(()) => panic!("the halt was requested"),
        }
        assert_eq!(
            state.run_pending_halts(executor.as_ref()).await,
            vec![ctx.run.clone()]
        );
        assert_eq!(*halts.0.lock().unwrap(), vec![ctx.run.clone()]);

        // A run that returned on its own is not halted again.
        HaltOnDrop::new(executor.clone(), ctx, state.clone()).disarm();
        assert!(state.run_pending_halts(executor.as_ref()).await.is_empty());
    }

    /// A halt the driver aborts before it finished (its bound passed while the halt still
    /// cancels children) leaves the guard armed, so the halt is queued for the reconnect task.
    #[tokio::test]
    async fn an_aborted_halt_is_still_queued() {
        let halts = Arc::new(Halts(Mutex::default(), true));
        let state = Arc::new(ConvergenceState::new());
        let ctx = test_context();
        let executor: Arc<dyn ConvergenceExecutor> = halts.clone();
        {
            let halting = HaltOnDrop::new(executor.clone(), ctx.clone(), state.clone()).halt();
            tokio::pin!(halting);
            tokio::select! {
                biased;
                _ = &mut halting => panic!("the slow halt never finishes"),
                () = std::future::ready(()) => {}
            }
        }
        tokio::select! {
            biased;
            () = state.halt_requested() => {}
            () = std::future::ready(()) => panic!("the unfinished halt was queued"),
        }

        // A halt that finished is not queued again.
        let fast: Arc<dyn ConvergenceExecutor> = Arc::new(Halts::default());
        HaltOnDrop::new(fast, ctx, state.clone()).halt().await;
        let state_pending = state.run_pending_halts(&Halts::default()).await;
        assert_eq!(
            state_pending.len(),
            1,
            "only the aborted halt: {state_pending:?}"
        );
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
