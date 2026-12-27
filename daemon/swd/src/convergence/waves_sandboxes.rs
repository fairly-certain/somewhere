//! Wave 3 sandbox batch execution and selective sleeping VM sweep orchestration.

use sw_kernel::EffectError;

use super::sleeping_sweep::{
    DEFAULT_SLEEPING_MAX_CONCURRENT, PressureReading, ResolvedSandbox, SandboxPowerState,
    SleepingSweepExecutor, SleepingSweepReport, WakeResult, sweep_sleeping_sandboxes,
    validate_max_concurrent,
};
use super::waves::{
    Progress, Run, StepKind, TargetProgress, WAVES, run_step, trip_circuit_breaker,
    trip_circuit_breaker_with_reason,
};
use super::{ConvergenceExecutor, StepContext, TargetOutcome, reason};

type SleepingEntry = (String, Option<u64>);

/// Summary of Wave 3 sleeping sweep state copied onto [`super::waves::WaveExecutionReport`].
#[derive(Debug, Default)]
pub(super) struct Wave3Summary {
    pub(super) skipped_sleeping: usize,
    pub(super) deferred_due_to_pressure: bool,
    pub(super) deferred_sandboxes: Vec<String>,
    pub(super) pressure_reading: Option<PressureReading>,
    pub(super) sleeping_sweep: Option<SleepingSweepReport>,
}

struct ExecutorSweepAdapter<'a>(&'a dyn ConvergenceExecutor);

impl SleepingSweepExecutor for ExecutorSweepAdapter<'_> {
    fn sandbox_owner<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> sw_kernel::EffectFuture<'a, Option<String>> {
        self.0.sandbox_owner(ctx, sandbox)
    }

    fn wake_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> sw_kernel::EffectFuture<'a, WakeResult> {
        self.0.wake_sandbox_resolved(ctx, sandbox)
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> sw_kernel::EffectFuture<'a, TargetOutcome> {
        self.0
            .upgrade_sandbox(ctx, sandbox, target_version, manifest_digest)
    }

    fn upgrade_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a ResolvedSandbox>,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        wake_detail: Option<&'a serde_json::Value>,
    ) -> sw_kernel::EffectFuture<'a, TargetOutcome> {
        self.0.upgrade_sandbox_resolved(
            ctx,
            sandbox,
            resolved,
            target_version,
            manifest_digest,
            wake_detail,
        )
    }

    fn sleep_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> sw_kernel::EffectFuture<'a, TargetOutcome> {
        self.0.sleep_sandbox(ctx, sandbox)
    }

    fn sleep_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a ResolvedSandbox>,
    ) -> sw_kernel::EffectFuture<'a, TargetOutcome> {
        self.0.sleep_sandbox_resolved(ctx, sandbox, resolved)
    }

    fn check_owner_pressure<'a>(
        &'a self,
        ctx: &'a StepContext,
        owner: Option<&'a str>,
        _fallback_gate: &'a dyn super::sleeping_sweep::PressureGate,
    ) -> sw_kernel::EffectFuture<'a, Result<PressureReading, PressureReading>> {
        Box::pin(async move {
            let fresh_gate = self.0.pressure_gate_for(ctx).await;
            fresh_gate.check_owner(owner)
        })
    }
}

/// Runs Wave 3: upgrades running sandboxes in bounded batches of `batch_size`, then sweeps
/// sleeping VMs when requested (`include_sleeping`, `security_mandatory`) or mandated by the
/// release manifest (`security_mandatory` or selective per-VM `protocols.guest_control.min`).
pub(super) async fn execute_wave_3(
    run: &Run<'_>,
    p: &mut Progress,
    candidate_sandboxes: &[String],
    explicit_sandboxes: bool,
) -> Result<Wave3Summary, EffectError> {
    let executor = run.executor;
    let ctx = run.ctx;
    let plan = run.plan;
    let max_concurrent = validate_max_concurrent(Some(plan.max_concurrent))?;
    let mut running_sandboxes = Vec::new();
    let mut sleeping_entries: Vec<SleepingEntry> = Vec::new();
    for sandbox in candidate_sandboxes {
        let state = executor.sandbox_state(ctx, sandbox).await;
        if state.power == SandboxPowerState::Sleeping {
            sleeping_entries.push((sandbox.clone(), state.guest_control_protocol));
        } else if explicit_sandboxes || plan.include_sleeping || plan.security_mandatory {
            running_sandboxes.push(sandbox.clone());
        }
    }
    let batch_size = plan.batch_size.max(1);
    for chunk in running_sandboxes.chunks(batch_size) {
        for sandbox in chunk {
            run_step(run, p, 3, sandbox, StepKind::Sandbox(sandbox)).await?;
        }
    }

    let mut summary = Wave3Summary::default();
    if sleeping_entries.is_empty() {
        return Ok(summary);
    }

    let manifest_meta = match executor
        .release_sweep_meta(ctx, &plan.target_version, plan.manifest_digest.as_deref())
        .await
    {
        Ok(meta) => meta,
        Err(why) => {
            trip_circuit_breaker_with_reason(
                run,
                p,
                3,
                &sleeping_entries[0].0,
                reason::SW_CONVERGE_RELEASE_MISSING,
                &why,
            )
            .await?;
            unreachable!("trip_circuit_breaker_with_reason always returns Err")
        }
    };

    let wake_all =
        plan.include_sleeping || plan.security_mandatory || manifest_meta.security_mandatory;
    let (to_wake, to_skip): (Vec<SleepingEntry>, Vec<SleepingEntry>) = if wake_all {
        (sleeping_entries, Vec::new())
    } else {
        sleeping_entries
            .into_iter()
            .partition(|(_, proto)| manifest_meta.requires_sleeping_sweep_for(*proto))
    };
    let forced_by_security = plan.security_mandatory
        || manifest_meta.security_mandatory
        || to_wake
            .iter()
            .any(|(_, proto)| manifest_meta.requires_sleeping_sweep_for(*proto));
    summary.skipped_sleeping = to_skip.len();

    if !to_wake.is_empty() {
        let wake_names: Vec<String> = to_wake.into_iter().map(|(s, _)| s).collect();
        let sweep_ctx = ctx.step(WAVES[3], 0);
        let adapter = ExecutorSweepAdapter(executor);
        let gate = executor.pressure_gate_for(&sweep_ctx).await;
        let mut sweep = sweep_sleeping_sandboxes(
            &adapter,
            gate.as_ref(),
            &sweep_ctx,
            &wake_names,
            &plan.target_version,
            plan.manifest_digest.as_deref(),
            max_concurrent,
            forced_by_security,
        )
        .await?;
        sweep.skipped_sleeping = summary.skipped_sleeping;
        for res in &sweep.results {
            if res.status == "succeeded" {
                p.converged.push(TargetProgress {
                    wave: WAVES[3].to_owned(),
                    target: res.sandbox.clone(),
                    status: "succeeded".into(),
                    detail: res.detail.clone(),
                });
            }
        }
        if let Some(msg) = sweep.failure_message() {
            let first_target = sweep
                .results
                .iter()
                .find(|r| r.status == "failed")
                .map_or(wake_names[0].as_str(), |r| r.sandbox.as_str());
            trip_circuit_breaker(run, p, 3, first_target, &msg).await?;
        }
        summary.deferred_due_to_pressure = sweep.deferred_due_to_pressure;
        summary.deferred_sandboxes = sweep.deferred_sandboxes.clone();
        summary.pressure_reading = sweep.pressure_reading.clone();
        summary.sleeping_sweep = Some(sweep);
    } else {
        summary.sleeping_sweep = Some(SleepingSweepReport::skipped(
            summary.skipped_sleeping,
            max_concurrent.max(DEFAULT_SLEEPING_MAX_CONCURRENT),
        ));
    }
    Ok(summary)
}
