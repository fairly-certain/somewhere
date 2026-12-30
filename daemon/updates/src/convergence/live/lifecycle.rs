//! The run's lifecycle around its steps: the quarantine and scoped rollback a halted wave
//! runs, the detached activation a finished run schedules, and the cancellation a halt sends
//! to its children still running.

use serde_json::{Value, json};

use super::activation::{DISCARDED, LAUNCH_FAILED, LAUNCHING, SCHEDULED, STAGED};
use super::journal::{Applied, Change};
use super::targets::bundle_key;
use super::{Dispatched, HostUpdateOutcome, LiveConvergenceExecutor, Route};
use crate::convergence::{StepContext, reason};
use crate::updates::QuarantineEntry;

impl LiveConvergenceExecutor {
    /// Quarantines `version` in the store (on disk when durable) and folds the row into the
    /// `updates` View through `release.quarantine.v1` as the caller. Either failing is an
    /// error the rollback reports: the quarantine must not silently hold only in memory.
    pub(super) async fn quarantine(
        &self,
        ctx: &StepContext,
        wave: &str,
        target: &str,
        version: &str,
        manifest_digest: Option<&str>,
    ) -> Result<Value, String> {
        let why =
            format!("fleet.converge halted at wave {wave} on {target}; quarantined by rollback");
        let digest = manifest_digest
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_owned);
        self.quarantines
            .try_set(QuarantineEntry {
                version: version.to_owned(),
                manifest_digest: digest.clone(),
                reason: why.clone(),
                quarantined: true,
                updated_at: self.clock.now(),
            })
            .map_err(|e| {
                format!(
                    "{}: release {version} is quarantined only until this daemon stops: {e}",
                    reason::SW_CONVERGE_STATE_UNWRITTEN
                )
            })?;
        let fold = sw_names::RELEASE_QUARANTINE_V1;
        if !self.dispatch.has_capability(fold) {
            return Ok(json!({"recorded": true, "folded": false}));
        }
        let key = ctx.key("quarantine", target, version);
        let mut args = json!({"version": version, "reason": why});
        if let Some(d) = &digest {
            args["manifest_digest"] = json!(d);
        }
        match self
            .dispatch
            .dispatch(ctx, &Route::Local, fold, args, key)
            .await
        {
            Dispatched::Succeeded { .. } => Ok(json!({"recorded": true, "folded": true})),
            other => Err(format!(
                "{}: release {version} is quarantined here but not in the updates View: {other:?}",
                reason::SW_CONVERGE_STATE_UNWRITTEN
            )),
        }
    }

    /// Undoes `applied` once its target's active state is still the record's `after`,
    /// removing the record only when the undo succeeded.
    async fn compensate(&self, ctx: &StepContext, applied: &Applied) -> Result<(), String> {
        let (run, wave, target) = (&applied.run, &applied.wave, &applied.target);
        let undone = match applied.change {
            Change::LocalHostStaged => self.discard_or_revert(applied).await,
            Change::Bundle => self.revert_bundle(ctx, applied).await,
        };
        match undone {
            Ok(()) => self.journal.compensated(run, wave, target),
            Err(why) => {
                if let Err(e) = self.journal.compensation_failed(run, wave, target, &why) {
                    tracing::warn!(%e, "fleet.converge: a failed compensation was not recorded");
                }
                Err(why)
            }
        }
    }

    /// A staged release not yet launched is discarded; one already current is swapped back
    /// only while the current release is still the one this run activated.
    async fn discard_or_revert(&self, applied: &Applied) -> Result<(), String> {
        let pending = self.activations.get(&applied.run, &applied.target);
        if pending.as_ref().is_some_and(|p| p.state == STAGED) {
            return self
                .activations
                .set_state(&applied.run, &applied.target, DISCARDED, None);
        }
        let current = self.releases.current_digest();
        if current.is_none() || current != applied.after_digest {
            return Err(format!(
                "{}: host {} runs {current:?}, not the {:?} this run activated; it is not reverted",
                reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED,
                applied.target,
                applied.after_digest
            ));
        }
        match self.updater.rollback().await {
            HostUpdateOutcome::Done { .. } => Ok(()),
            HostUpdateOutcome::Failed {
                reason, message, ..
            } => Err(format!(
                "{reason}: host {} could not roll back from {}: {message}",
                applied.target, applied.after_version
            )),
        }
    }

    /// Rolls `applied`'s bundle back to exactly the generation it replaced, pinned to the
    /// generation this run applied: the module rollback checks both under the bundle lock, so
    /// a generation another run applied since is never reverted, and only `from_generation`
    /// is ever restored.
    async fn revert_bundle(&self, ctx: &StepContext, applied: &Applied) -> Result<(), String> {
        let bundle = applied.target.trim_start_matches("bundle:");
        let rows = self
            .dispatch
            .view_rows("modules", &sw_kernel::ContextId::default())
            .await
            .map_err(|e| {
            format!(
                "{e}; bundle {bundle}'s active generation cannot be checked, so it was not rolled back"
            )
        })?;
        let rows: Vec<&Value> = rows
            .iter()
            .filter(|r| r.get("bundle").and_then(Value::as_str) == Some(bundle))
            .collect();
        let text = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).map(str::to_owned);
        let ours = match applied.after_digest.as_deref() {
            // The exact generation this run applied, not just a version string.
            Some(generation) => rows
                .iter()
                .any(|r| text(r, "digest").as_deref() == Some(generation)),
            None => rows
                .iter()
                .any(|r| text(r, "version").as_deref() == Some(applied.after_version.as_str())),
        };
        if !ours {
            let active: Vec<String> = rows
                .iter()
                .map(|r| {
                    format!(
                        "{} ({})",
                        text(r, "version").unwrap_or_default(),
                        text(r, "digest").unwrap_or_default()
                    )
                })
                .collect();
            return Err(format!(
                "{}: bundle {bundle} is at {active:?}, not the {} ({:?}) this run applied; it is not reverted",
                reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED,
                applied.after_version,
                applied.after_digest
            ));
        }
        let mut args = json!({"bundle": bundle, "action": "rollback"});
        if let Some(expected) = &applied.after_digest {
            args["expected_generation"] = json!(expected);
        }
        if let Some(target) = &applied.before_digest {
            args["target_generation"] = json!(target);
        }
        let key = ctx.key("rollback", &applied.target, &applied.after_version);
        match self
            .dispatch
            .dispatch(
                ctx,
                &Route::Local,
                sw_names::KERNEL_MODULE_UPGRADE_V1,
                args,
                key,
            )
            .await
        {
            Dispatched::Succeeded { .. } => Ok(()),
            other => Err(format!(
                "{}: bundle {bundle} did not roll back: {other:?}",
                reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED
            )),
        }
    }

    /// The rollback of a halted wave: quarantine the release, then undo what this run's
    /// journal says it changed on `target`. Every failure is reported, none swallowed.
    pub(super) async fn rollback(
        &self,
        ctx: &StepContext,
        wave: &str,
        target: &str,
        version: &str,
        manifest_digest: Option<&str>,
    ) -> Result<(), String> {
        let mut problems = Vec::new();
        match self
            .quarantine(ctx, wave, target, version, manifest_digest)
            .await
        {
            Ok(q) => {
                tracing::warn!(wave, target, version, %q, "fleet.converge: release quarantined by rollback");
            }
            Err(e) => problems.push(e),
        }
        let undo = match wave {
            "canary" | "hosts_bundles" | "gateways" => match self.route(target).await {
                Some(Route::Local) => self.undo(ctx, wave, &target.to_ascii_lowercase()).await,
                Some(Route::Peer { daemon }) => Err(format!(
                    "{}: peer {target} ({daemon}) cannot roll back remotely; release {version} is quarantined, run sw rollback on {target}",
                    reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED
                )),
                None if wave == "hosts_bundles" => self.undo(ctx, wave, &bundle_key(target)).await,
                None => Err(format!(
                    "{}: {target} is neither this host nor an enrolled peer; release {version} is quarantined",
                    reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED
                )),
            },
            // guest.upgrade.v1 rolls a failed swap back itself before it settles.
            _ => Ok(()),
        };
        if let Err(e) = undo {
            problems.push(e);
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    async fn undo(
        &self,
        ctx: &StepContext,
        wave: &str,
        journal_target: &str,
    ) -> Result<(), String> {
        match self.journal.get(&ctx.run, wave, journal_target) {
            // Nothing this run changed on the target: nothing to undo.
            None => Ok(()),
            Some(applied) => self.compensate(ctx, &applied).await,
        }
    }

    /// Launches the detached activation of every release this run staged here, now that its
    /// steps all succeeded. Each launch records its intent (`launching_detached`) durably
    /// before it starts, then `scheduled_detached` once it started or `launch_failed`, so a
    /// crash mid-launch is reconciled at the next start. A staged host's rollback record is
    /// kept until reconciliation verifies the release current; a bundle's, applied and
    /// verified in its step, is cleared. With `only`, the replay of one deferred target:
    /// only that target's activation and records, never the rest of the run's.
    pub(super) async fn finish_run(&self, ctx: &StepContext, only: Option<&str>) -> Value {
        let mut activations = Vec::new();
        let mut failed = false;
        let ours = |target: &str| only.is_none_or(|t| t.eq_ignore_ascii_case(target));
        for pending in self
            .activations
            .staged_in(&ctx.run)
            .into_iter()
            .filter(|p| ours(&p.target))
        {
            let log = self.activations.log_path(&ctx.run);
            let unit = format!(
                "sw-activate-{}",
                ctx.key("activate", &pending.target, &pending.version)
            );
            let logged = Some(log.display().to_string());
            let launched = match self.activations.set_state(
                &pending.run,
                &pending.target,
                LAUNCHING,
                logged.clone(),
            ) {
                // Without its intent on disk, a launch a crash interrupted could not be told
                // apart from one never made: nothing is launched.
                Err(e) => Err(format!(
                    "{}: the activation's launch was not recorded, so it was not started: {e}",
                    reason::SW_CONVERGE_STATE_UNWRITTEN
                )),
                Ok(()) => match self
                    .activation
                    .launch(&self.program, pending.args(), &log, &unit)
                    .await
                {
                    Ok(()) => self
                        .activations
                        .set_state(&pending.run, &pending.target, SCHEDULED, None)
                        .map_err(|e| {
                            format!(
                                "the activation started, but its checkpoint still says launching ({e}); the next start reconciles it"
                            )
                        })
                        .map(|()| SCHEDULED),
                    Err(e) => {
                        if let Err(w) = self.activations.settle(
                            &pending.run,
                            &pending.target,
                            LAUNCH_FAILED,
                            Some(e.clone()),
                        ) {
                            tracing::warn!(%w, "fleet.converge: a failed launch was not recorded");
                        }
                        Err(e)
                    }
                },
            };
            let mut row = json!({
                "target": pending.target,
                "version": pending.version,
                "manifest_digest": pending.manifest_digest,
                "release_dir": pending.release_dir,
                "log": log.display().to_string(),
            });
            match launched {
                Ok(state) => row["activation"] = json!(state),
                Err(e) => {
                    failed = true;
                    row["activation"] = json!(LAUNCH_FAILED);
                    row["error"] = json!(e);
                }
            }
            activations.push(row);
        }
        for applied in self.journal.list() {
            if applied.run == ctx.run
                && applied.change == Change::Bundle
                && ours(&applied.target)
                && let Err(e) =
                    self.journal
                        .compensated(&applied.run, &applied.wave, &applied.target)
            {
                tracing::warn!(%e, "fleet.converge: a finished run's bundle record was not cleared");
            }
        }
        let activation = match (activations.is_empty(), failed) {
            (true, _) => "none",
            (false, false) => SCHEDULED,
            (false, true) => LAUNCH_FAILED,
        };
        json!({
            "activation": activation,
            "activation_failed": failed,
            "activations": activations,
        })
    }

    /// Cancels the run's children still running, discards the activations it staged, and
    /// reconciles any persisted wake obligations so woken VMs are re-slept.
    pub(super) async fn halt_run(&self, ctx: &StepContext) -> Value {
        let cancelled = self.dispatch.cancel_children(ctx).await;
        let wake_obligations = self.reconcile_wake_obligations_step(Some(&ctx.run)).await;
        let mut discarded = Vec::new();
        for pending in self.activations.staged_in(&ctx.run) {
            match self
                .activations
                .set_state(&pending.run, &pending.target, DISCARDED, None)
            {
                Ok(()) => discarded.push(pending.target),
                Err(e) => {
                    tracing::warn!(%e, "fleet.converge: a staged activation was not discarded")
                }
            }
        }
        json!({"cancelled": cancelled, "discarded": discarded, "wake_obligations": wake_obligations})
    }
}
