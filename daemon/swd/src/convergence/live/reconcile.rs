//! Startup reconciliation of the activations a previous start launched detached
//! ([`super::activation`]): what each one did is read from this host, not assumed.
//!
//! A checkpoint still `launching_detached` or `scheduled_detached` is:
//!
//! - `activated` when the current release's canonical digest is the checkpoint's. Only then
//!   are its run's rollback records for that target retired.
//! - `activation_failed` when its log's last `sw-activate-exit` line names an exit, and the
//!   current release is not the checkpoint's; or when it was `launching_detached` and its log
//!   was never opened, so the launch a crash interrupted never started. Its rollback records
//!   are kept, so the release's quarantine and rollback stay visible.
//! - left as it is while its activation still runs (a log without an exit line), to be
//!   reconciled at the next start: an activation that applies `swd` restarts it.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::LiveConvergenceExecutor;
use super::activation::{ACTIVATED, ACTIVATION_FAILED, LAUNCHING, PendingActivation, exit_status};
use super::journal::Change;

/// What one reconciliation found.
fn verdict(
    pending: &PendingActivation,
    current: Option<&str>,
    log: Option<&str>,
) -> Option<(&'static str, String)> {
    if current.is_some_and(|c| c.eq_ignore_ascii_case(&pending.manifest_digest)) {
        return Some((
            ACTIVATED,
            format!("release {} is current", pending.manifest_digest),
        ));
    }
    match (log.and_then(exit_status), log) {
        (Some(code), _) => Some((
            ACTIVATION_FAILED,
            format!(
                "the activation exited {code}, and the current release is {current:?}, not {}",
                pending.manifest_digest
            ),
        )),
        (None, None) if pending.state == LAUNCHING => Some((
            ACTIVATION_FAILED,
            "the launch was interrupted before the activation started; converge the host again"
                .to_owned(),
        )),
        // Still running, or launched without a log yet: the next start reads it again.
        _ => None,
    }
}

impl LiveConvergenceExecutor {
    /// Reconciles every activation still launching or scheduled against this host's current
    /// release and the activation's log, durably. Answers what it settled.
    pub fn reconcile_activations(&self) -> Value {
        let current = self.releases.current_digest();
        let mut settled = Vec::new();
        for pending in self.activations.in_flight() {
            let log = pending
                .log
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.activations.log_path(&pending.run));
            let text = std::fs::read_to_string(&log).ok();
            let Some((state, detail)) = verdict(&pending, current.as_deref(), text.as_deref())
            else {
                continue;
            };
            if let Err(e) =
                self.activations
                    .settle(&pending.run, &pending.target, state, Some(detail.clone()))
            {
                tracing::warn!(%e, run = %pending.run, target = %pending.target, "fleet.converge: an activation's reconciliation was not recorded");
                continue;
            }
            if state == ACTIVATED {
                let target = pending.target.to_ascii_lowercase();
                for applied in self.journal.list() {
                    if applied.run == pending.run
                        && applied.target == target
                        && applied.change == Change::LocalHostStaged
                        && let Err(e) =
                            self.journal
                                .compensated(&applied.run, &applied.wave, &applied.target)
                    {
                        tracing::warn!(%e, "fleet.converge: an activated release's rollback record was not retired");
                    }
                }
            } else {
                tracing::warn!(run = %pending.run, target = %pending.target, %detail, "fleet.converge: a detached activation failed");
            }
            settled.push(json!({
                "run": pending.run,
                "target": pending.target,
                "manifest_digest": pending.manifest_digest,
                "activation": state,
                "detail": detail,
            }));
        }
        Value::Array(settled)
    }
}
