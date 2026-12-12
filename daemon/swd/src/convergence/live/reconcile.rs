//! Startup reconciliation of the activations a previous start launched detached
//! ([`super::activation`]): what each one did is read from this host, not assumed.
//!
//! A checkpoint still `launching_detached` or `scheduled_detached` is:
//!
//! - `activated` when its log's last `sw-activate-exit` line is `0` and the current
//!   release's canonical digest is the checkpoint's. Only then are its run's rollback records
//!   for that target retired. `sw update` makes the release current before its health gate
//!   and may roll it back after, so a current digest without the exit line is not enough.
//! - `activation_failed` when its log's last `sw-activate-exit` line names any other exit,
//!   or exit 0 without the checkpoint's release current; or when it was
//!   `launching_detached` and its log was never opened, so the launch a crash interrupted
//!   never started. Its rollback records
//!   are kept, so the release's quarantine and rollback stay visible.
//! - left as it is while its activation still runs (a log without an exit line), even when
//!   its release is already current, to be reconciled at the next start or recovery: an
//!   activation that applies `swd` restarts it.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::LiveConvergenceExecutor;
use super::activation::{ACTIVATED, ACTIVATION_FAILED, LAUNCHING, PendingActivation, exit_status};
use super::journal::Change;

/// What one reconciliation found.
///
/// `sw update` makes the release current before its daemon health gate, and rolls it back
/// when the gate fails, so a current digest alone does not prove the activation held: only
/// the updater's exit 0 with the checkpoint's release current does.
fn verdict(
    pending: &PendingActivation,
    current: Option<&str>,
    log: Option<&str>,
) -> Option<(&'static str, String)> {
    let is_current = current.is_some_and(|c| c.eq_ignore_ascii_case(&pending.manifest_digest));
    match (log.and_then(exit_status), log) {
        (Some(0), _) if is_current => Some((
            ACTIVATED,
            format!(
                "the activation exited 0 and release {} is current",
                pending.manifest_digest
            ),
        )),
        (Some(code), _) => Some((
            ACTIVATION_FAILED,
            format!(
                "the activation exited {code}, and the current release is {current:?}; release {} was not verified current",
                pending.manifest_digest
            ),
        )),
        (None, None) if pending.state == LAUNCHING => Some((
            ACTIVATION_FAILED,
            "the launch was interrupted before the activation started; converge the host again"
                .to_owned(),
        )),
        // Still running (its release may already be current while the health gate runs, and
        // may yet be rolled back), or launched without a log yet: read it again later.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convergence::live::activation::SCHEDULED;

    fn pending() -> PendingActivation {
        PendingActivation {
            run: "op-1".into(),
            target: "local".into(),
            version: "v1".into(),
            release_dir: "/r".into(),
            manifest_digest: "sha256:aa".into(),
            channel: None,
            apply_daemon: true,
            state: SCHEDULED.into(),
            recorded_at: jiff::Timestamp::UNIX_EPOCH,
            log: None,
            detail: None,
        }
    }

    #[test]
    fn only_a_zero_exit_with_the_release_current_is_activated() {
        let p = pending();
        let current = Some("SHA256:AA");
        assert_eq!(
            verdict(&p, current, Some("switched\n")),
            None,
            "still running"
        );
        assert_eq!(verdict(&p, current, None), None, "no log yet");
        assert_eq!(
            verdict(&p, current, Some("sw-activate-exit 0\n"))
                .unwrap()
                .0,
            ACTIVATED
        );
        assert_eq!(
            verdict(&p, current, Some("sw-activate-exit 1\n"))
                .unwrap()
                .0,
            ACTIVATION_FAILED,
            "a failed exit is not activated even while its release is current"
        );
        assert_eq!(
            verdict(&p, Some("sha256:bb"), Some("sw-activate-exit 0\n"))
                .unwrap()
                .0,
            ACTIVATION_FAILED
        );
    }
}
