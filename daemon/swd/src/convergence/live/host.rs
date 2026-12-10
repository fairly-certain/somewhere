//! Host steps: this host stages and checkpoints (never activates inside the step, see
//! [`super::activation`]), and a peer host is sent `host.upgrade.v1` as the caller, whose
//! answer must carry live evidence.

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_kernel::Reason;

use super::activation::{ACTIVATED, PendingActivation, STAGED};
use super::journal::{Applied, Change};
use super::releases::{manifest_digest, manifest_identity, same_version};
use super::updater::is_updater_channel;
use super::wire::peer_release_digest;
use super::{HostUpdateOutcome, HostUpdateRequest, LiveConvergenceExecutor, Route};
use crate::convergence::{StepContext, TargetOutcome, reason};

/// How long a peer canary may take to advertise its activated release before the later
/// waves are refused: inside the run's bound, leaving room for the waves after it.
pub(super) const CANARY_SETTLE: SignedDuration = SignedDuration::from_mins(3);
const CANARY_POLL: SignedDuration = SignedDuration::from_secs(5);

/// What the step verified about the release it staged.
struct Staged {
    dir: String,
    digest: String,
    pending_privileged: bool,
    updater: Value,
}

fn fail(reason: Reason, message: String) -> TargetOutcome {
    TargetOutcome::Failed { reason, message }
}

pub(super) fn host_failure(outcome: HostUpdateOutcome) -> TargetOutcome {
    match outcome {
        HostUpdateOutcome::Done { result } => TargetOutcome::Succeeded { detail: result },
        HostUpdateOutcome::Failed {
            reason,
            message,
            retryable: true,
        } => TargetOutcome::RetryableError {
            reason: Reason::read(reason),
            message,
        },
        HostUpdateOutcome::Failed {
            reason, message, ..
        } => fail(Reason::read(reason), message),
    }
}

impl LiveConvergenceExecutor {
    /// The channel a host step follows: the one requested, else this daemon's configured one.
    /// A channel `sw update` cannot follow (`local`, or any unknown name) is refused rather
    /// than dropped, so a step never claims a release it did not stage.
    pub(super) fn channel_for(&self, ctx: &StepContext) -> Result<Option<String>, TargetOutcome> {
        let requested = ctx
            .channel
            .clone()
            .or_else(|| self.settings.channel.clone());
        match requested.as_deref() {
            None => Ok(None),
            Some(c) if is_updater_channel(c) => Ok(Some(c.to_owned())),
            Some(c) => Err(fail(
                reason::SW_CONVERGE_TARGET_UNSUPPORTED,
                format!(
                    "channel {c} cannot be converged with sw update, which follows only signed stable, beta and canary releases; install a local build with sw update --from"
                ),
            )),
        }
    }

    /// Checks the release the updater staged against the manifest bytes committed in its
    /// directory: its version, its channel, and its canonical digest against the pin, before
    /// anything is checkpointed. A missing directory or manifest fails closed.
    fn verify_staged(
        &self,
        result: &Value,
        version: &str,
        pinned: Option<&str>,
        channel: Option<&str>,
    ) -> Result<Staged, TargetOutcome> {
        let Some(dir) = result.get("release_dir").and_then(Value::as_str) else {
            return Err(fail(
                reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                format!(
                    "the host updater staged {version} without naming its release directory, so its manifest cannot be checked; nothing was applied"
                ),
            ));
        };
        let text = self.releases.manifest_at(dir).map_err(|e| {
            fail(
                reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                format!("the staged release's manifest cannot be read ({e}); nothing was applied"),
            )
        })?;
        let digest =
            manifest_digest(&text).map_err(|e| fail(reason::SW_HOST_UPGRADE_DIGEST_MISMATCH, e))?;
        let claimed = result.get("manifest_digest").and_then(Value::as_str);
        for (what, expected) in [("pinned", pinned), ("reported", claimed)] {
            if let Some(expected) = expected
                && !digest.eq_ignore_ascii_case(expected)
            {
                return Err(fail(
                    reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                    format!(
                        "release {version} staged at {dir} has canonical manifest digest {digest}, not the {what} {expected}; nothing was applied"
                    ),
                ));
            }
        }
        let (named_version, named_channel) = manifest_identity(&text);
        if !named_version
            .as_deref()
            .is_some_and(|v| same_version(v, version))
        {
            return Err(fail(
                reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                format!(
                    "the release staged at {dir} is {named_version:?}, not {version}; nothing was applied"
                ),
            ));
        }
        if let Some(want) = channel
            && named_channel.as_deref() != Some(want)
        {
            return Err(fail(
                reason::SW_HOST_UPGRADE_CHANNEL_MISMATCH,
                format!(
                    "release {version} is signed for the {named_channel:?} channel, not the requested {want}; nothing was applied"
                ),
            ));
        }
        Ok(Staged {
            dir: dir.to_owned(),
            digest,
            pending_privileged: result.get("pending_privileged").and_then(Value::as_bool)
                == Some(true),
            updater: result.clone(),
        })
    }

    /// Stages this host's release pinned to its digest and checks it, then checkpoints its
    /// activation for after the run returns. A dry run stages and checks only.
    pub(super) async fn upgrade_local_host(
        &self,
        ctx: &StepContext,
        target: &str,
        version: &str,
        pinned: Option<&str>,
        dry_run: bool,
    ) -> TargetOutcome {
        let channel = match self.channel_for(ctx) {
            Ok(c) => c,
            Err(refused) => return refused,
        };
        let request = HostUpdateRequest {
            version: version.to_owned(),
            channel: channel.clone(),
            stage_only: true,
            apply_daemon: false,
            expect_manifest_digest: pinned.map(str::to_owned),
        };
        let result = match self.updater.update(&request).await {
            HostUpdateOutcome::Done { result } => result,
            failed => return host_failure(failed),
        };
        let staged = match self.verify_staged(&result, version, pinned, channel.as_deref()) {
            Ok(s) => s,
            Err(refused) => return refused,
        };
        let mut detail = Map::new();
        detail.insert("host".into(), json!(target));
        detail.insert("target_version".into(), json!(version));
        detail.insert("route".into(), Route::Local.as_json());
        detail.insert("dry_run".into(), json!(dry_run));
        detail.insert("executor".into(), json!("live"));
        detail.insert("manifest_digest".into(), json!(staged.digest));
        detail.insert("release_dir".into(), json!(staged.dir));
        detail.insert("channel".into(), json!(channel));
        detail.insert(
            "pending_privileged".into(),
            json!(staged.pending_privileged),
        );
        if staged.pending_privileged {
            detail.insert(
                "privileged_hint".into(),
                staged
                    .updater
                    .get("privileged_hint")
                    .cloned()
                    .unwrap_or_else(|| json!("sudo somewhere update finalize-privileged")),
            );
        }
        detail.insert("updater".into(), staged.updater.clone());
        if dry_run {
            detail.insert("activation".into(), json!("none"));
            return TargetOutcome::Succeeded {
                detail: Value::Object(detail),
            };
        }
        let now = self.clock.now();
        let pending = PendingActivation {
            run: ctx.run.clone(),
            target: target.to_owned(),
            version: version.to_owned(),
            release_dir: staged.dir.clone(),
            manifest_digest: staged.digest.clone(),
            channel,
            apply_daemon: self.settings.apply_daemon,
            state: STAGED.to_owned(),
            recorded_at: now,
            log: None,
            detail: None,
        };
        let before_digest = self.releases.current_digest();
        let recorded = self.activations.record(pending).and_then(|()| {
            self.journal.record(Applied {
                run: ctx.run.clone(),
                wave: ctx.wave.clone(),
                target: target.to_ascii_lowercase(),
                change: Change::LocalHostStaged,
                before_version: None,
                before_digest,
                after_version: version.to_owned(),
                after_digest: Some(staged.digest.clone()),
                applied_at: now,
                failed_compensation: None,
            })
        });
        if let Err(e) = recorded {
            return fail(
                reason::SW_CONVERGE_STATE_UNWRITTEN,
                format!(
                    "release {version} is staged at {} but its activation checkpoint was not written ({e}); nothing will be activated",
                    staged.dir
                ),
            );
        }
        detail.insert("activation".into(), json!(STAGED));
        TargetOutcome::Succeeded {
            detail: Value::Object(detail),
        }
    }

    /// Sends `host.upgrade.v1` to the peer `route` names, as the caller. The peer upgrades
    /// itself, so no `host` is sent and the proxy never chains the Intent onward. Its answer
    /// must carry live evidence ([`live_evidence`]).
    pub(super) async fn upgrade_peer_host(
        &self,
        ctx: &StepContext,
        route: &Route,
        target: &str,
        version: &str,
        pinned: Option<&str>,
        dry_run: bool,
    ) -> TargetOutcome {
        let mut args = Map::new();
        args.insert("target_version".into(), json!(version));
        if let Some(d) = pinned {
            args.insert("manifest_digest".into(), json!(d));
        }
        if let Some(c) = &ctx.channel {
            args.insert("channel".into(), json!(c));
        }
        if dry_run {
            args.insert("dry_run".into(), json!(true));
        }
        let outcome = self
            .carry(
                ctx,
                route,
                sw_names::HOST_UPGRADE_V1,
                Value::Object(args),
                target,
                version,
            )
            .await;
        live_evidence(outcome, target, pinned)
    }

    /// A canary counts before the later waves only once its release is verified active: its
    /// receipt says so (`upgraded`, or `activation: "activated"`), or, for a peer that only
    /// scheduled its activation (`scheduled_detached`), its `peers` row advertises the staged
    /// manifest digest as its running release within [`CANARY_SETTLE`]. Anything else fails
    /// closed, so no later wave runs past a release nothing has run.
    pub(super) async fn verify_canary_step(&self, host: &str, detail: Value) -> TargetOutcome {
        let output = detail.get("output").unwrap_or(&detail);
        if output.get("upgraded").and_then(Value::as_bool) == Some(true)
            || output.get("activation").and_then(Value::as_str) == Some(ACTIVATED)
        {
            return TargetOutcome::Succeeded { detail };
        }
        let activation = output
            .get("activation")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_owned();
        let Some(digest) = output
            .get("manifest_digest")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return fail(
                reason::SW_CONVERGE_CANARY_UNVERIFIED,
                format!(
                    "canary {host} answered activation {activation} without the manifest digest it staged, so its release cannot be verified active; the later waves were not run"
                ),
            );
        };
        let Some(Route::Peer { daemon }) = self.route(host).await else {
            return fail(
                reason::SW_CONVERGE_CANARY_UNVERIFIED,
                format!(
                    "canary {host} answered activation {activation} and is not an enrolled peer whose running release can be read; the later waves were not run"
                ),
            );
        };
        let start = self.clock.now();
        let deadline = start.checked_add(CANARY_SETTLE).unwrap_or(start);
        loop {
            // Prefer the peer's live `/v1/peers/hello` release claim over the `peers` View's
            // enrolment snapshot; fall back to `peers` rows only when running without a live
            // federation (unit tests).
            let running = match self.dispatch.live_peer_release_digest(&daemon).await {
                Some(live_digest) => live_digest,
                None => {
                    let rows = self
                        .dispatch
                        .view_rows("peers", &sw_kernel::ContextId::default())
                        .await
                        .unwrap_or_default();
                    peer_release_digest(&rows, &daemon)
                }
            };
            if running
                .as_deref()
                .is_some_and(|d| d.eq_ignore_ascii_case(&digest))
            {
                let mut detail = detail;
                if let Some(map) = detail.as_object_mut() {
                    map.insert("canary_verified".into(), json!("peer_release_current"));
                }
                return TargetOutcome::Succeeded { detail };
            }
            if self.clock.now() >= deadline {
                return fail(
                    reason::SW_CONVERGE_CANARY_UNVERIFIED,
                    format!(
                        "canary {host} answered activation {activation}, and within {CANARY_SETTLE:#} its peer row did not advertise release {digest} as running (it advertises {running:?}); the later waves were not run"
                    ),
                );
            }
            self.clock.sleep(CANARY_POLL).await;
        }
    }
}

/// A peer's `host.upgrade.v1` counts only when it answers as a live executor
/// (`executor: "live"`) with the canonical manifest digest it staged, which must be the
/// pinned one when a digest is pinned. A simulated executor
/// (`updates.experimental_convergence` alone) changes nothing, so its success is refused.
pub(super) fn live_evidence(
    outcome: TargetOutcome,
    target: &str,
    pinned: Option<&str>,
) -> TargetOutcome {
    let TargetOutcome::Succeeded { detail } = outcome else {
        return outcome;
    };
    let output = detail.get("output").unwrap_or(&detail);
    let executor = output.get("executor").and_then(Value::as_str);
    if executor != Some("live") {
        return fail(
            reason::SW_CONVERGE_PEER_NOT_LIVE,
            format!(
                "peer {target} answered host.upgrade.v1 without live evidence (executor {executor:?}); a simulated or older peer never counts as converged"
            ),
        );
    }
    let digest = output.get("manifest_digest").and_then(Value::as_str);
    match (digest, pinned) {
        (None, _) => fail(
            reason::SW_CONVERGE_PEER_NOT_LIVE,
            format!("peer {target} answered without the manifest digest it staged"),
        ),
        (Some(got), Some(want)) if !got.eq_ignore_ascii_case(want) => fail(
            reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
            format!("peer {target} staged manifest digest {got}, not the pinned {want}"),
        ),
        _ => TargetOutcome::Succeeded { detail },
    }
}
