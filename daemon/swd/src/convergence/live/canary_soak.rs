//! Wave 0 canary settle and soak observation: confirms the canary peer runs the staged release
//! digest and keeps serving with a stable daemon epoch across the full soak window before
//! Waves 1-4 may proceed.

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_kernel::ContextId;

use super::activation::ACTIVATED;
use super::ports::PeerHealth;
use super::{DaemonDispatch, LiveConvergenceExecutor, Route};
use crate::convergence::{TargetOutcome, reason};

impl DaemonDispatch {
    /// Queries a peer's live `/v1/peers/hello` manifest digest when federation is attached.
    pub(super) async fn probe_peer_digest(&self, peer_daemon: &str) -> Option<Option<String>> {
        let federation = self.federation_ref()?;
        let daemon = self.daemon_slot().get()?;
        let release = federation
            .live_peer_release(daemon, peer_daemon)
            .await
            .ok()
            .flatten();
        Some(release.and_then(|r| r.manifest_digest))
    }

    /// Queries a peer's live digest and daemon epoch for canary soak checks.
    /// When federation is attached, returns BOTH from the single authenticated
    /// `/v1/peers/hello` response — never mixing a live hello digest with a stale
    /// `peers` View epoch.
    pub(super) async fn probe_peer_health(&self, peer_daemon: &str) -> Option<PeerHealth> {
        if let (Some(federation), Some(daemon)) = (self.federation_ref(), self.daemon_slot().get())
        {
            let health = federation
                .live_peer_health(daemon, peer_daemon)
                .await
                .ok()?;
            return Some(PeerHealth {
                digest: health.release.and_then(|r| r.manifest_digest),
                epoch: health.epoch,
            });
        }
        let ctx = ContextId::default();
        let rows = self.rows("peers", &ctx).await.ok()?;
        super::wire::peer_health(&rows, peer_daemon)
    }
}

/// Default Wave 0 canary soak window on live convergence executors when omitted.
pub const DEFAULT_CANARY_SOAK: SignedDuration = SignedDuration::from_secs(30);

/// How long a peer canary may take to advertise its activated release before later waves halt.
pub(super) const CANARY_SETTLE: SignedDuration = SignedDuration::from_mins(3);

/// Polling cadence during canary settle and soak observation.
pub(super) const CANARY_POLL: SignedDuration = SignedDuration::from_secs(5);

fn fail(r: sw_kernel::Reason, message: String) -> TargetOutcome {
    TargetOutcome::Failed { reason: r, message }
}

/// Extracts `manifest_digest` from a step detail or its nested `output` object.
pub(crate) fn detail_manifest_digest(detail: &Value) -> Option<&str> {
    detail
        .get("manifest_digest")
        .or_else(|| detail.pointer("/output/manifest_digest"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|d| !d.is_empty())
}

impl LiveConvergenceExecutor {
    /// Settles canary `host` onto the staged `manifest_digest` (when only scheduled detached),
    /// then observes live health (`digest` and daemon `epoch`) for `soak`. Any health drop,
    /// digest drift/rollback, or unexpected epoch change fails immediately with
    /// [`reason::SW_CONVERGE_CANARY_SOAK_FAILED`].
    pub(super) async fn verify_canary_with_soak_step(
        &self,
        host: &str,
        mut detail: Value,
        soak: SignedDuration,
    ) -> TargetOutcome {
        let output = detail.get("output").unwrap_or(&detail);
        let already_active = output.get("upgraded").and_then(Value::as_bool) == Some(true)
            || output.get("activation").and_then(Value::as_str) == Some(ACTIVATED);
        let activation = output
            .get("activation")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_owned();
        let staged_digest = detail_manifest_digest(&detail).map(str::to_owned);

        if already_active && soak <= SignedDuration::ZERO {
            return TargetOutcome::Succeeded { detail };
        }

        let route = self.route(host).await;
        let Some(Route::Peer { daemon }) = route else {
            if already_active {
                return fail(
                    reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                    format!(
                        "canary {host} is already active but is not an observable enrolled peer for its {soak:#} soak window; halting wave progression and quarantining candidate digest"
                    ),
                );
            }
            return fail(
                reason::SW_CONVERGE_CANARY_UNVERIFIED,
                format!(
                    "canary {host} answered activation {activation} and is not an enrolled peer whose running release can be read; the later waves were not run"
                ),
            );
        };

        let mut settled_peer = false;
        let expected_digest: Option<String>;
        let initial_epoch: Option<i64>;

        if already_active {
            let Some(health) = self.dispatch.live_peer_health(&daemon).await else {
                return fail(
                    reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                    format!(
                        "canary {host} failed health check entering {soak:#} soak window; halting wave progression and quarantining candidate digest"
                    ),
                );
            };
            if let Some(want) = staged_digest.as_deref() {
                if !health
                    .digest
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(want))
                {
                    return fail(
                        reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                        format!(
                            "canary {host} reported digest {:?} instead of {want} entering {soak:#} soak window; halting wave progression and quarantining candidate digest",
                            health.digest
                        ),
                    );
                }
            } else if health.digest.as_deref().is_none_or(|d| d.trim().is_empty()) {
                return fail(
                    reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                    format!(
                        "canary {host} did not report a running manifest digest entering {soak:#} soak window; halting wave progression and quarantining candidate digest"
                    ),
                );
            }
            expected_digest = staged_digest.or(health.digest);
            initial_epoch = health.epoch;
        } else {
            let Some(want) = staged_digest else {
                return fail(
                    reason::SW_CONVERGE_CANARY_UNVERIFIED,
                    format!(
                        "canary {host} answered activation {activation} without the manifest digest it staged, so its release cannot be verified active; the later waves were not run"
                    ),
                );
            };
            let start = self.clock.now();
            let deadline = start.checked_add(CANARY_SETTLE).unwrap_or(start);
            let settled_health = loop {
                let health = self.dispatch.live_peer_health(&daemon).await;
                let last_running = health.as_ref().and_then(|h| h.digest.clone());
                if let Some(h) = health
                    && h.digest
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(&want))
                {
                    break h;
                }
                if self.clock.now() >= deadline {
                    return fail(
                        reason::SW_CONVERGE_CANARY_UNVERIFIED,
                        format!(
                            "canary {host} answered activation {activation}, and within {CANARY_SETTLE:#} its peer row did not advertise release {want} as running (it advertises {last_running:?}); the later waves were not run"
                        ),
                    );
                }
                self.clock.sleep(CANARY_POLL).await;
            };
            settled_peer = true;
            expected_digest = Some(want);
            initial_epoch = settled_health.epoch;
        }

        let mut soaked_ms: Option<i64> = None;
        if soak > SignedDuration::ZERO {
            let Some(init_ep) = initial_epoch else {
                return fail(
                    reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                    format!(
                        "canary {host} did not report a live daemon epoch for soak restart detection; halting wave progression and quarantining candidate digest"
                    ),
                );
            };
            let soak_start = self.clock.now();
            let soak_deadline = soak_start.checked_add(soak).unwrap_or(soak_start);
            while self.clock.now() < soak_deadline {
                let remaining = soak_deadline.duration_since(self.clock.now());
                self.clock.sleep(remaining.min(CANARY_POLL)).await;
                let Some(cur) = self.dispatch.live_peer_health(&daemon).await else {
                    return fail(
                        reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                        format!(
                            "canary {host} failed health check during {soak:#} soak window; halting wave progression and quarantining candidate digest"
                        ),
                    );
                };
                if let Some(want) = expected_digest.as_deref()
                    && !cur
                        .digest
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(want))
                {
                    return fail(
                        reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                        format!(
                            "canary {host} drifted from digest {want} to {:?} during {soak:#} soak window; halting wave progression and quarantining candidate digest",
                            cur.digest
                        ),
                    );
                }
                let Some(cur_ep) = cur.epoch else {
                    return fail(
                        reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                        format!(
                            "canary {host} did not report a live daemon epoch for soak restart detection; halting wave progression and quarantining candidate digest"
                        ),
                    );
                };
                if cur_ep != init_ep {
                    return fail(
                        reason::SW_CONVERGE_CANARY_SOAK_FAILED,
                        format!(
                            "canary {host} restarted unexpectedly during soak window (epoch {init_ep} -> {cur_ep}); halting wave progression and quarantining candidate digest"
                        ),
                    );
                }
            }
            let elapsed = self
                .clock
                .now()
                .duration_since(soak_start)
                .as_millis()
                .max(0);
            soaked_ms = Some(i64::try_from(elapsed).unwrap_or(i64::MAX));
        }

        if let Some(map) = detail.as_object_mut() {
            if settled_peer {
                map.insert("canary_verified".into(), json!("peer_release_current"));
            }
            if let Some(ms) = soaked_ms {
                map.insert("canary_soak_ms".into(), json!(ms));
            }
        }
        TargetOutcome::Succeeded { detail }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use jiff::SignedDuration;
    use serde_json::{Value, json};
    use sw_compute::ManualClock;

    use super::super::fakes::{DIGEST, FakeDispatch, world};
    use super::*;
    use crate::convergence::context::test_context;
    use crate::convergence::waves::{WavePlan, execute_waves};
    use crate::convergence::{ConvergenceExecutor as _, ConvergenceState};
    use crate::updates::ClientPresenceStore;

    fn peer_row(daemon: &str, digest: &str, epoch: i64) -> Value {
        json!({
            "daemon": daemon,
            "epoch": epoch,
            "release": {
                "version": "v0.47.0",
                "manifest_digest": digest,
            },
        })
    }

    fn canary_plan(
        canary: &str,
        hosts: Vec<String>,
        digest: Option<&str>,
        soak_secs: Option<i64>,
    ) -> WavePlan {
        WavePlan {
            target_version: "v0.47.0".into(),
            manifest_digest: digest.map(str::to_owned),
            canary_host: Some(canary.into()),
            canary_soak: soak_secs.map(SignedDuration::from_secs),
            gateways: Vec::new(),
            hosts,
            bundles: Vec::new(),
            sandboxes: Vec::new(),
            batch_size: 2,
            include_sleeping: false,
            max_concurrent: 1,
            security_mandatory: false,
            defer_offline: false,
            max_retries: 0,
        }
    }

    async fn drive_with_clock<F, T>(
        clock: &ManualClock,
        step: SignedDuration,
        mut on_tick: impl FnMut(i64),
        fut: F,
    ) -> T
    where
        F: std::future::Future<Output = T>,
    {
        let mut elapsed_secs = 0i64;
        let step_secs = step.as_secs();
        let advance = async {
            loop {
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                elapsed_secs += step_secs;
                on_tick(elapsed_secs);
                clock.advance(step);
            }
        };
        tokio::select! {
            out = fut => out,
            () = advance => unreachable!(),
        }
    }

    #[tokio::test]
    async fn canary_missing_epoch_during_positive_soak_fails_closed_and_halts_wave_0() {
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_peer("host-3", "dmn_peer3")
                .with_capability(sw_names::RELEASE_QUARANTINE_V1)
                .with_rows(
                    "peers",
                    vec![json!({
                        "daemon": "dmn_peer2",
                        "release": {
                            "version": "v0.47.0",
                            "manifest_digest": DIGEST,
                        },
                    })],
                ),
        );
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let ctx = test_context();
        let plan = canary_plan(
            "host-2",
            vec!["host-2".into(), "host-3".into()],
            Some(DIGEST),
            Some(30),
        );
        let err = execute_waves(
            &w.executor,
            &ConvergenceState::new(),
            &clients,
            w.clock.as_ref(),
            &ctx,
            &plan,
        )
        .await
        .expect_err("missing epoch on soak entry must fail closed");
        assert_eq!(err.reason, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
        assert!(err.message.contains("live daemon epoch"), "{}", err.message);
        assert_eq!(w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1).len(), 1);

        let w2 = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_peer("host-3", "dmn_peer3")
                .with_rows("peers", vec![peer_row("dmn_peer2", DIGEST, 2)]),
        );
        let dispatch_ref = w2.dispatch.clone();
        let err2 = drive_with_clock(
            w2.clock.as_ref(),
            SignedDuration::from_secs(5),
            |elapsed| {
                if elapsed >= 10 {
                    dispatch_ref.views.lock().unwrap().insert(
                        "peers".into(),
                        vec![json!({
                            "daemon": "dmn_peer2",
                            "release": {
                                "version": "v0.47.0",
                                "manifest_digest": DIGEST,
                            },
                        })],
                    );
                }
            },
            execute_waves(
                &w2.executor,
                &ConvergenceState::new(),
                &clients,
                w2.clock.as_ref(),
                &ctx,
                &plan,
            ),
        )
        .await
        .expect_err("epoch disappearing mid-soak must fail closed");
        assert_eq!(err2.reason, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
        assert!(
            err2.message.contains("live daemon epoch"),
            "{}",
            err2.message
        );
        assert_eq!(w2.dispatch.calls_to(sw_names::HOST_UPGRADE_V1).len(), 1);
    }

    #[tokio::test]
    async fn already_active_canary_whose_route_disappears_fails_closed_for_positive_soak() {
        let w = world(FakeDispatch::default());
        let detail = json!({
            "output": {
                "upgraded": true,
                "activation": "activated",
                "manifest_digest": DIGEST,
            }
        });
        match w
            .executor
            .verify_canary_with_soak("host-gone", detail, SignedDuration::from_secs(30))
            .await
        {
            TargetOutcome::Failed { reason: r, message } => {
                assert_eq!(r, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
                assert!(
                    message.contains("not an observable enrolled peer"),
                    "{message}"
                );
            }
            other => panic!("expected SW_CONVERGE_CANARY_SOAK_FAILED, got {other:?}"),
        }

        let w2 = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_rows("peers", vec![json!({"daemon": "dmn_peer2", "epoch": 4})]),
        );
        match w2
            .executor
            .verify_canary_with_soak(
                "host-2",
                json!({"output": {"upgraded": true, "activation": "activated"}}),
                SignedDuration::from_secs(30),
            )
            .await
        {
            TargetOutcome::Failed { reason: r, message } => {
                assert_eq!(r, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
                assert!(message.contains("manifest digest"), "{message}");
            }
            other => panic!("expected SW_CONVERGE_CANARY_SOAK_FAILED, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn canary_only_run_with_explicit_positive_soak_completes_soak_and_halts_on_restart() {
        let w = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_rows("peers", vec![peer_row("dmn_peer2", DIGEST, 2)]),
        );
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let ctx = test_context();
        let plan = canary_plan("host-2", vec!["host-2".into()], Some(DIGEST), Some(30));

        let report = drive_with_clock(
            w.clock.as_ref(),
            SignedDuration::from_secs(5),
            |_| {},
            execute_waves(
                &w.executor,
                &ConvergenceState::new(),
                &clients,
                w.clock.as_ref(),
                &ctx,
                &plan,
            ),
        )
        .await
        .expect("canary-only run completes requested positive soak");
        let canary_detail: Value = serde_json::from_str(
            report.converged_targets[0]
                .detail
                .as_deref()
                .expect("canary detail"),
        )
        .expect("json detail");
        assert!(
            canary_detail["canary_soak_ms"]
                .as_i64()
                .is_some_and(|ms| ms >= 30_000),
            "expected canary_soak_ms >= 30000 on canary-only run, got {canary_detail}"
        );

        let w2 = world(
            FakeDispatch::default()
                .with_peer("host-2", "dmn_peer2")
                .with_capability(sw_names::RELEASE_QUARANTINE_V1)
                .with_rows("peers", vec![peer_row("dmn_peer2", DIGEST, 2)]),
        );
        let dispatch_ref = w2.dispatch.clone();
        let err = drive_with_clock(
            w2.clock.as_ref(),
            SignedDuration::from_secs(5),
            |elapsed| {
                if elapsed >= 15 {
                    dispatch_ref
                        .views
                        .lock()
                        .unwrap()
                        .insert("peers".into(), vec![peer_row("dmn_peer2", DIGEST, 3)]);
                }
            },
            execute_waves(
                &w2.executor,
                &ConvergenceState::new(),
                &clients,
                w2.clock.as_ref(),
                &ctx,
                &plan,
            ),
        )
        .await
        .expect_err("canary-only run with explicit soak must halt on mid-soak restart");
        assert_eq!(err.reason, reason::SW_CONVERGE_CANARY_SOAK_FAILED);
        assert!(
            w2.quarantines
                .active_for("v0.47.0-alias", Some(DIGEST))
                .is_some(),
            "failed canary-only soak must quarantine candidate digest"
        );
    }

    #[tokio::test]
    async fn canary_only_local_host_refuses_explicit_positive_soak_but_allows_omitted_soak() {
        let w = world(FakeDispatch::default());
        let clients = Arc::new(ClientPresenceStore::new(sw_contract::CONTRACT_VERSION));
        let ctx = test_context();

        let err = execute_waves(
            &w.executor,
            &ConvergenceState::new(),
            &clients,
            w.clock.as_ref(),
            &ctx,
            &canary_plan("local", vec!["local".into()], None, Some(30)),
        )
        .await
        .expect_err("local canary cannot satisfy an explicit positive soak");
        assert_eq!(err.reason, reason::SW_CONVERGE_LOCAL_CANARY_UNVERIFIED);
        assert!(w.updater.requests.lock().unwrap().is_empty());

        let report = execute_waves(
            &w.executor,
            &ConvergenceState::new(),
            &clients,
            w.clock.as_ref(),
            &ctx,
            &canary_plan("local", vec!["local".into()], None, None),
        )
        .await
        .expect("local canary with omitted soak still converges alone");
        assert_eq!(report.activation["activation"], "scheduled_detached");
    }
}
