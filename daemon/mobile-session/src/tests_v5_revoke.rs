//! Revoke-vs-create concurrency, cancellation, and retry tests for virtual display leases.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use sw_compute::RunOutput;
use sw_kernel_types::EffectFuture;

use super::hydraulics_bridge::HydraulicsRunner;
use super::local_backend::LocalAdbBackend;
use super::tests_v5_holds::{MockHydraulicsRunner, StubAdbRunner, local_grant};
use super::{DispatchTracker, MobileToolBackend};

#[tokio::test]
async fn revoke_retains_failed_display_lease_and_retries_cleanly() {
    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(MockHydraulicsRunner::new(true));
    let backend = LocalAdbBackend::with_runner(adb)
        .with_hydraulics(hyd.clone())
        .with_holds_path(None);
    let grant = local_grant("emulator-5554");

    // Create a lease.
    hyd.push_json(
        0,
        json!({ "ok": true, "lease_id": "lease-sticky", "display_id": 9 }),
    );
    backend
        .execute(
            &grant,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap();

    // First revoke: list ok, destroy returns timeout with "deadline expired" message -> MUST
    // NOT be misclassified as lease-expired; lease is retained and Err returned.
    hyd.push_json(0, json!({ "ok": true, "displays": [] }));
    hyd.push_json(
        1,
        json!({ "ok": false, "code": "timeout", "dispatched": false, "error": "deadline expired before daemon connect" }),
    );
    assert!(backend.on_revoke(&grant, "first").await.is_err());

    // Subsequent create while revoking must fail closed without invoking hydraulics.
    let before = hyd.recorded().len();
    let err = backend
        .execute(
            &grant,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.error_kind(), "SessionRevoked");
    assert_eq!(hyd.recorded().len(), before);

    // Retry revoke: destroys retained lease-sticky cleanly.
    hyd.push_json(0, json!({ "ok": true, "displays": [] }));
    hyd.push_json(0, json!({ "ok": true, "destroyed": true }));
    backend.on_revoke(&grant, "retry").await.unwrap();
    let last_destroy = hyd.recorded().pop().unwrap();
    assert!(
        last_destroy
            .windows(2)
            .any(|w| w == ["--lease-id", "lease-sticky"])
    );
}

#[tokio::test]
async fn concurrent_display_create_during_revoke_destroys_late_lease() {
    use tokio::sync::Notify;

    struct GatedCreateHydraulics {
        started: Notify,
        release: Notify,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl HydraulicsRunner for GatedCreateHydraulics {
        fn is_available(&self) -> bool {
            true
        }

        fn run_hydraulics<'a>(
            &'a self,
            args: &'a [String],
            _timeout: Duration,
        ) -> EffectFuture<'a, Result<RunOutput, String>> {
            self.calls.lock().unwrap().push(args.to_vec());
            let action = args.get(1).map(String::as_str).unwrap_or("");
            let is_create = action == "create";
            let is_list = action == "list";
            Box::pin(async move {
                if is_create {
                    self.started.notify_waiters();
                    self.release.notified().await;
                    return Ok(RunOutput {
                        status: 0,
                        stdout: json!({ "ok": true, "lease_id": "lease-late", "display_id": 11 })
                            .to_string()
                            .into_bytes(),
                        stderr: Vec::new(),
                        truncated: false,
                    });
                }
                let body = if is_list {
                    json!({ "ok": true, "displays": [] })
                } else {
                    json!({ "ok": true, "destroyed": true })
                };
                Ok(RunOutput {
                    status: 0,
                    stdout: body.to_string().into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(GatedCreateHydraulics {
        started: Notify::new(),
        release: Notify::new(),
        calls: Mutex::new(Vec::new()),
    });
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd.clone())
            .with_holds_path(None),
    );
    let grant = local_grant("emulator-5554");

    let started = hyd.started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    let b1 = Arc::clone(&backend);
    let g1 = grant.clone();
    let create_task = tokio::spawn(async move {
        b1.execute(
            &g1,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
    });

    started.await;

    // Start revoke while create is in flight, then release create so revoke waits cleanly for
    // the spawned create task to compensate `lease-late`.
    let b2 = Arc::clone(&backend);
    let g2 = grant.clone();
    let revoke_task = tokio::spawn(async move { b2.on_revoke(&g2, "concurrent").await });
    tokio::task::yield_now().await;
    hyd.release.notify_waiters();

    let res = create_task.await.unwrap();
    revoke_task.await.unwrap().unwrap();
    assert_eq!(res.unwrap_err().error_kind(), "SessionRevoked");
    let calls = hyd.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| {
            c.first().map(String::as_str) == Some("display")
                && c.get(1).map(String::as_str) == Some("destroy")
                && c.windows(2).any(|w| w == ["--lease-id", "lease-late"])
        }),
        "late-created lease must be destroyed immediately when revoking"
    );
}

#[tokio::test]
async fn dropped_display_create_future_still_destroys_lease_on_revoke() {
    use tokio::sync::Notify;

    struct GatedDropHydraulics {
        started: Notify,
        release: Notify,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl HydraulicsRunner for GatedDropHydraulics {
        fn is_available(&self) -> bool {
            true
        }

        fn run_hydraulics<'a>(
            &'a self,
            args: &'a [String],
            _timeout: Duration,
        ) -> EffectFuture<'a, Result<RunOutput, String>> {
            self.calls.lock().unwrap().push(args.to_vec());
            let action = args.get(1).map(String::as_str).unwrap_or("");
            let is_create = action == "create";
            let is_list = action == "list";
            Box::pin(async move {
                if is_create {
                    self.started.notify_waiters();
                    self.release.notified().await;
                    return Ok(RunOutput {
                        status: 0,
                        stdout:
                            json!({ "ok": true, "lease_id": "lease-dropped", "display_id": 12 })
                                .to_string()
                                .into_bytes(),
                        stderr: Vec::new(),
                        truncated: false,
                    });
                }
                let body = if is_list {
                    json!({ "ok": true, "displays": [] })
                } else {
                    json!({ "ok": true, "destroyed": true })
                };
                Ok(RunOutput {
                    status: 0,
                    stdout: body.to_string().into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(GatedDropHydraulics {
        started: Notify::new(),
        release: Notify::new(),
        calls: Mutex::new(Vec::new()),
    });
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd.clone())
            .with_holds_path(None),
    );
    let grant = local_grant("emulator-5554");

    // Simulate server.rs cancelling backend.execute mid-display-create via tokio::select!.
    let cancel = Arc::new(Notify::new());
    let cancel_rx = Arc::clone(&cancel);
    let started = hyd.started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    let b1 = Arc::clone(&backend);
    let g1 = grant.clone();
    let select_handle = tokio::spawn(async move {
        let req = json!({ "action": "create" });
        let exec_fut = b1.execute(
            &g1,
            "virtual_display",
            &req,
            Arc::new(DispatchTracker::new()),
        );
        tokio::select! {
            biased;
            _ = cancel_rx.notified() => "cancelled",
            _ = exec_fut => "finished",
        }
    });

    started.await;

    // Cancel (dropping the execute future) while create is still running inside hydraulics.
    cancel.notify_waiters();
    assert_eq!(select_handle.await.unwrap(), "cancelled");

    // Trigger revoke, then release the underlying create RPC.
    let b2 = Arc::clone(&backend);
    let g2 = grant.clone();
    let revoke_task = tokio::spawn(async move { b2.on_revoke(&g2, "cancelled").await });
    tokio::task::yield_now().await;
    hyd.release.notify_waiters();
    revoke_task.await.unwrap().unwrap();

    let calls = hyd.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| {
            c.first().map(String::as_str) == Some("display")
                && c.get(1).map(String::as_str) == Some("destroy")
                && c.windows(2).any(|w| w == ["--lease-id", "lease-dropped"])
        }),
        "lease created after caller dropped execute future must still be destroyed"
    );
}

#[tokio::test]
async fn revoke_returns_error_when_display_create_still_in_flight() {
    use tokio::sync::Notify;

    struct StuckCreateHydraulics {
        started: Notify,
        release: Notify,
    }

    impl HydraulicsRunner for StuckCreateHydraulics {
        fn is_available(&self) -> bool {
            true
        }

        fn run_hydraulics<'a>(
            &'a self,
            args: &'a [String],
            _timeout: Duration,
        ) -> EffectFuture<'a, Result<RunOutput, String>> {
            let is_create = args.get(1).map(String::as_str) == Some("create");
            Box::pin(async move {
                if is_create {
                    self.started.notify_waiters();
                    self.release.notified().await;
                    return Ok(RunOutput {
                        status: 0,
                        stdout: json!({ "ok": true, "lease_id": "lease-slow", "display_id": 15 })
                            .to_string()
                            .into_bytes(),
                        stderr: Vec::new(),
                        truncated: false,
                    });
                }
                Ok(RunOutput {
                    status: 0,
                    stdout: json!({ "ok": true, "displays": [], "destroyed": true })
                        .to_string()
                        .into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    let adb = Arc::new(StubAdbRunner::new("boot-v5-1"));
    let hyd = Arc::new(StuckCreateHydraulics {
        started: Notify::new(),
        release: Notify::new(),
    });
    let backend = Arc::new(
        LocalAdbBackend::with_runner(adb)
            .with_hydraulics(hyd.clone())
            .with_holds_path(None),
    );
    let grant = local_grant("emulator-5554");

    let started = hyd.started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    let b1 = Arc::clone(&backend);
    let g1 = grant.clone();
    let create_fut = tokio::spawn(async move {
        b1.execute(
            &g1,
            "virtual_display",
            &json!({ "action": "create" }),
            Arc::new(DispatchTracker::new()),
        )
        .await
    });
    started.await;

    // Create stays blocked past REVOKE_IN_FLIGHT_WAIT (2s), so on_revoke must return Err
    // (leaving CleanupPending scheduled) rather than silently returning Ok(()).
    let err = backend.on_revoke(&grant, "timeout").await.unwrap_err();
    assert!(
        err.contains("still in flight"),
        "expected in-flight revoke error, got: {err}"
    );

    // Once the slow create finally finishes, its task compensates and retry revoke succeeds.
    hyd.release.notify_waiters();
    let _ = create_fut.await;
    backend.on_revoke(&grant, "retry").await.unwrap();
}
