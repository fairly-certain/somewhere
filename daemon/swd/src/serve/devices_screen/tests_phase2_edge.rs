use super::super::AcceptMode;
use super::*;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sw_transport::seat_wire::{SeatAdminOp, SeatRevokeRequest};

async fn live_host(dir: &std::path::Path) -> (Coordinator, MockSeatAgent) {
    let agent = MockSeatAgent::start(dir, json!([]), json!([])).await;
    let host = test_coordinator(dir).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&host, VIEWER).await;
    accept(&host).await.unwrap();
    (host, agent)
}

#[tokio::test(start_paused = true)]
async fn retry_tick_stops_revoked_host_after_initial_recovery_succeeded() {
    let dir = tempfile::tempdir().unwrap();
    let (host, agent) = live_host(dir.path()).await;
    drop(host);
    let (host, clock) = crate::serve::devices::seat_tests::coordinator(dir.path());
    let host = Arc::new(host.with_seat_socket(agent.sock_path.clone()));
    let mut tasks = tokio::task::JoinSet::new();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    crate::serve::devices::retry_screen_cleanups(&mut tasks, &host, &stopped);
    tokio::time::timeout(Duration::from_secs(3), async {
        while locked(&host.hosted_screens).is_empty() {
            tokio::task::yield_now().await;
        }
        drop(host.screen_host_lock.lock().await);
        assert_eq!(
            host.seat
                .store
                .revoke(None, Some(VIEWER), host.now_s())
                .unwrap()
                .len(),
            1
        );
        agent.state.fail_next_stop.store(true, Ordering::SeqCst);
        host.teardown_principal(PrincipalKind::Daemon, VIEWER)
            .await
            .unwrap_err();
        assert_eq!(agent.active_count(), 1);
        clock.advance(jiff::SignedDuration::from_secs(2));
        while agent.active_count() != 0 {
            agent.received.notified().await;
        }
        drop(host.screen_host_lock.lock().await);
        assert_eq!(agent.active_count(), 0);
        assert!(host.seat.store.hosted().unwrap().is_empty());
        assert_eq!(locked(&agent.state.stop_calls).len(), 2);
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
}

#[tokio::test]
async fn revoke_attempts_every_grant_and_preserves_first_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (host, agent) = live_host(dir.path()).await;
    let mut second = host.seat.store.list().unwrap().pop().unwrap();
    second.grant_id = "second".into();
    second.target_seat = "other".into();
    let _ = host.seat.store.upsert(second).unwrap();
    agent.state.fail_next_stop.store(true, Ordering::SeqCst);
    let error = host
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            principal_id: Some(VIEWER.into()),
            ..Default::default()
        }))
        .await
        .unwrap_err();
    assert_eq!(error.reason.as_str(), "SW_DEVICE_AGENT_IO");
    assert_eq!(locked(&agent.state.stop_calls).len(), 2);
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test]
async fn stale_owner_blocks_only_admission_and_allows_exact_live_stops() {
    for path in ["peer", "local", "offer"] {
        let dir = tempfile::tempdir().unwrap();
        let (host, agent) = live_host(dir.path()).await;
        drop(host);
        let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
        {
            let mut active = locked(&agent.state.active_hosted_sessions);
            active.clear();
            let _ = active.insert("screen-y".into(), VIEWER.into());
        }
        match path {
            "peer" => {
                host.stop_screen_session_impl(owner_caller(VIEWER), "screen-y".into())
                    .await
                    .unwrap();
            }
            "local" => {
                host.screen_stop_impl(None, Some("screen-y".into()), None)
                    .await
                    .unwrap();
            }
            _ => {
                assert_eq!(
                    accept(&host).await.unwrap_err().reason.as_str(),
                    "SW_DEVICE_SEAT_BUSY"
                );
            }
        }
        assert_eq!(agent.active_count(), usize::from(path == "offer"));
        assert!(host.seat.store.hosted().unwrap().is_empty());
    }
}

#[tokio::test]
async fn recovery_defers_client_owner_until_devices_attach() {
    let dir = tempfile::tempdir().unwrap();
    let (host, agent) = live_host(dir.path()).await;
    let mut link = host.seat.store.hosted().unwrap().pop().unwrap();
    link.owner_client_device_id = Some("cdv_ipad".into());
    host.seat.store.save_hosted(&link).unwrap();
    drop(host);
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let error = host.recover_host_at_boot().await.unwrap_err();
    assert_eq!(error.reason.as_str(), "SW_CLIENT_DEVICES_UNAVAILABLE");
    assert_eq!(
        host.seat
            .store
            .hosted()
            .unwrap()
            .pop()
            .unwrap()
            .owner_client_device_id,
        link.owner_client_device_id
    );
    assert_eq!(agent.active_count(), 1);
}

fn lockdown() -> SeatAdminOp {
    SeatAdminOp::Lockdown {
        locked: true,
        controller_key_id: None,
    }
}

#[tokio::test]
async fn malformed_rows_preserve_status_retries_and_emergency_stops() {
    for lock in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (host, agent) = live_host(dir.path()).await;
        let _ = host
            .seat
            .store
            .record_cleanup(&viewed(), host.now_s(), None)
            .unwrap();
        drop(host);
        let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
        db.execute_batch(
            "UPDATE seat_state SET value='{' WHERE key GLOB 'hosted-screen:*';
            INSERT INTO seat_state(key,value) VALUES ('screen-cleanup:bad','{');",
        )
        .unwrap();
        let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
        assert_eq!(*locked(&host.pending_screen_cleanups), [viewed()]);
        host.seat_admin_impl(SeatAdminOp::List).await.unwrap();
        let status = sw_transport::DeviceSeats::status(&host, false)
            .await
            .unwrap();
        let rows = status["screen_cleanups"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .any(|r| r["terminal"] == true && r["required_action"] == "malformed")
        );
        assert!(rows.iter().any(|r| r["session_id"] == "screen-out"));
        if lock {
            host.seat_admin_impl(lockdown()).await.unwrap();
        } else {
            host.screen_stop_impl(None, None, None).await.unwrap();
        }
        assert_eq!(agent.active_count(), 0);
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM seat_state WHERE key GLOB 'hosted-screen:*'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }
}

#[tokio::test]
async fn lockdown_stops_host_even_when_flag_write_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (host, agent) = live_host(dir.path()).await;
    let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_lock BEFORE INSERT ON seat_state WHEN NEW.key='locked_down'
        BEGIN SELECT RAISE(FAIL,'injected lockdown failure'); END;",
    )
    .unwrap();
    let error = host.seat_admin_impl(lockdown()).await.unwrap_err();
    assert!(error.message.contains("injected lockdown failure"));
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test]
async fn rejected_first_offer_clears_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&host, VIEWER).await;
    *locked(&agent.state.accept_mode) = AcceptMode::Reject;
    accept(&host).await.unwrap_err();
    assert!(host.seat.store.hosted().unwrap().is_empty());
    assert!(locked(&host.hosted_screens).is_empty());
}

#[tokio::test(start_paused = true)]
async fn lockdown_reports_timeout_without_saved_owner() {
    let dir = tempfile::tempdir().unwrap();
    let (host, agent) = with_test_host(test_coordinator(dir.path()), dir.path(), "legacy").await;
    *locked(&agent.state.status_fault) = Some(StatusFault::Delay(Duration::from_secs(10)));
    let error = host.seat_admin_impl(lockdown()).await.unwrap_err();
    assert_eq!(error.code, Code::Timeout);
    assert_eq!(agent.active_count(), 1);
}

#[test]
fn capped_cleanup_delays_still_vary_by_session() {
    let dir = tempfile::tempdir().unwrap();
    let host = test_coordinator(dir.path());
    let now = host.now_s();
    for sid in ["screen-a", "screen-b"] {
        let link = ViewedScreenLink {
            session_id: sid.into(),
            ..viewed()
        };
        for _ in 0..7 {
            assert!(
                !host
                    .seat
                    .store
                    .record_cleanup(&link, now, Some("SW_PEER_UNREACHABLE"))
                    .unwrap()
            );
        }
    }
    let rows = host.seat.store.cleanup_status(now).unwrap();
    let delays = rows
        .iter()
        .map(|r| r["next_due"].as_i64().unwrap() - now)
        .collect::<Vec<_>>();
    assert!(delays.iter().all(|d| (48..=60).contains(d)));
    assert_ne!(delays[0], delays[1]);
}
