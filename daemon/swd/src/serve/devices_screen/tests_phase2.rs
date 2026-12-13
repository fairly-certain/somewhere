use super::super::tests::{grant_daemon, owner_caller, test_coordinator, v2_offer};
use super::super::{Coordinator, ViewedScreenLink, fail, locked};
use super::{MockSeatAgent, StatusFault, grant_client_devices, remote_self_params, with_test_host};
use crate::serve::devices::seat_model::PrincipalKind;
use serde_json::json;
use std::sync::Arc;
use sw_kernel::Code;

#[tokio::test(start_paused = true)]
async fn restart_worker_retries_one_exact_agent_stop_and_shuts_down() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let coord = test_coordinator(dir.path());
    for id in ["screen-a", "screen-b"] {
        coord
            .seat
            .store
            .record_cleanup(
                &ViewedScreenLink {
                    daemon: "dmn_host".into(),
                    node: "node-host".into(),
                    session_id: id.into(),
                    owner_client_device_id: None,
                    agent_owned: true,
                    generation: coord.next_screen_generation(),
                },
                coord.now_s(),
                None,
            )
            .unwrap();
    }
    drop(coord);
    let coord = Arc::new(test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone()));
    let mut tasks = tokio::task::JoinSet::new();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    crate::serve::devices::retry_screen_cleanups(&mut tasks, &coord, &stopped);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        agent.received.notified().await;
        let _guard = coord.screen_view_lock.lock().await;
        stop.send(true).unwrap();
    })
    .await
    .unwrap();
    tasks.join_next().await.unwrap().unwrap();
    assert_eq!(
        agent.ops(),
        [json!({"op":"stop_screen_session","session_id":"screen-a"})]
    );
    assert_eq!(
        coord.pending_screen_cleanups.lock().unwrap()[0].session_id,
        "screen-b"
    );
    assert_eq!(coord.seat.store.pending_screen_cleanups().unwrap().len(), 2);
}

#[path = "tests_phase2_edge.rs"]
mod edge;

const VIEWER: &str = "dmn_viewer";

async fn accept(coord: &Coordinator) -> Result<serde_json::Value, sw_kernel::EffectError> {
    coord
        .accept_screen_offer_impl(
            owner_caller(VIEWER),
            v2_offer("viewer_dials_host", &"f".repeat(32)),
        )
        .await
}

#[tokio::test]
async fn restart_revokes_only_the_hosted_principal() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let rebuild = || test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let host = rebuild();
    grant_daemon(&host, VIEWER).await;
    accept(&host).await.unwrap();
    drop(host);
    let host = rebuild();
    assert!(locked(&host.active_hosted_screen).is_none());
    host.teardown_principal(PrincipalKind::Daemon, "dmn_other")
        .await
        .unwrap();
    assert_eq!(agent.active_count(), 1);
    assert!(locked(&agent.state.stop_calls).is_empty());
    host.teardown_principal(PrincipalKind::Daemon, VIEWER)
        .await
        .unwrap();
    assert_eq!(agent.active_count(), 0);
    assert!(host.seat.store.hosted().unwrap().is_none());
}

#[tokio::test]
async fn restart_recovers_device_and_controller_without_binding_token() {
    for by_device in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let agent = MockSeatAgent::start(
            dir.path(),
            json!([{"addr":"192.168.1.5:41000","kind":"direct_lan"}]),
            json!([{"addr":"192.168.1.5:41001","kind":"direct_lan"}]),
        )
        .await;
        let rebuild = || test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
        let host = rebuild();
        grant_client_devices(&host).await;
        let params = remote_self_params("local", Some("cdv_ipad"));
        let key = params.controller_key_id.clone().unwrap();
        let start = host.screen_start_impl(params).await.unwrap();
        drop(host);
        let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
        let raw: String = db
            .query_row(
                "SELECT value FROM seat_state WHERE key='hosted-screen'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!raw.contains("session_binding_token"));
        assert!(
            !raw.contains(
                start["viewer_grant"]["session_binding_token"]
                    .as_str()
                    .unwrap()
            )
        );
        let owner: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(owner["pending"], false);
        assert_eq!(owner["controller_key_id"], key);
        assert_eq!(owner["enrolled_client_device_id"], "cdv_ipad");
        assert_eq!(owner["session_id"], start["session_id"]);
        let host = rebuild();
        host.revoke_client_device_screens("cdv_android")
            .await
            .unwrap();
        assert_eq!(agent.active_count(), 1);
        if by_device {
            host.revoke_client_device_screens("cdv_ipad").await.unwrap();
        } else {
            host.teardown_principal(PrincipalKind::Device, &key)
                .await
                .unwrap();
        }
        assert_eq!(agent.active_count(), 0);
        assert!(host.seat.store.hosted().unwrap().is_none());
    }
}

#[tokio::test]
async fn post_lock_grant_recheck_refuses_revoked_offer() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&host, VIEWER).await;
    let guard = host.screen_host_lock.lock().await;
    let mut offer = std::pin::pin!(accept(&host));
    tokio::select! {
        biased;
        result=&mut offer=>panic!("unexpected early result {result:?}"),
        ()=std::future::ready(())=>{}
    }
    assert_eq!(
        host.seat
            .store
            .revoke(None, Some(VIEWER), host.now_s())
            .unwrap()
            .len(),
        1
    );
    drop(guard);
    assert_eq!(
        offer.await.unwrap_err().reason.as_str(),
        "SW_SEAT_GRANT_REQUIRED"
    );
    assert!(
        agent
            .ops()
            .iter()
            .all(|op| op["op"] != "accept_screen_offer")
    );
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test]
async fn restart_probe_failure_retains_owner_and_blocks_conflicting_admission() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let rebuild = || test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let host = rebuild();
    grant_daemon(&host, VIEWER).await;
    grant_daemon(&host, "dmn_other").await;
    accept(&host).await.unwrap();
    drop(host);
    let host = rebuild();
    *locked(&agent.state.status_fault) = Some(StatusFault::Eof);
    assert_eq!(
        host.recover_host_at_boot()
            .await
            .unwrap_err()
            .reason
            .as_str(),
        "SW_DEVICE_AGENT_IO"
    );
    assert!(host.seat.store.hosted().unwrap().is_some());
    assert!(locked(&host.active_hosted_screen).is_none());
    *locked(&agent.state.status_fault) = None;
    let err = host
        .accept_screen_offer_impl(
            owner_caller("dmn_other"),
            v2_offer("viewer_dials_host", &"f".repeat(32)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_BUSY");
    assert_eq!(agent.active_count(), 1);
    assert_eq!(
        locked(&host.active_hosted_screen).as_ref().unwrap().daemon,
        VIEWER
    );
    host.teardown_all_sessions().await.unwrap();
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test]
async fn lockdown_stops_a_live_legacy_host_without_a_record() {
    let dir = tempfile::tempdir().unwrap();
    let (host, agent) =
        with_test_host(test_coordinator(dir.path()), dir.path(), "screen-legacy").await;
    assert_eq!(host.teardown_all_sessions().await.unwrap(), 1);
    assert_eq!(agent.active_count(), 0);
    assert_eq!(
        *locked(&agent.state.stop_calls),
        [Some("screen-legacy".into())]
    );
}

fn viewed() -> ViewedScreenLink {
    ViewedScreenLink {
        daemon: "dmn_host".into(),
        node: "node-host".into(),
        session_id: "screen-out".into(),
        owner_client_device_id: None,
        agent_owned: false,
        generation: 1,
    }
}

#[tokio::test]
async fn terminal_denials_remain_visible_without_replay_after_restart() {
    for reason in [
        "SW_DEVICE_STOP_FORBIDDEN",
        "SW_PEER_UNKNOWN",
        "SW_SEAT_GRANT_REQUIRED",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let viewer = test_coordinator(dir.path());
        let link = viewed();
        viewer.enqueue_cleanup(link.clone());
        viewer
            .finish_remote_stop(&link, Err(fail(Code::DecisionDenied, reason, "refused")))
            .unwrap_err();
        assert!(locked(&viewer.pending_screen_cleanups).is_empty());
        drop(viewer);
        let viewer = test_coordinator(dir.path()).with_seat_socket(dir.path().join("offline.sock"));
        assert!(locked(&viewer.pending_screen_cleanups).is_empty());
        viewer.retry_one_screen_cleanup().await;
        let status = sw_transport::DeviceSeats::status(&viewer, false)
            .await
            .unwrap();
        let row = &status["screen_cleanups"][0];
        assert_eq!(row["last_reason"], reason);
        assert_eq!(row["attempts"], 1);
        assert_eq!(row["terminal"], true);
        assert!(row["required_action"].is_string());
        assert!(row["next_due"].is_null());
        viewer.acknowledge_screen_cleanup(&link).unwrap();
        assert!(
            viewer
                .seat
                .store
                .cleanup_status(viewer.now_s())
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn transient_replay_persists_age_deadline_and_attempt_cap() {
    let dir = tempfile::tempdir().unwrap();
    let link = viewed();
    let viewer = test_coordinator(dir.path());
    let start = viewer.now_s();
    let fail_stop = |v: &Coordinator| {
        v.finish_remote_stop(
            &link,
            Err(fail(Code::Failed, "SW_PEER_UNREACHABLE", "offline")),
        )
        .unwrap_err();
    };
    fail_stop(&viewer);
    drop(viewer);
    let (viewer, clock) = crate::serve::devices::seat_tests::coordinator(dir.path());
    viewer.retry_one_screen_cleanup().await;
    for attempt in 1..=12 {
        let now = viewer.now_s();
        let rows = viewer.seat.store.cleanup_status(now).unwrap();
        let row = &rows[0];
        assert_eq!(row["attempts"], attempt);
        assert_eq!(row["age"], now - start);
        assert_eq!(row["created_at"], start);
        assert_eq!(row["last_reason"], "SW_PEER_UNREACHABLE");
        if attempt == 12 {
            assert!(row["required_action"].is_string());
            assert!(locked(&viewer.pending_screen_cleanups).is_empty());
            break;
        }
        let delay = row["next_due"].as_i64().unwrap() - now;
        let base = (1_i64 << (attempt - 1)).min(48);
        assert!((base..=(base + base / 4).min(60)).contains(&delay));
        assert!(!viewer.seat.store.cleanup_due(&link, now).unwrap());
        clock.advance(jiff::SignedDuration::from_secs(delay));
        assert!(
            viewer
                .seat
                .store
                .cleanup_due(&link, viewer.now_s())
                .unwrap()
        );
        fail_stop(&viewer);
    }
}

#[tokio::test]
async fn cleanup_write_failure_still_dispatches_protective_stop() {
    let dir = tempfile::tempdir().unwrap();
    let (viewer, agent) =
        with_test_host(test_coordinator(dir.path()), dir.path(), "screen-out").await;
    let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
    db.execute_batch("CREATE TRIGGER reject_cleanup BEFORE INSERT ON seat_state WHEN NEW.key GLOB 'screen-cleanup:*' BEGIN SELECT RAISE(FAIL,'injected cleanup failure'); END;").unwrap();
    let link = ViewedScreenLink {
        agent_owned: true,
        ..viewed()
    };
    let (sent, received) = tokio::sync::oneshot::channel();
    let err = viewer
        .stop_viewed_link_with(&link, async {
            sent.send(()).unwrap();
            Err(fail(Code::Failed, "SW_PEER_UNREACHABLE", "offline"))
        })
        .await
        .unwrap_err();
    received.await.expect("remote stop never dispatched");
    assert_eq!(err.reason.as_str(), "SW_SEAT_STORE");
    assert!(err.message.contains("injected cleanup failure"));
    assert_eq!(agent.active_count(), 0);
    assert_eq!(
        *locked(&agent.state.stop_calls),
        [Some(link.session_id.clone())]
    );
    assert_eq!(*locked(&viewer.pending_screen_cleanups), [link]);
}

#[tokio::test]
async fn boot_finishes_revocation_interrupted_before_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let rebuild = || test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let host = rebuild();
    grant_daemon(&host, VIEWER).await;
    accept(&host).await.unwrap();
    let _ = host
        .seat
        .store
        .revoke(None, Some(VIEWER), host.now_s())
        .unwrap();
    drop(host);
    let host = rebuild();
    host.recover_host_at_boot().await.unwrap();
    assert_eq!(agent.active_count(), 0);
    assert!(host.seat.store.hosted().unwrap().is_none());
}

#[tokio::test]
async fn host_reservation_is_durable_before_the_agent_can_publish() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&host, VIEWER).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    *locked(&agent.state.accept_mode) = super::AcceptMode::PublishAfterHold;
    *locked(&agent.state.hold_accept) = Some(gate.clone());
    let mut offer = std::pin::pin!(accept(&host));
    loop {
        tokio::select! {
            biased;
            ()=agent.received.notified()=>{},
            result=&mut offer=>panic!("early offer {result:?}"),
        }
        if agent.ops().last().unwrap()["op"] == "accept_screen_offer" {
            break;
        }
    }
    let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
    let raw: String = db
        .query_row(
            "SELECT value FROM seat_state WHERE key='hosted-screen'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let owner: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(agent.active_count(), 0);
    assert_eq!(owner["pending"], true);
    assert_eq!(owner["daemon_id"], VIEWER);
    assert_eq!(owner["node_id"], "node-viewer");
    assert_eq!(owner["viewer_pin"], "a".repeat(64));
    assert_eq!(owner["session_id"], "screen-v2");
    gate.notify_one();
    offer.await.unwrap();
    let committed = host.seat.store.hosted().unwrap().unwrap();
    assert!(!committed.pending);
    assert_eq!(owner["epoch"], committed.generation);
    host.teardown_all_sessions().await.unwrap();
    assert_eq!(agent.active_count(), 0);
}
