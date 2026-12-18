use std::time::Duration;

use serde_json::{Value, json};
use sw_kernel::Code;
use tokio::sync::Notify;

use super::super::tests::{grant_daemon, owner_caller, test_coordinator, v2_offer};
use super::super::{AgentSessionObservation, Coordinator, ViewedScreenLink, locked};
use super::{AcceptMode, MockSeatAgent, StatusFault, remote_self_params};
use crate::serve::devices::SCREEN_CLEANUP_TIMEOUT;
use crate::serve::devices_agent::{
    ScreenCapabilities, fail, peer_status_row, summarize_descriptor,
};

#[test]
fn offer_has_candidates_skips_empty_and_keeps_non_empty_or_malformed() {
    assert!(!super::super::offer_has_candidates(&json!({})));
    assert!(!super::super::offer_has_candidates(&json!({
        "control_candidates": [],
        "media_candidates": [],
    })));
    assert!(!super::super::offer_has_candidates(&json!({
        "control_candidates": null,
        "media_candidates": [],
    })));
    assert!(super::super::offer_has_candidates(&json!({
        "control_candidates": [{ "addr": "100.64.0.2:41000", "kind": "tailscale" }],
        "media_candidates": [],
    })));
    assert!(super::super::offer_has_candidates(&json!({
        "control_candidates": [],
        "media_candidates": [{ "addr": "100.64.0.2:41001", "kind": "tailscale" }],
    })));
    assert!(super::super::offer_has_candidates(&json!({
        "control_candidates": "malformed",
        "media_candidates": [],
    })));
}

#[test]
fn peer_status_row_includes_roles_when_reachable_and_empty_when_offline() {
    let summary = json!({
        "readiness": "ready",
        "os": "linux",
        "form_factor": "desktop",
        "roles": ["input_source", "input_sink", "screen_source", "screen_sink"],
    });
    let online = peer_status_row("dmn_linux", "maybe", "left", Ok(Ok(summary)));
    assert_eq!(
        online["roles"],
        json!(["input_source", "input_sink", "screen_source", "screen_sink"])
    );
    let offline = peer_status_row(
        "dmn_linux",
        "maybe",
        "left",
        Ok(Err(fail(
            Code::AuthorityUnavailable,
            "SW_PEER_OFFLINE",
            "timeout",
        ))),
    );
    assert_eq!(offline["reachable"], false);
    assert_eq!(offline["agent_running"], false);
    assert_eq!(offline["roles"], json!([]));

    let signed_out = peer_status_row(
        "dmn_linux",
        "maybe",
        "left",
        Ok(Ok(json!({
            "agent_running": false,
            "readiness": "no_gui_session",
            "os": "linux",
            "form_factor": "desktop",
            "roles": [],
            "error": "desktop session is not signed in yet; sign in on this computer to start plugged-in-agent",
        }))),
    );
    assert_eq!(signed_out["reachable"], true);
    assert_eq!(signed_out["agent_running"], false);
    assert_eq!(signed_out["os"], "linux");
    assert_eq!(signed_out["readiness"], "no_gui_session");
    assert_eq!(
        signed_out["error"],
        "desktop session is not signed in yet; sign in on this computer to start plugged-in-agent"
    );

    let legacy_stopped = peer_status_row(
        "dmn_linux",
        "maybe",
        "left",
        Ok(Err(fail(
            Code::AuthorityUnavailable,
            "SW_DEVICE_AGENT_UNAVAILABLE",
            "local plugged-in-agent is not running at /run/user/1000/plugged-in/seat.sock (No such file or directory (os error 2))",
        ))),
    );
    assert_eq!(legacy_stopped["reachable"], true);
    assert_eq!(legacy_stopped["agent_running"], false);
    assert_eq!(legacy_stopped["readiness"], "unavailable");
    assert!(
        !legacy_stopped["error"]
            .as_str()
            .unwrap_or_default()
            .contains("seat.sock")
    );
}

#[test]
fn only_a_valid_descriptor_can_prove_inactivity() {
    for invalid in [
        Value::Null,
        json!({}),
        json!({"kind":"ok", "descriptor": {}}),
        json!({"kind":"error", "descriptor":{"protocol_version":2,"readiness":"ready"}}),
        json!({"protocol_version":2, "readiness":"ready", "active_screen_session":{}}),
        json!({"protocol_version":2,"readiness":"ready","active_screen_session":{
            "role":"host", "session_id":"screen-a"
        }}),
        json!({"protocol_version":2,"readiness":"ready","active_screen_session":{
            "role":"viewer", "session_id":"  ", "peer_daemon_id":"dmn_host"
        }}),
    ] {
        assert!(matches!(
            AgentSessionObservation::from_status(invalid),
            AgentSessionObservation::Unavailable(_)
        ));
    }
    let empty = json!({"protocol_version":2, "readiness":"ready", "future_field":true});
    for valid in [json!({"kind":"status", "descriptor":empty}), empty] {
        assert!(matches!(
            AgentSessionObservation::from_status(valid),
            AgentSessionObservation::None
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn remote_stop_has_its_full_deadline_even_with_a_stuck_local_viewer() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    *locked(&agent.state.hold_stop) = Some(Notify::new().into());
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let link = ViewedScreenLink {
        daemon: "dmn_host".into(),
        node: "node-host".into(),
        session_id: "screen-out".into(),
        owner_client_device_id: None,
        agent_owned: true,
        generation: coord.next_screen_generation(),
    };
    coord
        .seat
        .store
        .record_cleanup(&link, coord.now_s(), None)
        .unwrap();
    coord.enqueue_cleanup(link.clone());
    let (dispatch, mut dispatched) = tokio::sync::oneshot::channel();
    let remote = async {
        dispatch.send(()).unwrap();
        // Keep the peer pending through the entire federation budget.
        let budget = sw_federation::seat::SEAT_STOP_TIMEOUT.max(Duration::from_secs(6));
        let _ = tokio::time::timeout(budget, std::future::pending::<()>()).await;
        Ok(json!({"kind":"ok"}))
    };
    let mut stop = std::pin::pin!(tokio::time::timeout(
        SCREEN_CLEANUP_TIMEOUT,
        coord.send_screen_stop_with(&link, remote),
    ));
    tokio::select! {
        biased;
        () = agent.received.notified() => {}
        result = &mut stop => panic!("early stop: {result:?}"),
    }
    dispatched
        .try_recv()
        .expect("local IPC blocked remote dispatch");
    assert_eq!(
        *locked(&agent.state.stop_calls),
        [Some(link.session_id.clone())]
    );
    stop.await.expect("remote deadline was truncated").unwrap();
    assert!(
        coord
            .seat
            .store
            .pending_screen_cleanups()
            .unwrap()
            .is_empty()
    );
}

async fn start_host(coord: &Coordinator, local: bool) -> Result<Value, sw_kernel::EffectError> {
    if local {
        coord
            .screen_start_impl(remote_self_params("local", None))
            .await
    } else {
        coord
            .accept_screen_offer_impl(
                owner_caller("dmn_viewer"),
                v2_offer("viewer_dials_host", &"f".repeat(32)),
            )
            .await
    }
}

#[tokio::test(start_paused = true)]
async fn viewer_lease_reconciles_a_stale_host_without_stopping_the_viewer() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&coord, "dmn_viewer").await;
    start_host(&coord, false).await.unwrap();
    let stale = locked(&coord.active_hosted_screen).clone().unwrap();
    *locked(&agent.state.status_fault) = Some(StatusFault::Role("bogus"));
    assert!(matches!(
        coord.agent_hosted_screen_session().await,
        AgentSessionObservation::Unavailable(err) if err.reason.as_str() == "SW_DEVICE_SEAT_PROTOCOL"
    ));

    *locked(&agent.state.status_fault) = Some(StatusFault::Role("viewer"));
    {
        let _host = coord.screen_host_lock.lock().await;
        coord.reconcile_previous_host(&stale).await.unwrap();
    }
    assert!(locked(&coord.active_hosted_screen).is_none());
    let reply = coord
        .stop_screen_session_impl(owner_caller("dmn_viewer"), stale.session_id)
        .await
        .unwrap();
    assert_eq!(reply["message"], "Screen session already inactive");
    assert!(locked(&agent.state.stop_calls).is_empty());
}

#[tokio::test(start_paused = true)]
async fn rejected_reoffer_preserves_the_committed_host_and_its_owner() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&coord, "dmn_viewer").await;
    start_host(&coord, false).await.unwrap();
    let original = locked(&coord.active_hosted_screen).clone().unwrap();
    *locked(&agent.state.accept_mode) = AcceptMode::Reject;
    let err = start_host(&coord, false).await.unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_ERROR");
    let restored = locked(&coord.active_hosted_screen).clone().unwrap();
    assert!(!restored.pending);
    assert_eq!(restored.generation, original.generation);
    assert_eq!(restored.session_id, original.session_id);
    assert_eq!(restored.daemon, original.daemon);
    assert_eq!(agent.active_count(), 1);
    assert!(locked(&agent.state.stop_calls).is_empty());
    *locked(&agent.state.status_fault) = Some(StatusFault::Eof);
    coord
        .stop_screen_session_impl(owner_caller("dmn_viewer"), original.session_id)
        .await
        .unwrap();
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_remote_stop_does_not_delay_host_ipc_or_hold_the_host_lock() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&coord, "dmn_viewer").await;
    start_host(&coord, false).await.unwrap();
    agent.received.notified().await;
    let hosted = locked(&coord.active_hosted_screen).clone().unwrap();
    let _view = coord.screen_view_lock.lock().await;
    let (dispatch, mut dispatched) = tokio::sync::oneshot::channel();
    let remote = async {
        dispatch.send(()).unwrap();
        std::future::pending().await
    };
    let stop = coord.stop_matching_screens(Some(&hosted), Some(remote), false, None);
    let local_done = async {
        agent.received.notified().await;
        let _host = coord.screen_host_lock.lock().await;
        assert!(locked(&coord.active_hosted_screen).is_none());
    };
    tokio::select! {
        biased;
        result = stop => panic!("remote stop completed: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(1), local_done) => result.unwrap(),
    }
    dispatched.try_recv().expect("remote stop never dispatched");
    assert_eq!(*locked(&agent.state.stop_calls), [Some(hosted.session_id)]);
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn cancelled_or_timed_out_accept_stops_only_its_host() {
    for (local, cancel) in [(true, true), (true, false), (false, true), (false, false)] {
        let dir = tempfile::tempdir().unwrap();
        let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
        let hold = std::sync::Arc::new(Notify::new());
        *locked(&agent.state.hold_accept) = Some(hold.clone());
        let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
        grant_daemon(&coord, "dmn_viewer").await;
        let mut start = Box::pin(start_host(&coord, local));
        tokio::select! {
            biased;
            () = agent.state.published.notified() => {}
            result = &mut start => panic!("early accept: {result:?}"),
        }
        let link = locked(&coord.active_hosted_screen).clone().unwrap();
        assert!(link.pending);
        assert_eq!(agent.active_count(), 1);
        if cancel {
            drop(start);
            hold.notify_one();
        } else {
            let err = start.await.unwrap_err();
            assert_eq!(err.reason.as_str(), "SW_DEVICE_AGENT_TIMEOUT");
        }
        let _host = coord.screen_host_lock.lock().await;
        assert!(locked(&coord.active_hosted_screen).is_none());
        assert_eq!(agent.active_count(), 0);
        assert_eq!(*locked(&agent.state.stop_calls), [Some(link.session_id)]);
    }
}

#[tokio::test(start_paused = true)]
async fn rollback_completion_cannot_clear_a_newer_generation() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let hold = std::sync::Arc::new(Notify::new());
    *locked(&agent.state.hold_stop) = Some(hold.clone());
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    // An empty candidate list fails self validation after the agent starts hosting.
    let mut start = Box::pin(start_host(&coord, true));
    loop {
        tokio::select! {
            biased;
            () = agent.received.notified() => {}
            result = &mut start => panic!("early rollback: {result:?}"),
        }
        if !locked(&agent.state.stop_calls).is_empty() {
            break;
        }
    }
    drop(start);
    let next = coord.next_screen_generation();
    locked(&coord.active_hosted_screen)
        .as_mut()
        .unwrap()
        .generation = next;
    hold.notify_one();
    let _host = coord.screen_host_lock.lock().await;
    assert_eq!(
        locked(&coord.active_hosted_screen)
            .as_ref()
            .unwrap()
            .generation,
        next
    );
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn unconfirmed_rollback_keeps_the_owner_and_retries_the_exact_stop() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    *locked(&agent.state.hold_stop) = Some(Notify::new().into());
    let mut coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let clock = std::sync::Arc::new(sw_compute::ManualClock::new(coord.clock.now()));
    coord.clock = clock.clone();

    let err = start_host(&coord, true).await.unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_NO_CANDIDATES");
    let link = locked(&coord.active_hosted_screen).clone().unwrap();
    assert!(link.pending);
    assert_eq!(agent.active_count(), 1);
    assert_eq!(
        *locked(&agent.state.stop_calls),
        [Some(link.session_id.clone())]
    );

    *locked(&agent.state.hold_stop) = None;
    let mut tasks = std::mem::take(&mut *locked(&coord.host_rollbacks));
    clock.advance(jiff::SignedDuration::from_secs(10));
    tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(locked(&coord.active_hosted_screen).is_none());
    assert_eq!(agent.active_count(), 0);
    assert_eq!(
        *locked(&agent.state.stop_calls),
        [Some(link.session_id.clone()), Some(link.session_id)]
    );
}

#[tokio::test(start_paused = true)]
async fn rollback_retries_after_an_empty_status_and_late_publication() {
    for replace_slot in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
        let hold = std::sync::Arc::new(Notify::new());
        *locked(&agent.state.accept_mode) = AcceptMode::PublishAfterHold;
        *locked(&agent.state.hold_accept) = Some(hold.clone());
        *locked(&agent.state.hold_stop) = Some(Notify::new().into());
        let mut coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
        let clock = std::sync::Arc::new(sw_compute::ManualClock::new(coord.clock.now()));
        coord.clock = clock.clone();
        grant_daemon(&coord, "dmn_viewer").await;

        let err = start_host(&coord, false).await.unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_DEVICE_AGENT_TIMEOUT");
        let link = locked(&coord.active_hosted_screen).clone().unwrap();
        assert!(link.pending);
        assert_eq!(agent.active_count(), 0);
        let stop = Some(link.session_id.clone());
        assert_eq!(
            locked(&agent.state.stop_calls).as_slice(),
            std::slice::from_ref(&stop)
        );
        let mut other = v2_offer("viewer_dials_host", &"f".repeat(32));
        other["session_id"] = json!("screen-other");
        let err = coord
            .accept_screen_offer_impl(owner_caller("dmn_viewer"), other)
            .await
            .unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_BUSY");
        assert_eq!(agent.ops().last().unwrap()["op"], "status");
        assert!(
            locked(&coord.active_hosted_screen)
                .as_ref()
                .unwrap()
                .pending
        );

        // Teardown may discard the reservation, and another ID may take its place.
        coord.clear_hosted_if_gen(link.generation);
        let replacement = replace_slot.then(|| super::super::HostedScreenLink {
            session_id: "screen-other".into(),
            generation: coord.next_screen_generation(),
            pending: false,
            seat: None,
            allow_input: None,
            ..link
        });
        *locked(&coord.active_hosted_screen) = replacement.clone();
        *locked(&agent.state.hold_stop) = None;
        hold.notify_one();
        tokio::time::timeout(Duration::from_secs(1), agent.state.published.notified())
            .await
            .unwrap();
        assert_eq!(agent.active_count(), 1);
        let mut tasks = std::mem::take(&mut *locked(&coord.host_rollbacks));
        clock.advance(jiff::SignedDuration::from_secs(10));
        tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(*locked(&agent.state.stop_calls), [stop.clone(), stop]);
        assert_eq!(agent.active_count(), 0);
        assert_eq!(
            locked(&coord.active_hosted_screen)
                .as_ref()
                .map(|l| l.generation),
            replacement.map(|l| l.generation)
        );
    }
}

#[test]
fn capability_extensions_round_trip_and_legacy_peers_stay_unadvertised() {
    let legacy = json!({"protocol_version":2,"readiness":"ready","future_field":true});
    let caps: ScreenCapabilities = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(json!(caps), json!({}));
    let row = peer_status_row("old", "old", "left", Ok(Ok(legacy.clone())));
    assert!(row.get("capabilities").is_none());
    let mut future = legacy;
    future["capabilities"] = json!(["key_state_snapshot_v1", "unknown_v9"]);
    let expected = json!([
        "key_state_snapshot_v1",
        "unknown_v9",
        "typed_stop_v1",
        "screen_replace_v1"
    ]);
    let summary = summarize_descriptor(&future);
    assert_eq!(summary["capabilities"], expected);
    let row = peer_status_row("new", "new", "left", Ok(Ok(summary)));
    assert_eq!(row["capabilities"], expected);
    ScreenCapabilities::advertise(&mut future);
    ScreenCapabilities::advertise(&mut future);
    assert_eq!(future["future_field"], true);
    let caps: ScreenCapabilities = serde_json::from_value(future).unwrap();
    assert_eq!(json!(caps)["capabilities"], expected);
}

#[tokio::test]
async fn legacy_agent_can_accept_extended_offers_and_return_plain_answers() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(
        dir.path(),
        json!([{"addr":"192.168.1.5:41000","kind":"direct_lan"}]),
        json!([{"addr":"192.168.1.5:41001","kind":"direct_lan"}]),
    )
    .await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&coord, "dmn_viewer").await;
    let status = coord.call_agent(&json!({"op":"status"})).await.unwrap();
    assert_eq!(
        status["descriptor"]["capabilities"],
        json!(["typed_stop_v1", "screen_replace_v1"])
    );
    let answer = start_host(&coord, false).await.unwrap();
    assert_eq!(
        answer["capabilities"],
        json!(["typed_stop_v1", "screen_replace_v1"])
    );
    let local = start_host(&coord, true).await.unwrap();
    assert_eq!(
        local["answer"]["capabilities"],
        json!(["typed_stop_v1", "screen_replace_v1"])
    );
    let ops = agent.ops();
    assert_eq!(
        ops.last().unwrap()["offer"]["capabilities"],
        json!(["typed_stop_v1", "screen_replace_v1"])
    );
}
