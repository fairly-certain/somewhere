use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use super::super::tests::{grant_daemon, owner_caller, test_coordinator, test_peer};
use super::super::{Coordinator, ViewedScreenLink, sanitize};
use super::{MockSeatAgent, StatusFault};

// A second connection sees only committed rows, independently of the retry queue.
fn durable_cleanups(home: &Path) -> Vec<ViewedScreenLink> {
    let db = rusqlite::Connection::open_with_flags(
        home.join("swd.seat-grants.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut query = db
        .prepare("SELECT value FROM seat_state WHERE key GLOB 'screen-cleanup:*' ORDER BY key")
        .unwrap();
    query
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect()
}

const VIEWER: &str = "dmn_viewer";

struct ScreenPair {
    agent: MockSeatAgent,
    host: Coordinator,
    viewer: Coordinator,
    link: ViewedScreenLink,
    host_home: tempfile::TempDir,
    viewer_home: tempfile::TempDir,
}

impl ScreenPair {
    async fn start() -> Self {
        let host_home = tempfile::tempdir().unwrap();
        let viewer_home = tempfile::tempdir().unwrap();
        let agent = MockSeatAgent::start(
            host_home.path(),
            json!([{"addr":"192.168.1.5:41000","kind":"direct_lan"}]),
            json!([{"addr":"192.168.1.5:41001","kind":"direct_lan"}]),
        )
        .await;
        let host = test_coordinator(host_home.path()).with_seat_socket(agent.sock_path.clone());
        grant_daemon(&host, VIEWER).await;
        let viewer = test_coordinator(viewer_home.path());
        let target = test_peer("dmn_host", "node-host", None);
        let link = ViewedScreenLink {
            daemon: target.daemon.clone(),
            node: target.node.clone(),
            session_id: crate::serve::devices_agent::generate_session_id("screen-"),
            owner_client_device_id: None,
            agent_owned: false,
            generation: viewer.next_screen_generation(),
        };
        let (offer, token) =
            sanitize::build_direct_screen_offer(&sanitize::DirectScreenOfferParams {
                session_id: &link.session_id,
                viewer_node_id: &"a".repeat(64),
                viewer_media_node_id: Some(&"b".repeat(64)),
                viewer_label: "viewer",
                source_mode: "synthetic",
                pin_scheme: "spki_der_sha256_v2",
                direction: "viewer_dials_host",
                permissions: "view_only",
                allow_input: false,
                max_fps: None,
                video_chroma: None,
                pifs_capabilities: None,
                control_candidates: &[],
                media_candidates: &[],
                now_unix_s: 1_800_000_000,
            });
        viewer
            .finish_remote_view(
                &target,
                link.clone(),
                "viewer_dials_host",
                &token,
                offer["expires_at_unix_s"].as_u64().unwrap(),
                async {
                    assert_eq!(
                        durable_cleanups(viewer_home.path()).as_slice(),
                        std::slice::from_ref(&link)
                    );
                    Ok(sw_federation::PeerSeatAnswer {
                        answer: host
                            .accept_screen_offer_impl(owner_caller(VIEWER), offer)
                            .await?,
                        remote_ip: "100.64.1.9".parse().unwrap(),
                    })
                },
            )
            .await
            .expect("host and viewer ready");
        assert!(durable_cleanups(viewer_home.path()).is_empty());
        assert_eq!(agent.active_count(), 1);
        assert_eq!(
            agent.state.active_hosted_sessions.lock().unwrap()[&link.session_id],
            VIEWER
        );
        Self {
            agent,
            host,
            viewer,
            link,
            host_home,
            viewer_home,
        }
    }

    fn restart_host(mut self) -> Self {
        drop(self.host);
        self.host =
            test_coordinator(self.host_home.path()).with_seat_socket(self.agent.sock_path.clone());
        assert!(self.host.is_authorized_caller(&owner_caller(VIEWER)));
        assert_eq!(self.agent.active_count(), 1);
        self
    }

    async fn stop(&self) -> Result<Value, sw_kernel::EffectError> {
        // With federation off, the real viewer stop persists its retry without dialing.
        let error = self
            .viewer
            .screen_stop_impl(
                Some(self.link.daemon.clone()),
                Some(self.link.session_id.clone()),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.reason.as_str(), "SW_DEVICE_SCREEN_STOP_PARTIAL");
        let rows = durable_cleanups(self.viewer_home.path());
        assert_eq!(rows.as_slice(), std::slice::from_ref(&self.link));
        let retry = &rows[0];

        // Deliver in process and exercise the real viewer acknowledgement predicate.
        let reply = self
            .host
            .stop_screen_session_impl(owner_caller(VIEWER), retry.session_id.clone())
            .await;
        let _ = self.viewer.finish_remote_stop(retry, reply.clone());
        reply
    }
}

#[tokio::test]
async fn pending_offer_cannot_discard_cleanup_for_a_different_live_host() {
    let pair = ScreenPair::start().await;
    // The agent still hosts A while swd has an unconfirmed reservation for B.
    {
        let mut slot = pair.host.active_hosted_screen.lock().unwrap();
        let pending = slot.as_mut().unwrap();
        pending.generation = pair.host.next_screen_generation();
        pending.session_id = "screen-pending".into();
        pending.pending = true;
    }
    *pair.agent.state.status_fault.lock().unwrap() = Some(StatusFault::Eof);
    let err = pair.stop().await.unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_AGENT_IO");
    assert_eq!(
        durable_cleanups(pair.viewer_home.path()).as_slice(),
        std::slice::from_ref(&pair.link)
    );
    assert_eq!(pair.agent.active_count(), 1);

    *pair.agent.state.status_fault.lock().unwrap() = None;
    pair.stop().await.expect("agent confirms the live owner");
    assert_eq!(pair.agent.active_count(), 0);
    assert!(durable_cleanups(pair.viewer_home.path()).is_empty());
    let slot = pair.host.active_hosted_screen.lock().unwrap();
    assert_eq!(slot.as_ref().unwrap().session_id, "screen-pending");
    assert!(slot.as_ref().unwrap().pending);
}

#[tokio::test]
async fn phase0_healthy_screen_stop_clears_durable_cleanup() {
    let pair = ScreenPair::start().await.restart_host();
    pair.stop().await.expect("healthy status and stop");
    assert_eq!(pair.agent.active_count(), 0);
    assert_eq!(
        *pair.agent.state.stop_calls.lock().unwrap(),
        [Some(pair.link.session_id)]
    );
    assert!(durable_cleanups(pair.viewer_home.path()).is_empty());
    assert_eq!(pair.agent.acknowledgements(), 0);
}

#[tokio::test]
async fn phase0_unfired_fault_reports_zero_acknowledgements() {
    let pair = ScreenPair::start().await;
    *pair.agent.state.status_fault.lock().unwrap() = Some(StatusFault::FailClosed);
    pair.stop().await.expect("exact RAM match bypasses status");
    assert_eq!(pair.agent.active_count(), 0);
    assert_eq!(pair.agent.acknowledgements(), 0);
}

#[tokio::test(start_paused = true)]
async fn phase0_status_faults_acknowledge_only_on_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    for (fault, reason) in [
        (StatusFault::FailClosed, "SW_DEVICE_SEAT_ERROR"),
        (StatusFault::MalformedJson, "SW_DEVICE_SEAT_PROTOCOL"),
        (StatusFault::Eof, "SW_DEVICE_AGENT_IO"),
    ] {
        *agent.state.status_fault.lock().unwrap() = Some(fault);
        let before = agent.acknowledgements();
        let error = host.call_agent(&json!({"op":"status"})).await.unwrap_err();
        assert_eq!(error.reason.as_str(), reason);
        assert_eq!(agent.acknowledgements(), before + 1);
    }
    let delay = Duration::from_millis(250);
    *agent.state.status_fault.lock().unwrap() = Some(StatusFault::Delay(delay));
    let status_req = json!({"op":"status"});
    let mut delayed = std::pin::pin!(host.call_agent(&status_req));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut delayed)
            .await
            .is_err(),
        "status delay fault completed before its virtual delay elapsed"
    );
    assert_eq!(agent.acknowledgements(), 3);
    delayed.await.unwrap();
    assert_eq!(agent.acknowledgements(), 4);
}

#[tokio::test]
async fn phase0_healthy_lockdown_without_restart_stops_agent() {
    let pair = ScreenPair::start().await;
    let reply = pair
        .host
        .seat_admin_impl(sw_transport::seat_wire::SeatAdminOp::Lockdown {
            locked: true,
            controller_key_id: None,
        })
        .await
        .unwrap();
    assert_eq!(reply["locked_down"], true);
    assert_eq!(pair.agent.active_count(), 0);
    assert_eq!(
        *pair.agent.state.stop_calls.lock().unwrap(),
        [Some(pair.link.session_id)]
    );
}

#[tokio::test]
async fn phase0_red_f01_agent_eof_must_not_delete_viewer_cleanup() {
    let pair = ScreenPair::start().await.restart_host();
    *pair.agent.state.status_fault.lock().unwrap() = Some(StatusFault::Eof);
    let reply = pair.stop().await.unwrap_err();
    assert_eq!(reply.reason.as_str(), "SW_DEVICE_AGENT_IO");
    assert!(
        pair.agent.acknowledgements() >= 1,
        "unknown: status fault never fired"
    );
    assert_eq!(pair.agent.active_count(), 1);
    assert_eq!(
        durable_cleanups(pair.viewer_home.path()),
        [pair.link],
        "live agent lost its cleanup after {reply:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn unverified_agent_status_retains_cleanup_across_viewer_restart() {
    for (fault, reason) in [
        (StatusFault::MalformedJson, "SW_DEVICE_SEAT_PROTOCOL"),
        (StatusFault::FailClosed, "SW_DEVICE_SEAT_ERROR"),
        (StatusFault::Role("bogus"), "SW_DEVICE_SEAT_PROTOCOL"),
        (
            StatusFault::Delay(Duration::from_secs(30)),
            "SW_DEVICE_AGENT_TIMEOUT",
        ),
    ] {
        let pair = ScreenPair::start().await.restart_host();
        *pair.agent.state.status_fault.lock().unwrap() = Some(fault);
        let err = pair.stop().await.unwrap_err();
        assert_eq!(err.reason.as_str(), reason);
        assert_eq!(pair.agent.ops().last().unwrap()["op"], "status");
        assert_eq!(pair.agent.active_count(), 1);
        assert!(pair.agent.state.stop_calls.lock().unwrap().is_empty());
        drop(pair.viewer);
        let restarted = test_coordinator(pair.viewer_home.path());
        assert_eq!(
            *restarted.pending_screen_cleanups.lock().unwrap(),
            [pair.link]
        );
    }
}

#[tokio::test]
async fn phase0_red_f11_lockdown_after_host_swd_restart_stops_agent() {
    let pair = ScreenPair::start().await.restart_host();
    let reply = pair
        .host
        .seat_admin_impl(sw_transport::seat_wire::SeatAdminOp::Lockdown {
            locked: true,
            controller_key_id: None,
        })
        .await
        .unwrap();
    assert_eq!(reply["locked_down"], true);
    assert_eq!(
        pair.agent.active_count(),
        0,
        "agent still hosting after {reply:?}"
    );
    assert_eq!(
        *pair.agent.state.stop_calls.lock().unwrap(),
        [Some(pair.link.session_id)]
    );
    assert!(pair.host.seat.store.hosted().unwrap().is_none());
}
