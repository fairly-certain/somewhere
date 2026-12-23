//! Several devices viewing one host, and one daemon relaying several devices' views.
use super::super::tests::{grant_daemon, owner_caller, test_coordinator, test_peer, v2_offer};
use super::super::{Coordinator, ViewedScreenLink, fail, locked};
use super::{MockSeatAgent, grant_client_devices, remote_self_params};
use crate::serve::devices::seat_model::PrincipalKind;
use serde_json::json;
use sw_kernel::Code;

const PEERS: [&str; 2] = ["dmn_mac", "dmn_laptop"];

async fn view_from(host: &Coordinator, peer: &str) -> String {
    let session_id = format!("screen-{peer}");
    let mut offer = v2_offer("viewer_dials_host", &"f".repeat(32));
    offer["session_id"] = json!(session_id);
    host.accept_screen_offer_impl(owner_caller(peer), offer)
        .await
        .unwrap();
    session_id
}

fn hosted(host: &Coordinator) -> Vec<String> {
    let mut hosted: Vec<_> = locked(&host.hosted_screens)
        .iter()
        .map(|l| l.session_id.clone())
        .collect();
    hosted.sort();
    hosted
}

/// The Mac, a laptop and an iPad all viewing this host.
async fn busy_host(dir: &std::path::Path) -> (MockSeatAgent, Coordinator, [String; 3]) {
    let agent = MockSeatAgent::start(
        dir,
        json!([{"addr":"192.168.1.5:41000","kind":"direct_lan"}]),
        json!([{"addr":"192.168.1.5:41001","kind":"direct_lan"}]),
    )
    .await;
    let host = test_coordinator(dir).with_seat_socket(agent.sock_path.clone());
    grant_client_devices(&host).await;
    for peer in PEERS {
        grant_daemon(&host, peer).await;
    }
    let mac = view_from(&host, PEERS[0]).await;
    let laptop = view_from(&host, PEERS[1]).await;
    let ipad = host
        .screen_start_impl(remote_self_params("local", Some("cdv_ipad")))
        .await
        .unwrap();
    let ipad = ipad["session_id"].as_str().unwrap().to_owned();
    assert_eq!(agent.active_count(), 3);
    (agent, host, [mac, laptop, ipad])
}

#[tokio::test]
async fn each_device_leaves_on_its_own_and_a_restart_forgets_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, host, [mac, laptop, ipad]) = busy_host(dir.path()).await;

    // Reconnecting replaces that device's own session and nobody else's.
    let again = host
        .screen_start_impl(remote_self_params("local", Some("cdv_ipad")))
        .await
        .unwrap();
    let again = again["session_id"].as_str().unwrap().to_owned();
    assert_ne!(again, ipad);
    let mut expected = vec![mac.clone(), laptop.clone(), again.clone()];
    expected.sort();
    assert_eq!(hosted(&host), expected);
    assert_eq!(agent.active_count(), 3);

    // The laptop may not end the Mac's session.
    let err = host
        .stop_screen_session_impl(owner_caller(PEERS[1]), mac.clone())
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");

    // The laptop drops off without a goodbye: the next arrival clears its record away.
    locked(&agent.state.active_hosted_sessions).remove(&laptop);
    drop(host);
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    host.restore_known_host().await.unwrap();
    let mut expected = vec![mac.clone(), again];
    expected.sort();
    assert_eq!(hosted(&host), expected);
    assert_eq!(host.seat.store.hosted().unwrap().len(), 2);

    host.stop_screen_session_impl(owner_caller(PEERS[0]), mac)
        .await
        .unwrap();
    assert_eq!(hosted(&host).len(), 1);
    assert_eq!(agent.active_count(), 1);
}

#[tokio::test]
async fn revoking_one_device_ends_only_its_view_and_lockdown_ends_all() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, host, [mac, laptop, ipad]) = busy_host(dir.path()).await;
    host.teardown_principal(PrincipalKind::Daemon, PEERS[1])
        .await
        .unwrap();
    host.revoke_client_device_screens("cdv_android")
        .await
        .unwrap();
    let mut expected = vec![mac, ipad];
    expected.sort();
    assert_eq!(hosted(&host), expected, "{laptop} alone was revoked");
    host.revoke_client_device_screens("cdv_ipad").await.unwrap();
    assert_eq!(hosted(&host).len(), 1);

    // One session the agent hosts that nobody here has a record of must end too.
    let _ = locked(&agent.state.active_hosted_sessions)
        .insert("screen-unknown".into(), "dmn_elsewhere".into());
    assert_eq!(host.teardown_all_sessions().await.unwrap(), 2);
    assert_eq!(agent.active_count(), 0);
    assert!(hosted(&host).is_empty());
    assert!(host.seat.store.hosted().unwrap().is_empty());
}

#[tokio::test]
async fn one_failed_stop_never_spares_the_other_viewers_at_lockdown() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, host, _) = busy_host(dir.path()).await;
    agent
        .state
        .fail_next_stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(host.teardown_all_sessions().await.is_err());
    assert_eq!(agent.active_count(), 1, "the other two were stopped");
    assert_eq!(hosted(&host).len(), 1, "and the one that was not is kept");
    host.teardown_all_sessions().await.unwrap();
    assert_eq!(agent.active_count(), 0);
}

#[tokio::test]
async fn a_host_record_from_a_single_viewer_daemon_is_recovered() {
    let dir = tempfile::tempdir().unwrap();
    let (agent, host, _) = busy_host(dir.path()).await;
    drop(host);
    let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
    let changed = db
        .execute(
            "UPDATE seat_state SET key='hosted-screen' WHERE key='hosted-screen:screen-dmn_mac'",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    drop(db);
    let host = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    host.restore_known_host().await.unwrap();
    assert_eq!(hosted(&host).len(), 3);
    host.stop_screen_session_impl(owner_caller(PEERS[0]), "screen-dmn_mac".into())
        .await
        .unwrap();
    assert_eq!(host.seat.store.hosted().unwrap().len(), 2);
}

#[tokio::test]
async fn the_mac_and_the_devices_it_relays_view_independently() {
    let dir = tempfile::tempdir().unwrap();
    let relay = test_coordinator(dir.path());
    let view = |owner: Option<&str>, session_id: &str| ViewedScreenLink {
        daemon: "dmn_linux".into(),
        node: "node-linux".into(),
        session_id: session_id.into(),
        owner_client_device_id: owner.map(str::to_owned),
        agent_owned: false,
        generation: relay.next_screen_generation(),
    };
    let ipad = view(Some("cdv_ipad"), "screen-ipad");
    let android = view(Some("cdv_android"), "screen-android");
    let mac = view(None, "screen-mac");
    *locked(&relay.viewed_screens) = vec![ipad.clone(), android.clone(), mac.clone()];
    assert_eq!(relay.viewed_by(None), Some(mac));
    assert_eq!(relay.viewed_by(Some("cdv_ipad")), Some(ipad.clone()));

    // The Mac opening another computer ends its own view alone. The peer is unknown here, so
    // the start itself fails, after the choice of what to stop has been made.
    let own = relay.viewed_by(None).unwrap();
    let stopped = relay
        .stop_viewed_link_with(&own, async { Ok(json!({"kind":"ok"})) })
        .await;
    stopped.unwrap();
    assert_eq!(*locked(&relay.viewed_screens), [ipad.clone(), android]);

    // Revoking one relayed device ends that device's view, reached or not.
    let _ = relay.revoke_client_device_screens("cdv_android").await;
    assert_eq!(*locked(&relay.viewed_screens), [ipad]);

    let host = test_peer("dmn_linux", "node-linux", None);
    let lost = relay
        .finish_remote_view(
            &host,
            view(None, "screen-mac-2"),
            "viewer_dials_host",
            &"f".repeat(32),
            0,
            async { Err(fail(Code::Failed, "SW_PEER_UNREACHABLE", "gone")) },
        )
        .await;
    assert!(lost.is_err());
    assert_eq!(locked(&relay.viewed_screens).len(), 1, "the iPad's is kept");
}
