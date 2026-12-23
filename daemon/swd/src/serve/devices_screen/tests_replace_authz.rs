//! D-022 replacement authority: a relay cannot swap a signed controller's pins, only the
//! exact admitting grant keeps a session replaceable, authority is checked again after the
//! agent answers, a viewer Stop wins at once, and agent failures are reported honestly.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use sw_transport::seat_wire::{SeatAdminOp, SeatCapabilities, SeatGrantRequest};

use super::super::replace::{ReplaceRequest, SW_DEVICE_SESSION_NOT_FOUND, SW_SEAT_GRANT_REVOKED};
use super::super::tests::{owner_caller, test_coordinator, test_peer};
use super::super::{Coordinator, locked};
use super::MockSeatAgent;
use super::replace::{
    NEW_TOKEN, SID, VIEWER, host_answer, hosting, lan_candidates, reason, replace_body,
    replace_ops, replace_params, reply, viewed,
};
use crate::serve::devices::seat_model::{PrincipalKind, SW_SEAT_LOCKDOWN_ACTIVE, SeatAccessGrant};
use crate::serve::devices::seat_tests::{
    controller, device_grant, offer, peer_caller, seat_request,
};

const MACHINE_SEAT: &str = "machine:provider/name";

async fn grant(coord: &Coordinator, req: SeatGrantRequest) {
    coord
        .seat_admin_impl(SeatAdminOp::Grant(req))
        .await
        .expect("grant");
}

/// `VIEWER`'s grant for `seat`, as the store holds it.
fn viewer_grant(coord: &Coordinator, seat: &str) -> SeatAccessGrant {
    coord
        .seat
        .store
        .list()
        .unwrap()
        .into_iter()
        .find(|g| {
            g.principal_kind == PrincipalKind::Daemon
                && g.principal_id == VIEWER
                && g.target_seat == seat
                && g.revoked_at_unix_s.is_none()
        })
        .expect("viewer grant")
}

/// The session stopped on the agent and is gone from memory and the durable record.
fn assert_stopped(coord: &Coordinator, agent: &MockSeatAgent) {
    assert_eq!(*locked(&agent.state.stop_calls), [Some(SID.to_owned())]);
    assert_eq!(agent.active_count(), 0);
    assert!(coord.seat.store.hosted().unwrap().is_empty());
    assert!(locked(&coord.hosted_screens).is_empty());
}

#[tokio::test]
async fn a_relay_cannot_replace_a_signed_controller_session() {
    let dir = tempfile::tempdir().unwrap();
    let (control, media) = lan_candidates();
    let agent = MockSeatAgent::start(dir.path(), control, media).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let (_, _, key_id) = controller(7);
    let caps = SeatCapabilities::VIEW_AND_INPUT;
    grant(&coord, device_grant(&key_id, caps, "personal")).await;
    let own = coord.own_daemon_id_str();
    let signed = seat_request(7, &own, coord.now_s(), &"1".repeat(32), caps);
    // The relay itself holds no grant: only the controller's signature admitted the offer.
    let relay = peer_caller("dmn_relay", "owner@example.com");
    coord
        .accept_screen_offer_impl(relay.clone(), offer(Some(&signed), Some("interactive")))
        .await
        .expect("signed offer");
    let hosted = coord
        .seat
        .store
        .hosted()
        .unwrap()
        .pop()
        .expect("owner record");
    assert_eq!(hosted.controller_key_id.as_deref(), Some(key_id.as_str()));
    let ops_before = agent.ops().len();

    // Unsigned, with fresh pins, from the very relay that carried the signed offer.
    let result = coord
        .accept_screen_replace_impl(relay, replace_body("screen-relay", 2))
        .await;
    assert_eq!(reason(result), sw_federation::seat::SW_UNSUPPORTED);
    assert_eq!(agent.ops().len(), ops_before, "no agent IPC at all");
    assert_eq!(agent.active_count(), 1);
    let after = coord
        .seat
        .store
        .hosted()
        .unwrap()
        .pop()
        .expect("owner record");
    assert_eq!(after.viewer_node_id, hosted.viewer_node_id);
}

#[tokio::test]
async fn revoking_only_the_admitting_seat_grant_stops_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let machine = SeatGrantRequest {
        principal_kind: "daemon".into(),
        principal_id: VIEWER.into(),
        target_seat: Some(MACHINE_SEAT.into()),
        ..SeatGrantRequest::default()
    };
    grant(&coord, machine).await;
    let host = viewer_grant(&coord, "host");
    let revoked = coord
        .seat
        .store
        .revoke(Some(&host.grant_id), None, coord.now_s())
        .unwrap();
    assert_eq!(revoked.len(), 1);
    assert!(viewer_grant(&coord, MACHINE_SEAT).is_active(coord.now_s()));

    let result = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(result), SW_SEAT_GRANT_REVOKED);
    assert!(replace_ops(&agent).is_empty());
    assert_stopped(&coord, &agent);
}

#[tokio::test]
async fn a_view_only_downgrade_stops_an_interactive_session() {
    let dir = tempfile::tempdir().unwrap();
    let (control, media) = lan_candidates();
    let agent = MockSeatAgent::start(dir.path(), control, media).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    super::super::tests::grant_daemon(&coord, VIEWER).await;
    let mut interactive = super::super::tests::v2_offer("viewer_dials_host", &"f".repeat(32));
    interactive["allow_input"] = json!(true);
    coord
        .accept_screen_offer_impl(owner_caller(VIEWER), interactive)
        .await
        .expect("interactive session");
    let hosted = coord
        .seat
        .store
        .hosted()
        .unwrap()
        .pop()
        .expect("owner record");
    assert_eq!(
        (hosted.seat.as_deref(), hosted.allow_input),
        (Some("host"), Some(true))
    );
    // Narrowed in the store alone, as a downgrade racing the replacement would leave it.
    let mut narrowed = viewer_grant(&coord, "host");
    narrowed.capabilities = SeatCapabilities::VIEW_ONLY;
    let _ = coord.seat.store.upsert(narrowed).unwrap();

    let result = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(result), SW_SEAT_GRANT_REVOKED);
    assert!(replace_ops(&agent).is_empty());
    assert_stopped(&coord, &agent);
}

#[tokio::test]
async fn a_pre_upgrade_record_without_its_seat_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let mut legacy = locked(&coord.hosted_screens)[0].clone();
    legacy.seat = None;
    legacy.allow_input = None;
    coord.seat.store.save_hosted(&legacy).unwrap();
    *locked(&coord.hosted_screens) = vec![legacy];

    let result = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(result), sw_federation::seat::SW_UNSUPPORTED);
    assert!(replace_ops(&agent).is_empty());
    assert_eq!(agent.active_count(), 1);
}

/// Replaces while the agent's answer is held, runs `race` once the agent has the request,
/// then releases the answer.
async fn replace_racing(
    coord: &Coordinator,
    agent: &MockSeatAgent,
    race: impl FnOnce(&Coordinator),
) -> Result<Value, sw_kernel::EffectError> {
    let gate = Arc::new(tokio::sync::Notify::new());
    *locked(&agent.state.hold_replace) = Some(gate.clone());
    let replacing = coord.accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2));
    let racing = async {
        agent.state.replace_entered.notified().await;
        race(coord);
        gate.notify_one();
    };
    let (result, ()) = tokio::join!(replacing, racing);
    result
}

#[tokio::test]
async fn lockdown_during_the_agent_call_refuses_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let result = replace_racing(&coord, &agent, |c| {
        c.seat.store.set_locked_down(true).unwrap();
    })
    .await;
    assert_eq!(reason(result), SW_SEAT_LOCKDOWN_ACTIVE);
    assert_eq!(replace_ops(&agent).len(), 1);
    assert_stopped(&coord, &agent);
}

#[tokio::test]
async fn revocation_during_the_agent_call_refuses_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let result = replace_racing(&coord, &agent, |c| {
        let revoked = c.seat.store.revoke(None, Some(VIEWER), c.now_s()).unwrap();
        assert_eq!(revoked.len(), 1);
    })
    .await;
    assert_eq!(reason(result), SW_SEAT_GRANT_REVOKED);
    assert_eq!(replace_ops(&agent).len(), 1);
    assert_stopped(&coord, &agent);
}

#[tokio::test]
async fn an_unconfirmed_protective_stop_keeps_ownership_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let _ = coord
        .seat
        .store
        .revoke(None, Some(VIEWER), coord.now_s())
        .unwrap();
    // The agent drops the stop without a reply: whether it stopped is unknown.
    agent.state.fail_next_stop.store(true, Ordering::SeqCst);

    let err = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await
        .expect_err("refused");
    assert_eq!(err.reason.as_str(), SW_SEAT_GRANT_REVOKED);
    assert!(
        err.message.contains("could not be confirmed"),
        "{}",
        err.message
    );
    assert!(err.message.contains("queued for retry"), "{}", err.message);
    assert!(!err.message.contains("was stopped"), "{}", err.message);
    let kept = coord
        .seat
        .store
        .hosted()
        .unwrap()
        .pop()
        .expect("ownership kept");
    assert_eq!(kept.session_id, SID);
    assert!(!locked(&coord.hosted_screens).is_empty());
    assert!(replace_ops(&agent).is_empty());
}

#[tokio::test]
async fn a_legacy_agent_without_the_operation_answers_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let legacy_replies = [
        json!({"kind": "error", "code": "unknown_op", "message": "replace_screen_session"}),
        json!({"kind": "error", "code": "bad_request", "message":
            "unknown variant `replace_screen_session`, expected one of `status`, `stop_screen_session`"}),
    ];
    for legacy in legacy_replies {
        *locked(&agent.state.replace_reply) = Some(legacy);
        let result = coord
            .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
            .await;
        assert_eq!(reason(result), sw_federation::seat::SW_UNSUPPORTED);
    }
    // The session keeps running: the viewer falls back to a full restart.
    assert_eq!(agent.active_count(), 1);
    assert!(locked(&agent.state.stop_calls).is_empty());
}

#[tokio::test]
async fn an_agent_error_never_carries_the_binding_token() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    *locked(&agent.state.replace_reply) = Some(json!({
        "kind": "error", "code": "bad_binding",
        "message": format!("binding {NEW_TOKEN} rejected; token={NEW_TOKEN}"),
    }));
    let err = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await
        .expect_err("refused");
    assert_eq!(err.message.matches(NEW_TOKEN).count(), 0, "{}", err.message);
    assert!(err.message.contains("<redacted>"), "{}", err.message);
    assert!(err.chain.iter().all(|c| !c.contains(NEW_TOKEN)));
}

#[tokio::test]
async fn a_recorded_stop_refuses_the_replacement_before_its_remote_ack() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let generation = viewed(&coord);
    let link = locked(&coord.viewed_screens)[0].clone();
    let host = test_peer("dmn_host", "node-host", None);
    let req = ReplaceRequest::from_params(replace_params("dmn_host", SID)).unwrap();

    // The Stop records its cleanup obligation, then waits on the host's ack.
    let (ack, acked) = tokio::sync::oneshot::channel::<()>();
    let stop = coord.stop_viewed_link_with(&link, async move {
        let _ = acked.await;
        Ok::<Value, sw_kernel::EffectError>(json!({"kind": "ok"}))
    });
    tokio::pin!(stop);
    tokio::select! {
        biased;
        _ = &mut stop => panic!("the remote stop is still suspended"),
        () = std::future::ready(()) => {}
    }
    assert!(coord.seat.store.has_screen_cleanup(SID).unwrap());
    assert!(
        !locked(&coord.viewed_screens).is_empty(),
        "stop not yet acked"
    );

    let result = coord
        .finish_remote_replace(&host, generation, &req, reply(host_answer()))
        .await;
    assert_eq!(reason(result), SW_DEVICE_SESSION_NOT_FOUND);
    let pre_dispatch = coord.verify_viewer_ready_to_dispatch(SID, generation);
    assert_eq!(
        pre_dispatch.expect_err("stop recorded").reason.as_str(),
        SW_DEVICE_SESSION_NOT_FOUND
    );
    let before = coord
        .screen_replace_impl(replace_params("dmn_host", SID))
        .await;
    assert_eq!(reason(before), SW_DEVICE_SESSION_NOT_FOUND);

    ack.send(()).unwrap();
    stop.await.expect("stop acknowledged");
}

#[tokio::test]
async fn pre_dispatch_check_refuses_stopped_or_superseded_viewer_generation() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let generation = viewed(&coord);
    assert!(
        coord
            .verify_viewer_ready_to_dispatch(SID, generation)
            .is_ok()
    );

    // A newer generation or cleared slot fails before dispatching to the peer.
    let err = coord
        .verify_viewer_ready_to_dispatch(SID, generation.saturating_add(1))
        .expect_err("stale generation");
    assert_eq!(err.reason.as_str(), SW_DEVICE_SESSION_NOT_FOUND);
    locked(&coord.viewed_screens).clear();
    let err = coord
        .verify_viewer_ready_to_dispatch(SID, generation)
        .expect_err("cleared slot");
    assert_eq!(err.reason.as_str(), SW_DEVICE_SESSION_NOT_FOUND);
}

async fn drive_retry_to_exit(
    tasks: &mut tokio::task::JoinSet<()>,
    clock: &sw_compute::ManualClock,
) {
    let join = tasks.join_next();
    tokio::pin!(join);
    for _ in 0..200 {
        clock.advance(jiff::SignedDuration::from_secs(10));
        if let Ok(res) = tokio::time::timeout(std::time::Duration::from_millis(10), &mut join).await
        {
            res.expect("retry task present")
                .expect("retry task panicked");
            return;
        }
    }
    panic!("protective stop retry task did not exit within 2s");
}

#[tokio::test]
async fn protective_stop_retries_deduplicate_recover_and_exit_on_supersession() {
    let dir = tempfile::tempdir().unwrap();
    let (mut coord, agent) = hosting(dir.path()).await;
    let clock = Arc::new(sw_compute::ManualClock::new(coord.clock.now()));
    coord.clock = clock.clone();
    let gen1 = locked(&coord.hosted_screens)
        .first()
        .expect("hosted")
        .generation;
    let _ = coord
        .seat
        .store
        .revoke(None, Some(VIEWER), coord.now_s())
        .unwrap();

    // Three repeated failed protective stops for the same generation spawn only one worker.
    for _ in 0..3 {
        agent.state.fail_next_stop.store(true, Ordering::SeqCst);
        let err = coord
            .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
            .await
            .expect_err("refused");
        assert_eq!(err.reason.as_str(), SW_SEAT_GRANT_REVOKED);
    }
    assert_eq!(locked(&coord.host_rollbacks).len(), 1);
    assert!(locked(&coord.host_stop_retries).contains(&gen1));

    // Advancing the manual clock lets the single worker confirm stop and clear ownership.
    let mut tasks = std::mem::take(&mut *locked(&coord.host_rollbacks));
    drive_retry_to_exit(&mut tasks, &clock).await;
    assert!(locked(&coord.host_stop_retries).is_empty());
    assert!(coord.seat.store.hosted().unwrap().is_empty());
    assert!(locked(&coord.hosted_screens).is_empty());

    // Re-host a new generation, trigger one unconfirmed protective stop, then supersede the slot.
    let dir2 = tempfile::tempdir().unwrap();
    let (mut coord2, agent2) = hosting(dir2.path()).await;
    let clock2 = Arc::new(sw_compute::ManualClock::new(coord2.clock.now()));
    coord2.clock = clock2.clone();
    let _ = coord2
        .seat
        .store
        .revoke(None, Some(VIEWER), coord2.now_s())
        .unwrap();
    agent2.state.fail_next_stop.store(true, Ordering::SeqCst);
    let _ = coord2
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await
        .expect_err("refused");
    assert_eq!(locked(&coord2.host_rollbacks).len(), 1);

    // Supersede hosted_screens with a newer generation before the retry fires.
    let mut replacement = locked(&coord2.hosted_screens)[0].clone();
    replacement.generation += 1;
    let newer_gen = replacement.generation;
    *locked(&coord2.hosted_screens) = vec![replacement];
    let mut tasks2 = std::mem::take(&mut *locked(&coord2.host_rollbacks));
    drive_retry_to_exit(&mut tasks2, &clock2).await;
    assert!(locked(&coord2.host_stop_retries).is_empty());
    assert_eq!(
        locked(&coord2.hosted_screens).first().map(|l| l.generation),
        Some(newer_gen)
    );
}

#[tokio::test]
async fn token_is_redacted_in_protective_stop_and_malformed_answer_errors() {
    // 1. Protective stop agent error echoing the binding token.
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let _ = coord
        .seat
        .store
        .revoke(None, Some(VIEWER), coord.now_s())
        .unwrap();
    *locked(&agent.state.stop_reply) = Some(json!({
        "kind": "error",
        "code": "stop_failed",
        "message": format!("stop failed for {NEW_TOKEN}"),
    }));
    let err = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await
        .expect_err("refused");
    assert!(!err.message.contains(NEW_TOKEN), "{}", err.message);
    assert!(err.message.contains("<redacted>"), "{}", err.message);
    assert!(err.chain.iter().all(|c| !c.contains(NEW_TOKEN)));

    // 2. Malformed direction / pin_scheme echoing the binding token.
    let dir2 = tempfile::tempdir().unwrap();
    let (coord2, agent2) = hosting(dir2.path()).await;
    for field in ["direction", "pin_scheme"] {
        let mut ans = host_answer();
        ans[field] = json!(NEW_TOKEN);
        *locked(&agent2.state.replace_reply) = Some(json!({
            "kind": "screen_replace_answer",
            "answer": ans,
        }));
        let err = coord2
            .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
            .await
            .expect_err("malformed enum rejected");
        assert!(!err.message.contains(NEW_TOKEN), "{field}: {}", err.message);
        assert!(
            err.message.contains("<redacted>"),
            "{field}: {}",
            err.message
        );
        assert!(err.chain.iter().all(|c| !c.contains(NEW_TOKEN)));
    }
}
