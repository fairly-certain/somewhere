//! D-022 screen transport replacement: host-side ownership, grant and lockdown checks, the
//! viewer side's fail-closed snapshot, and the binding token kept off disk. The mock
//! agent's `replace_screen_session` lives here; `tests_replace_authz.rs` holds the races.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::{Value, json};
use sw_federation::{PeerSeatAnswer, PeerSeatCaller};
use sw_kernel_types::EffectError;
use sw_transport::ScreenReplaceParams;

use super::super::replace::{ReplaceRequest, SW_DEVICE_SESSION_NOT_FOUND, SW_SEAT_GRANT_REVOKED};
use super::super::tests::{grant_daemon, owner_caller, test_coordinator, test_peer, v2_offer};
use super::super::{Coordinator, ViewedScreenLink, locked};
use super::{AgentState, MockSeatAgent, remote_self_params};
use crate::devices::seat_model::SW_SEAT_LOCKDOWN_ACTIVE;
use crate::devices_agent::ScreenCapabilities;

pub(super) const VIEWER: &str = "dmn_viewer";
pub(super) const SID: &str = "screen-v2";
pub(super) const OFFER_TOKEN: &str = "ffffffffffffffffffffffffffffffff";
pub(super) const NEW_TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// The mock agent's `replace_screen_session`: it signals entry, waits on an optional gate,
/// then answers an override reply or fresh pins for a session it hosts.
pub(super) async fn agent_reply(
    state: &AgentState,
    req: &Value,
    ctrl: &Value,
    media: &Value,
) -> Value {
    state.replace_entered.notify_one();
    let hold = state.hold_replace.lock().unwrap().clone();
    if let Some(hold) = hold {
        hold.notified().await;
    }
    let reply = state.replace_reply.lock().unwrap().clone();
    if let Some(reply) = reply {
        return reply;
    }
    let sid = req["session_id"].as_str().unwrap_or("").to_owned();
    if !state
        .active_hosted_sessions
        .lock()
        .unwrap()
        .contains_key(&sid)
    {
        return json!({ "kind": "error", "code": "no_session", "message": sid });
    }
    json!({ "kind": "screen_replace_answer", "answer": {
        "session_id": sid,
        "pair_generation": req["pair_generation"],
        "host_node_id": "3".repeat(64),
        "host_media_node_id": "4".repeat(64),
        "pin_scheme": req["pin_scheme"],
        "direction": req["direction"],
        "control_candidates": ctrl,
        "media_candidates": media,
    }})
}

pub(super) fn lan_candidates() -> (Value, Value) {
    (
        json!([{"addr":"192.168.1.5:41000","kind":"direct_lan"}]),
        json!([{"addr":"192.168.1.5:41001","kind":"direct_lan"}]),
    )
}

pub(super) fn replace_body(session_id: &str, pair_generation: u64) -> Value {
    json!({
        "protocol_version": 2,
        "session_id": session_id,
        "pair_generation": pair_generation,
        "viewer_node_id": "c".repeat(64),
        "viewer_media_node_id": "d".repeat(64),
        "session_binding_token": NEW_TOKEN,
        "pin_scheme": "spki_der_sha256_v2",
        "direction": "viewer_dials_host",
        "control_candidates": [],
        "media_candidates": [],
    })
}

pub(super) fn replace_params(peer: &str, session_id: &str) -> ScreenReplaceParams {
    ScreenReplaceParams {
        peer: peer.into(),
        session_id: session_id.into(),
        pair_generation: 2,
        viewer_node_id: "c".repeat(64),
        viewer_media_node_id: "d".repeat(64),
        session_binding_token: NEW_TOKEN.into(),
        pin_scheme: Some("spki_der_sha256_v2".into()),
        direction: Some("viewer_dials_host".into()),
        ..ScreenReplaceParams::default()
    }
}

/// A host with an accepted hosted session `screen-v2` that `dmn_viewer` owns.
pub(super) async fn hosting(dir: &std::path::Path) -> (Coordinator, MockSeatAgent) {
    let (control, media) = lan_candidates();
    let agent = MockSeatAgent::start(dir, control, media).await;
    let coord = test_coordinator(dir).with_seat_socket(agent.sock_path.clone());
    grant_daemon(&coord, VIEWER).await;
    coord
        .accept_screen_offer_impl(
            owner_caller(VIEWER),
            v2_offer("viewer_dials_host", OFFER_TOKEN),
        )
        .await
        .expect("hosted session");
    (coord, agent)
}

pub(super) fn replace_ops(agent: &MockSeatAgent) -> Vec<Value> {
    agent
        .ops()
        .into_iter()
        .filter(|op| op["op"] == "replace_screen_session")
        .collect()
}

pub(super) fn reason(result: Result<Value, EffectError>) -> String {
    result
        .expect_err("must fail closed")
        .reason
        .as_str()
        .to_owned()
}

/// Every byte SQLite holds for the seat store, the write-ahead log included.
fn seat_store_bytes(dir: &std::path::Path) -> Vec<u8> {
    let mut out = Vec::new();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let path = dir.join(format!("swd.seat-grants.db{suffix}"));
        if let Ok(bytes) = std::fs::read(path) {
            out.extend(bytes);
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[tokio::test]
async fn replacement_returns_fresh_host_pins_and_keeps_the_token_off_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let before = coord
        .seat
        .store
        .hosted()
        .unwrap()
        .pop()
        .expect("owner record");

    let answer = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await
        .expect("replacement");

    assert_eq!(answer["session_id"], SID);
    assert_eq!(answer["pair_generation"], 2);
    assert_eq!(answer["host_node_id"], "3".repeat(64));
    assert_eq!(answer["host_media_node_id"], "4".repeat(64));
    assert_eq!(answer["direction"], "viewer_dials_host");
    assert_eq!(answer["control_candidates"][0]["addr"], "192.168.1.5:41000");
    assert_eq!(answer["media_candidates"][0]["addr"], "192.168.1.5:41001");
    assert!(answer.get("session_binding_token").is_none());

    let ops = replace_ops(&agent);
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["session_binding_token"], NEW_TOKEN);
    assert_eq!(ops[0]["peer_daemon_id"], VIEWER);
    assert_eq!(ops[0]["pair_generation"], 2);
    assert_eq!(ops[0]["viewer_media_node_id"], "d".repeat(64));
    assert!(ops[0].get("protocol_version").is_none());

    let after = coord
        .seat
        .store
        .hosted()
        .unwrap()
        .pop()
        .expect("owner record");
    assert_eq!(after.viewer_node_id, "c".repeat(64));
    assert_eq!(after.generation, before.generation);
    assert_eq!(after.controller_key_id, before.controller_key_id);
    assert_eq!(after.owner_client_device_id, before.owner_client_device_id);
    assert_eq!((after.daemon, after.node), (before.daemon, before.node));
    let disk = seat_store_bytes(dir.path());
    assert!(!disk.is_empty());
    assert!(!contains(&disk, NEW_TOKEN));
    assert!(!contains(&disk, OFFER_TOKEN));
    assert!(!contains(&disk, "session_binding_token"));
}

#[tokio::test]
async fn lockdown_refuses_replacement_before_the_agent_hears_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    coord.seat.store.set_locked_down(true).unwrap();
    let result = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(result), SW_SEAT_LOCKDOWN_ACTIVE);
    assert!(replace_ops(&agent).is_empty());
}

#[tokio::test]
async fn unknown_or_stopped_sessions_are_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let unknown = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body("screen-other", 2))
        .await;
    assert_eq!(reason(unknown), SW_DEVICE_SESSION_NOT_FOUND);

    coord
        .stop_screen_session_impl(owner_caller(VIEWER), SID.into())
        .await
        .expect("stop");
    let stopped = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(stopped), SW_DEVICE_SESSION_NOT_FOUND);
    assert!(replace_ops(&agent).is_empty());
}

#[tokio::test]
async fn another_daemon_or_node_cannot_replace_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    grant_daemon(&coord, "dmn_other").await;
    let other_daemon = coord
        .accept_screen_replace_impl(owner_caller("dmn_other"), replace_body(SID, 2))
        .await;
    assert_eq!(reason(other_daemon), "SW_DEVICE_STOP_FORBIDDEN");

    let spoofed = PeerSeatCaller {
        peer: test_peer(VIEWER, "node-spoofed", None),
        ..owner_caller(VIEWER)
    };
    let other_node = coord
        .accept_screen_replace_impl(spoofed, replace_body(SID, 2))
        .await;
    assert_eq!(reason(other_node), "SW_DEVICE_STOP_FORBIDDEN");
    assert!(replace_ops(&agent).is_empty());
    assert_eq!(agent.active_count(), 1);
}

#[tokio::test]
async fn a_revoked_grant_refuses_and_stops_the_hosted_session() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    // Revoked in the store alone, as a revocation racing the replacement would leave it.
    let revoked = coord
        .seat
        .store
        .revoke(None, Some(VIEWER), coord.now_s())
        .unwrap();
    assert_eq!(revoked.len(), 1);

    let result = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(result), SW_SEAT_GRANT_REVOKED);
    assert!(replace_ops(&agent).is_empty());
    assert_eq!(*locked(&agent.state.stop_calls), [Some(SID.to_owned())]);
    assert_eq!(agent.active_count(), 0);
    assert!(coord.seat.store.hosted().unwrap().is_empty());
    assert!(locked(&coord.hosted_screens).is_empty());
}

#[tokio::test]
async fn a_pending_hosted_session_cannot_be_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    let mut pending = locked(&coord.hosted_screens)[0].clone();
    pending.pending = true;
    coord.seat.store.save_hosted(&pending).unwrap();
    *locked(&coord.hosted_screens) = vec![pending];
    let result = coord
        .accept_screen_replace_impl(owner_caller(VIEWER), replace_body(SID, 2))
        .await;
    assert_eq!(reason(result), SW_DEVICE_SESSION_NOT_FOUND);
    assert!(replace_ops(&agent).is_empty());
}

#[tokio::test]
async fn malformed_requests_fail_before_any_io() {
    let dir = tempfile::tempdir().unwrap();
    let (coord, agent) = hosting(dir.path()).await;
    // The initial pair is generation 1, so a replacement starts at 2.
    let cases: [(&str, Value); 7] = [
        ("pair_generation", json!(0)),
        ("pair_generation", json!(1)),
        ("viewer_node_id", json!("z".repeat(64))),
        ("viewer_media_node_id", json!("a".repeat(63))),
        ("session_binding_token", json!("short")),
        ("direction", json!("sideways")),
        ("session_id", json!("")),
    ];
    for (field, value) in cases {
        let mut body = replace_body(SID, 2);
        body[field] = value;
        let result = coord
            .accept_screen_replace_impl(owner_caller(VIEWER), body)
            .await;
        assert_eq!(reason(result), "SW_INTENT_ARGUMENTS", "{field}");
    }
    assert!(replace_ops(&agent).is_empty());
}

#[tokio::test]
async fn viewer_refuses_after_stop_or_lockdown_without_contacting_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    // No viewed session: refused from the snapshot, before any peer lookup.
    let none = coord
        .screen_replace_impl(replace_params("dmn_host", SID))
        .await;
    assert_eq!(reason(none), SW_DEVICE_SESSION_NOT_FOUND);

    *locked(&coord.viewed_screens) = vec![ViewedScreenLink {
        daemon: "dmn_host".into(),
        node: "node-host".into(),
        session_id: "screen-viewed".into(),
        owner_client_device_id: None,
        agent_owned: false,
        generation: coord.next_screen_generation(),
    }];
    let other = coord
        .screen_replace_impl(replace_params("dmn_host", SID))
        .await;
    assert_eq!(reason(other), SW_DEVICE_SESSION_NOT_FOUND);

    coord.seat.store.set_locked_down(true).unwrap();
    let locked_down = coord
        .screen_replace_impl(replace_params("dmn_host", "screen-viewed"))
        .await;
    assert_eq!(reason(locked_down), SW_SEAT_LOCKDOWN_ACTIVE);

    for generation in [0, 1] {
        let mut bad = replace_params("dmn_host", "screen-viewed");
        bad.pair_generation = generation;
        assert_eq!(
            reason(coord.screen_replace_impl(bad).await),
            "SW_INTENT_ARGUMENTS"
        );
    }
}

pub(super) fn viewed(coord: &Coordinator) -> u64 {
    let generation = coord.next_screen_generation();
    *locked(&coord.viewed_screens) = vec![ViewedScreenLink {
        daemon: "dmn_host".into(),
        node: "node-host".into(),
        session_id: SID.into(),
        owner_client_device_id: None,
        agent_owned: false,
        generation,
    }];
    generation
}

pub(super) fn host_answer() -> Value {
    json!({
        "session_id": SID,
        "pair_generation": 2,
        "host_node_id": "5".repeat(64),
        "host_media_node_id": "6".repeat(64),
        "pin_scheme": "spki_der_sha256_v2",
        "direction": "viewer_dials_host",
        "control_candidates": [
            {"addr":"100.64.0.9:42000","kind":"tailscale"},
            {"addr":"127.0.0.1:42000","kind":"direct_lan"},
        ],
        "media_candidates": [
            {"addr":"100.64.0.66:42001","kind":"tailscale"},
            {"addr":"192.168.1.9:42001","kind":"direct_lan"},
        ],
    })
}

pub(super) fn reply(answer: Value) -> impl Future<Output = Result<PeerSeatAnswer, EffectError>> {
    std::future::ready(Ok(PeerSeatAnswer {
        answer,
        remote_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
    }))
}

#[tokio::test]
async fn viewer_enriches_and_sanitizes_the_host_answer() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let generation = viewed(&coord);
    let host = test_peer("dmn_host", "node-host", None);
    let req = ReplaceRequest::from_params(replace_params("dmn_host", SID)).unwrap();

    let out = coord
        .finish_remote_replace(&host, generation, &req, reply(host_answer()))
        .await
        .expect("replacement");
    assert_eq!(out["peer"], "dmn_host");
    assert_eq!(out["pair_generation"], 2);
    let answer = &out["answer"];
    assert_eq!(answer["host_node_id"], "5".repeat(64));
    // Loopback and an unverified tailnet address are dropped; the verified one stays.
    assert_eq!(
        answer["control_candidates"],
        json!([{"addr":"100.64.0.9:42000","kind":"tailscale"}])
    );
    let media = answer["media_candidates"].as_array().unwrap();
    assert!(media.iter().all(|c| c["addr"] != "100.64.0.66:42001"));
    assert!(media.iter().any(|c| c["addr"] == "192.168.1.9:42001"));
    assert!(out.to_string().find(NEW_TOKEN).is_none());

    let mut echoed = host_answer();
    echoed["session_binding_token"] = json!(NEW_TOKEN);
    let result = coord
        .finish_remote_replace(&host, generation, &req, reply(echoed))
        .await;
    assert_eq!(reason(result), "SW_DEVICE_SEAT_PROTOCOL");

    let mut stale = host_answer();
    stale["pair_generation"] = json!(1);
    let result = coord
        .finish_remote_replace(&host, generation, &req, reply(stale))
        .await;
    assert_eq!(reason(result), "SW_DEVICE_SEAT_PROTOCOL");
}

#[tokio::test]
async fn viewer_maps_an_unsupported_host_and_a_stop_in_flight() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let generation = viewed(&coord);
    let host = test_peer("dmn_host", "node-host", None);
    let req = ReplaceRequest::from_params(replace_params("dmn_host", SID)).unwrap();

    let unsupported = std::future::ready(Err(EffectError::new(
        sw_kernel_types::Code::Failed,
        sw_kernel_types::Reason::new(sw_federation::seat::SW_UNSUPPORTED),
        "old host",
    )));
    let result = coord
        .finish_remote_replace(&host, generation, &req, unsupported)
        .await;
    assert_eq!(reason(result), "SW_UNSUPPORTED");
    assert!(!locked(&coord.viewed_screens).is_empty());

    // A stop that lands while the host answers wins: the answer is refused.
    locked(&coord.viewed_screens).clear();
    let result = coord
        .finish_remote_replace(&host, generation, &req, reply(host_answer()))
        .await;
    assert_eq!(reason(result), SW_DEVICE_SESSION_NOT_FOUND);
}

#[tokio::test]
async fn local_owner_replaces_its_own_self_view() {
    let dir = tempfile::tempdir().unwrap();
    let (control, media) = lan_candidates();
    let agent = MockSeatAgent::start(dir.path(), control, media).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let start = coord
        .screen_start_impl(remote_self_params("local", None))
        .await
        .expect("self view");
    let sid = start["session_id"].as_str().unwrap().to_owned();

    let out = coord
        .screen_replace_impl(replace_params("local", &sid))
        .await
        .expect("self replacement");
    assert_eq!(out["self_target"], true);
    assert_eq!(out["answer"]["host_node_id"], "3".repeat(64));
    assert_eq!(replace_ops(&agent).len(), 1);
    assert!(!contains(&seat_store_bytes(dir.path()), NEW_TOKEN));

    let wrong = coord
        .screen_replace_impl(replace_params("local", "screen-nope"))
        .await;
    assert_eq!(reason(wrong), SW_DEVICE_SESSION_NOT_FOUND);
}

#[test]
fn swd_advertises_screen_replacement() {
    let mut answer = json!({"protocol_version": 2});
    ScreenCapabilities::advertise(&mut answer);
    let caps = answer["capabilities"].as_array().unwrap();
    assert!(caps.iter().any(|c| c == "screen_replace_v1"));
    assert!(caps.iter().any(|c| c == "typed_stop_v1"));
}

#[test]
fn replace_request_debug_hides_the_token() {
    let req = ReplaceRequest::from_params(replace_params("dmn_host", SID)).unwrap();
    assert!(!format!("{req:?}").contains(NEW_TOKEN));
    assert_eq!(req.wire()["session_binding_token"], NEW_TOKEN);
}
