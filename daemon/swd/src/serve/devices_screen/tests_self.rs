use super::super::devices::seat_tests;
use super::tests::test_coordinator;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sw_kernel::Code;
use sw_transport::{DeviceSeats, ScreenStartParams};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

#[derive(Clone, Copy)]
enum StatusFault {
    Role(&'static str),
    FailClosed,
    MalformedJson,
    Eof,
    Delay(Duration),
}

#[derive(Clone, Copy, Default)]
enum AcceptMode {
    #[default]
    PublishImmediately,
    PublishAfterHold,
    Reject,
}

#[derive(Default)]
struct AgentState {
    active_hosted_sessions: Mutex<BTreeMap<String, String>>,
    stop_calls: Mutex<Vec<Option<String>>>,
    fail_next_stop: std::sync::atomic::AtomicBool,
    faults_acknowledged: AtomicU64,
    status_fault: Mutex<Option<StatusFault>>,
    accept_mode: Mutex<AcceptMode>,
    hold_accept: Mutex<Option<Arc<tokio::sync::Notify>>>,
    published: tokio::sync::Notify,
    hold_stop: Mutex<Option<Arc<tokio::sync::Notify>>>,
    hold_replace: Mutex<Option<Arc<tokio::sync::Notify>>>,
    replace_entered: tokio::sync::Notify,
    replace_reply: Mutex<Option<Value>>,
    stop_reply: Mutex<Option<Value>>,
}

/// Real `0600` Unix-socket mock `plugged-in-agent` for deterministic parallel-safe screen tests.
pub(in crate::serve) struct MockSeatAgent {
    pub(super) sock_path: PathBuf,
    recorded_ops: Arc<Mutex<Vec<Value>>>,
    received: Arc<tokio::sync::Notify>,
    state: Arc<AgentState>,
    task: tokio::task::JoinHandle<()>,
}

impl MockSeatAgent {
    pub(super) async fn start(dir: &Path, control_cands: Value, media_cands: Value) -> Self {
        let sock_path = dir.join("seat.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock seat.sock");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        let recorded_ops = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(AgentState::default());

        let received = Arc::new(tokio::sync::Notify::new());
        let notify = received.clone();
        let ops_ref = Arc::clone(&recorded_ops);
        let agent = Arc::clone(&state);
        let sock_str = sock_path.display().to_string();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let ops = Arc::clone(&ops_ref);
                let notify = notify.clone();
                let state = Arc::clone(&agent);
                let ctrl = control_cands.clone();
                let media = media_cands.clone();
                let sock_str = sock_str.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    ops.lock().unwrap().push(req.clone());
                    notify.notify_one();
                    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
                    let reply = match op {
                        "status" => {
                            let fault = *state.status_fault.lock().unwrap();
                            if let Some(fault) = fault {
                                match fault {
                                    StatusFault::Role(_) => {
                                        state.faults_acknowledged.fetch_add(1, Ordering::SeqCst);
                                    }
                                    StatusFault::Eof => {
                                        state.faults_acknowledged.fetch_add(1, Ordering::SeqCst);
                                        return;
                                    }
                                    StatusFault::MalformedJson => {
                                        let _ = write_half.write_all(b"{\n").await;
                                        state.faults_acknowledged.fetch_add(1, Ordering::SeqCst);
                                        return;
                                    }
                                    StatusFault::FailClosed => {
                                        let error =
                                            b"{\"kind\":\"error\",\"code\":\"status_failed\"}\n";
                                        let _ = write_half.write_all(error).await;
                                        state.faults_acknowledged.fetch_add(1, Ordering::SeqCst);
                                        return;
                                    }
                                    StatusFault::Delay(delay) => {
                                        tokio::time::sleep(delay).await;
                                        state.faults_acknowledged.fetch_add(1, Ordering::SeqCst);
                                    }
                                }
                            }
                            let mut active: Vec<Value> = state
                                .active_hosted_sessions
                                .lock()
                                .unwrap()
                                .iter()
                                .map(|(sid, peer)| {
                                    json!({
                                        "role": "host",
                                        "session_id": sid,
                                        "peer_daemon_id": peer,
                                        "session_binding_token": "secret-token-must-redact",
                                    })
                                })
                                .collect();
                            let mut desc = json!({
                                "protocol_version": 2,
                                "os": std::env::consts::OS,
                                "form_factor": "desktop",
                                "roles": ["host", "viewer", "screen_source"],
                                "readiness": "ready",
                                "host_label": "Studio Mac",
                                "os_permissions": { "screen_recording": "granted" },
                                "socket_path": sock_str,
                                "session_binding_token": "top-secret-must-redact",
                            });
                            if !active.is_empty() {
                                desc["active_screen_session"] = active.remove(0);
                                if !active.is_empty() {
                                    desc["more_screen_sessions"] = json!(active);
                                }
                                if let Some(StatusFault::Role(role)) = fault {
                                    desc["active_screen_session"]["role"] = json!(role);
                                }
                            }
                            json!({ "kind": "ok", "descriptor": desc })
                        }
                        "accept_screen_offer" => {
                            let mode = *state.accept_mode.lock().unwrap();
                            if matches!(mode, AcceptMode::Reject) {
                                let error = b"{\"kind\":\"error\",\"code\":\"busy\"}\n";
                                let _ = write_half.write_all(error).await;
                                return;
                            }
                            let offer = req.get("offer").cloned().unwrap_or(Value::Null);
                            let sid = offer["session_id"]
                                .as_str()
                                .unwrap_or("screen-x")
                                .to_owned();
                            let peer = req["peer_daemon_id"].as_str().unwrap_or("local").to_owned();
                            let allow_input = offer["allow_input"].as_bool().unwrap_or(false);
                            let perms = offer["permissions"].as_str().unwrap_or(if allow_input {
                                "interactive"
                            } else {
                                "view_only"
                            });
                            let mut hold = state.hold_accept.lock().unwrap().clone();
                            if matches!(mode, AcceptMode::PublishAfterHold)
                                && let Some(gate) = hold.take()
                            {
                                gate.notified().await;
                            }
                            let _ = state
                                .active_hosted_sessions
                                .lock()
                                .unwrap()
                                .insert(sid.clone(), peer);
                            state.published.notify_one();
                            if let Some(hold) = hold {
                                hold.notified().await;
                            }
                            json!({
                                "kind": "ok",
                                "answer": {
                                    "protocol_version": 2,
                                    "session_id": sid,
                                    "readiness": "ready",
                                    "host_node_id": "1".repeat(64),
                                    "host_media_node_id": "2".repeat(64),
                                    "pin_scheme": "spki_der_sha256_v2",
                                    "direction": "viewer_dials_host",
                                    "allow_input": allow_input,
                                    "permissions": perms,
                                    "control_candidates": ctrl,
                                    "media_candidates": media,
                                    "session_binding_token": "must-be-stripped-by-swd",
                                }
                            })
                        }
                        "stop_screen_session" => {
                            let sid = req["session_id"].as_str().map(str::to_owned);
                            state.stop_calls.lock().unwrap().push(sid.clone());
                            if state.fail_next_stop.swap(false, Ordering::SeqCst) {
                                return;
                            }
                            if let Some(reply) = state.stop_reply.lock().unwrap().take() {
                                reply
                            } else {
                                let hold = state.hold_stop.lock().unwrap().clone();
                                if let Some(hold) = hold {
                                    hold.notified().await;
                                }
                                let mut active = state.active_hosted_sessions.lock().unwrap();
                                if let Some(sid) = sid {
                                    let _ = active.remove(&sid);
                                } else {
                                    active.clear();
                                }
                                json!({ "kind": "ok", "message": "stopped" })
                            }
                        }
                        "replace_screen_session" => {
                            replace::agent_reply(&state, &req, &ctrl, &media).await
                        }
                        _ => json!({ "kind": "error", "code": "unknown_op", "message": op }),
                    };
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    let _ = write_half.write_all(&out).await;
                    let _ = write_half.flush().await;
                });
            }
        });
        Self {
            sock_path,
            recorded_ops,
            received,
            state,
            task,
        }
    }

    fn ops(&self) -> Vec<Value> {
        self.recorded_ops.lock().unwrap().clone()
    }

    fn active_count(&self) -> usize {
        self.state.active_hosted_sessions.lock().unwrap().len()
    }

    fn acknowledgements(&self) -> u64 {
        self.state.faults_acknowledged.load(Ordering::SeqCst)
    }
}

impl Drop for MockSeatAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The deterministic hardware controller seed each test client device signs with.
fn controller_seed(owner_id: &str) -> u8 {
    match owner_id {
        "cdv_ipad" => 31,
        "cdv_android" => 32,
        _ => 33,
    }
}

/// G2: an enrolled remote client device views this host only through a target-local device
/// grant for its own P-256 key.
async fn grant_client_devices(coord: &super::super::devices::Coordinator) {
    for owner in ["cdv_ipad", "cdv_android"] {
        let (_, spki, key_id) = seat_tests::controller(controller_seed(owner));
        let mut req = seat_tests::device_grant(
            &key_id,
            sw_transport::seat_wire::SeatCapabilities::VIEW_AND_INPUT,
            "personal",
        );
        req.principal_spki_b64 = Some(spki);
        coord
            .seat_admin_impl(sw_transport::seat_wire::SeatAdminOp::Grant(req))
            .await
            .expect("device grant");
    }
}

fn remote_self_params(peer: &str, owner_id: Option<&str>) -> ScreenStartParams {
    let signed = owner_id.map(|owner| {
        let now = seat_tests::T0
            .parse::<jiff::Timestamp>()
            .expect("ts")
            .as_second();
        let nonce = crate::serve::devices_agent::generate_session_id("");
        seat_tests::seat_request(
            controller_seed(owner),
            "local",
            now,
            &nonce,
            sw_transport::seat_wire::SeatCapabilities::VIEW_AND_INPUT,
        )
    });
    ScreenStartParams {
        peer: peer.into(),
        source_mode: "display".into(),
        allow_input: true,
        viewer_node_id: Some("a".repeat(64)),
        viewer_media_node_id: Some("b".repeat(64)),
        pin_scheme: Some("spki_der_sha256_v2".into()),
        direction: Some("viewer_dials_host".into()),
        permissions: Some("interactive".into()),
        owner_client_device_id: owner_id.map(str::to_owned),
        controller_key_id: signed.as_ref().map(|r| r.controller_key_id.clone()),
        seat_request: signed,
        ..ScreenStartParams::default()
    }
}

#[tokio::test]
async fn self_target_local_screen_grant_sanitizes_endpoints_and_enforces_ownership_and_revocation()
{
    let dir = tempfile::tempdir().expect("tempdir");
    // Mock local agent returns BOTH loopback (must be stripped for remote clients!) and DirectLan.
    let agent = MockSeatAgent::start(
        dir.path(),
        json!([
            { "addr": "127.0.0.1:51000", "kind": "direct_lan" },
            { "addr": "192.168.1.42:51000", "kind": "direct_lan" },
            { "addr": "169.254.169.254:51000", "kind": "direct_lan" }
        ]),
        json!([
            { "addr": "[::1]:51001", "kind": "direct_lan" },
            { "addr": "192.168.1.42:51001", "kind": "direct_lan" }
        ]),
    )
    .await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_client_devices(&coord).await;

    // 1. Self-target without client-owned v2 pins fails closed before talking to the agent.
    let err = coord
        .screen_start_impl(ScreenStartParams {
            peer: "local".into(),
            source_mode: "display".into(),
            ..ScreenStartParams::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
    assert!(agent.ops().is_empty());

    // 2. Enrolled iPad starts self-target screen session via peer = "local".
    let started = coord
        .screen_start_impl(remote_self_params("local", Some("cdv_ipad")))
        .await
        .expect("self-target v2 start succeeds");
    assert_eq!(started["self_target"], json!(true));
    let sid = started["session_id"].as_str().expect("sid").to_owned();
    assert!(sid.starts_with("screen-"));

    // Answer must NOT echo session_binding_token, and must strip 127.0.0.1, ::1, and metadata IPs!
    assert!(started["answer"].get("session_binding_token").is_none());
    let ctrl_cands = started["viewer_grant"]["control_candidates"]
        .as_array()
        .expect("control candidates");
    let media_cands = started["viewer_grant"]["media_candidates"]
        .as_array()
        .expect("media candidates");
    assert_eq!(
        ctrl_cands,
        &vec![json!({ "addr": "192.168.1.42:51000", "kind": "direct_lan" })]
    );
    assert_eq!(
        media_cands,
        &vec![json!({ "addr": "192.168.1.42:51001", "kind": "direct_lan" })]
    );
    let token = started["viewer_grant"]["session_binding_token"]
        .as_str()
        .expect("32-hex binding token");
    assert_eq!(token.len(), 32);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        started["viewer_grant"]["host_node_id"],
        json!("1".repeat(64))
    );
    assert_eq!(
        started["viewer_grant"]["host_media_node_id"],
        json!("2".repeat(64))
    );

    // Active hosted slot records owner_client_device_id == Some("cdv_ipad").
    {
        let active = coord.hosted_screens.lock().unwrap();
        let link = active.first().expect("active hosted link");
        assert_eq!(link.session_id, sid);
        assert_eq!(link.owner_client_device_id.as_deref(), Some("cdv_ipad"));
        assert!(!link.pending);
    }

    // 3. Another enrolled device (Android) views alongside iPad and never clobbers its session.
    let android = coord
        .screen_start_impl(remote_self_params("local", Some("cdv_android")))
        .await
        .expect("a second device may view too");
    assert_eq!(agent.active_count(), 2);
    let viewing = |coord: &super::Coordinator| -> Vec<_> {
        coord
            .hosted_screens
            .lock()
            .unwrap()
            .iter()
            .map(|l| l.owner_client_device_id.clone().unwrap())
            .collect()
    };
    assert_eq!(viewing(&coord), ["cdv_ipad", "cdv_android"]);

    // 4. Android cannot stop iPad's session (403 SW_CLIENT_DEVICE_FORBIDDEN).
    let forbidden = coord
        .screen_stop_impl(
            Some("local".into()),
            Some(sid.clone()),
            Some("cdv_android".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(forbidden.code, Code::DecisionDenied);
    assert_eq!(forbidden.reason.as_str(), "SW_CLIENT_DEVICE_FORBIDDEN");

    // 5. GET /v1/devices/seats exposes local host cleanly and redacts secrets for remote clients.
    let ipad_key = seat_tests::controller(controller_seed("cdv_ipad")).2;
    let remote_seats = coord.seats(Some(ipad_key)).await.expect("remote seats");
    assert_eq!(remote_seats["local"]["peer"], json!("local"));
    assert_eq!(remote_seats["local"]["is_self"], json!(true));
    assert_eq!(remote_seats["local"]["display_name"], json!("Studio Mac"));
    assert_eq!(remote_seats["local"]["readiness"], json!("ready"));
    assert_eq!(remote_seats["local"]["caller_granted"], json!(true));
    assert!(remote_seats["local"]["direct_route"].is_object());
    assert!(remote_seats.get("pending_access_requests").is_none());
    let remote_text = remote_seats.to_string();
    assert!(!remote_text.contains("socket_path"), "{remote_text}");
    assert!(!remote_text.contains("must-redact"), "{remote_text}");

    // 6. iPad CAN stop its own session by peer = "local" + session_id.
    let stopped = coord
        .screen_stop_impl(
            Some("local".into()),
            Some(sid.clone()),
            Some("cdv_ipad".into()),
        )
        .await
        .expect("owner stop succeeds");
    assert_eq!(stopped["message"], json!("Screen sharing stopped cleanly"));
    assert_eq!(viewing(&coord), ["cdv_android"], "Android keeps its view");
    coord
        .screen_stop_impl(
            Some("local".into()),
            android["session_id"].as_str().map(str::to_owned),
            Some("cdv_android".into()),
        )
        .await
        .expect("owner stop succeeds");
    assert!(coord.hosted_screens.lock().unwrap().is_empty());

    // 7. Self-target also works by own daemon ID, and revocation immediately tears down the
    //    active screen session on plugged-in-agent!
    let own_id = coord.own_daemon_id_str();
    let started2 = coord
        .screen_start_impl(remote_self_params(&own_id, Some("cdv_ipad")))
        .await
        .expect("self-target by own daemon id succeeds");
    let sid2 = started2["session_id"].as_str().expect("sid2").to_owned();
    assert_eq!(agent.active_count(), 1);

    // Revoking an unrelated device leaves iPad's session intact.
    coord
        .revoke_client_device_screens("cdv_other")
        .await
        .unwrap();
    assert!(!coord.hosted_screens.lock().unwrap().is_empty());

    // Revoking iPad immediately calls stop_screen_session on the local agent and clears the slot!
    coord
        .revoke_client_device_screens("cdv_ipad")
        .await
        .unwrap();
    assert!(coord.hosted_screens.lock().unwrap().is_empty());
    assert_eq!(agent.active_count(), 0);
    assert!(
        agent.ops().iter().any(|op| {
            op.get("op").and_then(Value::as_str) == Some("stop_screen_session")
                && op.get("session_id").and_then(Value::as_str) == Some(sid2.as_str())
        }),
        "revocation must dispatch stop_screen_session for {sid2}"
    );
}

#[tokio::test]
async fn self_target_rejects_loopback_only_for_remote_client_but_allows_local_caller() {
    let dir = tempfile::tempdir().expect("tempdir");
    let agent = MockSeatAgent::start(
        dir.path(),
        json!([{ "addr": "127.0.0.1:52000", "kind": "direct_lan" }]),
        json!([{ "addr": "127.0.0.1:52001", "kind": "direct_lan" }]),
    )
    .await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    grant_client_devices(&coord).await;

    // Remote client MUST fail closed with SW_DEVICE_SEAT_NO_CANDIDATES and roll back agent session!
    let err = coord
        .screen_start_impl(remote_self_params("local", Some("cdv_ipad")))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_NO_CANDIDATES");
    assert!(coord.hosted_screens.lock().unwrap().is_empty());
    assert_eq!(agent.active_count(), 0);

    // Local socket caller on the same machine CAN use loopback fallback for local self-testing.
    let local_ok = coord
        .screen_start_impl(remote_self_params("local", None))
        .await
        .expect("local caller loopback self-target succeeds");
    assert_eq!(
        local_ok["viewer_grant"]["control_candidates"],
        json!([{ "addr": "127.0.0.1:52000", "kind": "direct_lan" }])
    );
    let local_sid = local_ok["session_id"]
        .as_str()
        .expect("local sid")
        .to_owned();

    // Remote client cannot stop the local caller's session!
    let refused = coord
        .screen_stop_impl(
            Some("local".into()),
            Some(local_sid),
            Some("cdv_ipad".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.reason.as_str(), "SW_CLIENT_DEVICE_FORBIDDEN");
}

#[tokio::test]
async fn reciprocal_screen_stops_can_cross_without_blocking_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let agent = MockSeatAgent::start(dir.path(), json!([]), json!([])).await;
    let coord = test_coordinator(dir.path()).with_seat_socket(agent.sock_path.clone());
    let caller = || super::tests::owner_caller("dmn_peer");
    let peer = caller().peer;
    *coord.hosted_screens.lock().unwrap() = vec![super::HostedScreenLink {
        daemon: peer.daemon.clone(),
        node: peer.node.clone(),
        session_id: "screen-in".into(),
        viewer_node_id: "a".repeat(64),
        owner_client_device_id: None,
        controller_key_id: None,
        generation: coord.next_screen_generation(),
        pending: false,
        seat: None,
        allow_input: None,
    }];
    let view = super::ViewedScreenLink {
        daemon: peer.daemon.clone(),
        node: peer.node,
        session_id: "screen-out".into(),
        owner_client_device_id: None,
        agent_owned: true,
        generation: coord.next_screen_generation(),
    };
    *coord.viewed_screens.lock().unwrap() = vec![view.clone()];

    // Suspend the outgoing stop while its local viewer cleanup is pending.
    // The other daemon can be in exactly the same state when its stop arrives.
    let mut outgoing = std::pin::pin!(coord.screen_stop_impl(
        Some(peer.daemon),
        Some(view.session_id.clone()),
        None,
    ));
    tokio::select! {
        biased;
        () = agent.received.notified() => {}
        result = &mut outgoing => panic!("unexpected early stop: {result:?}"),
    }
    assert_eq!(agent.ops()[0]["session_id"], view.session_id);
    assert!(!coord.hosted_screens.lock().unwrap().is_empty());
    // A mismatched ID must be refused immediately, without waiting for either agent.
    let wrong = tokio::select! {
        biased;
        result = coord.stop_screen_session_impl(caller(), view.session_id.clone()) => result.unwrap_err(),
        () = std::future::ready(()) => panic!("incoming stop blocked on our own outgoing stop"),
    };
    assert_eq!(wrong.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
    coord
        .stop_screen_session_impl(caller(), "screen-in".into())
        .await
        .unwrap();
    assert_eq!(agent.ops()[1]["session_id"], "screen-in");
    assert!(coord.hosted_screens.lock().unwrap().is_empty());
    assert_eq!(
        *coord.viewed_screens.lock().unwrap(),
        std::slice::from_ref(&view)
    );
    coord.acknowledge_screen_cleanup(&view).unwrap();
    assert!(coord.viewed_screens.lock().unwrap().is_empty());
}

#[path = "tests_phase0.rs"]
mod phase0;
#[path = "tests_viewers.rs"]
mod viewers;

#[path = "tests_phase1.rs"]
mod phase1;

#[path = "tests_phase2.rs"]
mod phase2;

#[path = "tests_replace.rs"]
mod replace;

#[path = "tests_replace_authz.rs"]
mod replace_authz;

pub(in crate::serve) async fn with_test_host(
    coord: super::Coordinator,
    dir: &std::path::Path,
    sid: &str,
) -> (super::Coordinator, MockSeatAgent) {
    let agent = MockSeatAgent::start(dir, json!([]), json!([])).await;
    let _ = agent
        .state
        .active_hosted_sessions
        .lock()
        .unwrap()
        .insert(sid.into(), "dmn_relay".into());
    (coord.with_seat_socket(agent.sock_path.clone()), agent)
}
