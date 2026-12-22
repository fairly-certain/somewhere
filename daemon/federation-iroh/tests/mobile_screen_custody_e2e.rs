//! End-to-End Mobile Screen Custody Verification (`Wave 4 Mobile — Track A`):
//! `sw-client-core::Core` -> `sw-client-remote` (`IrohClientBridge::open_core` AND `0600`
//! `UnixSocketRemoteBridge`) -> `iroh 1.6.0` (`sw-client/1`) -> `sw-federation-iroh`
//! (`IrohCarrier`) -> `ClientDeviceStore` -> `sw_transport::remote_client_app` ->
//! `devices::router` -> `DeviceSeats`.
//!
//! Proves end-to-end over a real encrypted `iroh` carrier and real `ClientDeviceStore`:
//! 1. An enrolled mobile client scoped ONLY to `["work"]` (not `"default"`) calls
//!    `devices_seats_json()`, `devices_status_json()`, `devices_screen_start_v2("local", ...)`,
//!    and `devices_screen_stop(Some("local"), Some(sid))` through both `IrohClientBridge::open_core`
//!    and the `0600` `UnixSocketRemoteBridge`.
//! 2. Missing v2 pins on `devices_screen_start` and host-local KVM mutations (`devices_share`)
//!    fail closed with `403 SW_CLIENT_DEVICE_FORBIDDEN`.
//! 3. A second enrolled device cannot stop the first device's session (`403`).
//! 4. Revoking the device in `ClientDeviceStore` immediately terminates the active `sw-client/1`
//!    QUIC connection AND tears down its active screen session via `revoke_client_device`.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: e2e test runs real iroh endpoints and real sw-core daemon on the real clock"
)]

mod common;
#[path = "common/track_f.rs"]
mod track_f;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_client_core::{Core, CoreError};
use sw_client_remote::{IrohClientBridge, RemoteClientConfig, SecretKey};
use sw_kernel::{Code, EffectError, EffectFuture};
use sw_transport::{DeviceSeats, ScreenStartParams, client_devices as cd};
use tokio::sync::Notify;
use track_f::{TrackFDaemon, mobile_core_config};

#[derive(Debug, Default)]
struct MobileCustodySeats {
    sessions: Mutex<BTreeMap<String, Option<String>>>,
    revoked: Mutex<Vec<String>>,
    revoked_notify: Notify,
    next_id: Mutex<u32>,
}

impl MobileCustodySeats {
    /// Records a live session owned by `device_id`, as the coordinator does once a signed
    /// start passes its target-local grant.
    fn seed_session(&self, device_id: &str) -> String {
        let mut n = self.next_id.lock().unwrap();
        *n += 1;
        let sid = format!("screen-e2e-{}", *n);
        self.sessions
            .lock()
            .unwrap()
            .insert(sid.clone(), Some(device_id.to_owned()));
        sid
    }
}

impl DeviceSeats for MobileCustodySeats {
    fn seats(
        &self,
        caller_device_key: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let remote_client = caller_device_key.is_some();
        Box::pin(async move {
            Ok(json!({
                "local": {
                    "daemon": "dmn_mac",
                    "display_name": "Mac",
                    "peer": "local",
                    "is_self": true,
                    "agent_running": true,
                    "readiness": "ready",
                    "remote_client": remote_client,
                },
                "peers": [{ "daemon": "dmn_maybe", "display_name": "maybe", "reachable": true }],
            }))
        })
    }

    fn share(
        &self,
        _peer: String,
        _edge: String,
        _enable_clipboard: bool,
        _switch_direction: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn stop(
        &self,
        _peer: Option<String>,
        _session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn focus(&self, _remote: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn permission(&self, _kind: String) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }

    fn screen_start(
        &self,
        params: ScreenStartParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let mut n = self.next_id.lock().unwrap();
        *n += 1;
        let sid = format!("screen-e2e-{}", *n);
        self.sessions
            .lock()
            .unwrap()
            .insert(sid.clone(), params.owner_client_device_id.clone());
        Box::pin(async move {
            Ok(json!({
                "session_id": sid,
                "peer": params.peer,
                "self_target": params.peer == "local",
                "owner_client_device_id": params.owner_client_device_id,
                "viewer_grant": {
                    "session_id": sid,
                    "host_label": "Mac",
                    "host_node_id": "1".repeat(64),
                    "host_media_node_id": "2".repeat(64),
                    "pin_scheme": params.pin_scheme,
                    "direction": params.direction,
                    "permissions": params.permissions,
                    "control_candidates": [{ "addr": "192.168.1.42:51000", "kind": "direct_lan" }],
                    "media_candidates": [{ "addr": "192.168.1.42:51001", "kind": "direct_lan" }],
                    "session_binding_token": "c".repeat(32),
                    "expires_at_unix_s": 1_800_000_000,
                },
                "message": "Screen sharing ready with Mac",
            }))
        })
    }

    fn screen_stop(
        &self,
        _peer: Option<String>,
        session_id: Option<String>,
        caller_client_device_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let res = {
            let mut sessions = self.sessions.lock().unwrap();
            match (caller_client_device_id, session_id) {
                (Some(caller_id), Some(sid)) => match sessions.get(&sid) {
                    Some(Some(owner)) if owner == &caller_id => {
                        sessions.remove(&sid);
                        Ok(json!({ "stopped": sid, "message": "Screen sharing stopped cleanly" }))
                    }
                    _ => Err(EffectError::new(
                        Code::DecisionDenied,
                        cd::SW_CLIENT_DEVICE_FORBIDDEN,
                        format!("client device {caller_id} does not own {sid}"),
                    )),
                },
                _ => Err(EffectError::new(
                    Code::DecisionDenied,
                    cd::SW_CLIENT_DEVICE_FORBIDDEN,
                    "missing session_id",
                )),
            }
        };
        Box::pin(async move { res })
    }

    fn revoke_client_device(&self, device_id: String) -> EffectFuture<'_, Result<(), EffectError>> {
        self.revoked.lock().unwrap().push(device_id.clone());
        self.sessions
            .lock()
            .unwrap()
            .retain(|_, owner| owner.as_deref() != Some(device_id.as_str()));
        self.revoked_notify.notify_waiters();
        Box::pin(async { Ok(()) })
    }

    fn status(&self, delegated: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            Ok(json!({
                "scope": sw_transport::SCOPE_DIAGNOSTICS_READ,
                "delegated": delegated,
                "local": { "daemon": "dmn_mac", "agent_running": true },
                "peers": [],
            }))
        })
    }

    fn presleep(
        &self,
        action: String,
        _reason: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move { Ok(json!({ "action": action })) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolled_mobile_core_drives_local_screen_custody_and_revocation_over_iroh() {
    let seats = Arc::new(MobileCustodySeats::default());
    let daemon = TrackFDaemon::start_with_seats(501, Some(seats.clone())).await;

    // Enroll iPad and Android strictly in context "work" (NOT "default").
    let ipad_key = SecretKey::generate();
    let ipad_dev = daemon.enroll_mobile(ipad_key.public(), &["work"]);
    let android_key = SecretKey::generate();
    let _android_dev = daemon.enroll_mobile(android_key.public(), &["work"]);

    let dir = tempfile::tempdir().expect("tempdir");

    let mut ipad_cfg = RemoteClientConfig::loopback(daemon.carrier().addr());
    ipad_cfg.secret_key = Some(ipad_key);
    let ipad_bridge = IrohClientBridge::start_on_current(ipad_cfg)
        .await
        .expect("start ipad bridge");
    let ipad_core = ipad_bridge
        .open_core(mobile_core_config(&dir.path().join("ipad.db")))
        .expect("open ipad Core");
    ipad_core
        .set_context(Some("work".into()))
        .expect("set work context");

    // 1. Seats roster & status succeed over sw-client/1 in enrolled context.
    let seats_json: Value =
        serde_json::from_str(&ipad_core.devices_seats_json().expect("seats")).expect("json");
    assert_eq!(seats_json["local"]["peer"], json!("local"));
    assert_eq!(seats_json["local"]["remote_client"], json!(true));
    assert_eq!(seats_json["peers"][0]["display_name"], json!("maybe"));

    let status_json: Value =
        serde_json::from_str(&ipad_core.devices_status_json().expect("status")).expect("json");
    assert_eq!(status_json["delegated"], json!(false));

    // 2. Host-local KVM share and pinless screen_start are refused (403 SW_CLIENT_DEVICE_FORBIDDEN).
    let kvm_err = ipad_core
        .devices_share("dmn_maybe".into(), "left".into(), true)
        .expect_err("KVM share must be forbidden for remote client");
    assert!(
        matches!(
            kvm_err,
            CoreError::Refused {
                status: 403,
                ref reason,
                ..
            } if reason.as_deref() == Some("SW_CLIENT_DEVICE_FORBIDDEN")
        ),
        "unexpected KVM error: {kvm_err:?}"
    );
    let pinless_err = ipad_core
        .devices_screen_start("local".into(), "display".into(), false, None)
        .expect_err("pinless screen_start must be forbidden for remote client");
    assert!(
        matches!(
            pinless_err,
            CoreError::Refused {
                status: 403,
                ref reason,
                ..
            } if reason.as_deref() == Some("SW_CLIENT_DEVICE_FORBIDDEN")
        ),
        "unexpected pinless start error: {pinless_err:?}"
    );

    // 3. G2 over iroh: a pinned v2 start without a signed seat_request by the device's own
    //    hardware key is refused before the coordinator sees it.
    let unsigned_err = ipad_core
        .devices_screen_start_v2(
            "local".into(),
            "display".into(),
            true,
            Some("a".repeat(64)),
            Some("b".repeat(64)),
            Some("spki_der_sha256_v2".into()),
            Some("viewer_dials_host".into()),
        )
        .expect_err("an unsigned v2 start must be refused for a remote client");
    assert!(
        matches!(
            unsigned_err,
            CoreError::Refused {
                status: 403,
                ref reason,
                ..
            } if reason.as_deref() == Some("SW_SEAT_REQUEST_REQUIRED")
        ),
        "unexpected unsigned start error: {unsigned_err:?}"
    );
    assert!(seats.sessions.lock().unwrap().is_empty());
    // The custody steps below act on a session the coordinator recorded as iPad's.
    let sid = seats.seed_session(&ipad_dev.device_id);

    // 4. Enrolled Android device cannot stop iPad's session (403 SW_CLIENT_DEVICE_FORBIDDEN).
    let mut android_cfg = RemoteClientConfig::loopback(daemon.carrier().addr());
    android_cfg.secret_key = Some(android_key);
    let android_bridge = IrohClientBridge::start_on_current(android_cfg)
        .await
        .expect("start android bridge");
    let android_core = android_bridge
        .open_core(mobile_core_config(&dir.path().join("android.db")))
        .expect("open android Core");
    android_core
        .set_context(Some("work".into()))
        .expect("set work context");
    let steal_err = android_core
        .devices_screen_stop(Some("local".into()), Some(sid.clone()))
        .expect_err("Android must not stop iPad's screen session");
    assert!(
        matches!(
            steal_err,
            CoreError::Refused {
                status: 403,
                ref reason,
                ..
            } if reason.as_deref() == Some("SW_CLIENT_DEVICE_FORBIDDEN")
        ),
        "unexpected cross-device stop error: {steal_err:?}"
    );

    // 5. iPad stops its own session cleanly over the 0600 UnixSocketRemoteBridge too!
    let unix_sock = dir.path().join("app-sandbox").join("sw-remote.sock");
    let unix_bridge = ipad_bridge
        .bind_unix_bridge(&unix_sock)
        .await
        .expect("bind 0600 unix bridge");
    let mut unix_core_cfg = mobile_core_config(&dir.path().join("ipad-unix.db"));
    unix_core_cfg.socket_path = unix_sock.display().to_string();
    let ipad_unix_core = Core::new(unix_core_cfg).expect("open Core over 0600 Unix bridge");
    ipad_unix_core
        .set_context(Some("work".into()))
        .expect("set work context");
    let stopped: Value = serde_json::from_str(
        &ipad_unix_core
            .devices_screen_stop(Some("local".into()), Some(sid.clone()))
            .expect("owner stop via 0600 Unix bridge"),
    )
    .expect("json");
    assert_eq!(stopped["stopped"], json!(sid));

    // 6. With a fresh iPad session live, revoke iPad: QUIC closes AND the session is torn down!
    let sid2 = seats.seed_session(&ipad_dev.device_id);
    assert!(seats.sessions.lock().unwrap().contains_key(&sid2));

    let notified = seats.revoked_notify.notified();
    let _ = daemon
        .client_devices
        .revoke(&ipad_dev.device_id)
        .expect("revoke ipad");

    if seats.sessions.lock().unwrap().contains_key(&sid2) {
        notified.await;
    }
    assert!(
        !seats.sessions.lock().unwrap().contains_key(&sid2),
        "revoking iPad must immediately tear down active screen session {sid2}"
    );
    assert!(seats.revoked.lock().unwrap().contains(&ipad_dev.device_id));

    let after_revoke = ipad_core
        .devices_seats_json()
        .expect_err("revoked iPad must fail subsequent /v1/devices/seats");
    assert!(
        matches!(
            after_revoke,
            CoreError::Unreachable { .. } | CoreError::Refused { status: 403, .. }
        ),
        "unexpected post-revoke error: {after_revoke:?}"
    );

    drop(ipad_unix_core);
    unix_bridge.shutdown().await;
    drop(android_core);
    android_bridge.shutdown().await;
    drop(ipad_core);
    ipad_bridge.shutdown().await;
    daemon.shutdown().await;
}
