//! Core lifecycle tests and shared mock runner helpers for `MobileBindingKind`.

use std::collections::VecDeque;
use std::sync::Mutex;

use serde_json::json;
use sw_bundle::network_role::{
    GuestRunner, NetworkEstablishRequest, NetworkKind, NetworkLookupResult, NetworkReleaseRequest,
    NetworkVerifyRequest, ServiceTarget, validate_network_describe,
};
use sw_compute::{ProviderError, RunOutput};
use sw_kernel_types::EffectFuture;

use super::MobileBindingKind;
use super::wire::MobileRouteDetail;

pub(super) const BOOT_ID: &str = "boot-uuid-1234";
const DEFAULT_HELPER: &str = MobileBindingKind::DEFAULT_HELPER;

#[derive(Debug, Default)]
pub(super) struct MockRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    replies: Mutex<VecDeque<Result<RunOutput, ProviderError>>>,
}

impl MockRunner {
    pub(super) fn with_replies(replies: Vec<Result<RunOutput, ProviderError>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            replies: Mutex::new(VecDeque::from(replies)),
        }
    }

    pub(super) fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().expect("calls lock").clone()
    }
}

impl GuestRunner for MockRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        self.calls
            .lock()
            .expect("calls lock")
            .push((guest.to_owned(), argv.to_vec()));
        let reply = self
            .replies
            .lock()
            .expect("replies lock")
            .pop_front()
            .unwrap_or_else(|| {
                Ok(RunOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: b"unexpected guest call".to_vec(),
                    truncated: false,
                })
            });
        Box::pin(async move { reply })
    }
}

pub(super) fn ok_json(val: serde_json::Value) -> Result<RunOutput, ProviderError> {
    Ok(RunOutput {
        status: 0,
        stdout: serde_json::to_vec(&val).expect("serialize mock json"),
        stderr: Vec::new(),
        truncated: false,
    })
}

pub(super) fn err_exit(status: i32, stderr: &str) -> Result<RunOutput, ProviderError> {
    Ok(RunOutput {
        status,
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
        truncated: false,
    })
}

pub(super) fn svc(service: &str, port: u16, protocol: &str) -> ServiceTarget {
    ServiceTarget {
        service: service.into(),
        host: "127.0.0.1".into(),
        port,
        protocol: protocol.into(),
        dns: "private".into(),
    }
}

pub(super) fn route_add_reply(
    boot_id: &str,
    remote_port: u16,
    relay_port: Option<u16>,
    owner: &str,
) -> Result<RunOutput, ProviderError> {
    let mut route = json!({
        "remote_port": remote_port,
        "local_port": remote_port,
        "boot_id": boot_id,
        "owner": owner,
        "updated_at": "2026-12-27T00:00:00Z",
        "active": true,
        "status": "ok"
    });
    if let Some(rp) = relay_port {
        route["relay_port"] = json!(rp);
    }
    ok_json(json!({
        "serial": "emulator-5554",
        "boot_id": boot_id,
        "routes": [route]
    }))
}

pub(super) fn route_remove_reply(
    boot_id: &str,
    remote_port: u16,
    relay_port: Option<u16>,
    aborted_streams: Option<u64>,
) -> Result<RunOutput, ProviderError> {
    let mut route = json!({
        "remote_port": remote_port,
        "local_port": remote_port,
        "boot_id": boot_id,
        "owner": "att-1",
        "updated_at": "2026-12-27T00:00:00Z",
        "active": false,
        "status": "removed"
    });
    if let Some(rp) = relay_port {
        route["relay_port"] = json!(rp);
    }
    if let Some(aborted) = aborted_streams {
        route["aborted_streams"] = json!(aborted);
    }
    ok_json(json!({
        "serial": "emulator-5554",
        "boot_id": boot_id,
        "routes": [route]
    }))
}

#[test]
fn describe_validates_cleanly() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let desc = kind.describe();
    validate_network_describe(&desc).expect("valid mobile-adb-reverse describe");
    assert_eq!(desc.kind, "mobile-adb-reverse");
    assert_eq!(desc.uses, vec!["adb", "sw-emu-bridge"]);
    assert_eq!(desc.owns, vec!["adb-reverse", "bridge-relay"]);
    assert_eq!(desc.carries.protocols, vec!["tcp", "http", "https"]);
    assert_eq!(desc.carries.dns, vec!["private"]);
    assert_eq!(desc.offers.len(), 1);
    assert_eq!(desc.offers[0].offer, "mobile-adb-reverse.work-access.v1");
}

#[tokio::test]
async fn establish_lookup_verify_release_lifecycle_preserves_other_owner() {
    let other_detail = serde_json::to_string(&MobileRouteDetail {
        guest: "emu-guest".into(),
        service: "other-svc".into(),
        remote_port: 9090,
        local_port: 9090,
        relay_port: Some(41000),
        boot_id: BOOT_ID.into(),
        aborted_streams: None,
        unconfirmed: false,
    })
    .expect("detail json");
    let other_res = sw_bundle::network_role::OwnedResource {
        id: "emu-guest:9090:41000".into(),
        kind: "adb-reverse".into(),
        owner_attempt: "att-other".into(),
        detail: Some(other_detail),
    };
    let kind = MobileBindingKind::with_seeded("mob-1", BOOT_ID, vec![other_res.clone()]);

    let services = vec![svc("metro", 8081, "http"), svc("api", 8443, "https")];
    let est_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: services.clone(),
        gateway: None,
    };
    let runner = MockRunner::with_replies(vec![
        route_add_reply(BOOT_ID, 8081, Some(40001), "att-1"),
        route_add_reply(BOOT_ID, 8443, None, "att-1"),
        ok_json(json!({
            "serial": "emulator-5554",
            "boot_id": BOOT_ID,
            "transport_ok": true,
            "boot_ok": true,
            "routes": [
                {"remote_port": 8081, "local_port": 8081, "relay_port": 40001, "boot_id": BOOT_ID, "owner": "att-1", "active": true, "status": "ok"},
                {"remote_port": 8443, "local_port": 8443, "boot_id": BOOT_ID, "owner": "att-1", "active": true, "status": "ok"}
            ]
        })),
        ok_json(json!({"ok": true})),
        ok_json(json!({"ok": true})),
        route_remove_reply(BOOT_ID, 8081, Some(40001), Some(3)),
        route_remove_reply(BOOT_ID, 8443, None, None),
    ]);

    let created = kind
        .establish("att-1", &est_req, &runner)
        .await
        .expect("establish");
    assert_eq!(created.len(), 2);
    assert_eq!(created[0].id, "emu-guest:8081:40001");
    assert_eq!(created[1].id, "emu-guest:8443:direct");

    let again = kind
        .establish("att-1", &est_req, &runner)
        .await
        .expect("idempotent establish");
    assert_eq!(again, created);

    match kind.lookup("att-1", "emu-guest").await.expect("lookup") {
        NetworkLookupResult::Established { resources } => assert_eq!(resources, created),
        other => panic!("expected Established, got {other:?}"),
    }

    let verify_req = NetworkVerifyRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services,
    };
    let rows = kind.verify(&verify_req, &runner).await.expect("verify");
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.holds), "expected all ok: {rows:?}");

    let rel_req = NetworkReleaseRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
    };
    let released = kind
        .release("att-1", &rel_req, &runner)
        .await
        .expect("release");
    assert_eq!(released.len(), 2);
    let d0: MobileRouteDetail =
        serde_json::from_str(released[0].detail.as_deref().expect("detail")).expect("parse detail");
    assert_eq!(d0.aborted_streams, Some(3));

    let remaining = kind.inspect("emu-guest").await.expect("inspect");
    assert_eq!(remaining, vec![other_res]);
    assert!(matches!(
        kind.lookup("att-1", "emu-guest").await.expect("lookup"),
        NetworkLookupResult::Absent
    ));

    let calls = runner.calls();
    assert_eq!(
        calls[0].1,
        vec![
            DEFAULT_HELPER,
            "route-add",
            "8081",
            "8081",
            BOOT_ID,
            "att-1"
        ]
    );
    assert_eq!(
        calls[1].1,
        vec![
            DEFAULT_HELPER,
            "route-add",
            "8443",
            "8443",
            BOOT_ID,
            "att-1"
        ]
    );
    assert_eq!(calls[2].1, vec![DEFAULT_HELPER, "liveness"]);
    assert_eq!(
        calls[5].1,
        vec![DEFAULT_HELPER, "route-remove", "8081", BOOT_ID]
    );
    assert_eq!(
        calls[6].1,
        vec![DEFAULT_HELPER, "route-remove", "8443", BOOT_ID]
    );
}

#[tokio::test]
async fn verify_fails_closed_when_liveness_exits_zero_with_blocked_routes_or_bad_boot() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let req = NetworkVerifyRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![
            svc("conflict-svc", 8081, "http"),
            svc("relay-svc", 8082, "tcp"),
            svc("bridge-svc", 8083, "tcp"),
            svc("missing-svc", 8084, "https"),
        ],
    };

    let runner = MockRunner::with_replies(vec![
        ok_json(json!({
            "serial": "emulator-5554",
            "boot_id": BOOT_ID,
            "transport_ok": true,
            "boot_ok": true,
            "routes": [
                {
                    "remote_port": 8081,
                    "local_port": 8081,
                    "active": false,
                    "status": "blocked",
                    "reason": "tcp:8081 maps to tcp:9999",
                    "conflict": "tcp:8081 maps to tcp:9999"
                },
                {
                    "remote_port": 8082,
                    "local_port": 8082,
                    "relay_port": 40002,
                    "active": false,
                    "status": "blocked",
                    "reason": "relay missing"
                },
                {
                    "remote_port": 8083,
                    "local_port": 8083,
                    "relay_port": 40003,
                    "active": false,
                    "status": "blocked",
                    "reason": "bridge unavailable"
                }
            ]
        })),
        ok_json(json!({
            "serial": "emulator-5554",
            "boot_id": "boot-other",
            "transport_ok": true,
            "boot_ok": true,
            "routes": [
                {"remote_port": 8081, "local_port": 8081, "active": true, "status": "ok"}
            ]
        })),
    ]);

    let rows = kind.verify(&req, &runner).await.expect("verify blocked");
    assert!(
        rows.iter().all(|r| !r.holds),
        "must not false-pass: {rows:?}"
    );
    assert!(rows[0].evidence.contains("tcp:8081 maps to tcp:9999"));
    assert!(rows[1].evidence.contains("relay missing"));
    assert!(rows[2].evidence.contains("bridge unavailable"));
    assert!(rows[3].evidence.contains("route missing"));

    let boot_rows = kind.verify(&req, &runner).await.expect("verify bad boot");
    assert!(boot_rows.iter().all(|r| !r.holds));
    assert!(boot_rows[0].evidence.contains("boot_id mismatch"));
}

#[tokio::test]
async fn establish_partial_failure_rolls_back_first_route_and_leaves_no_ledger_entry() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("first", 8081, "http"), svc("second", 8082, "https")],
        gateway: None,
    };
    let runner = MockRunner::with_replies(vec![
        route_add_reply(BOOT_ID, 8081, Some(40001), "att-fail"),
        err_exit(
            1,
            "sw-android-emu: route conflict: tcp:8082 already maps to tcp:9000",
        ),
        route_remove_reply(BOOT_ID, 8081, Some(40001), Some(0)),
    ]);

    let err = kind
        .establish("att-fail", &req, &runner)
        .await
        .expect_err("partial failure must err");
    assert!(err.to_string().contains("tcp:8082"));

    assert!(kind.inspect("emu-guest").await.expect("inspect").is_empty());
    assert!(matches!(
        kind.lookup("att-fail", "emu-guest").await.expect("lookup"),
        NetworkLookupResult::Absent
    ));

    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[2].1,
        vec![DEFAULT_HELPER, "route-remove", "8081", BOOT_ID]
    );
}

#[tokio::test]
async fn release_failure_keeps_unconfirmed_resource_in_ledger() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let est_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("metro", 8081, "http")],
        gateway: None,
    };
    let runner = MockRunner::with_replies(vec![
        route_add_reply(BOOT_ID, 8081, Some(40001), "att-keep"),
        err_exit(
            1,
            "sw-android-emu: failed to revoke bridge relay for tcp:8081",
        ),
    ]);

    let created = kind
        .establish("att-keep", &est_req, &runner)
        .await
        .expect("establish");
    assert_eq!(created.len(), 1);

    let rel_req = NetworkReleaseRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
    };
    let err = kind
        .release("att-keep", &rel_req, &runner)
        .await
        .expect_err("release failure must err");
    assert!(err.to_string().contains("unconfirmed routes retained"));

    match kind.lookup("att-keep", "emu-guest").await.expect("lookup") {
        NetworkLookupResult::Established { resources } => assert_eq!(resources, created),
        other => panic!("expected resource kept in ledger, got {other:?}"),
    }
}

#[tokio::test]
async fn refuses_udp_and_invalid_inputs() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let runner = MockRunner::default();

    let udp_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("dns", 53, "udp")],
        gateway: None,
    };
    assert!(kind.establish("att-1", &udp_req, &runner).await.is_err());
    assert!(
        kind.verify(
            &NetworkVerifyRequest {
                guest: "emu-guest".into(),
                scope: "default".into(),
                services: vec![svc("dns", 53, "udp")],
            },
            &runner
        )
        .await
        .is_err()
    );

    let dup_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("a", 8081, "http"), svc("b", 8081, "tcp")],
        gateway: None,
    };
    assert!(kind.establish("att-1", &dup_req, &runner).await.is_err());

    let zero_port_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("a", 0, "tcp")],
        gateway: None,
    };
    assert!(
        kind.establish("att-1", &zero_port_req, &runner)
            .await
            .is_err()
    );

    let no_boot = MobileBindingKind::new("mob-1", "");
    let ok_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("a", 8081, "http")],
        gateway: None,
    };
    assert!(no_boot.establish("att-1", &ok_req, &runner).await.is_err());

    assert!(
        runner.calls().is_empty(),
        "refusals must run no guest commands"
    );
}
