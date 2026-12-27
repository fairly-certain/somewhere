//! Retry, concurrency, loopback, and reconciliation hardening tests for `MobileBindingKind`.

use std::sync::Mutex;

use serde_json::json;
use sw_bundle::network_role::{
    GuestRunner, NetworkEstablishRequest, NetworkKind, NetworkLookupResult, NetworkReleaseRequest,
    NetworkVerifyRequest, ServiceTarget,
};
use sw_compute::{ProviderError, RunOutput};
use sw_kernel_types::EffectFuture;

use super::MobileBindingKind;
use super::tests::{
    BOOT_ID, MockRunner, err_exit, ok_json, route_add_reply, route_remove_reply, svc,
};
use super::wire::MobileRouteDetail;

#[tokio::test]
async fn establish_additive_retry_and_incompatible_retry_checks() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let runner = MockRunner::with_replies(vec![
        route_add_reply(BOOT_ID, 8081, Some(40001), "att-retry"),
        route_add_reply(BOOT_ID, 8443, Some(40002), "att-retry"),
    ]);

    let req_one = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("metro", 8081, "http")],
        gateway: None,
    };
    let first = kind
        .establish("att-retry", &req_one, &runner)
        .await
        .expect("first establish");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].id, "emu-guest:8081:40001");

    let req_two = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("metro", 8081, "http"), svc("api", 8443, "https")],
        gateway: None,
    };
    let second = kind
        .establish("att-retry", &req_two, &runner)
        .await
        .expect("additive establish");
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].id, "emu-guest:8081:40001");
    assert_eq!(second[1].id, "emu-guest:8443:40002");
    assert_eq!(
        runner.calls().len(),
        2,
        "must not re-add existing port 8081"
    );
    assert_eq!(runner.calls()[1].1[2], "8443");

    let err = kind
        .establish("att-retry", &req_one, &runner)
        .await
        .expect_err("dropping port must fail closed");
    assert!(matches!(err, sw_compute::ProviderError::Refused(_)));
    assert!(err.to_string().contains("8443"));

    let wrong_boot_detail = serde_json::to_string(&MobileRouteDetail {
        guest: "emu-guest".into(),
        service: "metro".into(),
        remote_port: 8081,
        local_port: 8081,
        relay_port: Some(40001),
        boot_id: "boot-old".into(),
        aborted_streams: None,
        unconfirmed: false,
    })
    .expect("detail json");
    let seeded_wrong_boot = MobileBindingKind::with_seeded(
        "mob-1",
        BOOT_ID,
        vec![sw_bundle::network_role::OwnedResource {
            id: "emu-guest:8081:40001".into(),
            kind: "adb-reverse".into(),
            owner_attempt: "att-boot".into(),
            detail: Some(wrong_boot_detail),
        }],
    );
    let err = seeded_wrong_boot
        .establish("att-boot", &req_one, &runner)
        .await
        .expect_err("mismatched boot_id must fail closed");
    assert!(matches!(err, sw_compute::ProviderError::Refused(_)));
    assert!(err.to_string().contains("boot_id"));
    assert_eq!(
        runner.calls().len(),
        2,
        "incompatible retries must not invoke guest runner"
    );
}

#[tokio::test]
async fn establish_failed_rollback_retains_surviving_port_for_lookup_and_release() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("first", 8081, "http"), svc("second", 8082, "https")],
        gateway: None,
    };
    let runner = MockRunner::with_replies(vec![
        route_add_reply(BOOT_ID, 8081, Some(40001), "att-rb"),
        err_exit(1, "conflict on 8082"),
        err_exit(1, "adb offline during rollback"),
        route_remove_reply(BOOT_ID, 8081, Some(40001), Some(0)),
    ]);

    let err = kind
        .establish("att-rb", &req, &runner)
        .await
        .expect_err("establish must fail");
    assert!(err.to_string().contains("rollback errors"));

    match kind.lookup("att-rb", "emu-guest").await.expect("lookup") {
        NetworkLookupResult::Established { resources } => {
            assert_eq!(resources.len(), 1);
            assert_eq!(resources[0].id, "emu-guest:8081:40001");
        }
        other => panic!("expected surviving route retained in ledger, got {other:?}"),
    }

    let rel_req = NetworkReleaseRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
    };
    let released = kind
        .release("att-rb", &rel_req, &runner)
        .await
        .expect("subsequent release");
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].id, "emu-guest:8081:40001");
    assert!(matches!(
        kind.lookup("att-rb", "emu-guest").await.expect("lookup"),
        NetworkLookupResult::Absent
    ));
}

#[tokio::test]
async fn establish_exit_zero_invalid_json_cleans_up_or_retains_unconfirmed() {
    let req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("metro", 8081, "http")],
        gateway: None,
    };

    let kind_clean = MobileBindingKind::new("mob-1", BOOT_ID);
    let runner_clean = MockRunner::with_replies(vec![
        Ok(RunOutput {
            status: 0,
            stdout: b"{truncated".to_vec(),
            stderr: Vec::new(),
            truncated: true,
        }),
        route_remove_reply(BOOT_ID, 8081, None, Some(0)),
    ]);
    let err = kind_clean
        .establish("att-json-ok", &req, &runner_clean)
        .await
        .expect_err("invalid json must fail");
    assert!(err.to_string().contains("invalid route-add JSON"));
    assert!(matches!(
        kind_clean
            .lookup("att-json-ok", "emu-guest")
            .await
            .expect("lookup"),
        NetworkLookupResult::Absent
    ));
    assert_eq!(runner_clean.calls().len(), 2);
    assert_eq!(runner_clean.calls()[1].1[1], "route-remove");

    let kind_keep = MobileBindingKind::new("mob-1", BOOT_ID);
    let runner_keep = MockRunner::with_replies(vec![
        Ok(RunOutput {
            status: 0,
            stdout: b"{truncated".to_vec(),
            stderr: Vec::new(),
            truncated: true,
        }),
        err_exit(1, "cleanup failed"),
        route_remove_reply(BOOT_ID, 8081, None, Some(1)),
    ]);
    let err = kind_keep
        .establish("att-json-keep", &req, &runner_keep)
        .await
        .expect_err("invalid json must fail");
    assert!(err.to_string().contains("unconfirmed"));
    match kind_keep
        .lookup("att-json-keep", "emu-guest")
        .await
        .expect("lookup")
    {
        NetworkLookupResult::Established { resources } => {
            assert_eq!(resources.len(), 1);
            let detail_raw = resources[0].detail.as_deref().expect("detail");
            let detail_val: serde_json::Value =
                serde_json::from_str(detail_raw).expect("detail json");
            assert_eq!(detail_val["unconfirmed"], json!(true));
        }
        other => panic!("expected unconfirmed resource retained, got {other:?}"),
    }

    let released = kind_keep
        .release(
            "att-json-keep",
            &NetworkReleaseRequest {
                guest: "emu-guest".into(),
                scope: "default".into(),
            },
            &runner_keep,
        )
        .await
        .expect("release unconfirmed");
    assert_eq!(released.len(), 1);
    assert!(matches!(
        kind_keep
            .lookup("att-json-keep", "emu-guest")
            .await
            .expect("lookup"),
        NetworkLookupResult::Absent
    ));
}

#[derive(Debug, Default)]
struct YieldingRunner {
    in_flight: std::sync::atomic::AtomicUsize,
    max_in_flight: std::sync::atomic::AtomicUsize,
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl YieldingRunner {
    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().expect("calls lock").clone()
    }

    fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl GuestRunner for YieldingRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        Box::pin(async move {
            let now = self
                .in_flight
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.max_in_flight
                .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            self.calls
                .lock()
                .expect("calls lock")
                .push((guest.to_owned(), argv.to_vec()));
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            self.in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            let verb = argv.get(1).map(String::as_str).unwrap_or("");
            match verb {
                "route-add" => {
                    let port: u16 = argv[2].parse().expect("port");
                    let boot_id = &argv[4];
                    let owner = &argv[5];
                    route_add_reply(boot_id, port, Some(40000 + port % 1000), owner)
                }
                "route-remove" => {
                    let port: u16 = argv[2].parse().expect("port");
                    let boot_id = &argv[3];
                    route_remove_reply(boot_id, port, Some(40000 + port % 1000), Some(0))
                }
                _ => err_exit(1, "unexpected verb"),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_establish_and_release_serialize_per_guest() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let runner = YieldingRunner::default();
    let est_req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("metro", 8081, "http"), svc("api", 8443, "https")],
        gateway: None,
    };

    let (r1, r2) = tokio::join!(
        kind.establish("att-conc", &est_req, &runner),
        kind.establish("att-conc", &est_req, &runner),
    );
    let res1 = r1.expect("establish 1");
    let res2 = r2.expect("establish 2");
    assert_eq!(res1, res2);
    assert_eq!(runner.max_in_flight(), 1, "per-guest lock must serialize");
    let est_calls = runner.calls();
    assert_eq!(
        est_calls.len(),
        2,
        "second establish must reuse ledger instead of double-adding"
    );
    assert_eq!(
        kind.inspect("emu-guest").await.expect("inspect").len(),
        2,
        "zero duplicate ledger entries allowed"
    );

    let runner2 = YieldingRunner::default();
    let est_req2 = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![svc("metro", 8081, "http")],
        gateway: None,
    };
    let rel_req = NetworkReleaseRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
    };
    let (e_res, rel_res) = tokio::join!(
        kind.establish("att-race", &est_req2, &runner2),
        kind.release("att-race", &rel_req, &runner2),
    );
    assert!(e_res.is_ok());
    let released = rel_res.expect("release");
    assert_eq!(runner2.max_in_flight(), 1, "per-guest lock must serialize");

    match kind.lookup("att-race", "emu-guest").await.expect("lookup") {
        NetworkLookupResult::Absent => assert_eq!(released.len(), 1),
        NetworkLookupResult::Established { resources } => {
            assert_eq!(resources.len(), 1);
            assert!(released.is_empty());
            let cleanup = kind
                .release("att-race", &rel_req, &runner2)
                .await
                .expect("cleanup release");
            assert_eq!(cleanup.len(), 1);
        }
        NetworkLookupResult::Released => panic!("unexpected Released state"),
    }
    assert!(matches!(
        kind.lookup("att-race", "emu-guest").await.expect("lookup"),
        NetworkLookupResult::Absent
    ));
}

#[tokio::test]
async fn rejects_non_loopback_hosts_in_establish_and_verify() {
    let kind = MobileBindingKind::new("mob-1", BOOT_ID);
    let runner = MockRunner::default();
    let bad_target = ServiceTarget {
        service: "remote-api".into(),
        host: "10.0.0.5".into(),
        port: 8443,
        protocol: "https".into(),
        dns: "private".into(),
    };

    let est_err = kind
        .establish(
            "att-bad-host",
            &NetworkEstablishRequest {
                guest: "emu-guest".into(),
                scope: "default".into(),
                services: vec![bad_target.clone()],
                gateway: None,
            },
            &runner,
        )
        .await
        .expect_err("establish must reject non-loopback host");
    assert!(matches!(est_err, sw_compute::ProviderError::Refused(_)));

    let ver_err = kind
        .verify(
            &NetworkVerifyRequest {
                guest: "emu-guest".into(),
                scope: "default".into(),
                services: vec![bad_target],
            },
            &runner,
        )
        .await
        .expect_err("verify must reject non-loopback host");
    assert!(matches!(ver_err, sw_compute::ProviderError::Refused(_)));
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn verify_checks_boot_id_presence_local_port_and_reconciles_relay_port() {
    let seeded_detail = serde_json::to_string(&MobileRouteDetail {
        guest: "emu-guest".into(),
        service: "metro".into(),
        remote_port: 8081,
        local_port: 8081,
        relay_port: Some(40001),
        boot_id: BOOT_ID.into(),
        aborted_streams: None,
        unconfirmed: false,
    })
    .expect("detail json");
    let kind = MobileBindingKind::with_seeded(
        "mob-1",
        BOOT_ID,
        vec![sw_bundle::network_role::OwnedResource {
            id: "emu-guest:8081:40001".into(),
            kind: "adb-reverse".into(),
            owner_attempt: "att-1".into(),
            detail: Some(seeded_detail),
        }],
    );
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
                    "relay_port": 41234,
                    "boot_id": BOOT_ID,
                    "owner": "att-1",
                    "active": true,
                    "status": "ok"
                },
                {
                    "remote_port": 8082,
                    "local_port": 8082,
                    "active": true,
                    "status": "ok"
                },
                {
                    "remote_port": 8083,
                    "local_port": 9999,
                    "boot_id": BOOT_ID,
                    "active": true,
                    "status": "ok"
                }
            ]
        })),
        ok_json(json!({"ok": true})),
    ]);

    let req = NetworkVerifyRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        services: vec![
            ServiceTarget {
                service: "metro".into(),
                host: "localhost".into(),
                port: 8081,
                protocol: "http".into(),
                dns: "private".into(),
            },
            svc("no-boot", 8082, "tcp"),
            svc("bad-local", 8083, "tcp"),
        ],
    };

    let rows = kind.verify(&req, &runner).await.expect("verify");
    assert_eq!(rows.len(), 3);
    assert!(rows[0].holds, "healthy route should hold: {:?}", rows[0]);
    assert!(
        rows[0].evidence.contains("Android reverse binding + relay")
            && rows[0].evidence.contains("sandbox loopback target"),
        "unexpected evidence: {}",
        rows[0].evidence
    );
    assert!(!rows[1].holds, "omitted boot_id must fail closed");
    assert!(rows[1].evidence.contains("omitted boot_id"));
    assert!(!rows[2].holds, "local_port mismatch must fail closed");
    assert!(rows[2].evidence.contains("port mismatch"));

    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].1[4], "127.0.0.1");
    assert_eq!(calls[1].1[5], "8081");

    match kind.lookup("att-1", "emu-guest").await.expect("lookup") {
        NetworkLookupResult::Established { resources } => {
            assert_eq!(resources.len(), 1);
            assert_eq!(resources[0].id, "emu-guest:8081:41234");
            let detail: MobileRouteDetail =
                serde_json::from_str(resources[0].detail.as_deref().expect("detail"))
                    .expect("detail json");
            assert_eq!(detail.relay_port, Some(41234));
        }
        other => panic!("expected reconciled resource, got {other:?}"),
    }
}

#[tokio::test]
async fn unconfirmed_retry_refused_and_ipv6_and_active_port_mismatch_handled() {
    let kind = MobileBindingKind::new("mob-v6", BOOT_ID);
    let runner = MockRunner::with_replies(vec![]);
    let v6_svc = ServiceTarget {
        service: "metro".into(),
        host: "::1".into(),
        port: 8081,
        protocol: "http".into(),
        dns: "private".into(),
    };
    let err = kind
        .establish(
            "att-v6",
            &NetworkEstablishRequest {
                guest: "emu-guest".into(),
                scope: "default".into(),
                gateway: None,
                services: vec![v6_svc],
            },
            &runner,
        )
        .await
        .expect_err("ipv6 loopback must be refused");
    assert!(matches!(err, ProviderError::Refused(_)), "got {err:?}");

    let runner2 = MockRunner::with_replies(vec![
        ok_json(json!({
            "serial": "emulator-5554",
            "boot_id": BOOT_ID,
            "routes": [{
                "remote_port": 8081,
                "local_port": 9999,
                "boot_id": BOOT_ID,
                "owner": "att-bad",
                "active": true,
                "status": "ok"
            }]
        })),
        err_exit(1, "cleanup failed"),
    ]);
    let req = NetworkEstablishRequest {
        guest: "emu-guest".into(),
        scope: "default".into(),
        gateway: None,
        services: vec![svc("metro", 8081, "http")],
    };
    let err = kind
        .establish("att-bad", &req, &runner2)
        .await
        .expect_err("active port mismatch must fail");
    assert!(
        format!("{err}").contains("retained unconfirmed"),
        "expected unconfirmed retention note, got {err}"
    );
    let retry_err = kind
        .establish("att-bad", &req, &MockRunner::with_replies(vec![]))
        .await
        .expect_err("retry on unconfirmed route must fail");
    assert!(
        format!("{retry_err}").contains("unconfirmed route"),
        "expected unconfirmed retry refusal, got {retry_err}"
    );
}
