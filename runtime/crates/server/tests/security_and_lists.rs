//! Security guards, runtime-d-install list endpoints, core Client interop,
//! storage/network/guest routes, and graceful shutdown lock release tests.

mod common;

use std::os::unix::fs::PermissionsExt as _;

use anyhow::Result;
use common::{TestHarness, has_protocol_header, raw_http};
use sw_machined_core::client::Client;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::protocol::{PROTOCOL_HEADER, REGISTRY_SCHEMA, RELEASE_CAPABILITIES};
use sw_machined_core::wire::{DefineMachineRequest, MachineSpec, NetworkRequest, StorageRequest};
use sw_machined_guest::{CONTROL_PORT, GUEST_STREAM_CONTENT_TYPE};
use sw_machined_store::RegistryStore;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

#[tokio::test]
async fn security_guards_and_query_validation() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;

    // Origin header -> 403 local-peer-required.
    let origin_resp = raw_http(
        &h.socket,
        "GET",
        "/v1/status",
        &[(PROTOCOL_HEADER, "1"), ("Origin", "http://evil.example")],
        None,
    )
    .await?;
    assert_eq!(origin_resp.status, 403);
    assert!(has_protocol_header(&origin_resp));
    let body: serde_json::Value = serde_json::from_slice(&origin_resp.body)?;
    assert_eq!(body["code"], "local-peer-required");

    // Missing protocol header -> 426 protocol-mismatch.
    let no_proto = raw_http(&h.socket, "GET", "/v1/status", &[], None).await?;
    assert_eq!(no_proto.status, 426);
    assert!(has_protocol_header(&no_proto));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&no_proto.body)?["code"],
        "protocol-mismatch"
    );

    // Wrong protocol header -> 426 protocol-mismatch.
    let bad_proto = raw_http(
        &h.socket,
        "GET",
        "/v1/status",
        &[(PROTOCOL_HEADER, "2")],
        None,
    )
    .await?;
    assert_eq!(bad_proto.status, 426);
    assert!(has_protocol_header(&bad_proto));

    // Invalid observations queries -> 400 invalid-observation-machine.
    for path in [
        "/v1/observations?machine=not-hex",
        "/v1/observations?extra=1",
        "/v1/observations?machine=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&machine=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ] {
        let resp = raw_http(&h.socket, "GET", path, &[(PROTOCOL_HEADER, "1")], None).await?;
        assert_eq!(resp.status, 400, "path {path}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&resp.body)?["code"],
            "invalid-observation-machine"
        );
    }

    // Create machine to test broker-channel rejections.
    let def_req = DefineMachineRequest {
        request_id: random_hex_id(),
        spec: MachineSpec {
            name: "sec-vm".to_owned(),
            cpus: 1,
            memory_mib: 512,
            disk_gib: 8,
            image_sha256: h.image_sha.clone(),
            kernel_sha256: h.kernel_sha.clone(),
            vmm_sha256: h.vmm_sha.clone(),
            ..MachineSpec::default()
        },
    };
    let created = raw_http(
        &h.socket,
        "POST",
        "/v1/machines",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&def_req)?),
    )
    .await?;
    assert_eq!(created.status, 200);
    let mid = serde_json::from_slice::<serde_json::Value>(&created.body)?["machine"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Group-writable broker directory -> 400 refusal.
    let gw_dir = h._tmp.path().join("gw-broker");
    std::fs::create_dir(&gw_dir)?;
    std::fs::set_permissions(&gw_dir, std::fs::Permissions::from_mode(0o775))?;
    let gw_resp = raw_http(
        &h.socket,
        "PUT",
        &format!("/v1/machines/{mid}/broker-channel"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({ "directory": gw_dir }),
        )?),
    )
    .await?;
    assert!(gw_resp.status == 400 || gw_resp.status == 403);

    // Symlink broker directory -> 400 refusal.
    let real_dir = h._tmp.path().join("real-broker");
    std::fs::create_dir(&real_dir)?;
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700))?;
    let sym_dir = h._tmp.path().join("sym-broker");
    std::os::unix::fs::symlink(&real_dir, &sym_dir)?;
    let sym_resp = raw_http(
        &h.socket,
        "PUT",
        &format!("/v1/machines/{mid}/broker-channel"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(
            &serde_json::json!({ "directory": sym_dir }),
        )?),
    )
    .await?;
    assert!(sym_resp.status == 400 || sym_resp.status == 403);

    h.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn all_runtime_d_install_list_endpoints_return_json_arrays() -> Result<()> {
    let h = TestHarness::start()?;
    let endpoints = [
        "/v1/root-checkpoints",
        "/v1/root-restores",
        "/v1/machine-suspensions",
        "/v1/machine-resumes",
        "/v1/machine-process-retirements",
        "/v1/machine-file-cleanups",
        "/v1/machine-network-cleanups",
        "/v1/machine-storage-cleanups",
        "/v1/machine-account-cleanups",
        "/v1/machine-memory-cleanups",
        "/v1/generation-retirements",
        "/v1/artifacts/imports",
        "/v1/captures",
        "/v1/capture-restores",
        "/v1/generation-clones",
    ];
    for ep in endpoints {
        let resp = raw_http(&h.socket, "GET", ep, &[(PROTOCOL_HEADER, "1")], None).await?;
        assert_eq!(resp.status, 200, "endpoint {ep}");
        assert!(has_protocol_header(&resp), "protocol header on {ep}");
        let val: serde_json::Value = serde_json::from_slice(&resp.body)?;
        assert!(
            val.is_array(),
            "endpoint {ep} must return a JSON array, got {val}"
        );
    }
    h.shutdown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_sync_client_and_graceful_shutdown_releases_lock() -> Result<()> {
    let h = TestHarness::start()?;
    let socket = h.socket.clone();
    let state_dir = h.state_dir.clone();
    let clock = std::sync::Arc::clone(&h.clock);

    // Run blocking synchronous Client on a scoped thread so the tokio server stays responsive.
    let status = std::thread::scope(|scope| {
        scope
            .spawn(move || Client::new(socket).status())
            .join()
            .expect("client thread panicked")
    })?;
    assert_eq!(status.protocol, 1);
    assert_eq!(status.registry_schema, REGISTRY_SCHEMA);
    assert_eq!(status.capabilities.len(), RELEASE_CAPABILITIES.len());
    assert!(status.registry_id.is_some());

    // Shutdown cleanly and verify runtime.lock is immediately released.
    h.shutdown().await?;
    let reopened = RegistryStore::open(&state_dir, clock)?;
    assert_eq!(reopened.registry_identity().len(), 32);
    Ok(())
}

#[tokio::test]
async fn storage_network_and_guest_control_streaming() -> Result<()> {
    let h = TestHarness::start()?;
    h.seed_artifacts().await?;

    // Storage init.
    let sr = raw_http(
        &h.socket,
        "POST",
        "/v1/storage/initialise",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&StorageRequest {
            capacity_gib: 32,
            state_quota_gib: 4,
        })?),
    )
    .await?;
    assert_eq!(sr.status, 200);

    // Network init + services + firewall + resolver.
    let nr = raw_http(
        &h.socket,
        "POST",
        "/v1/network/initialise",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&NetworkRequest {
            subnet: "10.77.0.0/24".to_owned(),
            mtu: 1500,
        })?),
    )
    .await?;
    assert_eq!(nr.status, 200);

    for path in [
        "/v1/network/services",
        "/v1/network/firewall",
        "/v1/network/resolver",
    ] {
        let resp = raw_http(&h.socket, "POST", path, &[(PROTOCOL_HEADER, "1")], None).await?;
        assert_eq!(resp.status, 200, "{path}");
    }

    // Create + start machine.
    let def_req = DefineMachineRequest {
        request_id: random_hex_id(),
        spec: MachineSpec {
            name: "stream-vm".to_owned(),
            cpus: 2,
            memory_mib: 512,
            disk_gib: 8,
            image_sha256: h.image_sha.clone(),
            kernel_sha256: h.kernel_sha.clone(),
            vmm_sha256: h.vmm_sha.clone(),
            ..MachineSpec::default()
        },
    };
    let created = raw_http(
        &h.socket,
        "POST",
        "/v1/machines/create",
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(&serde_json::to_vec(&def_req)?),
    )
    .await?;
    let mid = serde_json::from_slice::<serde_json::Value>(&created.body)?["machine"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = h.runtime_client().stop(&mid, false).await?;

    // Allocate network lease.
    let lease = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/network-lease"),
        &[(PROTOCOL_HEADER, "1")],
        None,
    )
    .await?;
    assert_eq!(lease.status, 200);

    // Wrong Content-Type on guest-control -> 400.
    let bad_ct = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/guest-control"),
        &[(PROTOCOL_HEADER, "1"), ("Content-Type", "application/json")],
        Some(b"{}"),
    )
    .await?;
    assert_eq!(bad_ct.status, 400);

    // Stopped machine on guest-control -> 409 guest-unavailable.
    let stopped_gc = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/guest-control"),
        &[
            (PROTOCOL_HEADER, "1"),
            ("Content-Type", GUEST_STREAM_CONTENT_TYPE),
        ],
        Some(b"hello"),
    )
    .await?;
    assert_eq!(stopped_gc.status, 409);

    // Start machine, stand up mock Firecracker vsock socket performing CONNECT/OK handshake.
    let launch = h.runtime_client().start(&mid, &random_hex_id()).await?;
    let stored = h.store.get_launch_attempt(&launch.id)?.unwrap();
    let vsock_base = stored.plan.unwrap().vsock_socket.unwrap();
    std::fs::create_dir_all(std::path::Path::new(&vsock_base).parent().unwrap())?;
    let echo_listener = UnixListener::bind(&vsock_base)?;
    let mut echo_set = tokio::task::JoinSet::new();
    echo_set.spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            while s.read(&mut byte).await.unwrap_or(0) == 1 {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(line, format!("CONNECT {CONTROL_PORT}\n").as_bytes());
            let _ = s.write_all(b"OK 10000\n").await;
            let _ = s.flush().await;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            let _ = s.write_all(&buf).await;
            let _ = s.shutdown().await;
        }
    });

    let stream_resp = raw_http(
        &h.socket,
        "POST",
        &format!("/v1/machines/{mid}/guest-control"),
        &[
            (PROTOCOL_HEADER, "1"),
            ("Content-Type", GUEST_STREAM_CONTENT_TYPE),
        ],
        Some(b"ping-over-vsock"),
    )
    .await?;
    assert_eq!(stream_resp.status, 200);
    assert_eq!(stream_resp.body, b"ping-over-vsock");
    let _ = echo_set.join_next().await;

    h.shutdown().await?;
    Ok(())
}
