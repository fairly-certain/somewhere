//! Regression tests for Go schema-72 JSON compatibility, process-group pipe timeout cleanup,
//! and streaming Unix HTTP helpers (`Astra #13`, `#19`, duplex/raw streaming).
#![allow(
    clippy::disallowed_methods,
    reason = "tests spawn subprocesses and Unix listeners directly"
)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::time::Duration;

use sw_compute::{Clock as _, SystemClock};

use sw_machined_core::client::Client;
use sw_machined_core::process::{CommandRunner, CommandSpec, ExecRunner};
use sw_machined_core::protocol::{MAX_MESSAGE_SIZE, Status};
use sw_machined_core::wire::{
    BuilderStorageRecord, DestroyRequest, LaunchAttempt, Observations, StopRequest,
    StoragePoolRecord,
};

#[test]
fn go_null_slices_and_maps_decode_as_empty_defaults() {
    let status: Status =
        serde_json::from_str(r#"{"protocol":1,"registry_schema":72,"capabilities":null}"#).unwrap();
    assert!(status.capabilities.is_empty());

    let obs: Observations = serde_json::from_str(
        r#"{"started_at":"2026-12-29T10:00:00Z","completed_at":"2026-12-29T10:00:01Z","machines":null}"#,
    )
    .unwrap();
    assert!(obs.machines.is_empty());

    let pool: StoragePoolRecord = serde_json::from_str(
        r#"{
            "id":"pool-1",
            "request":{"capacity_gib":10,"state_quota_gib":2},
            "stage":"ready",
            "backing":{"device":1,"inode":2,"bytes":3},
            "datasets":null,
            "actor_uid":1000,
            "created_at":"2026-12-29T10:00:00Z",
            "updated_at":"2026-12-29T10:00:00Z"
        }"#,
    )
    .unwrap();
    assert!(pool.datasets.is_empty());

    let stop: StopRequest = serde_json::from_str("{}").unwrap();
    assert!(!stop.force);
    let destroy: DestroyRequest = serde_json::from_str(r#"{"request_id":"req-1"}"#).unwrap();
    assert!(!destroy.force);
}

#[test]
fn go_preparing_stage_launch_attempt_decodes_with_null_files_and_outstanding() {
    // Matches Go cold_machines.go:152 zero-value LaunchReview serialization.
    let raw = r#"{
        "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "machine_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "request_id": "cccccccccccccccccccccccccccccccc",
        "actor_uid": 1000,
        "mode": "machine",
        "stage": "preparing",
        "desired": "running",
        "host_boot_id": "boot-1",
        "created_at": "2026-12-29T10:00:00Z",
        "updated_at": "2026-12-29T10:00:00Z",
        "plan": {
            "machine_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "review_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "spec": {
                "name": "dev-1",
                "cpus": 2,
                "memory_mib": 2048,
                "disk_gib": 20,
                "image_sha256": "",
                "kernel_sha256": "",
                "vmm_sha256": ""
            },
            "kernel": {
                "kind": "",
                "manifest_sha256": "",
                "architecture": "",
                "files": null
            },
            "vmm": {
                "kind": "",
                "manifest_sha256": "",
                "architecture": "",
                "files": null
            },
            "jail_root": "",
            "api_socket": "",
            "vsock_socket": "",
            "unit_name": "",
            "unit": "",
            "boot_config": null,
            "outstanding": null
        },
        "process": {}
    }"#;
    let attempt: LaunchAttempt = serde_json::from_str(raw).unwrap();
    assert_eq!(attempt.stage, "preparing");
    let plan = attempt.plan.unwrap();
    assert!(plan.outstanding.is_empty());
    assert!(plan.kernel.unwrap().files.is_empty());
    assert!(plan.vmm.unwrap().files.is_empty());
}

#[test]
fn builder_storage_record_reads_nested_go_request_id() {
    let raw = r#"{
        "id": "bs-1",
        "actor_uid": 1000,
        "request": {
            "request_id": "nested-req-123",
            "spec": {"name": "builder-1"}
        },
        "machine": {
            "id": "m-1",
            "created_at": "2026-12-29T10:00:00Z",
            "spec": {"name": "builder-1"},
            "architecture": "amd64"
        },
        "store_id": "pool-1",
        "volume_ids": null,
        "filesystems": null,
        "data": null,
        "boots": null,
        "stage": "preparing",
        "created_at": "2026-12-29T10:00:00Z",
        "updated_at": "2026-12-29T10:00:00Z"
    }"#;
    let rec: BuilderStorageRecord = serde_json::from_str(raw).unwrap();
    assert!(rec.request_id.is_empty());
    assert_eq!(rec.effective_request_id(), "nested-req-123");
    assert!(rec.volume_ids.is_empty());
    assert!(rec.filesystems.is_empty());
    assert!(rec.data.is_empty());
    assert!(rec.boots.is_empty());

    let mut top = rec.clone();
    top.request_id = "top-req-456".to_owned();
    assert_eq!(top.effective_request_id(), "top-req-456");
}

#[test]
fn process_timeout_kills_leaked_descendant_holding_pipes() {
    let runner = ExecRunner;
    let started = SystemClock.now();
    let spec = CommandSpec::new("sh")
        .args(["-c", "sleep 30 & echo hi"])
        .timeout(Duration::from_millis(200));
    let err = runner.run(&spec).unwrap_err();
    let elapsed = SystemClock.now().duration_since(started);
    assert_eq!(err.code(), "SW_PROCESS_TIMEOUT");
    assert!(
        elapsed < jiff::SignedDuration::from_secs(5),
        "run_captured hung on leaked descendant pipe for {elapsed:?}"
    );

    // default_timeout keeps an explicit timeout intact and sets one when absent.
    let kept = CommandSpec::new("true")
        .timeout(Duration::from_secs(2))
        .default_timeout(Duration::from_secs(90));
    assert_eq!(kept.timeout, Some(Duration::from_secs(2)));
    let applied = CommandSpec::new("true").default_timeout(Duration::from_secs(9));
    assert_eq!(applied.timeout, Some(Duration::from_secs(9)));
}

#[test]
fn client_post_raw_stream_and_open_duplex_stream() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("stream.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let large_len = MAX_MESSAGE_SIZE + 1024;
    let large_payload = vec![b'x'; large_len];
    let expected_len = large_len;

    let server = std::thread::spawn(move || {
        // 1) post_raw_stream with body larger than 8 MiB JSON limit.
        let (mut s1, _) = listener.accept().unwrap();
        let mut r1 = BufReader::new(s1.try_clone().unwrap());
        let mut req_line = String::new();
        r1.read_line(&mut req_line).unwrap();
        assert!(req_line.starts_with("POST /v1/artifacts/image/deadbeef HTTP/1.1"));
        let mut cl = 0usize;
        loop {
            let mut h = String::new();
            r1.read_line(&mut h).unwrap();
            let t = h.trim_end();
            if t.is_empty() {
                break;
            }
            if let Some(v) = t.strip_prefix("Content-Length: ") {
                cl = v.parse().unwrap();
            }
        }
        assert_eq!(cl, expected_len);
        let mut buf = vec![0u8; cl];
        r1.read_exact(&mut buf).unwrap();
        let resp = "HTTP/1.1 200 OK\r\nX-Sw-Runtime-Protocol: 1\r\nContent-Length: 2\r\n\r\nok";
        s1.write_all(resp.as_bytes()).unwrap();
        s1.flush().unwrap();

        // 2) open_duplex_stream with chunked framing.
        let (mut s2, _) = listener.accept().unwrap();
        let mut r2 = BufReader::new(s2.try_clone().unwrap());
        let mut line2 = String::new();
        r2.read_line(&mut line2).unwrap();
        assert!(line2.starts_with("POST /v1/machines/m1/guest-control HTTP/1.1"));
        let mut saw_chunked = false;
        let mut saw_proto = false;
        let mut saw_ct = false;
        loop {
            let mut h = String::new();
            r2.read_line(&mut h).unwrap();
            let t = h.trim_end();
            if t.is_empty() {
                break;
            }
            if t.eq_ignore_ascii_case("Transfer-Encoding: chunked") {
                saw_chunked = true;
            } else if t == "X-Sw-Runtime-Protocol: 1" {
                saw_proto = true;
            } else if t == "Content-Type: application/vnd.sw.guest-control+bin" {
                saw_ct = true;
            }
        }
        assert!(saw_chunked && saw_proto && saw_ct);
        let mut frame = String::new();
        r2.read_line(&mut frame).unwrap();
        assert_eq!(frame.trim_end(), "5");
        let mut data = [0u8; 7];
        r2.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hello\r\n");
        s2.write_all(
            b"HTTP/1.1 200 OK\r\nX-Sw-Runtime-Protocol: 1\r\nConnection: close\r\n\r\nworld",
        )
        .unwrap();
        s2.flush().unwrap();
    });

    let client = Client::new(&sock);
    let resp = client
        .post_raw_stream(
            "/v1/artifacts/image/deadbeef",
            "application/x-tar",
            &large_payload,
            Some(Duration::from_secs(10)),
        )
        .unwrap();
    assert_eq!(resp, b"ok");

    let mut duplex = client
        .open_duplex_stream(
            "/v1/machines/m1/guest-control",
            "application/vnd.sw.guest-control+bin",
        )
        .unwrap();
    duplex.write_all(b"5\r\nhello\r\n0\r\n\r\n").unwrap();
    duplex.flush().unwrap();
    let mut reply = String::new();
    duplex.read_to_string(&mut reply).unwrap();
    assert!(reply.ends_with("\r\n\r\nworld"));

    server.join().unwrap();
}
