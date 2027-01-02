//! Unit tests for `DockerFileTransfer`: capabilities, hybrid stat routing, streaming upload &
//! download past 4 MiB / 32 MiB, single-flight cache coalescing, POSIX commit safety, and Docker
//! TTL label persistence on `allocate`.

#[path = "file_transfer_safety_tests.rs"]
mod safety;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    CommitStagedRequest, DownloadRangeRequest, FileTransfer, FileTransferReply, HttpRequest,
    HttpResponse, InstanceId, ManualClock, OperationContext, ProcessError, StageWriteRequest,
    Transfer, TransferEntryKind, TransferStatRequest, UnixHttp, sha256_hex,
};
use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, EffectFuture, OperationId};

use super::DockerFileTransfer;
use crate::engine::Engine;
use crate::instance::Docker;
use crate::owner::{LABEL_INSTANCE, LABEL_RESOURCE, Owner};
use crate::tar::{decode_single_entry_tar, encode_single_file_tar};

const SMALL_BYTES: usize = 1024;
const LARGE_BYTES: usize = 80 * 1024;
const FIVE_MIB: usize = 5 * 1024 * 1024;
const THIRTY_SIX_MIB: usize = 36 * 1024 * 1024;

#[derive(Debug, Default)]
pub(super) struct FakeDockerHttp {
    head_size: u64,
    head_mode: u32,
    head_mtime: String,
    pub(super) head_missing: bool,
    archive_body: Vec<u8>,
    exec_mode: ExecMode,
    get_archive_calls: AtomicUsize,
    put_archive_calls: AtomicUsize,
    exec_create_calls: AtomicUsize,
    pub(super) exec_fail_on_call: Option<usize>,
    pub(super) recorded_exec_cmds: Mutex<Vec<Vec<String>>>,
    exec_output: Vec<u8>,
    captured_put_path: Mutex<Option<PathBuf>>,
    captured_put_bytes: Mutex<Option<Vec<u8>>>,
    captured_put_was_upload: Mutex<bool>,
    captured_put_body_none: Mutex<bool>,
    pub(super) captured_create_body: Mutex<Option<serde_json::Value>>,
    pub(super) container_exists: bool,
}

#[derive(Debug, Default, Clone, Copy)]
enum ExecMode {
    #[default]
    Ok,
    FailCreate,
}

fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn docker_mux_stdout(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(1);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

impl UnixHttp for FakeDockerHttp {
    fn request(&self, req: HttpRequest) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let path = req.path.clone();
        let method = req.method.clone();
        let head_size = self.head_size;
        let head_mode = self.head_mode;
        let head_mtime = self.head_mtime.clone();
        let head_missing = self.head_missing;
        let archive_body = self.archive_body.clone();
        let exec_mode = self.exec_mode;
        let exec_output = self.exec_output.clone();
        let container_exists = self.container_exists;
        Box::pin(async move {
            let ok_json = |body: serde_json::Value| {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&body).unwrap(),
                })
            };
            if path == "/version" {
                return ok_json(json!({
                    "Version": "27.0.0",
                    "ApiVersion": "1.46",
                    "MinAPIVersion": "1.44",
                    "Os": "linux",
                    "Arch": "amd64"
                }));
            }
            if path.contains("/volumes") {
                return ok_json(json!({"Volumes": []}));
            }
            if path.contains("/containers/create") && method == "POST" {
                let parsed: serde_json::Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                *self.captured_create_body.lock().unwrap() = Some(parsed);
                return Ok(HttpResponse {
                    status: 201,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&json!({"Id": "cid-created"})).unwrap(),
                });
            }
            if path.contains("/containers/json") {
                if !container_exists {
                    return ok_json(json!([]));
                }
                return ok_json(json!([{
                    "Id": "cid123",
                    "Names": ["/forge-local-m1"],
                    "State": "running",
                    "Labels": {
                        LABEL_INSTANCE: "local",
                        LABEL_RESOURCE: "m1"
                    }
                }]));
            }
            if path.contains("/containers/forge-local-m1/json")
                || path.contains("/containers/cid123/json")
            {
                if let Some(created) = self.captured_create_body.lock().unwrap().clone() {
                    let labels = created.get("Labels").cloned().unwrap_or(json!({}));
                    return ok_json(json!({
                        "Id": "cid-created",
                        "Name": "/forge-local-m1",
                        "Created": "2026-12-20T12:00:00Z",
                        "Image": "sha256:abc",
                        "Config": {
                            "Env": ["HOME=/root"],
                            "Labels": labels
                        },
                        "State": {
                            "Status": "created",
                            "Running": false,
                            "StartedAt": "0001-01-01T00:00:00Z",
                            "FinishedAt": "0001-01-01T00:00:00Z"
                        }
                    }));
                }
                if !container_exists {
                    return Ok(HttpResponse {
                        status: 404,
                        headers: Vec::new(),
                        body: br#"{"message":"no such container"}"#.to_vec(),
                    });
                }
                return ok_json(json!({
                    "Id": "cid123",
                    "Name": "/forge-local-m1",
                    "Created": "2026-12-20T12:00:00Z",
                    "Image": "sha256:abc",
                    "Config": {
                        "Env": ["HOME=/root"],
                        "Labels": {
                            LABEL_INSTANCE: "local",
                            LABEL_RESOURCE: "m1"
                        }
                    },
                    "State": {
                        "Status": "running",
                        "Running": true,
                        "StartedAt": "2026-12-20T12:00:00Z",
                        "FinishedAt": "0001-01-01T00:00:00Z"
                    }
                }));
            }
            if path.contains("/archive") && method == "HEAD" {
                if head_missing {
                    return Ok(HttpResponse {
                        status: 404,
                        headers: Vec::new(),
                        body: Vec::new(),
                    });
                }
                let stat_json = json!({
                    "name": "file.bin",
                    "size": head_size,
                    "mode": head_mode,
                    "mtime": head_mtime,
                    "linkTarget": ""
                });
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![(
                        "X-Docker-Container-Path-Stat".to_owned(),
                        encode_b64(&serde_json::to_vec(&stat_json).unwrap()),
                    )],
                    body: Vec::new(),
                });
            }
            if path.contains("/archive") && method == "GET" {
                self.get_archive_calls.fetch_add(1, Ordering::SeqCst);
                if let Transfer::DownloadBounded {
                    path: dest,
                    max_bytes,
                    ..
                } = &req.transfer
                {
                    if let Some(limit) = max_bytes
                        && (archive_body.len() as u64) > *limit
                    {
                        return Err(ProcessError::Io {
                            program: "fake-docker".into(),
                            message: "SW_BROKER_BODY_LIMIT".into(),
                        });
                    }
                    fs::write(dest, &archive_body).unwrap();
                    return Ok(HttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    });
                }
                return Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: archive_body,
                });
            }
            if path.contains("/archive") && method == "PUT" {
                self.put_archive_calls.fetch_add(1, Ordering::SeqCst);
                *self.captured_put_body_none.lock().unwrap() = req.body.is_none();
                if let Transfer::Upload(upload_path) = &req.transfer {
                    *self.captured_put_was_upload.lock().unwrap() = true;
                    *self.captured_put_path.lock().unwrap() = Some(upload_path.clone());
                    let bytes = fs::read(upload_path).unwrap();
                    *self.captured_put_bytes.lock().unwrap() = Some(bytes);
                }
                return Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Vec::new(),
                });
            }
            if path.contains("/containers/cid123/exec") && method == "POST" {
                let n = self.exec_create_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(raw) = req.body.as_deref()
                    && let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw)
                    && let Some(cmd) = val.get("Cmd").and_then(|c| c.as_array())
                {
                    let args = cmd
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect();
                    self.recorded_exec_cmds.lock().unwrap().push(args);
                }
                if self.exec_fail_on_call == Some(n) {
                    return Ok(HttpResponse {
                        status: 500,
                        headers: Vec::new(),
                        body: br#"{"message":"commit exec launch failed"}"#.to_vec(),
                    });
                }
                return match exec_mode {
                    ExecMode::Ok => Ok(HttpResponse {
                        status: 201,
                        headers: Vec::new(),
                        body: serde_json::to_vec(&json!({"Id": "exec1"})).unwrap(),
                    }),
                    ExecMode::FailCreate => Ok(HttpResponse {
                        status: 500,
                        headers: Vec::new(),
                        body: br#"{"message":"sh: not found"}"#.to_vec(),
                    }),
                };
            }
            if path.contains("/exec/exec1/start") {
                return Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: docker_mux_stdout(&exec_output),
                });
            }
            if path.contains("/exec/exec1/json") {
                return ok_json(json!({"ID": "exec1", "ExitCode": 0, "Running": false}));
            }
            Err(ProcessError::Io {
                program: "fake-docker".into(),
                message: format!("unexpected request: {method} {path}"),
            })
        })
    }
}

pub(super) fn default_http() -> FakeDockerHttp {
    FakeDockerHttp {
        container_exists: true,
        ..Default::default()
    }
}

pub(super) fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("fake future should finish immediately"),
    }
}

pub(super) fn make_docker(http: Arc<FakeDockerHttp>) -> Docker {
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let engine = Engine::new(http, PathBuf::from("/var/run/docker.sock"), clock);
    Docker {
        id: InstanceId::new("local").unwrap(),
        engine,
        owner: Owner::new("local", None).unwrap(),
        image: "alpine:latest".into(),
        command: None,
        stop_grace: 5,
        constraints: crate::constraints(),
        asked: Mutex::default(),
    }
}

pub(super) fn make_adapter(http: Arc<FakeDockerHttp>) -> DockerFileTransfer {
    DockerFileTransfer::new(make_docker(http))
}

pub(super) fn dummy_op() -> OperationContext {
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().unwrap();
    OperationContext::unleased(
        OperationId::from_parts(now, 1),
        DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
        CapabilityName::new("workspace.sync.v1").unwrap(),
        None,
    )
}

#[test]
fn advertises_atomic_file_replace_true_and_binary_stream_false() {
    let adapter = make_adapter(Arc::new(default_http()));
    let caps = adapter.capabilities();
    assert!(caps.atomic_file_replace);
    assert!(caps.staging);
    assert!(!caps.binary_stream);
}

#[test]
fn small_regular_file_uses_archive_stat_without_exec() {
    let payload = vec![b's'; SMALL_BYTES];
    let http = Arc::new(FakeDockerHttp {
        head_size: payload.len() as u64,
        head_mode: 0o755,
        archive_body: encode_single_file_tar("file.bin", &payload, 0o755).unwrap(),
        ..default_http()
    });
    let adapter = make_adapter(http.clone());
    let op = dummy_op();
    let FileTransferReply::Ok(stat) = block_on(adapter.stat_file(
        &op,
        TransferStatRequest {
            machine: "m1".into(),
            path: "/app/file.bin".into(),
        },
    ))
    .unwrap() else {
        panic!("expected Ok");
    };
    assert!(stat.exists);
    assert_eq!(stat.kind, Some(TransferEntryKind::Regular));
    assert_eq!(stat.size, payload.len() as u64);
    assert_eq!(stat.sha256.as_deref(), Some(sha256_hex(&payload).as_str()));
    assert_eq!(stat.mode, Some(0o755));
    assert_eq!(http.get_archive_calls.load(Ordering::SeqCst), 1);
    assert_eq!(http.exec_create_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn large_regular_file_uses_fallback_exec_and_preserves_head_mode() {
    let payload = vec![b'l'; LARGE_BYTES];
    let expected_sha = sha256_hex(&payload);
    let http = Arc::new(FakeDockerHttp {
        head_size: payload.len() as u64,
        head_mode: 0o750,
        exec_output: format!("reg\t{}\t{expected_sha}\t600\n", payload.len()).into_bytes(),
        ..default_http()
    });
    let adapter = make_adapter(http.clone());
    let op = dummy_op();
    let FileTransferReply::Ok(stat) = block_on(adapter.stat_file(
        &op,
        TransferStatRequest {
            machine: "m1".into(),
            path: "/app/file.bin".into(),
        },
    ))
    .unwrap() else {
        panic!("expected Ok");
    };
    assert!(stat.exists);
    assert_eq!(stat.size, payload.len() as u64);
    assert_eq!(stat.sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(stat.mode, Some(0o750));
    assert_eq!(http.exec_create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(http.get_archive_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn large_regular_file_falls_back_to_streaming_archive_on_exec_failure() {
    let payload = vec![b'f'; FIVE_MIB];
    let http = Arc::new(FakeDockerHttp {
        head_size: payload.len() as u64,
        head_mode: 0o640,
        exec_mode: ExecMode::FailCreate,
        archive_body: encode_single_file_tar("file.bin", &payload, 0o640).unwrap(),
        ..default_http()
    });
    let adapter = make_adapter(http.clone());
    let op = dummy_op();
    let FileTransferReply::Ok(stat) = block_on(adapter.stat_file(
        &op,
        TransferStatRequest {
            machine: "m1".into(),
            path: "/app/file.bin".into(),
        },
    ))
    .unwrap() else {
        panic!("expected Ok");
    };
    assert!(stat.exists);
    assert_eq!(stat.size, payload.len() as u64);
    assert_eq!(stat.sha256.as_deref(), Some(sha256_hex(&payload).as_str()));
    assert_eq!(stat.mode, Some(0o640));
    assert_eq!(http.exec_create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(http.get_archive_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn uploads_5_mib_and_36_mib_via_streaming_put_archive_without_exec_chunks() {
    for (label, total_size) in [("5m", FIVE_MIB), ("36m", THIRTY_SIX_MIB)] {
        let http = Arc::new(FakeDockerHttp {
            head_missing: true,
            ..default_http()
        });
        let adapter = make_adapter(http.clone());
        let op = dummy_op();
        let chunk_size = 2 * 1024 * 1024;
        let payload: Vec<u8> = (0..total_size)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect();
        let expected_sha = sha256_hex(&payload);
        let stage_id = format!("stage-{label}");

        let mut offset = 0usize;
        while offset < payload.len() {
            let end = (offset + chunk_size).min(payload.len());
            let FileTransferReply::Ok(_) = block_on(adapter.stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "m1".into(),
                    stage_id: stage_id.clone(),
                    path: "/app/blob.bin".into(),
                    offset: offset as u64,
                    data: payload[offset..end].to_vec(),
                },
            ))
            .unwrap() else {
                panic!("expected Ok on stage_write_range");
            };
            offset = end;
        }

        let FileTransferReply::Ok(committed) = block_on(adapter.commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "m1".into(),
                stage_id,
                path: "/app/blob.bin".into(),
                expected_size: payload.len() as u64,
                expected_sha256: expected_sha.clone(),
                mode: 0o644,
            },
        ))
        .unwrap() else {
            panic!("expected Ok on commit_staged_file");
        };
        assert_eq!(committed.size, payload.len() as u64);
        assert_eq!(committed.sha256, expected_sha);
        assert_eq!(committed.mode, 0o644);
        // Exactly 1 PUT /archive using Transfer::Upload (body == None) and only 2 execs
        // (prepare + atomic commit), NOT dozens of 512 KiB chunk execs.
        assert_eq!(http.put_archive_calls.load(Ordering::SeqCst), 1);
        assert!(*http.captured_put_was_upload.lock().unwrap());
        assert!(*http.captured_put_body_none.lock().unwrap());
        assert_eq!(http.exec_create_calls.load(Ordering::SeqCst), 2);
        // Temporary tar file must be cleaned up immediately on drop.
        let tar_path = http.captured_put_path.lock().unwrap().clone().unwrap();
        assert!(!tar_path.exists(), "temp tar file leaked at {tar_path:?}");
        // Verify streamed tar content matches the exact uploaded payload.
        let uploaded_tar = http.captured_put_bytes.lock().unwrap().take().unwrap();
        let entry = decode_single_entry_tar(&uploaded_tar, Some("payload"), "m1").unwrap();
        assert_eq!(entry.bytes.len(), payload.len());
        assert_eq!(sha256_hex(&entry.bytes), expected_sha);
    }
}

#[test]
fn downloads_5_mib_and_36_mib_in_ranges_via_single_cached_get_archive() {
    for total_size in [FIVE_MIB, THIRTY_SIX_MIB] {
        let payload: Vec<u8> = (0..total_size)
            .map(|i| ((i.wrapping_mul(17) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let expected_sha = sha256_hex(&payload);
        let tar = encode_single_file_tar("file.bin", &payload, 0o644).unwrap();
        let http = Arc::new(FakeDockerHttp {
            head_size: payload.len() as u64,
            head_mode: 0o644,
            head_mtime: "2026-12-20T12:00:00.123456789Z".into(),
            archive_body: tar,
            ..default_http()
        });
        let adapter = make_adapter(http.clone());
        let op = dummy_op();
        let step = 2 * 1024 * 1024u64;
        let mut out = Vec::with_capacity(payload.len());
        let mut offset = 0u64;
        loop {
            let FileTransferReply::Ok(chunk) = block_on(adapter.download_range(
                &op,
                DownloadRangeRequest {
                    machine: "m1".into(),
                    path: "/app/file.bin".into(),
                    offset,
                    length: step,
                },
            ))
            .unwrap() else {
                panic!("expected Ok");
            };
            assert_eq!(chunk.offset, offset);
            assert_eq!(chunk.total_size, payload.len() as u64);
            assert_eq!(sha256_hex(&chunk.data), chunk.chunk_sha256);
            offset += chunk.data.len() as u64;
            out.extend_from_slice(&chunk.data);
            if chunk.eof {
                break;
            }
        }
        assert_eq!(out.len(), payload.len());
        assert_eq!(sha256_hex(&out), expected_sha);
        // Single GET /archive request for the entire multi-range download, zero exec fallback.
        assert_eq!(http.get_archive_calls.load(Ordering::SeqCst), 1);
        assert_eq!(http.exec_create_calls.load(Ordering::SeqCst), 0);
    }
}
