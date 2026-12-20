//! Unit tests for `DockerFileTransfer::stat_file` hybrid archive/fallback routing and mode
//! preservation.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    FileTransfer, FileTransferReply, HttpRequest, HttpResponse, InstanceId, ManualClock,
    OperationContext, ProcessError, TransferEntryKind, TransferStatRequest, UnixHttp, sha256_hex,
};
use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, EffectFuture, OperationId};

use super::DockerFileTransfer;
use crate::engine::Engine;
use crate::instance::Docker;
use crate::owner::{LABEL_INSTANCE, LABEL_RESOURCE, Owner};
use crate::tar::encode_single_file_tar;

const SMALL_BYTES: usize = 1024;
const LARGE_BYTES: usize = 80 * 1024;

#[derive(Debug, Default)]
struct FakeDockerHttp {
    head_size: u64,
    head_mode: u32,
    archive_body: Vec<u8>,
    exec_mode: ExecMode,
    get_archive_calls: AtomicUsize,
    exec_create_calls: AtomicUsize,
    exec_output: Vec<u8>,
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
        let archive_body = self.archive_body.clone();
        let exec_mode = self.exec_mode;
        let exec_output = self.exec_output.clone();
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
            if path.contains("/containers/json") {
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
                let stat_json = json!({
                    "name": "file.bin",
                    "size": head_size,
                    "mode": head_mode,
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
                return Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: archive_body,
                });
            }
            if path.contains("/containers/cid123/exec") && method == "POST" {
                self.exec_create_calls.fetch_add(1, Ordering::SeqCst);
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

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("fake future should finish immediately"),
    }
}

fn make_adapter(http: Arc<FakeDockerHttp>) -> DockerFileTransfer {
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let engine = Engine::new(http, PathBuf::from("/var/run/docker.sock"), clock);
    let docker = Docker {
        id: InstanceId::new("local").unwrap(),
        engine,
        owner: Owner::new("local", None).unwrap(),
        image: "alpine:latest".into(),
        command: None,
        stop_grace: 5,
        constraints: crate::constraints(),
        asked: Mutex::default(),
    };
    DockerFileTransfer::new(docker)
}

fn dummy_op() -> OperationContext {
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().unwrap();
    OperationContext::unleased(
        OperationId::from_parts(now, 1),
        DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
        CapabilityName::new("workspace.sync.v1").unwrap(),
        None,
    )
}

#[test]
fn small_regular_file_uses_archive_stat_without_exec() {
    let payload = vec![b's'; SMALL_BYTES];
    let http = Arc::new(FakeDockerHttp {
        head_size: payload.len() as u64,
        head_mode: 0o755,
        archive_body: encode_single_file_tar("file.bin", &payload, 0o755).unwrap(),
        ..Default::default()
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
    // Simulate container helper substituting 600 when `stat` is absent; adapter must keep 0o750.
    let http = Arc::new(FakeDockerHttp {
        head_size: payload.len() as u64,
        head_mode: 0o750,
        exec_output: format!("reg\t{}\t{expected_sha}\t600\n", payload.len()).into_bytes(),
        ..Default::default()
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
fn large_regular_file_falls_back_to_archive_on_exec_failure() {
    let payload = vec![b'f'; LARGE_BYTES];
    let http = Arc::new(FakeDockerHttp {
        head_size: payload.len() as u64,
        head_mode: 0o640,
        exec_mode: ExecMode::FailCreate,
        archive_body: encode_single_file_tar("file.bin", &payload, 0o640).unwrap(),
        ..Default::default()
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
