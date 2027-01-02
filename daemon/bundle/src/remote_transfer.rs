//! Daemon-side [`sw_compute::FileTransfer`] adapter over a bundle process [`Remote`].

use std::io::Read as _;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DEFAULT_EXEC_CHUNK_BYTES,
    DownloadFileReply, DownloadFileRequest, DownloadRangeReply, DownloadRangeRequest, FileTransfer,
    FileTransferReply, OperationContext, ProviderError, ProviderRefusal, StageWriteReply,
    StageWriteRequest, TransferCapabilities, TransferFuture, TransferStatReply,
    TransferStatRequest, UploadFileRequest, normalize_sha256_hex, transfer,
};

use crate::remote::{Class, Direction, Remote};
use crate::wire::{Bytes, WireOp, method};
use crate::wire_transfer::{
    MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES, WireDownloadRangeReply, WireDownloadRangeRequest,
    WireStageWriteRequest, decode_download_reply,
};

/// Before the first configure response, BP2 stdio carries bounded base64 chunks over
/// the existing control channel. Verified staging can replace a file in one rename.
pub(crate) fn default_native_capabilities() -> TransferCapabilities {
    TransferCapabilities {
        durable_resume: false,
        max_response_bytes: DEFAULT_EXEC_CHUNK_BYTES,
        ..TransferCapabilities::bounded_exec_baseline(1)
    }
}

/// The SDK and Rust bundles both return a complete TransferCapabilities object. Never
/// silently upgrade an unreadable or disabled capability to the cold-start default.
pub(crate) fn parse_configure_caps(raw: &Value) -> Result<TransferCapabilities, String> {
    let caps: TransferCapabilities =
        serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
    if caps.max_request_bytes == 0 || caps.max_response_bytes == 0 || caps.max_parallel == 0 {
        return Err("transfer byte limits and parallelism must be positive".into());
    }
    Ok(caps)
}

fn frame_bounded(mut caps: TransferCapabilities) -> TransferCapabilities {
    caps.max_request_bytes = caps
        .max_request_bytes
        .min(MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES);
    caps.max_response_bytes = caps
        .max_response_bytes
        .min(MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES);
    caps
}

fn unsupported_capabilities() -> TransferCapabilities {
    TransferCapabilities {
        read_range: false,
        write_range: false,
        immutable_read: false,
        source_digest: false,
        staging: false,
        atomic_file_replace: false,
        atomic_tree_swap: false,
        conditional_commit: false,
        durable_resume: false,
        guest_companion: false,
        binary_stream: false,
        sparse_extents: false,
        max_request_bytes: 0,
        max_response_bytes: 0,
        max_parallel: 0,
        ..default_native_capabilities()
    }
}

fn stream_hash_file(path: &std::path::Path, machine: &str) -> Result<(u64, String), ProviderError> {
    let mut file = std::fs::File::open(path).map_err(|e| {
        ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_INTEGRITY,
            format!("read streamed download {}: {e}", path.display()),
        )
        .action(Action::EXEC)
        .resource(machine)
    })?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 << 10];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                format!("read streamed download {}: {e}", path.display()),
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size = size.saturating_add(n as u64);
    }
    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((size, hex))
}

impl FileTransfer for Remote {
    fn capabilities(&self) -> TransferCapabilities {
        match self.shared.advertised(&self.instance) {
            Some(reply) => reply
                .transfer
                .map(frame_bounded)
                .unwrap_or_else(unsupported_capabilities),
            None => frame_bounded(default_native_capabilities()),
        }
    }

    fn configured_capabilities(
        &self,
    ) -> sw_kernel_types::EffectFuture<'_, Result<TransferCapabilities, ProviderError>> {
        Box::pin(async move {
            let reply = if let Some(reply) = self.shared.advertised(&self.instance) {
                reply
            } else {
                let clock = self.shared.clock(&self.instance);
                let budget = crate::availability::CallBudget::for_session(
                    None,
                    crate::limit::READ_WAIT,
                    clock.as_ref(),
                );
                self.shared
                    .configured_link(
                        &self.instance,
                        method::CONFIGURE,
                        &Class::Read,
                        None,
                        (clock.as_ref(), &budget),
                    )
                    .await?;
                // A detach or concurrent rebuild cannot authorise publication.
                self.shared.advertised(&self.instance).ok_or_else(|| {
                    crate::remote::not_running(
                        &Action::EXEC,
                        "the transfer provider changed during configuration",
                    )
                })?
            };
            reply.transfer.map(frame_bounded).ok_or_else(|| {
                ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_UNSUPPORTED,
                    format!("instance {} did not configure file transfer", self.instance),
                )
                .into()
            })
        })
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(self.send(
            Class::Read,
            Self::request(
                method::TRANSFER_STAT,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        mut request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        request.length = request.length.min(MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES);
        Box::pin(async move {
            let wire: FileTransferReply<WireDownloadRangeReply> = self
                .send(
                    Class::Read,
                    Self::request(
                        method::TRANSFER_DOWNLOAD_RANGE,
                        json!({"op": WireOp::from(op), "request": request}),
                    ),
                )
                .await?;
            Ok(decode_download_reply(wire))
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        if request.data.len() as u64 > MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES {
            let machine = request.machine;
            return Box::pin(async move {
                Err(ProviderRefusal::new(
                    transfer::reason::SW_BROKER_BODY_LIMIT,
                    format!(
                        "staged chunk exceeds bundle frame-safe limit of {MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES} bytes"
                    ),
                )
                .action(Action::EXEC)
                .resource(machine)
                .into())
            });
        }
        let wire = WireStageWriteRequest::from(request);
        Box::pin(self.send(
            Self::write(op, Action::EXEC),
            Self::request(
                method::TRANSFER_STAGE_WRITE,
                json!({"op": WireOp::from(op), "request": wire}),
            ),
        ))
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(self.send(
            Self::write(op, Action::EXEC),
            Self::request(
                method::TRANSFER_COMMIT_STAGED,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(self.send(
            Self::write(op, Action::EXEC),
            Self::request(
                method::TRANSFER_ABORT_STAGED,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn upload_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: UploadFileRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(async move {
            let expected_sha = normalize_sha256_hex(&request.expected_sha256, &request.machine)?;
            let (handle, xfer) = self.handle(&request.local_path, Direction::Upload);
            let wire = WireStageWriteRequest {
                machine: request.machine.clone(),
                stage_id: request.stage_id.clone(),
                path: request.path.clone(),
                offset: 0,
                data: Bytes(Vec::new()),
                upload_handle: Some(handle),
                upload_len: Some(request.expected_size),
            };
            let mut rpc = Self::request(
                method::TRANSFER_STAGE_WRITE,
                json!({"op": WireOp::from(op), "request": wire}),
            );
            rpc.transfers.push(xfer);
            let reply: FileTransferReply<StageWriteReply> =
                match self.send(Self::write(op, Action::EXEC), rpc).await {
                    Ok(reply) => reply,
                    Err(err) => {
                        let skip_abort = matches!(
                            &err,
                            ProviderError::Refused(r)
                                if r.reason == transfer::reason::SW_TRANSFER_UNSUPPORTED
                                    || r.reason == transfer::reason::SW_TRANSFER_PATH_UNSAFE
                        );
                        if !skip_abort {
                            let _ = self
                                .abort_staged_file(
                                    op,
                                    AbortStagedRequest {
                                        machine: request.machine,
                                        stage_id: request.stage_id,
                                        path: request.path,
                                    },
                                )
                                .await;
                        }
                        return Err(err);
                    }
                };
            let written = match reply {
                FileTransferReply::NotRunning(state) => {
                    return Ok(FileTransferReply::NotRunning(state));
                }
                FileTransferReply::Ok(w) => w,
            };
            let integrity_err = |msg: String| -> ProviderError {
                ProviderRefusal::new(transfer::reason::SW_TRANSFER_INTEGRITY, msg)
                    .action(Action::EXEC)
                    .resource(request.machine.clone())
                    .into()
            };
            if written.bytes_written != request.expected_size {
                let _ = self
                    .abort_staged_file(
                        op,
                        AbortStagedRequest {
                            machine: request.machine.clone(),
                            stage_id: request.stage_id.clone(),
                            path: request.path.clone(),
                        },
                    )
                    .await;
                return Err(integrity_err(format!(
                    "streamed upload wrote {} bytes, expected {}",
                    written.bytes_written, request.expected_size
                )));
            }
            if !written.chunk_sha256.is_empty() {
                let got_sha = match normalize_sha256_hex(&written.chunk_sha256, &request.machine) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = self
                            .abort_staged_file(
                                op,
                                AbortStagedRequest {
                                    machine: request.machine.clone(),
                                    stage_id: request.stage_id.clone(),
                                    path: request.path.clone(),
                                },
                            )
                            .await;
                        return Err(e);
                    }
                };
                if got_sha != expected_sha {
                    let _ = self
                        .abort_staged_file(
                            op,
                            AbortStagedRequest {
                                machine: request.machine.clone(),
                                stage_id: request.stage_id.clone(),
                                path: request.path.clone(),
                            },
                        )
                        .await;
                    return Err(integrity_err(format!(
                        "streamed upload SHA-256 mismatch: expected {expected_sha}, got {got_sha}"
                    )));
                }
            }
            if request.stage_only {
                return Ok(FileTransferReply::Ok(CommitStagedReply {
                    size: request.expected_size,
                    sha256: expected_sha,
                    mode: request.mode,
                }));
            }
            match self
                .commit_staged_file(
                    op,
                    CommitStagedRequest {
                        machine: request.machine.clone(),
                        stage_id: request.stage_id.clone(),
                        path: request.path.clone(),
                        expected_size: request.expected_size,
                        expected_sha256: expected_sha,
                        mode: request.mode,
                    },
                )
                .await
            {
                Ok(committed) => Ok(committed),
                Err(err) => {
                    let _ = self
                        .abort_staged_file(
                            op,
                            AbortStagedRequest {
                                machine: request.machine,
                                stage_id: request.stage_id,
                                path: request.path,
                            },
                        )
                        .await;
                    Err(err)
                }
            }
        })
    }

    fn download_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadFileRequest,
    ) -> TransferFuture<'a, DownloadFileReply> {
        Box::pin(async move {
            let (handle, xfer) = self.handle(&request.local_path, Direction::Download);
            let wire_req = WireDownloadRangeRequest {
                machine: request.machine.clone(),
                path: request.path.clone(),
                offset: 0,
                length: request.max_bytes.unwrap_or(0),
                download_handle: Some(handle),
                max_bytes: request.max_bytes,
            };
            let mut rpc = Self::request(
                method::TRANSFER_DOWNLOAD_RANGE,
                json!({"op": WireOp::from(op), "request": wire_req}),
            );
            rpc.transfers.push(xfer);
            let reply: FileTransferReply<WireDownloadRangeReply> =
                self.send(Class::Read, rpc).await?;
            let wire = match reply {
                FileTransferReply::NotRunning(state) => {
                    return Ok(FileTransferReply::NotRunning(state));
                }
                FileTransferReply::Ok(w) => w,
            };
            let integrity_err = |msg: String| -> ProviderError {
                ProviderRefusal::new(transfer::reason::SW_TRANSFER_INTEGRITY, msg)
                    .action(Action::EXEC)
                    .resource(request.machine.clone())
                    .into()
            };
            if !wire.eof {
                return Err(integrity_err(format!(
                    "streamed download of {:?} did not report eof",
                    request.path
                )));
            }
            let (actual_size, actual_sha256) =
                stream_hash_file(&request.local_path, &request.machine)?;
            if let Some(max) = request.max_bytes
                && actual_size > max
            {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_BROKER_BODY_LIMIT,
                    format!("streamed download wrote {actual_size} bytes exceeding limit {max}"),
                )
                .action(Action::EXEC)
                .resource(request.machine)
                .into());
            }
            if actual_size != wire.total_size {
                return Err(integrity_err(format!(
                    "streamed download wrote {actual_size} bytes, provider reported {}",
                    wire.total_size
                )));
            }
            if !wire.chunk_sha256.is_empty() {
                let expected_sha = normalize_sha256_hex(&wire.chunk_sha256, &request.machine)?;
                if expected_sha != actual_sha256 {
                    return Err(integrity_err(format!(
                        "streamed download SHA-256 mismatch: expected {expected_sha}, got {actual_sha256}"
                    )));
                }
            }
            Ok(FileTransferReply::Ok(DownloadFileReply {
                size: actual_size,
                sha256: actual_sha256,
                mode: wire.mode,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::NetworkScope;

    #[test]
    fn cold_stdio_caps_match_the_sdk_and_unreadable_replies_fail_closed() {
        let sdk = json!({
            "read_range": true, "write_range": true, "immutable_read": false,
            "source_digest": true, "staging": true, "atomic_file_replace": true,
            "atomic_tree_swap": false, "conditional_commit": false, "durable_resume": false,
            "guest_companion": false, "binary_stream": false, "sparse_extents": false,
            "max_request_bytes": 524288, "max_response_bytes": 524288, "max_parallel": 1,
            "network_scope": "existing_control_only"
        });
        let caps = parse_configure_caps(&sdk).expect("SDK reply");
        assert_eq!(caps, default_native_capabilities());
        assert_eq!(caps.network_scope, NetworkScope::ExistingControlOnly);
        for (field, bad) in [
            ("atomic_file_replace", json!("yes")),
            ("max_request_bytes", json!(0)),
            ("max_response_bytes", json!(-1)),
            ("max_parallel", json!(65536)),
            ("max_parallel", json!(0)),
            ("network_scope", json!("unknown")),
        ] {
            let mut malformed = sdk.clone();
            malformed[field] = bad;
            assert!(parse_configure_caps(&malformed).is_err(), "{field}");
        }
        assert!(parse_configure_caps(&json!({"atomic_file_replace":false})).is_err());
    }

    #[test]
    fn frame_bounded_preserves_binary_stream_and_optional_wire_fields_stay_absent() {
        let mut caps = default_native_capabilities();
        caps.binary_stream = true;
        caps.max_request_bytes = 64 * 1024 * 1024;
        caps.max_response_bytes = 64 * 1024 * 1024;
        let bounded = frame_bounded(caps);
        assert!(bounded.binary_stream);
        assert_eq!(
            bounded.max_request_bytes,
            MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES
        );
        assert_eq!(
            bounded.max_response_bytes,
            MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES
        );

        let plain_write = serde_json::to_value(WireStageWriteRequest::from(StageWriteRequest {
            machine: "m".into(),
            stage_id: "s".into(),
            path: "p".into(),
            offset: 0,
            data: b"hi".to_vec(),
        }))
        .unwrap();
        assert!(plain_write.get("upload_handle").is_none());
        assert!(plain_write.get("upload_len").is_none());

        let stream_write = WireStageWriteRequest {
            machine: "m".into(),
            stage_id: "s".into(),
            path: "p".into(),
            offset: 0,
            data: Bytes(Vec::new()),
            upload_handle: Some("forge-transfer:1".into()),
            upload_len: Some(4096),
        };
        let encoded = serde_json::to_string(&stream_write).unwrap();
        let back: WireStageWriteRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(back, stream_write);

        let plain_dl = serde_json::to_value(WireDownloadRangeRequest {
            machine: "m".into(),
            path: "p".into(),
            offset: 0,
            length: 512,
            download_handle: None,
            max_bytes: None,
        })
        .unwrap();
        assert!(plain_dl.get("download_handle").is_none());
        assert!(plain_dl.get("max_bytes").is_none());
    }

    mod streaming_tests {
        use super::*;
        use crate::frame::Conn;
        use crate::limit::Limit;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};
        use sw_compute::{InstanceId, MachineState, sha256_hex};
        use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        fn test_op() -> OperationContext {
            let now: jiff::Timestamp = "2026-12-15T12:00:00Z".parse().unwrap();
            OperationContext::unleased(
                OperationId::from_parts(now, 1),
                DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
                CapabilityName::new("machine.transfer.v1").unwrap(),
                None,
            )
        }

        fn temp_file_path(label: &str) -> std::path::PathBuf {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let dir = std::env::temp_dir().join(format!(
                "sw-remote-xfer-{label}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            dir.join("payload.bin")
        }

        async fn attach_mock(
            handler: impl Fn(&str, Value) -> Value + Send + 'static,
        ) -> (Arc<dyn FileTransfer>, tokio::task::JoinHandle<()>) {
            let member = json!({
                "kind": "k",
                "verbs": ["inventory"],
                "constraints": {"architectures": ["amd64"], "isolation": "container", "persistence": "persistent", "allocation": "allocate", "hosts": []},
                "class": "evidence_only",
                "file_transfer": true,
            });
            let schema = sw_kernel_types::SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
            let sess = crate::remote::Session::new(
                crate::role::Provider::read("k", &member, schema).unwrap(),
                crate::remote::Forbidden::default(),
            );
            let id = InstanceId::new("inst-1").unwrap();
            let factory = sess.factory();
            let inst = (factory.build)(
                &factory,
                &sw_compute::InstanceConfig {
                    id: id.clone(),
                    kind: factory.kind.clone(),
                    configuration: json!({}),
                },
                &sw_compute::Deps::clock(Arc::new(sw_compute::ManualClock::new(
                    jiff::Timestamp::UNIX_EPOCH,
                ))),
            )
            .unwrap();
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let (our_r, our_w) = tokio::io::split(ours);
            let (conn, _inbox) = Conn::open(BufReader::new(our_r), our_w);
            let (their_r, mut their_w) = tokio::io::split(theirs);
            let task = tokio::spawn(async move {
                let mut reader = BufReader::new(their_r);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let frame: Value = serde_json::from_str(&line).unwrap();
                    let req_id = frame["id"].as_i64().unwrap();
                    let m = frame["method"].as_str().unwrap();
                    let result = if m == method::CONFIGURE {
                        json!({
                            "file_transfer": {
                                "read_range": true, "write_range": true, "immutable_read": false,
                                "source_digest": true, "staging": true, "atomic_file_replace": true,
                                "atomic_tree_swap": false, "conditional_commit": false,
                                "durable_resume": false, "guest_companion": false,
                                "binary_stream": true, "sparse_extents": false,
                                "max_request_bytes": 524288, "max_response_bytes": 524288,
                                "max_parallel": 1, "network_scope": "existing_control_only"
                            }
                        })
                    } else {
                        handler(m, frame["params"].clone())
                    };
                    let reply = json!({"jsonrpc": "2.0", "id": req_id, "result": result});
                    let mut raw = serde_json::to_string(&reply).unwrap();
                    raw.push('\n');
                    if their_w.write_all(raw.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = their_w.flush().await;
                    line.clear();
                }
            });
            sess.attach(conn, Arc::new(Limit::new(4)), "gen-1".into(), None)
                .await
                .unwrap();
            (inst.file_transfer.expect("file_transfer"), task)
        }

        #[tokio::test]
        async fn upload_file_streams_commits_handles_not_running_and_aborts_on_integrity_mismatch()
        {
            let payload = b"streamed-upload-bytes";
            let sha = sha256_hex(payload);
            let local = temp_file_path("up");
            std::fs::write(&local, payload).unwrap();
            let op = test_op();

            // 1. Success + commit.
            let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let seen_h = Arc::clone(&seen);
            let sha_h = sha.clone();
            let (remote, task) = attach_mock(move |m, params| {
                seen_h.lock().unwrap().push(m.to_owned());
                if m == method::TRANSFER_STAGE_WRITE {
                    let req = &params["request"];
                    assert!(
                        req["upload_handle"]
                            .as_str()
                            .unwrap()
                            .starts_with("forge-transfer:")
                    );
                    assert_eq!(req["upload_len"].as_u64(), Some(payload.len() as u64));
                    assert_eq!(req["data"].as_str(), Some(""));
                    json!({"Ok": {"bytes_written": payload.len(), "chunk_sha256": sha_h}})
                } else if m == method::TRANSFER_COMMIT_STAGED {
                    json!({"Ok": {"size": payload.len(), "sha256": sha_h, "mode": 0o644}})
                } else {
                    panic!("unexpected method {m}");
                }
            })
            .await;
            let reply = remote
                .upload_file(
                    &op,
                    UploadFileRequest {
                        machine: "vm-1".into(),
                        stage_id: "tx_1".into(),
                        path: "dist/app.bin".into(),
                        local_path: local.clone(),
                        expected_size: payload.len() as u64,
                        expected_sha256: sha.clone(),
                        mode: 0o644,
                        stage_only: false,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                reply,
                FileTransferReply::Ok(CommitStagedReply {
                    size: payload.len() as u64,
                    sha256: sha.clone(),
                    mode: 0o644,
                })
            );
            assert_eq!(
                *seen.lock().unwrap(),
                vec![method::TRANSFER_STAGE_WRITE, method::TRANSFER_COMMIT_STAGED]
            );
            task.abort();

            // 2. NotRunning propagates cleanly.
            let (remote, task) =
                attach_mock(|_, _| json!({"NotRunning": MachineState::Stopped})).await;
            let reply = remote
                .upload_file(
                    &op,
                    UploadFileRequest {
                        machine: "vm-1".into(),
                        stage_id: "tx_nr".into(),
                        path: "dist/app.bin".into(),
                        local_path: local.clone(),
                        expected_size: payload.len() as u64,
                        expected_sha256: sha.clone(),
                        mode: 0o644,
                        stage_only: false,
                    },
                )
                .await
                .unwrap();
            assert_eq!(reply, FileTransferReply::NotRunning(MachineState::Stopped));
            task.abort();

            // 3. SHA-256 mismatch aborts staged file and fails closed with SW_TRANSFER_INTEGRITY.
            let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let aborted_h = Arc::clone(&aborted);
            let (remote, task) = attach_mock(move |m, _| {
                if m == method::TRANSFER_STAGE_WRITE {
                    json!({"Ok": {"bytes_written": payload.len(), "chunk_sha256": "0".repeat(64)}})
                } else if m == method::TRANSFER_ABORT_STAGED {
                    aborted_h.store(true, Ordering::SeqCst);
                    json!({"Ok": null})
                } else {
                    panic!("unexpected method {m}");
                }
            })
            .await;
            let err = remote
                .upload_file(
                    &op,
                    UploadFileRequest {
                        machine: "vm-1".into(),
                        stage_id: "tx_bad".into(),
                        path: "dist/app.bin".into(),
                        local_path: local.clone(),
                        expected_size: payload.len() as u64,
                        expected_sha256: sha,
                        mode: 0o644,
                        stage_only: false,
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProviderError::Refused(ref r) if r.reason == transfer::reason::SW_TRANSFER_INTEGRITY),
                "{err:?}"
            );
            assert!(aborted.load(Ordering::SeqCst), "must abort staged file");
            task.abort();
            let _ = std::fs::remove_dir_all(local.parent().unwrap());
        }

        #[tokio::test]
        async fn download_file_verifies_disk_digest_size_and_not_running() {
            let payload = b"streamed-download-payload";
            let sha = sha256_hex(payload);
            let local = temp_file_path("dl");
            std::fs::write(&local, payload).unwrap();
            let op = test_op();

            // 1. Success with empty wire data (streamed straight to disk).
            let sha_h = sha.clone();
            let (remote, task) = attach_mock(move |m, params| {
                assert_eq!(m, method::TRANSFER_DOWNLOAD_RANGE);
                let req = &params["request"];
                assert!(
                    req["download_handle"]
                        .as_str()
                        .unwrap()
                        .starts_with("forge-transfer:")
                );
                assert_eq!(req["max_bytes"].as_u64(), Some(4096));
                json!({
                    "Ok": {
                        "data": "",
                        "offset": 0,
                        "total_size": payload.len(),
                        "eof": true,
                        "chunk_sha256": sha_h
                    }
                })
            })
            .await;
            let reply = remote
                .download_file(
                    &op,
                    DownloadFileRequest {
                        machine: "vm-1".into(),
                        path: "dist/out.bin".into(),
                        local_path: local.clone(),
                        max_bytes: Some(4096),
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                reply,
                FileTransferReply::Ok(DownloadFileReply {
                    size: payload.len() as u64,
                    sha256: sha.clone(),
                    mode: None,
                })
            );
            task.abort();

            // 2. NotRunning.
            let (remote, task) =
                attach_mock(|_, _| json!({"NotRunning": MachineState::Stopped})).await;
            let reply = remote
                .download_file(
                    &op,
                    DownloadFileRequest {
                        machine: "vm-1".into(),
                        path: "dist/out.bin".into(),
                        local_path: local.clone(),
                        max_bytes: None,
                    },
                )
                .await
                .unwrap();
            assert_eq!(reply, FileTransferReply::NotRunning(MachineState::Stopped));
            task.abort();

            // 3. Digest mismatch fails closed with SW_TRANSFER_INTEGRITY.
            let (remote, task) = attach_mock(move |_, _| {
                json!({
                    "Ok": {
                        "data": "",
                        "offset": 0,
                        "total_size": payload.len(),
                        "eof": true,
                        "chunk_sha256": "f".repeat(64)
                    }
                })
            })
            .await;
            let err = remote
                .download_file(
                    &op,
                    DownloadFileRequest {
                        machine: "vm-1".into(),
                        path: "dist/out.bin".into(),
                        local_path: local.clone(),
                        max_bytes: None,
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProviderError::Refused(ref r) if r.reason == transfer::reason::SW_TRANSFER_INTEGRITY),
                "{err:?}"
            );
            task.abort();
            let _ = std::fs::remove_dir_all(local.parent().unwrap());
        }
    }
}
