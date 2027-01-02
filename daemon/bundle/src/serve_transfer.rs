//! Process-side dispatch for Protocol 2 `transfer.*` RPCs onto [`sw_compute::FileTransfer`].

use std::path::Path;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, Factory, Instance, ProviderError, ProviderRefusal,
    TransferStatRequest, reason, transfer as compute_transfer,
};

use crate::role::{self, Role};
use crate::wire::{self, WireOp, method};
use crate::wire_transfer::{
    WireDownloadRangeRequest, WireStageWriteRequest, encode_download_reply,
};

/// Writes `manifest.json` and `schemas.json` of the kind's bundle into `dir`.
pub fn write_manifest(factory: &Factory, role: &Role, dir: &Path) -> Result<(), String> {
    let (manifest, schemas) = role::manifest(factory, role);
    let pretty = |v: &Value| serde_json::to_string_pretty(v).map(|t| t + "\n");
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let manifest = pretty(&manifest).map_err(|e| e.to_string())?;
    let schemas = pretty(&json!(schemas)).map_err(|e| e.to_string())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): a provider process writes its manifest for the bundle"
    )]
    std::fs::write(dir.join("manifest.json"), manifest).map_err(|e| e.to_string())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): a provider process writes its schemas for the bundle"
    )]
    std::fs::write(dir.join("schemas.json"), schemas).map_err(|e| e.to_string())
}

fn param<T: DeserializeOwned>(params: &Value, name: &str) -> Result<T, ProviderError> {
    serde_json::from_value(params.get(name).cloned().unwrap_or(Value::Null))
        .map_err(|e| wire::protocol_error(format!("the request's {name}: {e}")))
}

fn encode(v: Result<Value, serde_json::Error>) -> Result<Value, ProviderError> {
    v.map_err(|e| wire::protocol_error(format!("the answer does not encode: {e}")))
}

pub(crate) async fn dispatch(
    instance: &Instance,
    method_name: &str,
    params: &Value,
) -> Result<Value, ProviderError> {
    let transfer = instance.file_transfer.as_ref().ok_or_else(|| {
        ProviderError::from(ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            format!("the {} instance serves no file_transfer", instance.id),
        ))
    })?;
    let op = param::<WireOp>(params, "op")?.context()?;
    match method_name {
        method::TRANSFER_STAT => {
            let request: TransferStatRequest = param(params, "request")?;
            encode(serde_json::to_value(
                transfer.stat_file(&op, request).await?,
            ))
        }
        method::TRANSFER_DOWNLOAD_RANGE => {
            let request: WireDownloadRangeRequest = param(params, "request")?;
            if request.download_handle.is_some() {
                return Err(ProviderRefusal::new(
                    compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                    "streaming download handles are not supported by this bundle process",
                )
                .into());
            }
            let reply = transfer.download_range(&op, request.into()).await?;
            encode(serde_json::to_value(encode_download_reply(reply)))
        }
        method::TRANSFER_STAGE_WRITE => {
            let request: WireStageWriteRequest = param(params, "request")?;
            if request.upload_handle.is_some() {
                return Err(ProviderRefusal::new(
                    compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                    "streaming upload handles are not supported by this bundle process",
                )
                .into());
            }
            encode(serde_json::to_value(
                transfer.stage_write_range(&op, request.into()).await?,
            ))
        }
        method::TRANSFER_COMMIT_STAGED => {
            let request: CommitStagedRequest = param(params, "request")?;
            encode(serde_json::to_value(
                transfer.commit_staged_file(&op, request).await?,
            ))
        }
        method::TRANSFER_ABORT_STAGED => {
            let request: AbortStagedRequest = param(params, "request")?;
            encode(serde_json::to_value(
                transfer.abort_staged_file(&op, request).await?,
            ))
        }
        other => Err(wire::protocol_error(format!(
            "{other} is not a transfer method this process serves"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sw_compute::{
        CommitStagedReply, DownloadRangeReply, DownloadRangeRequest, FileTransfer,
        FileTransferReply, InstanceId, OperationContext, StageWriteReply, StageWriteRequest,
        TransferCapabilities, TransferFuture, TransferStatReply, sha256_hex,
    };
    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId, SchemaDoc};

    #[derive(Debug)]
    struct SpyFt {
        stage_writes: Arc<AtomicUsize>,
        download_ranges: Arc<AtomicUsize>,
    }

    impl FileTransfer for SpyFt {
        fn capabilities(&self) -> TransferCapabilities {
            TransferCapabilities::bounded_exec_baseline(1)
        }
        fn stat_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            _req: TransferStatRequest,
        ) -> TransferFuture<'a, TransferStatReply> {
            Box::pin(async { unreachable!() })
        }
        fn download_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: DownloadRangeRequest,
        ) -> TransferFuture<'a, DownloadRangeReply> {
            self.download_ranges.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let data = b"chunk".to_vec();
                Ok(FileTransferReply::Ok(DownloadRangeReply {
                    chunk_sha256: sha256_hex(&data),
                    eof: true,
                    total_size: data.len() as u64,
                    offset: req.offset,
                    data,
                }))
            })
        }
        fn stage_write_range<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: StageWriteRequest,
        ) -> TransferFuture<'a, StageWriteReply> {
            self.stage_writes.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                Ok(FileTransferReply::Ok(StageWriteReply {
                    bytes_written: req.data.len() as u64,
                    chunk_sha256: sha256_hex(&req.data),
                }))
            })
        }
        fn commit_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            _req: CommitStagedRequest,
        ) -> TransferFuture<'a, CommitStagedReply> {
            Box::pin(async { unreachable!() })
        }
        fn abort_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            _req: AbortStagedRequest,
        ) -> TransferFuture<'a, ()> {
            Box::pin(async { unreachable!() })
        }
    }

    fn test_instance(ft: Arc<dyn FileTransfer>) -> Instance {
        let factory = Factory {
            kind: sw_compute::ProviderKind::new("test").unwrap(),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            verbs: std::collections::BTreeSet::new(),
            constraints: sw_compute::Constraints {
                architectures: Vec::new(),
                isolation: sw_compute::Isolation::Container,
                persistence: sw_compute::Persistence::Persistent,
                allocation: sw_compute::Allocation::Allocate,
                hosts: Vec::new(),
                max_memory_mib: None,
                channel: false,
            },
            class: sw_kernel_types::ProviderClass::EvidenceOnly,
            build: Arc::new(|_, _, _| unreachable!()),
        };
        let mut inst = Instance::new(InstanceId::new("inst-1").unwrap(), &factory);
        inst.file_transfer = Some(ft);
        inst
    }

    fn test_wire_op() -> WireOp {
        let now: jiff::Timestamp = "2026-12-15T12:00:00Z".parse().unwrap();
        WireOp::from(&OperationContext::unleased(
            OperationId::from_parts(now, 1),
            DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
            CapabilityName::new("machine.transfer.v1").unwrap(),
            None,
        ))
    }

    #[tokio::test]
    async fn dispatch_refuses_streaming_handles_with_unsupported_and_forwards_plain_requests() {
        let stage_writes = Arc::new(AtomicUsize::new(0));
        let download_ranges = Arc::new(AtomicUsize::new(0));
        let inst = test_instance(Arc::new(SpyFt {
            stage_writes: Arc::clone(&stage_writes),
            download_ranges: Arc::clone(&download_ranges),
        }));
        let op = test_wire_op();

        let err = dispatch(
            &inst,
            method::TRANSFER_STAGE_WRITE,
            &json!({
                "op": op,
                "request": {
                    "machine": "vm-1",
                    "stage_id": "tx_1",
                    "path": "out.bin",
                    "offset": 0,
                    "data": "",
                    "upload_handle": "forge-transfer:1",
                    "upload_len": 4096
                }
            }),
        )
        .await
        .expect_err("upload_handle must be refused");
        assert!(
            matches!(err, ProviderError::Refused(ref r) if r.reason == compute_transfer::reason::SW_TRANSFER_UNSUPPORTED),
            "{err:?}"
        );
        assert_eq!(stage_writes.load(Ordering::Acquire), 0);

        let err = dispatch(
            &inst,
            method::TRANSFER_DOWNLOAD_RANGE,
            &json!({
                "op": op,
                "request": {
                    "machine": "vm-1",
                    "path": "out.bin",
                    "offset": 0,
                    "length": 4096,
                    "download_handle": "forge-transfer:2",
                    "max_bytes": 4096
                }
            }),
        )
        .await
        .expect_err("download_handle must be refused");
        assert!(
            matches!(err, ProviderError::Refused(ref r) if r.reason == compute_transfer::reason::SW_TRANSFER_UNSUPPORTED),
            "{err:?}"
        );
        assert_eq!(download_ranges.load(Ordering::Acquire), 0);

        // Plain non-streaming requests continue to dispatch normally.
        let ok_write = dispatch(
            &inst,
            method::TRANSFER_STAGE_WRITE,
            &json!({
                "op": op,
                "request": {
                    "machine": "vm-1",
                    "stage_id": "tx_2",
                    "path": "out.bin",
                    "offset": 0,
                    "data": "aGk="
                }
            }),
        )
        .await
        .expect("plain stage_write succeeds");
        assert_eq!(ok_write["Ok"]["bytes_written"], 2);
        assert_eq!(stage_writes.load(Ordering::Acquire), 1);

        let ok_read = dispatch(
            &inst,
            method::TRANSFER_DOWNLOAD_RANGE,
            &json!({
                "op": op,
                "request": {
                    "machine": "vm-1",
                    "path": "out.bin",
                    "offset": 0,
                    "length": 16
                }
            }),
        )
        .await
        .expect("plain download_range succeeds");
        assert_eq!(ok_read["Ok"]["eof"], true);
        assert_eq!(download_ranges.load(Ordering::Acquire), 1);
    }
}
