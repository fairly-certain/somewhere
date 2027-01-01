//! Daemon-side [`sw_compute::FileTransfer`] adapter over a bundle process [`Remote`].

use serde_json::{Value, json};
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DEFAULT_EXEC_CHUNK_BYTES,
    DownloadRangeReply, DownloadRangeRequest, FileTransfer, FileTransferReply, OperationContext,
    ProviderError, ProviderRefusal, StageWriteReply, StageWriteRequest, TransferCapabilities,
    TransferFuture, TransferStatReply, TransferStatRequest, transfer,
};

use crate::remote::{Class, Remote};
use crate::wire::{WireOp, method};
use crate::wire_transfer::{
    MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES, WireDownloadRangeReply, WireStageWriteRequest,
    decode_download_reply,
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
}
