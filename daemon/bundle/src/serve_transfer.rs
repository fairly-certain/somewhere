//! Process-side dispatch for Protocol 2 `transfer.*` RPCs onto [`sw_compute::FileTransfer`].

use serde::de::DeserializeOwned;
use serde_json::Value;
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, DownloadRangeRequest, Instance, ProviderError,
    ProviderRefusal, TransferStatRequest, reason,
};

use crate::wire::{self, WireOp, method};
use crate::wire_transfer::{WireStageWriteRequest, encode_download_reply};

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
            let request: DownloadRangeRequest = param(params, "request")?;
            let reply = transfer.download_range(&op, request).await?;
            encode(serde_json::to_value(encode_download_reply(reply)))
        }
        method::TRANSFER_STAGE_WRITE => {
            let request: WireStageWriteRequest = param(params, "request")?;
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
