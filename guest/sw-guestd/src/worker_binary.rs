//! Call dispatch (`CALL` and `CALL_BIN`) for the workspace worker.

use crate::exec_warm::{self, Cancel, Login};
use crate::{fs_cas, fs_meta, fs_patch, fs_read, fs_search, fs_transfer};
use sw_guest_protocol::jsonw::DecodeError;
use sw_guest_protocol::v2::{self, CALL_BIN, RESULT, RESULT_BIN};
use sw_guest_protocol::wire::{
    CasApplyReq, CasManifestReq, CasMissingReq, CasPutBinMeta, CasPutReq, ExecRequest, ListRequest,
    PatchRequest, Problem, ReadRequest, SearchRequest, StatRequest, TransferAbortReq,
    TransferCommitReq, TransferReadReq, TransferStageWriteBinMeta, TransferStageWriteReq,
    TransferStatReq, Wire,
};

fn params<T: Wire>(value: sw_guest_protocol::json::Value) -> Result<T, Problem> {
    T::decode(value).map_err(|DecodeError(message)| Problem::new("invalid_params", message))
}

fn dispatch_binary(home: &str, data: &[u8]) -> Result<(u8, Vec<u8>), Problem> {
    let (call, raw) =
        v2::decode_binary_call(data).map_err(|e| Problem::new("invalid_call", e.0))?;
    match call.method.as_str() {
        "cas.put" => {
            let meta = params::<CasPutBinMeta>(call.params)?;
            fs_cas::put_bytes(home, &meta.root, &meta.digest, raw).map(|r| (RESULT, r.encode()))
        }
        "transfer.stage_write" => {
            let meta = params::<TransferStageWriteBinMeta>(call.params)?;
            fs_transfer::stage_write_bytes(
                home,
                &meta.root,
                &meta.path,
                &meta.stage_id,
                meta.offset,
                raw,
            )
            .map(|r| (RESULT, r.encode()))
        }
        "transfer.read" => {
            if !raw.is_empty() {
                return Err(Problem::new(
                    "invalid_params",
                    "transfer.read does not accept a request binary payload",
                ));
            }
            let req = params::<TransferReadReq>(call.params)?;
            let (meta, bytes) = fs_transfer::read_bytes(home, &req)?;
            let envelope = v2::encode_binary_envelope(&meta.encode(), &bytes)
                .map_err(|e| Problem::new("reply_too_large", e.to_string()))?;
            Ok((RESULT_BIN, envelope))
        }
        other => Err(Problem::new(
            "unknown_method",
            format!("the worker does not serve binary {other:?}"),
        )),
    }
}

/// Runs one call (`CALL` or `CALL_BIN`): its reply frame kind and bytes, or why it failed.
pub(crate) fn dispatch_with_kind(
    login: &Login,
    kind: u8,
    data: &[u8],
    cancel: &Cancel,
) -> Result<(u8, Vec<u8>), Problem> {
    let home = login.home.as_str();
    if kind == CALL_BIN {
        return dispatch_binary(home, data);
    }
    let call = v2::decode_call(data).map_err(|e| Problem::new("invalid_call", e.0))?;
    let body = match call.method.as_str() {
        "fs.read" => {
            fs_read::handle(home, &params::<ReadRequest>(call.params)?).map(|r| r.encode())
        }
        "fs.patch" => fs_patch::handle(home, &params::<PatchRequest>(call.params)?, cancel)
            .map(|r| r.encode()),
        "fs.search" => fs_search::handle(
            home,
            &login.path,
            login.rg.as_deref(),
            &params::<SearchRequest>(call.params)?,
        )
        .map(|r| r.encode()),
        "fs.stat" => fs_meta::stat(home, &params::<StatRequest>(call.params)?).map(|r| r.encode()),
        "fs.list" => fs_meta::list(home, &params::<ListRequest>(call.params)?).map(|r| r.encode()),
        "transfer.stat" => {
            fs_transfer::stat(home, &params::<TransferStatReq>(call.params)?).map(|r| r.encode())
        }
        "transfer.read" => {
            fs_transfer::read(home, &params::<TransferReadReq>(call.params)?).map(|r| r.encode())
        }
        "transfer.stage_write" => {
            fs_transfer::stage_write(home, &params::<TransferStageWriteReq>(call.params)?)
                .map(|r| r.encode())
        }
        "transfer.commit" => fs_transfer::commit(home, &params::<TransferCommitReq>(call.params)?)
            .map(|r| r.encode()),
        "transfer.abort" => {
            fs_transfer::abort(home, &params::<TransferAbortReq>(call.params)?).map(|r| r.encode())
        }
        "cas.manifest" => {
            fs_cas::manifest(home, &params::<CasManifestReq>(call.params)?).map(|r| r.encode())
        }
        "cas.missing" => {
            fs_cas::missing(home, &params::<CasMissingReq>(call.params)?).map(|r| r.encode())
        }
        "cas.put" => fs_cas::put(home, &params::<CasPutReq>(call.params)?).map(|r| r.encode()),
        "cas.apply" => {
            fs_cas::apply(home, &params::<CasApplyReq>(call.params)?).map(|r| r.encode())
        }
        "exec.warm" => exec_warm::handle(login, &params::<ExecRequest>(call.params)?, cancel)
            .map(|r| r.encode()),
        other => Err(Problem::new(
            "unknown_method",
            format!("the worker does not serve {other:?}"),
        )),
    }?;
    Ok((RESULT, body))
}
