//! The published Bundle Protocol 2 frame corpus (`contract/bp2/frames.json`): each frame is
//! one JSON-RPC 2.0 document, and its parameters and answer decode as the real wire and
//! dispatch types of its method, every `WireOp`/`WireLookup` passes `.context()` key
//! verification, and `deps.http` body chunks arrive before the `deps.http` result frame.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sw_bundle::frame::RpcError;
use sw_bundle::ingress_wire::{
    IngressExposeWireRequest, IngressExposeWireResponse, IngressInspectWireRequest,
    IngressInspectWireResponse, IngressLookupWireRequest, IngressLookupWireResponse,
    IngressRevokeWireRequest, IngressRevokeWireResponse, IngressVerifyWireRequest,
    IngressVerifyWireResponse,
};
use sw_bundle::wire::{
    Asked, Bytes, CodeBranchRequest, CodeBranchResponse, CodeChangesRequest, CodeChangesResponse,
    CodeLookupRequest, CodeLookupResponse, CodePipelinesRequest, CodePipelinesResponse,
    CodeProposeRequest, CodeProposeResponse, CodeResolveRequest, CodeResolveResponse,
    HostCursorAckRequest, HostCursorAckResponse, HostCursorReadRequest, HostCursorReadResponse,
    HostInvokeRequest, HostInvokeResponse, HostViewRequest, Method, Part, RegistryLookupRequest,
    RegistryLookupResponse, RegistryObserveRequest, RegistryObserveResponse,
    RegistryPublishRequest, RegistryPublishResponse, RegistryResolveRequest,
    RegistryResolveResponse, TicketLinkRequest, TicketLinkResponse, TicketLookupRequest,
    TicketLookupResponse, TicketReadRequest, TicketReadResponse, TicketResolveRequest,
    TicketResolveResponse, TicketSearchRequest, TicketSearchResponse, WireClock, WireDisposition,
    WireHttp, WireHttpAnswer, WireLookup, WireOp, WireRan,
};
use sw_compute::{
    AbortStagedRequest, AllocationReceipt, AllocationRequest, CaptureReceipt, CaptureRequest,
    CommitStagedReply, CommitStagedRequest, DownloadRangeRequest, ExportedCapture,
    FileTransferReply, ImportedCapture, InventoryPage, InventoryQuery, PreviewAccess,
    ProviderEconomics, ReadinessReading, RunRequest, StageWriteReply, TransferStatReply,
    TransferStatRequest, TransitionReceipt, TransitionRequest,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireStageWriteRequestFixture {
    #[expect(dead_code, reason = "validates wire field presence")]
    machine: String,
    #[expect(dead_code, reason = "validates wire field presence")]
    stage_id: String,
    #[expect(dead_code, reason = "validates wire field presence")]
    path: String,
    #[expect(dead_code, reason = "validates wire field presence")]
    offset: u64,
    #[expect(dead_code, reason = "validates base64 wire payload")]
    data: Bytes,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDownloadRangeReplyFixture {
    #[expect(dead_code, reason = "validates base64 wire payload")]
    data: Bytes,
    #[expect(dead_code, reason = "validates wire field presence")]
    offset: u64,
    #[expect(dead_code, reason = "validates wire field presence")]
    total_size: u64,
    #[expect(dead_code, reason = "validates wire field presence")]
    eof: bool,
    #[expect(dead_code, reason = "validates wire field presence")]
    chunk_sha256: String,
}

fn decodes<T: DeserializeOwned>(what: &str, value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{what}: {e}: {value}"))
}

fn checked_op(what: &str, params: &Value) -> WireOp {
    let op: WireOp = decodes(&format!("{what}.op"), &params["op"]);
    op.clone()
        .context()
        .unwrap_or_else(|e| panic!("{what}.op.context(): {e}"));
    op
}

fn check_request_params(
    method: Method,
    id: Option<i64>,
    params: &Value,
    validated_ops: &mut usize,
    http_ids: &mut BTreeSet<i64>,
    http_chunks_before: &mut BTreeSet<i64>,
    http_answered: &BTreeSet<i64>,
) {
    let name = method.name();
    if params.get("clock").is_some() {
        let _: WireClock = decodes("clock", &params["clock"]);
    }
    match method {
        Method::Hello => {
            assert!(
                params.pointer("/protocol/min").is_some_and(Value::is_i64)
                    && params.pointer("/protocol/max").is_some_and(Value::is_i64),
                "hello params missing protocol bounds: {params}"
            );
        }
        Method::Probe
        | Method::EconomicsObserve
        | Method::Cancel
        | Method::Ask
        | Method::Invoke => {}
        Method::InstanceConfigure => {
            assert!(
                params["instance"].is_string(),
                "instance.configure.instance"
            );
            assert!(
                params.get("configuration").is_some(),
                "instance.configure.configuration"
            );
        }
        Method::InventoryObserve => {
            let _: InventoryQuery = decodes("inventory.observe.query", &params["query"]);
        }
        Method::AllocatorApply => {
            let op = checked_op(name, params);
            *validated_ops += 1;
            let req: AllocationRequest = decodes("allocator.apply.request", &params["request"]);
            let req_gen = match &req {
                AllocationRequest::Delete { generation, .. } => Some(generation),
                AllocationRequest::Create { .. } => None,
            };
            op.check_expected_generation(req_gen)
                .expect("allocator.apply expected_generation");
        }
        Method::Lookup => {
            let at: WireLookup = decodes("lookup.at", &params["at"]);
            at.context().expect("lookup.at.context()");
            *validated_ops += 1;
            let _: Asked = decodes("lookup", params);
        }
        Method::LifecycleTransition => {
            let op = checked_op(name, params);
            *validated_ops += 1;
            let req: TransitionRequest =
                decodes("lifecycle.transition.request", &params["request"]);
            op.check_expected_generation(req.generation.as_ref())
                .expect("lifecycle.transition expected_generation");
        }
        Method::LifecycleAdopt => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: String = decodes("lifecycle.adopt.resource", &params["resource"]);
        }
        Method::ExecutorRun => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: RunRequest = decodes("executor.run.request", &params["request"]);
            if let Some(stream) = params.get("stdin_stream") {
                assert!(
                    stream.is_string(),
                    "stdin_stream must be a string: {stream}"
                );
            }
        }
        Method::ReadyCheck => {
            let _: String = decodes("ready.check.step", &params["step"]);
        }
        Method::DepsHttp => {
            assert!(params["call"].is_i64(), "deps.http.call");
            assert!(params["instance"].is_string(), "deps.http.instance");
            let _: WireHttp = decodes("deps.http.request", &params["request"]);
            if let Some(req_id) = id {
                http_ids.insert(req_id);
            }
        }
        Method::StreamChunk => {
            let part: Part = decodes("stream.chunk", params);
            if let Some(call) = part.call
                && http_ids.contains(&call)
            {
                assert!(
                    !http_answered.contains(&call),
                    "deps.http stream.chunk for call {call} arrived AFTER deps.http result response"
                );
                http_chunks_before.insert(call);
            }
        }
        Method::CapturesApply => {
            let op = checked_op(name, params);
            *validated_ops += 1;
            let req: CaptureRequest = decodes("captures.apply.request", &params["request"]);
            let req_gen = match &req {
                CaptureRequest::Capture { generation, .. } => generation.as_ref(),
                CaptureRequest::Restore { .. } | CaptureRequest::Retire { .. } => None,
            };
            op.check_expected_generation(req_gen)
                .expect("captures.apply expected_generation");
        }
        Method::CapturesExport => {
            checked_op(name, params);
            *validated_ops += 1;
            assert!(params.get("capture").is_some(), "captures.export.capture");
            let _: String = decodes("captures.export.into", &params["into"]);
        }
        Method::CapturesImport => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: String = decodes("captures.import.from", &params["from"]);
        }
        Method::TransferStat => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: TransferStatRequest = decodes("transfer.stat.request", &params["request"]);
        }
        Method::TransferDownloadRange => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: DownloadRangeRequest =
                decodes("transfer.download_range.request", &params["request"]);
        }
        Method::TransferStageWriteRange => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: WireStageWriteRequestFixture =
                decodes("transfer.stage_write_range.request", &params["request"]);
        }
        Method::TransferCommitStaged => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: CommitStagedRequest =
                decodes("transfer.commit_staged.request", &params["request"]);
        }
        Method::TransferAbortStaged => {
            checked_op(name, params);
            *validated_ops += 1;
            let _: AbortStagedRequest =
                decodes("transfer.abort_staged.request", &params["request"]);
        }
        Method::PreviewResolve => {
            let _: String = decodes("preview.resolve.machine", &params["machine"]);
            let _: u16 = decodes("preview.resolve.port", &params["port"]);
        }
        Method::TicketResolve => {
            let _: TicketResolveRequest = decodes(name, params);
        }
        Method::TicketRead => {
            let _: TicketReadRequest = decodes(name, params);
        }
        Method::TicketSearch => {
            let _: TicketSearchRequest = decodes(name, params);
        }
        Method::TicketLink => {
            let _: TicketLinkRequest = decodes(name, params);
        }
        Method::TicketLookup => {
            let _: TicketLookupRequest = decodes(name, params);
        }
        Method::CodeResolve => {
            let _: CodeResolveRequest = decodes(name, params);
        }
        Method::CodeBranch => {
            let _: CodeBranchRequest = decodes(name, params);
        }
        Method::CodePropose => {
            let _: CodeProposeRequest = decodes(name, params);
        }
        Method::CodeChanges => {
            let _: CodeChangesRequest = decodes(name, params);
        }
        Method::CodePipelines => {
            let _: CodePipelinesRequest = decodes(name, params);
        }
        Method::CodeLookup => {
            let _: CodeLookupRequest = decodes(name, params);
        }
        Method::RegistryResolve => {
            let _: RegistryResolveRequest = decodes(name, params);
        }
        Method::RegistryObserve => {
            let _: RegistryObserveRequest = decodes(name, params);
        }
        Method::RegistryPublish => {
            let _: RegistryPublishRequest = decodes(name, params);
        }
        Method::RegistryPublishPart => {
            let _: Part = decodes(name, params);
        }
        Method::RegistryLookup => {
            let _: RegistryLookupRequest = decodes(name, params);
        }
        Method::IngressInspect => {
            let _: IngressInspectWireRequest = decodes(name, params);
        }
        Method::IngressExpose => {
            let _: IngressExposeWireRequest = decodes(name, params);
        }
        Method::IngressVerify => {
            let _: IngressVerifyWireRequest = decodes(name, params);
        }
        Method::IngressRevoke => {
            let _: IngressRevokeWireRequest = decodes(name, params);
        }
        Method::IngressLookup => {
            let _: IngressLookupWireRequest = decodes(name, params);
        }
        Method::HostView => {
            let _: HostViewRequest = decodes(name, params);
        }
        Method::HostInvoke => {
            let _: HostInvokeRequest = decodes(name, params);
        }
        Method::HostCursorRead => {
            let _: HostCursorReadRequest = decodes(name, params);
        }
        Method::HostCursorAck => {
            let _: HostCursorAckRequest = decodes(name, params);
        }
    }
}

fn check_response_result(
    method: Method,
    id: i64,
    result: &Value,
    http_ids: &BTreeSet<i64>,
    http_chunks_before: &BTreeSet<i64>,
    http_answered: &mut BTreeSet<i64>,
) {
    let asked = method.name();
    match method {
        Method::Probe => {
            assert_eq!(result["ready"], true, "probe.result.ready");
        }
        Method::InventoryObserve => {
            let _: InventoryPage = decodes("inventory.observe.result", result);
        }
        Method::AllocatorApply => {
            let _: AllocationReceipt = decodes("allocator.apply.result", result);
        }
        Method::Lookup => {
            let _: WireDisposition = decodes("lookup.result", result);
        }
        Method::LifecycleTransition => {
            let _: TransitionReceipt = decodes("lifecycle.transition.result", result);
        }
        Method::LifecycleAdopt | Method::InstanceConfigure => {
            assert!(
                result.as_object().is_some_and(serde_json::Map::is_empty),
                "{asked} result must be empty object: {result}"
            );
        }
        Method::ExecutorRun => {
            let _: WireRan = decodes("executor.run.result", result);
        }
        Method::ReadyCheck => {
            let _: ReadinessReading = decodes("ready.check.result", result);
        }
        Method::EconomicsObserve => {
            let _: ProviderEconomics = decodes("economics.observe.result", result);
        }
        Method::DepsHttp => {
            let _: WireHttpAnswer = decodes("deps.http.result", result);
            assert!(
                http_ids.contains(&id) && http_chunks_before.contains(&id),
                "deps.http call {id} result must follow its stream.chunk body notification"
            );
            http_answered.insert(id);
        }
        Method::CapturesApply => {
            let _: CaptureReceipt = decodes("captures.apply.result", result);
        }
        Method::CapturesExport => {
            let _: ExportedCapture = decodes("captures.export.result", result);
        }
        Method::CapturesImport => {
            let _: ImportedCapture = decodes("captures.import.result", result);
        }
        Method::TransferStat => {
            let _: FileTransferReply<TransferStatReply> = decodes("transfer.stat.result", result);
        }
        Method::TransferDownloadRange => {
            let _: FileTransferReply<WireDownloadRangeReplyFixture> =
                decodes("transfer.download_range.result", result);
        }
        Method::TransferStageWriteRange => {
            let _: FileTransferReply<StageWriteReply> =
                decodes("transfer.stage_write_range.result", result);
        }
        Method::TransferCommitStaged => {
            let _: FileTransferReply<CommitStagedReply> =
                decodes("transfer.commit_staged.result", result);
        }
        Method::TransferAbortStaged => {
            let _: FileTransferReply<()> = decodes("transfer.abort_staged.result", result);
        }
        Method::PreviewResolve => {
            let _: PreviewAccess = decodes("preview.resolve.result", result);
        }
        Method::TicketResolve => {
            let _: TicketResolveResponse = decodes(asked, result);
        }
        Method::TicketRead => {
            let _: TicketReadResponse = decodes(asked, result);
        }
        Method::TicketSearch => {
            let _: TicketSearchResponse = decodes(asked, result);
        }
        Method::TicketLink => {
            let _: TicketLinkResponse = decodes(asked, result);
        }
        Method::TicketLookup => {
            let _: TicketLookupResponse = decodes(asked, result);
        }
        Method::CodeResolve => {
            let _: CodeResolveResponse = decodes(asked, result);
        }
        Method::CodeBranch => {
            let _: CodeBranchResponse = decodes(asked, result);
        }
        Method::CodePropose => {
            let _: CodeProposeResponse = decodes(asked, result);
        }
        Method::CodeChanges => {
            let _: CodeChangesResponse = decodes(asked, result);
        }
        Method::CodePipelines => {
            let _: CodePipelinesResponse = decodes(asked, result);
        }
        Method::CodeLookup => {
            let _: CodeLookupResponse = decodes(asked, result);
        }
        Method::RegistryResolve => {
            let _: RegistryResolveResponse = decodes(asked, result);
        }
        Method::RegistryObserve => {
            let _: RegistryObserveResponse = decodes(asked, result);
        }
        Method::RegistryPublish => {
            let _: RegistryPublishResponse = decodes(asked, result);
        }
        Method::RegistryLookup => {
            let _: RegistryLookupResponse = decodes(asked, result);
        }
        Method::IngressInspect => {
            let _: IngressInspectWireResponse = decodes(asked, result);
        }
        Method::IngressExpose => {
            let _: IngressExposeWireResponse = decodes(asked, result);
        }
        Method::IngressVerify => {
            let _: IngressVerifyWireResponse = decodes(asked, result);
        }
        Method::IngressRevoke => {
            let _: IngressRevokeWireResponse = decodes(asked, result);
        }
        Method::IngressLookup => {
            let _: IngressLookupWireResponse = decodes(asked, result);
        }
        Method::HostView => {
            assert!(result["rows"].is_array(), "host.view.result.rows");
        }
        Method::HostInvoke => {
            let _: HostInvokeResponse = decodes(asked, result);
        }
        Method::HostCursorRead => {
            let _: HostCursorReadResponse = decodes(asked, result);
        }
        Method::HostCursorAck => {
            let _: HostCursorAckResponse = decodes(asked, result);
        }
        Method::Hello
        | Method::Ask
        | Method::Invoke
        | Method::Cancel
        | Method::StreamChunk
        | Method::RegistryPublishPart => {}
    }
}

#[test]
fn every_frame_of_the_fixture_decodes_as_its_methods_wire_types() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/bp2/frames.json"),
    )
    .expect("the published BP2 frames corpus");
    let fixture: Value = serde_json::from_str(&text).expect("JSON");
    let frames = fixture["frames"].as_array().expect("frames");
    let mut methods = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut validated_ops = 0usize;
    let mut http_ids = BTreeSet::new();
    let mut http_chunks_before = BTreeSet::new();
    let mut http_answered = BTreeSet::new();

    for entry in frames {
        let frame = &entry["frame"];
        assert_eq!(frame["jsonrpc"], "2.0", "{frame}");
        let line = serde_json::to_string(frame).expect("a line");
        assert!(
            !line.contains('\n')
                && !line.contains('\r')
                && line.len() < sw_bundle::frame::MAX_FRAME
        );
        if let Some(name) = frame["method"].as_str() {
            let method = Method::of(name).unwrap_or_else(|| panic!("unknown BP2 method {name:?}"));
            seen.insert(name.to_owned());
            let id = frame["id"].as_i64();
            if let Some(req_id) = id {
                methods.insert(req_id, method);
            }
            check_request_params(
                method,
                id,
                &frame["params"],
                &mut validated_ops,
                &mut http_ids,
                &mut http_chunks_before,
                &http_answered,
            );
            continue;
        }
        let id = frame["id"].as_i64().expect("response id");
        let asked = *methods
            .get(&id)
            .unwrap_or_else(|| panic!("response id {id} has no matching request"));
        assert_eq!(
            frame.get("result").is_some(),
            frame.get("error").is_none(),
            "response must have exactly one of result/error: {frame}"
        );
        if let Some(error) = frame.get("error") {
            let _: RpcError = decodes("error", error);
            continue;
        }
        check_response_result(
            asked,
            id,
            &frame["result"],
            &http_ids,
            &http_chunks_before,
            &mut http_answered,
        );
    }

    assert!(
        validated_ops >= 13,
        "expected >= 13 WireOp/WireLookup context checks, got {validated_ops}"
    );
    assert!(
        !http_answered.is_empty(),
        "expected deps.http response ordering check to execute"
    );
    let expected: BTreeSet<String> = Method::ALL.iter().map(|m| m.name().to_owned()).collect();
    assert_eq!(seen, expected, "frames.json must match Method::ALL exactly");
}
