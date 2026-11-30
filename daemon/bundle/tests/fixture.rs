//! The fixture of host protocol 2's provider frames (`testdata/host-provider.json`): each
//! frame is one JSON-RPC 2.0 document, and its parameters and answer decode as the wire types
//! of its method, so the fixture and the protocol cannot drift apart.

use serde::de::DeserializeOwned;
use serde_json::Value;
use sw_bundle::frame::RpcError;
use sw_bundle::wire::{
    Asked, Part, WireClock, WireDisposition, WireHttp, WireHttpAnswer, WireLookup, WireOp, WireRan,
    WireStdin, method,
};
use sw_compute::{AllocationReceipt, AllocationRequest, RunRequest};

fn decodes<T: DeserializeOwned>(what: &str, value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{what}: {e}: {value}"))
}

#[test]
fn every_frame_of_the_fixture_decodes_as_its_methods_wire_types() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/host-provider.json"),
    )
    .expect("the fixture");
    let fixture: Value = serde_json::from_str(&text).expect("JSON");
    let frames = fixture["frames"].as_array().expect("frames");
    let mut methods = std::collections::BTreeMap::new();
    for entry in frames {
        let frame = &entry["frame"];
        assert_eq!(frame["jsonrpc"], "2.0", "{frame}");
        let line = serde_json::to_string(frame).expect("a line");
        assert!(!line.contains('\n') && line.len() < sw_bundle::frame::MAX_FRAME);
        if let Some(name) = frame["method"].as_str() {
            methods.insert(frame["id"].as_i64(), name.to_owned());
            let params = &frame["params"];
            if params.get("clock").is_some() {
                let _: WireClock = decodes("clock", &params["clock"]);
            }
            match name {
                method::ALLOCATE => {
                    let _: WireOp = decodes("op", &params["op"]);
                    let _: AllocationRequest = decodes("request", &params["request"]);
                }
                method::LOOKUP => {
                    let _: WireLookup = decodes("at", &params["at"]);
                    let _: Asked = decodes("lookup", params);
                }
                method::RUN => {
                    let _: WireOp = decodes("op", &params["op"]);
                    let _: RunRequest = decodes("request", &params["request"]);
                    let _: WireStdin = decodes("stdin", &params["stdin"]);
                }
                method::HTTP => {
                    let _: WireHttp = decodes("deps.http", &params["request"]);
                }
                method::OUTPUT => {
                    let _: Part = decodes("run.output", params);
                }
                _ => {}
            }
            continue;
        }
        let asked = methods
            .get(&frame["id"].as_i64())
            .cloned()
            .unwrap_or_default();
        if let Some(error) = frame.get("error") {
            let _: RpcError = decodes("error", error);
            continue;
        }
        let result = &frame["result"];
        match asked.as_str() {
            method::LOOKUP => {
                let _: WireDisposition = decodes("disposition", result);
            }
            method::HTTP => {
                let _: WireHttpAnswer = decodes("deps.http's answer", result);
            }
            method::RUN => {
                let _: WireRan = decodes("run's answer", result);
            }
            method::ALLOCATE => {
                let _: AllocationReceipt = decodes("receipt", result);
            }
            _ => {}
        }
    }
    assert!(methods.values().any(|m| m == method::LOOKUP));
}
