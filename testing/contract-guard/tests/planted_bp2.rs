//! Planted mutation tests for `sw-contract-guard` BP2 rules `P1`–`P6`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: copies minimal BP2 fixture tree into a tempdir and mutates one invariant"
)]

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};
use sw_contract_guard::Severity;
use sw_contract_guard::bp2::{self, compute_corpus_digest};

const REPO_FILES: &[&str] = &[
    "contract/openapi.yaml",
    "contract/bp2/index.json",
    "contract/bp2/frames.json",
    "contract/bp2/reasons.json",
    "contract/bp2/metadata.json",
    "contract/bp2/manifest.json",
    "contract/bp2/wire.md",
    "daemon/bundle/src/method.rs",
    "daemon/bundle/src/frame.rs",
    "daemon/bundle/src/wire.rs",
    "core/compute/src/error.rs",
    "core/compute/src/transfer.rs",
    "families/machines/src/idle/lease.rs",
];

fn copy_bp2_fixture() -> tempfile::TempDir {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tmp = tempfile::tempdir().expect("tempdir");
    for rel in REPO_FILES {
        let dst = tmp.path().join(rel);
        std::fs::create_dir_all(dst.parent().expect("parent")).expect("mkdir");
        std::fs::copy(src_root.join(rel), &dst).unwrap_or_else(|e| panic!("copy {rel}: {e}"));
    }
    tmp
}

fn recompute_index(root: &Path) {
    let bp2 = root.join("contract/bp2");
    let frames: Value =
        serde_json::from_str(&std::fs::read_to_string(bp2.join("frames.json")).expect("frames"))
            .expect("json");
    let mut index: Value =
        serde_json::from_str(&std::fs::read_to_string(bp2.join("index.json")).expect("index"))
            .expect("json");
    let files: Vec<String> = index["files"]
        .as_array()
        .expect("files")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    index["digest"] = json!(compute_corpus_digest(&bp2, &files).expect("digest"));
    index["frames"] = json!(frames["frames"].as_array().expect("frames").len());
    std::fs::write(
        bp2.join("index.json"),
        serde_json::to_string_pretty(&index).expect("ser"),
    )
    .expect("write index");
}

fn bp2_error_rules(root: &Path) -> BTreeSet<String> {
    let findings = bp2::check(root).expect("run bp2 check");
    findings
        .iter()
        .filter(|f| f.severity == Severity::Error && f.rule.starts_with('P'))
        .map(|f| f.rule.clone())
        .collect()
}

fn set(rules: &[&str]) -> BTreeSet<String> {
    rules.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn bp2_clean_fixture_passes_p1_through_p6() {
    let dir = copy_bp2_fixture();
    assert_eq!(bp2_error_rules(dir.path()), set(&[]));
}

#[test]
fn p1_missing_method_frame_fails() {
    let dir = copy_bp2_fixture();
    let path = dir.path().join("contract/bp2/frames.json");
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    doc["frames"]
        .as_array_mut()
        .unwrap()
        .retain(|e| e["frame"]["method"] != "preview.resolve");
    std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
    recompute_index(dir.path());
    assert_eq!(bp2_error_rules(dir.path()), set(&["P1"]));
}

#[test]
fn p2_bad_digest_and_result_error_collision_fail() {
    let dir = copy_bp2_fixture();
    let index_path = dir.path().join("contract/bp2/index.json");
    let mut index: Value =
        serde_json::from_str(&std::fs::read_to_string(&index_path).unwrap()).unwrap();
    index["digest"] =
        json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    std::fs::write(&index_path, serde_json::to_string(&index).unwrap()).unwrap();
    assert_eq!(bp2_error_rules(dir.path()), set(&["P2"]));

    let dir2 = copy_bp2_fixture();
    let frames_path = dir2.path().join("contract/bp2/frames.json");
    let mut frames: Value =
        serde_json::from_str(&std::fs::read_to_string(&frames_path).unwrap()).unwrap();
    frames["frames"].as_array_mut().unwrap().push(json!({
        "from": "process",
        "frame": {"jsonrpc": "2.0", "id": 999, "result": {}, "error": {"code": -32000, "message": "x"}}
    }));
    std::fs::write(&frames_path, serde_json::to_string(&frames).unwrap()).unwrap();
    recompute_index(dir2.path());
    assert_eq!(bp2_error_rules(dir2.path()), set(&["P2"]));
}

#[test]
fn p3_flat_provider_field_in_error_data_fails() {
    let dir = copy_bp2_fixture();
    let frames_path = dir.path().join("contract/bp2/frames.json");
    let mut frames: Value =
        serde_json::from_str(&std::fs::read_to_string(&frames_path).unwrap()).unwrap();
    let err_frame = frames["frames"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["frame"]["error"]["data"].is_object())
        .expect("error frame");
    err_frame["frame"]["error"]["data"]["action"] = json!("create");
    std::fs::write(&frames_path, serde_json::to_string(&frames).unwrap()).unwrap();
    recompute_index(dir.path());
    assert_eq!(bp2_error_rules(dir.path()), set(&["P3"]));
}

#[test]
fn p4_stale_or_missing_reason_fails() {
    let dir = copy_bp2_fixture();
    let reasons_path = dir.path().join("contract/bp2/reasons.json");
    let mut doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&reasons_path).unwrap()).unwrap();
    doc["reasons"].as_array_mut().unwrap().pop();
    std::fs::write(&reasons_path, serde_json::to_string(&doc).unwrap()).unwrap();
    recompute_index(dir.path());
    assert_eq!(bp2_error_rules(dir.path()), set(&["P4"]));
}

#[test]
fn p5_unknown_metadata_key_and_bare_sw_ttl_fail() {
    let dir = copy_bp2_fixture();
    let rust_file = dir.path().join("daemon/bundle/src/planted.rs");
    std::fs::write(&rust_file, "pub const BAD: &str = \"sw.ttl\";\n").unwrap();
    assert_eq!(bp2_error_rules(dir.path()), set(&["P5"]));

    let dir2 = copy_bp2_fixture();
    let ts_file = dir2.path().join("clients/ts/src/planted.ts");
    std::fs::create_dir_all(ts_file.parent().unwrap()).unwrap();
    std::fs::write(&ts_file, "export const K = \"sw.unlisted_key\";\n").unwrap();
    assert_eq!(bp2_error_rules(dir2.path()), set(&["P5"]));
}

#[test]
fn p6_compute_manifest_with_ingress_actuator_or_bad_digest_fails() {
    let dir = copy_bp2_fixture();
    let path = dir.path().join("contract/bp2/manifest.json");
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    doc["manifests"]["compute"]["caps"]
        .as_array_mut()
        .unwrap()
        .push(json!("ingress_actuator"));
    std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();
    recompute_index(dir.path());
    assert_eq!(bp2_error_rules(dir.path()), set(&["P6"]));

    let dir2 = copy_bp2_fixture();
    let path2 = dir2.path().join("contract/bp2/manifest.json");
    let mut doc2: Value = serde_json::from_str(&std::fs::read_to_string(&path2).unwrap()).unwrap();
    doc2["manifests"]["ticket"]["unknown_field"] = json!(true);
    std::fs::write(&path2, serde_json::to_string(&doc2).unwrap()).unwrap();
    recompute_index(dir2.path());
    assert_eq!(bp2_error_rules(dir2.path()), set(&["P6"]));
}

#[test]
fn p3_invalid_error_detail_code_fails() {
    for bad_code in ["outcome_unknown", "bogus"] {
        let dir = copy_bp2_fixture();
        let frames_path = dir.path().join("contract/bp2/frames.json");
        let mut frames: Value =
            serde_json::from_str(&std::fs::read_to_string(&frames_path).unwrap()).unwrap();
        let err_frame = frames["frames"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e["frame"]["error"]["data"].is_object())
            .expect("error frame");
        err_frame["frame"]["error"]["data"]["code"] = json!(bad_code);
        std::fs::write(&frames_path, serde_json::to_string(&frames).unwrap()).unwrap();
        recompute_index(dir.path());
        assert_eq!(
            bp2_error_rules(dir.path()),
            set(&["P3"]),
            "expected P3 to reject error.data.code={bad_code:?}"
        );
    }
}

#[test]
fn p4_error_frame_with_unlisted_reason_fails() {
    let dir = copy_bp2_fixture();
    let frames_path = dir.path().join("contract/bp2/frames.json");
    let mut frames: Value =
        serde_json::from_str(&std::fs::read_to_string(&frames_path).unwrap()).unwrap();
    let err_frame = frames["frames"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["frame"]["error"]["data"].is_object())
        .expect("error frame");
    err_frame["frame"]["error"]["data"]["reason"] = json!("SW_NOT_IN_REASONS_JSON");
    std::fs::write(&frames_path, serde_json::to_string(&frames).unwrap()).unwrap();
    recompute_index(dir.path());
    assert_eq!(bp2_error_rules(dir.path()), set(&["P4"]));
}

#[test]
fn p5_mismatched_sw_ttl_mode_values_fail() {
    let dir = copy_bp2_fixture();
    let meta_path = dir.path().join("contract/bp2/metadata.json");
    let mut meta: Value =
        serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
    let entry = meta["keys"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e["key"] == "sw.ttl_mode")
        .expect("sw.ttl_mode");
    entry["values"] = json!(["idle", "absolute"]);
    std::fs::write(&meta_path, serde_json::to_string(&meta).unwrap()).unwrap();
    recompute_index(dir.path());
    assert_eq!(bp2_error_rules(dir.path()), set(&["P5"]));
}
