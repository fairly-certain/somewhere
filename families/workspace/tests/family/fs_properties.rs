//! Property tests for patch hunk preservation (CRLF/LF/no-EOL), `expected_sha256`
//! guards, multi-edit atomicity, and rollback over `MemoryFs` + `sw-family-workspace`.

use crate::common::fs::{MemoryFs, sha};
use crate::fs::{rig, scoped};

use proptest::prelude::*;
use serde_json::json;
use sw_compute::workspace_fs::{EditOp, PatchEdit, PatchRequest};
use sw_compute::{GuestPath, OperationContext, RunDir, WorkspaceFs, WorkspaceFsReply};
use sw_family_workspace::{PATCH, REVERT};
use sw_kernel::{CapabilityName, DaemonIdentity, OperationId};

fn op_ctx() -> OperationContext {
    let now = "2026-11-08T09:00:00Z".parse().expect("ts");
    OperationContext::unleased(
        OperationId::from_parts(now, 1),
        DaemonIdentity::alone("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().expect("id")),
        CapabilityName::new(PATCH).expect("cap"),
        None,
    )
}

fn build_doc(lines: &[String], crlf: bool, trailing_eol: bool) -> String {
    let sep = if crlf { "\r\n" } else { "\n" };
    let mut out = lines.join(sep);
    if trailing_eol && !lines.is_empty() {
        out.push_str(sep);
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn patch_preserves_untouched_lines_crlf_and_missing_trailing_newline(
        prefix_lines in proptest::collection::vec("[a-z0-9 ]{1,16}", 1..=5),
        suffix_lines in proptest::collection::vec("[a-z0-9 ]{1,16}", 1..=5),
        crlf in any::<bool>(),
        trailing_eol in any::<bool>(),
        new_mid in "[A-Z0-9_]{1,12}",
    ) {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let marker = "__UNIQUE_TARGET_LINE__".to_owned();
            let mut all_lines = prefix_lines.clone();
            all_lines.push(marker.clone());
            all_lines.extend(suffix_lines.clone());
            let doc = build_doc(&all_lines, crlf, trailing_eol);

            let fs = MemoryFs::with(&[("src/doc.txt", &doc), ("src/other.txt", "untouched\r\n")]);
            let before_other = fs.lock().files.get("src/other.txt").cloned();
            let digest = sha(doc.as_bytes());
            let target_line_no = (prefix_lines.len() + 1) as u64;
            let eol = if crlf { "\r\n" } else { "\n" };

            // 1. ReplaceExact preserves surrounding CRLF/LF and missing trailing newline byte-for-byte.
            let req = PatchRequest {
                machine: "int-9313".into(),
                root: RunDir::UnderHome(GuestPath::new("stack/app").unwrap()),
                edits: vec![PatchEdit {
                    path: "src/doc.txt".into(),
                    expected_sha256: Some(digest.clone()),
                    op: EditOp::ReplaceExact {
                        target: marker.clone(),
                        replacement: new_mid.clone(),
                        expected_matches: Some(1),
                        replace_all: false,
                    },
                }],
                return_before_bytes_limit: Some(64 << 10),
                fsync: false,
                timeout: jiff::SignedDuration::from_secs(10),
            };
            let WorkspaceFsReply::Ok(reply) = fs.patch(&op_ctx(), req).await.unwrap() else {
                panic!("expected Ok");
            };
            assert!(reply.applied);
            let mut expected_lines = prefix_lines.clone();
            expected_lines.push(new_mid.clone());
            expected_lines.extend(suffix_lines.clone());
            let expected_doc = build_doc(&expected_lines, crlf, trailing_eol);
            assert_eq!(fs.file("src/doc.txt").as_deref(), Some(expected_doc.as_str()));
            assert_eq!(fs.lock().files.get("src/other.txt").cloned(), before_other);

            // 2. ReplaceRange on the same line preserves untouched prefix/suffix lines byte-for-byte.
            let new_digest = sha(expected_doc.as_bytes());
            let req_range = PatchRequest {
                machine: "int-9313".into(),
                root: RunDir::UnderHome(GuestPath::new("stack/app").unwrap()),
                edits: vec![PatchEdit {
                    path: "src/doc.txt".into(),
                    expected_sha256: Some(new_digest),
                    op: EditOp::ReplaceRange {
                        start_line: target_line_no,
                        end_line: target_line_no,
                        replacement: format!("RANGE_{new_mid}{eol}"),
                    },
                }],
                return_before_bytes_limit: Some(64 << 10),
                fsync: false,
                timeout: jiff::SignedDuration::from_secs(10),
            };
            let WorkspaceFsReply::Ok(range_reply) = fs.patch(&op_ctx(), req_range).await.unwrap() else {
                panic!("expected Ok");
            };
            assert!(range_reply.applied);
            let mut expected_range_lines = prefix_lines;
            expected_range_lines.push(format!("RANGE_{new_mid}"));
            expected_range_lines.extend(suffix_lines);
            let expected_range_doc = build_doc(&expected_range_lines, crlf, trailing_eol);
            assert_eq!(fs.file("src/doc.txt").as_deref(), Some(expected_range_doc.as_str()));
        });
    }

    #[test]
    fn mismatched_sha256_and_multi_edit_failures_leave_workspace_byte_for_byte_identical(
        a_content in "[a-z\r\n]{4,32}",
        b_content in "[a-z\r\n]{4,32}",
        bad_digest in "sha256:[0-9a-f]{64}",
        new_file_content in "[A-Z]{4,16}",
    ) {
        prop_assume!(bad_digest != sha(b_content.as_bytes()));
        prop_assume!(bad_digest != sha(a_content.as_bytes()));
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let fs = MemoryFs::with(&[
                ("src/a.txt", &a_content),
                ("src/b.txt", &b_content),
            ]);
            let snapshot_before = fs.lock().files.clone();

            // Multi-edit batch: edit 0 creates a new file, edit 1 updates src/a.txt with valid sha,
            // edit 2 fails on mismatched expected_sha256 for src/b.txt. Nothing may mutate!
            let req = PatchRequest {
                machine: "int-9313".into(),
                root: RunDir::UnderHome(GuestPath::new("stack/app").unwrap()),
                edits: vec![
                    PatchEdit {
                        path: "src/created.txt".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: new_file_content.into_bytes(),
                            create_parents: true,
                            overwrite: false,
                        },
                    },
                    PatchEdit {
                        path: "src/a.txt".into(),
                        expected_sha256: Some(sha(a_content.as_bytes())),
                        op: EditOp::WriteFile {
                            content: b"mutated".to_vec(),
                            create_parents: false,
                            overwrite: true,
                        },
                    },
                    PatchEdit {
                        path: "src/b.txt".into(),
                        expected_sha256: Some(bad_digest),
                        op: EditOp::WriteFile {
                            content: b"never".to_vec(),
                            create_parents: false,
                            overwrite: true,
                        },
                    },
                ],
                return_before_bytes_limit: Some(64 << 10),
                fsync: false,
                timeout: jiff::SignedDuration::from_secs(10),
            };
            let WorkspaceFsReply::Ok(reply) = fs.patch(&op_ctx(), req).await.unwrap() else {
                panic!("expected Ok reply with PatchProblem");
            };
            assert!(!reply.applied);
            assert!(reply.touched.is_empty());
            assert_eq!(reply.error.as_ref().map(|p| p.code.as_str()), Some("stale_digest"));
            assert_eq!(fs.lock().files, snapshot_before);
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_patch_revert_and_verify_rollback_preserve_bytes_across_crlf_and_no_eol() {
    let cases = [
        ("alpha\r\nbeta\r\ngamma", "beta", "BETA_2"),
        ("one\ntwo\nthree\n", "two", "TWO_2"),
        ("single_line_no_eol", "line", "LINE"),
    ];
    for (idx, (initial, target, repl)) in cases.into_iter().enumerate() {
        let rig = rig().await;
        rig.fs
            .lock()
            .files
            .insert("src/prop.txt".into(), initial.as_bytes().to_vec());
        let before = rig.fs.lock().files.clone();
        let digest = sha(initial.as_bytes());

        // 1. Mismatched digest refuses via workspace.patch.v1 without mutating anything.
        let bad = rig
            .submit(
                &format!("bad-sha-{idx}"),
                PATCH,
                scoped(json!({"edits": [
                    {"path": "src/new.txt", "op": "write_file", "content": "x\n"},
                    {"path": "src/prop.txt", "op": "replace_exact", "expected_sha256": sha(b"wrong"), "target": target, "replacement": repl},
                ]})),
            )
            .await;
        let _ = rig.refused(bad).await;
        assert_eq!(rig.fs.lock().files, before);

        // 2. Failing verify with revert_on_verify_failure rolls back all files byte-for-byte.
        let fail_verify = rig
            .submit(
                &format!("verify-rb-{idx}"),
                PATCH,
                scoped(json!({
                    "edits": [
                        {"path": "src/prop.txt", "op": "replace_exact", "expected_sha256": digest, "target": target, "replacement": repl},
                        {"path": "src/created.txt", "op": "write_file", "content": "temp\n"},
                        {"path": "src/gone.txt", "op": "delete_file"},
                    ],
                    "verify": [{"command": ["false"]}],
                    "revert_on_verify_failure": true,
                })),
            )
            .await;
        let out = rig.succeeded(fail_verify).await;
        assert_eq!(out["reverted"], json!(true));
        assert_eq!(rig.fs.lock().files, before);

        // 3. Committed patch + workspace.revert.v1 restores all files byte-for-byte.
        let ok_patch = rig
            .submit(
                &format!("ok-patch-{idx}"),
                PATCH,
                scoped(json!({
                    "edits": [
                        {"path": "src/prop.txt", "op": "replace_exact", "expected_sha256": digest, "target": target, "replacement": repl},
                        {"path": "src/created.txt", "op": "write_file", "content": "temp\n"},
                        {"path": "src/gone.txt", "op": "delete_file"},
                    ],
                })),
            )
            .await;
        rig.succeeded(ok_patch).await;
        assert_ne!(rig.fs.lock().files, before);

        let rev = rig
            .submit(
                &format!("ok-revert-{idx}"),
                REVERT,
                scoped(json!({"operation": ok_patch.to_string()})),
            )
            .await;
        rig.succeeded(rev).await;
        assert_eq!(rig.fs.lock().files, before);
    }
}
