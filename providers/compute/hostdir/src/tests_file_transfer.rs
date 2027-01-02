use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    AbortStagedRequest, Clock, CommitStagedRequest, Deps, DownloadRangeRequest, FileTransferReply,
    InstanceConfig, InstanceId, MAX_TRANSFER_CHUNK_BYTES, MachineState, ManualClock, NetworkScope,
    OperationContext, ProviderError, ProviderKind, StageWriteRequest, TransferEntryKind,
    TransferStatRequest, download_file_streaming, reason, sha256_hex, transfer,
};

use crate::{HostdirRegistry, KIND, factory_with_registry};

fn test_clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH))
}

fn test_op() -> OperationContext {
    crate::tests::test_op()
}

fn build_instance(registry: HostdirRegistry) -> sw_compute::Instance {
    let fac = factory_with_registry(registry).expect("factory");
    let cfg = InstanceConfig {
        id: InstanceId::new("local-dirs").expect("id"),
        kind: ProviderKind::new(KIND).expect("kind"),
        configuration: json!({}),
    };
    (fac.build)(&fac, &cfg, &Deps::clock(test_clock())).expect("instance")
}

fn assert_path_unsafe<T: std::fmt::Debug>(
    res: Result<FileTransferReply<T>, ProviderError>,
    ctx: &str,
) {
    match res {
        Err(ProviderError::Refused(r)) if r.reason == transfer::reason::SW_TRANSFER_PATH_UNSAFE => {
        }
        other => panic!("expected SW_TRANSFER_PATH_UNSAFE for {ctx}, got {other:?}"),
    }
}

fn has_stage_files(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with(".sw-stage-"))
}

#[tokio::test]
async fn hostdir_wires_native_file_transfer_with_expected_capabilities() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let reg = HostdirRegistry::in_memory();
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg);

    assert!(
        inst.file_transfer.is_some(),
        "native file_transfer must be wired"
    );
    let ft = inst.file_transfer().expect("file_transfer");
    let caps = ft.capabilities();
    assert_eq!(caps.max_request_bytes, MAX_TRANSFER_CHUNK_BYTES);
    assert_eq!(caps.max_response_bytes, MAX_TRANSFER_CHUNK_BYTES);
    assert_eq!(caps.max_parallel, 4);
    assert!(caps.atomic_file_replace);
    assert!(caps.staging);
    assert!(caps.source_digest);
    assert!(caps.read_range);
    assert!(caps.write_range);
    assert!(caps.binary_stream);
    assert_eq!(caps.network_scope, NetworkScope::LocalOnly);
}

#[tokio::test]
async fn hostdir_file_transfer_refuses_outside_traversal_sensitive_and_symlink_escapes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::create_dir_all(&outside).expect("outside");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&outside_file, b"top-secret").expect("secret");
    symlink(&outside_file, repo.join("link-file")).expect("symlink file");
    symlink(&outside, repo.join("link-dir")).expect("symlink dir");

    let reg = HostdirRegistry::in_memory();
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg);
    let ft = inst.file_transfer().expect("ft");
    let op = test_op();

    let bad_paths = [
        "/etc/passwd".to_owned(),
        outside_file.display().to_string(),
        "../outside/secret.txt".to_owned(),
        "sub/../../outside/secret.txt".to_owned(),
        "link-file".to_owned(),
        "link-dir/secret.txt".to_owned(),
        ".ssh/id_rsa".to_owned(),
        ".config/somewhere/token".to_owned(),
        ".local/state/somewhere/db".to_owned(),
    ];

    for bad in bad_paths {
        let sha = sha256_hex(b"x");
        assert_path_unsafe(
            ft.stat_file(
                &op,
                TransferStatRequest {
                    machine: "app".into(),
                    path: bad.clone(),
                },
            )
            .await,
            &format!("stat {bad}"),
        );
        assert_path_unsafe(
            ft.download_range(
                &op,
                DownloadRangeRequest {
                    machine: "app".into(),
                    path: bad.clone(),
                    offset: 0,
                    length: 64,
                },
            )
            .await,
            &format!("download {bad}"),
        );
        assert_path_unsafe(
            ft.stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "app".into(),
                    stage_id: "s1".into(),
                    path: bad.clone(),
                    offset: 0,
                    data: b"x".to_vec(),
                },
            )
            .await,
            &format!("stage {bad}"),
        );
        assert_path_unsafe(
            ft.commit_staged_file(
                &op,
                CommitStagedRequest {
                    machine: "app".into(),
                    stage_id: "s1".into(),
                    path: bad.clone(),
                    expected_size: 1,
                    expected_sha256: sha,
                    mode: 0o600,
                },
            )
            .await,
            &format!("commit {bad}"),
        );
        assert_path_unsafe(
            ft.abort_staged_file(
                &op,
                AbortStagedRequest {
                    machine: "app".into(),
                    stage_id: "s1".into(),
                    path: bad.clone(),
                },
            )
            .await,
            &format!("abort {bad}"),
        );
    }

    // Confirm the outside secret file was never overwritten or touched.
    assert_eq!(
        std::fs::read(&outside_file).expect("read outside"),
        b"top-secret"
    );

    // Absolute path canonically inside enrolled root is allowed (matching HostdirWorkspaceFs).
    let canon_repo = std::fs::canonicalize(&repo).expect("canon");
    let inside_abs = canon_repo.join("ok.txt").display().to_string();
    let payload = b"confined-ok";
    let sha = sha256_hex(payload);
    ft.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "app".into(),
            stage_id: "abs1".into(),
            path: inside_abs.clone(),
            offset: 0,
            data: payload.to_vec(),
        },
    )
    .await
    .expect("stage inside abs");
    let FileTransferReply::Ok(committed) = ft
        .commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "app".into(),
                stage_id: "abs1".into(),
                path: inside_abs.clone(),
                expected_size: payload.len() as u64,
                expected_sha256: sha.clone(),
                mode: 0o644,
            },
        )
        .await
        .expect("commit inside abs")
    else {
        panic!("expected Ok");
    };
    assert_eq!(committed.sha256, sha);
    let FileTransferReply::Ok(st) = ft
        .stat_file(
            &op,
            TransferStatRequest {
                machine: "app".into(),
                path: inside_abs,
            },
        )
        .await
        .expect("stat inside abs")
    else {
        panic!("expected Ok");
    };
    assert!(st.exists);
    assert_eq!(st.size, payload.len() as u64);
    assert_eq!(st.sha256.as_deref(), Some(sha.as_str()));
}

#[tokio::test]
async fn hostdir_file_transfer_round_trip_zero_small_and_multichunk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let reg = HostdirRegistry::in_memory();
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg);
    let ft = inst.file_transfer().expect("ft");
    let op = test_op();

    // 0-byte file
    let empty_sha = sha256_hex(&[]);
    ft.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "app".into(),
            stage_id: "z0".into(),
            path: "empty.bin".into(),
            offset: 0,
            data: Vec::new(),
        },
    )
    .await
    .expect("stage empty");
    ft.commit_staged_file(
        &op,
        CommitStagedRequest {
            machine: "app".into(),
            stage_id: "z0".into(),
            path: "empty.bin".into(),
            expected_size: 0,
            expected_sha256: empty_sha.clone(),
            mode: 0o600,
        },
    )
    .await
    .expect("commit empty");
    let FileTransferReply::Ok(st) = ft
        .stat_file(
            &op,
            TransferStatRequest {
                machine: "app".into(),
                path: "empty.bin".into(),
            },
        )
        .await
        .expect("stat empty")
    else {
        panic!("expected Ok");
    };
    assert!(st.exists);
    assert_eq!(st.kind, Some(TransferEntryKind::Regular));
    assert_eq!(st.size, 0);
    assert_eq!(st.sha256.as_deref(), Some(empty_sha.as_str()));
    assert_eq!(st.mode, Some(0o600));

    let FileTransferReply::Ok(dl_empty) = ft
        .download_range(
            &op,
            DownloadRangeRequest {
                machine: "app".into(),
                path: "empty.bin".into(),
                offset: 0,
                length: 1024,
            },
        )
        .await
        .expect("dl empty")
    else {
        panic!("expected Ok");
    };
    assert!(dl_empty.data.is_empty());
    assert_eq!(dl_empty.total_size, 0);
    assert!(dl_empty.eof);

    // Multi-chunk (> 4 MiB): 5 MiB + 17 bytes
    let total = (5 * 1024 * 1024) + 17;
    let payload: Vec<u8> = (0..total).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let payload_sha = sha256_hex(&payload);
    let chunk_size = MAX_TRANSFER_CHUNK_BYTES as usize;
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + chunk_size).min(payload.len());
        let chunk = payload[offset..end].to_vec();
        let FileTransferReply::Ok(ack) = ft
            .stage_write_range(
                &op,
                StageWriteRequest {
                    machine: "app".into(),
                    stage_id: "big1".into(),
                    path: "nested/big.bin".into(),
                    offset: offset as u64,
                    data: chunk.clone(),
                },
            )
            .await
            .expect("stage chunk")
        else {
            panic!("expected Ok");
        };
        assert_eq!(ack.bytes_written, chunk.len() as u64);
        assert_eq!(ack.chunk_sha256, sha256_hex(&chunk));
        offset = end;
    }
    let FileTransferReply::Ok(committed) = ft
        .commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "app".into(),
                stage_id: "big1".into(),
                path: "nested/big.bin".into(),
                expected_size: payload.len() as u64,
                expected_sha256: payload_sha.clone(),
                mode: 0o640,
            },
        )
        .await
        .expect("commit big")
    else {
        panic!("expected Ok");
    };
    assert_eq!(committed.size, payload.len() as u64);
    assert_eq!(committed.sha256, payload_sha);
    assert_eq!(committed.mode, 0o640);
    let mode = std::fs::metadata(repo.join("nested/big.bin"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o640);
    assert!(!has_stage_files(&repo.join("nested")));

    let mut received = Vec::with_capacity(payload.len());
    let dl = download_file_streaming(
        ft.as_ref(),
        &op,
        "app",
        "nested/big.bin",
        MAX_TRANSFER_CHUNK_BYTES,
        |chunk| {
            received.extend_from_slice(chunk);
            Ok(())
        },
    )
    .await
    .expect("download big");
    assert!(matches!(dl, FileTransferReply::Ok(r) if r.sha256 == payload_sha));
    assert_eq!(received, payload);
}

#[tokio::test]
async fn hostdir_replace_file_preserves_old_on_abort_or_bad_digest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::write(repo.join("target.txt"), b"original-data").expect("write orig");

    let reg = HostdirRegistry::in_memory();
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg);
    let ft = inst.file_transfer().expect("ft");
    let op = test_op();

    // Stage then abort: original file stays untouched, stage file removed.
    ft.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "app".into(),
            stage_id: "ab1".into(),
            path: "target.txt".into(),
            offset: 0,
            data: b"aborted-data".to_vec(),
        },
    )
    .await
    .expect("stage abort");
    assert!(has_stage_files(&repo));
    ft.abort_staged_file(
        &op,
        AbortStagedRequest {
            machine: "app".into(),
            stage_id: "ab1".into(),
            path: "target.txt".into(),
        },
    )
    .await
    .expect("abort");
    assert!(!has_stage_files(&repo));
    assert_eq!(
        std::fs::read(repo.join("target.txt")).expect("read"),
        b"original-data"
    );

    // Stage then commit with wrong digest: fails SW_TRANSFER_INTEGRITY, old preserved, stage removed.
    ft.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "app".into(),
            stage_id: "bad1".into(),
            path: "target.txt".into(),
            offset: 0,
            data: b"candidate-data".to_vec(),
        },
    )
    .await
    .expect("stage bad");
    let bad_commit = ft
        .commit_staged_file(
            &op,
            CommitStagedRequest {
                machine: "app".into(),
                stage_id: "bad1".into(),
                path: "target.txt".into(),
                expected_size: 14,
                expected_sha256: "0".repeat(64),
                mode: 0o600,
            },
        )
        .await;
    assert!(
        matches!(bad_commit, Err(ProviderError::Refused(ref r)) if r.reason == transfer::reason::SW_TRANSFER_INTEGRITY),
        "expected integrity refusal, got {bad_commit:?}"
    );
    assert!(!has_stage_files(&repo));
    assert_eq!(
        std::fs::read(repo.join("target.txt")).expect("read"),
        b"original-data"
    );

    // Duplicate offset=0 conflict and non-sequential offset check.
    ft.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "app".into(),
            stage_id: "ok1".into(),
            path: "target.txt".into(),
            offset: 0,
            data: b"new-".to_vec(),
        },
    )
    .await
    .expect("stage 1");
    let dup = ft
        .stage_write_range(
            &op,
            StageWriteRequest {
                machine: "app".into(),
                stage_id: "ok1".into(),
                path: "target.txt".into(),
                offset: 0,
                data: b"dup".to_vec(),
            },
        )
        .await;
    assert!(
        matches!(dup, Err(ProviderError::Refused(ref r)) if r.reason == transfer::reason::SW_TRANSFER_CONFLICT),
        "expected conflict refusal, got {dup:?}"
    );
    let gap = ft
        .stage_write_range(
            &op,
            StageWriteRequest {
                machine: "app".into(),
                stage_id: "ok1".into(),
                path: "target.txt".into(),
                offset: 99,
                data: b"gap".to_vec(),
            },
        )
        .await;
    assert!(
        matches!(gap, Err(ProviderError::Refused(ref r)) if r.reason == transfer::reason::SW_TRANSFER_INTEGRITY),
        "expected integrity refusal on offset gap, got {gap:?}"
    );

    // Append second chunk and commit atomically.
    ft.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "app".into(),
            stage_id: "ok1".into(),
            path: "target.txt".into(),
            offset: 4,
            data: b"content".to_vec(),
        },
    )
    .await
    .expect("stage 2");
    ft.commit_staged_file(
        &op,
        CommitStagedRequest {
            machine: "app".into(),
            stage_id: "ok1".into(),
            path: "target.txt".into(),
            expected_size: 11,
            expected_sha256: sha256_hex(b"new-content"),
            mode: 0o600,
        },
    )
    .await
    .expect("commit replace");
    assert!(!has_stage_files(&repo));
    assert_eq!(
        std::fs::read(repo.join("target.txt")).expect("read"),
        b"new-content"
    );
}

#[tokio::test]
async fn hostdir_file_transfer_checks_enrolled_and_running_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let reg = HostdirRegistry::in_memory();
    reg.enroll("app", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg.clone());
    let ft = inst.file_transfer().expect("ft");
    let op = test_op();

    // Missing/unknown machine fails closed.
    let missing = ft
        .stat_file(
            &op,
            TransferStatRequest {
                machine: "nope".into(),
                path: "a.txt".into(),
            },
        )
        .await;
    assert!(
        matches!(missing, Err(ProviderError::Refused(ref r)) if r.reason == reason::SW_PROVIDER_TARGET_ABSENT),
        "expected target absent, got {missing:?}"
    );

    // Removing the enrolled directory yields NotRunning(Stopped).
    std::fs::remove_dir_all(&repo).expect("remove repo");
    let stopped = ft
        .stat_file(
            &op,
            TransferStatRequest {
                machine: "app".into(),
                path: "a.txt".into(),
            },
        )
        .await
        .expect("stopped reply");
    assert_eq!(
        stopped,
        FileTransferReply::NotRunning(MachineState::Stopped)
    );

    // After detach, calls fail with SW_PROVIDER_TARGET_ABSENT.
    reg.detach("app").expect("detach");
    let detached = ft
        .stat_file(
            &op,
            TransferStatRequest {
                machine: "app".into(),
                path: "a.txt".into(),
            },
        )
        .await;
    assert!(
        matches!(detached, Err(ProviderError::Refused(ref r)) if r.reason == reason::SW_PROVIDER_TARGET_ABSENT),
        "expected target absent after detach, got {detached:?}"
    );
}
