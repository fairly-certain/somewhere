//! Safety, single-flight cache coalescing, POSIX commit hardening, and TTL persistence tests
//! split from `file_transfer_tests.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    AllocationPlan, AllocationRequest, CommitStagedRequest, FileTransfer, ReapAction, Spec,
    StageWriteRequest, sha256_hex,
};

use super::super::download_cache::{CacheLease, CachedArchive, DownloadCache, DownloadKey};
use super::{FakeDockerHttp, block_on, default_http, dummy_op, make_adapter, make_docker};
use crate::archive_api::{ATOMIC_COMMIT_SCRIPT, PREPARE_STAGE_SCRIPT};
use crate::owner::LABEL_META_PREFIX;
use crate::tar::{encode_single_file_tar, index_single_entry_tar_file};

#[test]
fn download_cache_coalesces_concurrent_followers_and_aborts_on_leader_drop() {
    let cache = Arc::new(DownloadCache::default());
    let key = DownloadKey {
        container_id: "cid1".into(),
        generation: sw_compute::ResourceGeneration(1),
        full_path: "/app/big.bin".into(),
        size: 10,
        mode: 0o644,
        mtime: "2026-12-20T12:00:00Z".into(),
    };

    let CacheLease::Leader(leader) = cache.acquire(key.clone(), 100, false) else {
        panic!("expected leader");
    };
    let CacheLease::Follower(slot) = cache.acquire(key.clone(), 100, false) else {
        panic!("expected follower");
    };
    let mut follower_fut = std::pin::pin!(CacheLease::wait_follower(slot));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(follower_fut.as_mut().poll(&mut cx).is_pending());

    let tar = encode_single_file_tar("big.bin", b"0123456789", 0o644).unwrap();
    let (guard, mut file) = crate::stage::TempFileGuard::create_private("test-cache", "k").unwrap();
    std::io::Write::write_all(&mut file, &tar).unwrap();
    let index =
        index_single_entry_tar_file(&mut file, tar.len() as u64, Some("big.bin"), "m1").unwrap();
    let archive = Arc::new(CachedArchive::new(guard, index, tar.len() as u64));
    leader.publish(archive, 100);
    let Poll::Ready(Ok(got)) = follower_fut.as_mut().poll(&mut cx) else {
        panic!("follower should resolve with cached archive");
    };
    assert_eq!(got.read_slice(2, 4).unwrap(), b"2345");

    // Leader dropped without publishing must wake followers with an error, never hang.
    let key2 = DownloadKey {
        full_path: "/app/cancel.bin".into(),
        ..key
    };
    let CacheLease::Leader(leader2) = cache.acquire(key2.clone(), 100, false) else {
        panic!("expected leader2");
    };
    let CacheLease::Follower(slot2) = cache.acquire(key2, 100, false) else {
        panic!("expected follower2");
    };
    let mut f2 = std::pin::pin!(CacheLease::wait_follower(slot2));
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    drop(leader2);
    assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
}

/// Builds a PATH containing standard POSIX tools (and optionally a failing `sync`), excluding `python3`.
#[cfg(unix)]
fn posix_only_bin_dir(fail_sync: bool) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let bin = tempfile::tempdir().unwrap();
    let tools = [
        "sh",
        "mkdir",
        "rmdir",
        "rm",
        "mv",
        "chmod",
        "wc",
        "tr",
        "awk",
        "sha256sum",
        "shasum",
        "openssl",
        "sync",
    ];
    for tool in tools {
        if tool == "sync" && fail_sync {
            let sync_path = bin.path().join("sync");
            fs::write(&sync_path, "#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(&sync_path, fs::Permissions::from_mode(0o755)).unwrap();
            continue;
        }
        for dir in ["/bin", "/usr/bin"] {
            let candidate = Path::new(dir).join(tool);
            if candidate.exists() {
                std::os::unix::fs::symlink(&candidate, bin.path().join(tool)).unwrap();
                break;
            }
        }
    }
    bin
}

#[cfg(unix)]
fn run_sh(path_env: &Path, script: &str, args: &[&str]) -> i32 {
    let status = Command::new("/bin/sh")
        .env("PATH", path_env)
        .arg("-c")
        .arg(script)
        .arg("sw-test")
        .args(args)
        .status()
        .expect("run sh");
    status.code().unwrap_or(-1)
}

#[cfg(unix)]
#[test]
fn posix_prepare_and_commit_enforces_atomicity_modes_symlinks_sync_and_cleanup() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    let root = tempfile::tempdir().unwrap();
    let canonical_root = fs::canonicalize(root.path()).unwrap();
    let bin = posix_only_bin_dir(false);
    let pdir = canonical_root.join("dest");
    fs::create_dir(&pdir).unwrap();
    let pdir_str = pdir.to_str().unwrap();

    // 1. Happy path: replaces existing regular file, sets mode 0750, removes stage dir.
    let target = pdir.join("app.bin");
    fs::write(&target, b"old-bytes").unwrap();
    let sdir_name = ".sw-stage-ok";
    let sdir = pdir.join(sdir_name);
    assert_eq!(
        run_sh(
            bin.path(),
            PREPARE_STAGE_SCRIPT,
            &[pdir_str, "app.bin", sdir_name]
        ),
        0
    );
    assert_eq!(
        fs::metadata(&sdir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let payload = b"new-atomic-payload";
    let sha = sha256_hex(payload);
    fs::write(sdir.join("payload"), payload).unwrap();
    assert_eq!(
        run_sh(
            bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                pdir_str,
                "app.bin",
                sdir_name,
                "payload",
                &payload.len().to_string(),
                &sha,
                "0750",
            ]
        ),
        0
    );
    assert_eq!(fs::read(&target).unwrap(), payload);
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert!(!sdir.exists());

    // 2. Symlinked parent must exit 77 without deleting target behind symlink.
    let outside = canonical_root.join("outside");
    fs::create_dir(&outside).unwrap();
    let keep = outside.join("keep.txt");
    fs::write(&keep, b"stay").unwrap();
    let outside_stage = outside.join(".sw-stage-sym");
    fs::create_dir(&outside_stage).unwrap();
    fs::write(outside_stage.join("payload"), b"p").unwrap();
    let sym_parent = canonical_root.join("sym-parent");
    symlink(&outside, &sym_parent).unwrap();
    assert_eq!(
        run_sh(
            bin.path(),
            PREPARE_STAGE_SCRIPT,
            &[sym_parent.to_str().unwrap(), "x.bin", ".sw-stage-new"]
        ),
        77
    );
    assert_eq!(
        run_sh(
            bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                sym_parent.to_str().unwrap(),
                "x.bin",
                ".sw-stage-sym",
                "payload",
                "1",
                &sha256_hex(b"p"),
                "0644",
            ]
        ),
        77
    );
    assert!(
        outside_stage.exists(),
        "must not rm -rf through symlinked parent"
    );
    assert_eq!(fs::read(&keep).unwrap(), b"stay");

    // 3. Directory-over-file destination must exit 77 and clean up stage dir.
    let dir_target = pdir.join("is-dir");
    fs::create_dir(&dir_target).unwrap();
    assert_eq!(
        run_sh(
            bin.path(),
            PREPARE_STAGE_SCRIPT,
            &[pdir_str, "is-dir", ".sw-dir"]
        ),
        77
    );
    let sd_dir = pdir.join(".sw-dir");
    fs::create_dir(&sd_dir).unwrap();
    fs::write(sd_dir.join("payload"), b"abc").unwrap();
    assert_eq!(
        run_sh(
            bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                pdir_str,
                "is-dir",
                ".sw-dir",
                "payload",
                "3",
                &sha256_hex(b"abc"),
                "0644",
            ]
        ),
        77
    );
    assert!(dir_target.is_dir());
    assert!(!sd_dir.exists());

    // 4. Special mode bits (setuid 4755) must exit 77.
    assert_eq!(
        run_sh(
            bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                pdir_str,
                "app.bin",
                ".sw-mode",
                "payload",
                "1",
                &sha256_hex(b"a"),
                "4755",
            ]
        ),
        77
    );

    // 5. Symlinked destination must exit 77 and clean up stage dir.
    let sym_dest = pdir.join("sym-dest");
    symlink(&keep, &sym_dest).unwrap();
    let sd_sym = pdir.join(".sw-symdest");
    fs::create_dir(&sd_sym).unwrap();
    fs::write(sd_sym.join("payload"), b"z").unwrap();
    assert_eq!(
        run_sh(
            bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                pdir_str,
                "sym-dest",
                ".sw-symdest",
                "payload",
                "1",
                &sha256_hex(b"z"),
                "0644",
            ]
        ),
        77
    );
    assert!(!sd_sym.exists());
    assert_eq!(fs::read(&keep).unwrap(), b"stay");

    // 6. SHA mismatch must exit 76, keep original file, and clean up stage dir.
    let sd_bad = pdir.join(".sw-badsha");
    fs::create_dir(&sd_bad).unwrap();
    fs::write(sd_bad.join("payload"), b"wrong").unwrap();
    assert_eq!(
        run_sh(
            bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                pdir_str,
                "app.bin",
                ".sw-badsha",
                "payload",
                "5",
                &sha256_hex(b"right"),
                "0644",
            ]
        ),
        76
    );
    assert!(!sd_bad.exists());
    assert_eq!(fs::read(&target).unwrap(), payload);

    // 7. Failing sync must exit 81 and clean up stage dir.
    let fail_bin = posix_only_bin_dir(true);
    let sd_sync = pdir.join(".sw-syncfail");
    fs::create_dir(&sd_sync).unwrap();
    fs::write(sd_sync.join("payload"), b"data").unwrap();
    assert_eq!(
        run_sh(
            fail_bin.path(),
            ATOMIC_COMMIT_SCRIPT,
            &[
                pdir_str,
                "sync-target.bin",
                ".sw-syncfail",
                "payload",
                "4",
                &sha256_hex(b"data"),
                "0644",
            ]
        ),
        81
    );
    assert!(!sd_sync.exists());
    assert!(!pdir.join("sync-target.bin").exists());
}

#[test]
fn docker_allocation_persists_ttl_reap_and_lease_labels() {
    let http = Arc::new(FakeDockerHttp {
        container_exists: false,
        ..default_http()
    });
    let docker = make_docker(http.clone());
    let op = dummy_op();
    let lease_until: Timestamp = "2027-01-02T22:00:00Z".parse().unwrap();
    let req = AllocationRequest::Create {
        name: Some("m1".into()),
        spec: Spec {
            memory_mib: None,
            cpus: None,
            arch: None,
            source: None,
            channel: None,
        },
        purpose: None,
        metadata: BTreeMap::from([("env".into(), "test".into())]),
        ttl_seconds: Some(3600),
        reap_action: Some(ReapAction::Delete),
        lease_until: Some(lease_until),
    };
    let receipt = block_on(docker.allocation(
        &op,
        AllocationPlan {
            request: req,
            detail: json!({}),
        },
    ))
    .unwrap();

    let body = http.captured_create_body.lock().unwrap().clone().unwrap();
    let labels = body["Labels"].as_object().unwrap();
    assert_eq!(
        labels
            .get(&format!("{LABEL_META_PREFIX}sw.ttl_seconds"))
            .and_then(|v| v.as_str()),
        Some("3600")
    );
    assert_eq!(
        labels
            .get(&format!("{LABEL_META_PREFIX}sw.reap_action"))
            .and_then(|v| v.as_str()),
        Some("delete")
    );
    assert_eq!(
        labels
            .get(&format!("{LABEL_META_PREFIX}sw.lease_until"))
            .and_then(|v| v.as_str()),
        Some("2027-01-02T22:00:00Z")
    );
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.ttl_seconds")
            .map(String::as_str),
        Some("3600")
    );
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.reap_action")
            .map(String::as_str),
        Some("delete")
    );
    assert_eq!(
        receipt
            .resource
            .metadata
            .get("sw.lease_until")
            .map(String::as_str),
        Some("2027-01-02T22:00:00Z")
    );
    assert_eq!(
        receipt.resource.metadata.get("env").map(String::as_str),
        Some("test")
    );
}

#[test]
fn post_put_commit_launch_error_triggers_stage_dir_cleanup() {
    let http = Arc::new(FakeDockerHttp {
        head_missing: true,
        // Call 1 is sw-docker-prepare (succeeds), call 2 is sw-docker-commit (fails to launch),
        // call 3 must be sw-docker-cleanup against the immutable container ID.
        exec_fail_on_call: Some(2),
        ..default_http()
    });
    let adapter = make_adapter(http.clone());
    let op = dummy_op();
    let payload = b"cleanup-on-commit-error";
    let sha = sha256_hex(payload);

    let _ = block_on(adapter.stage_write_range(
        &op,
        StageWriteRequest {
            machine: "m1".into(),
            stage_id: "st-cleanup".into(),
            path: "/app/target.bin".into(),
            offset: 0,
            data: payload.to_vec(),
        },
    ))
    .unwrap();

    let res = block_on(adapter.commit_staged_file(
        &op,
        CommitStagedRequest {
            machine: "m1".into(),
            stage_id: "st-cleanup".into(),
            path: "/app/target.bin".into(),
            expected_size: payload.len() as u64,
            expected_sha256: sha,
            mode: 0o644,
        },
    ));
    assert!(
        res.is_err(),
        "commit launch failure must propagate as error"
    );

    let cmds = http.recorded_exec_cmds.lock().unwrap();
    let labels: Vec<&str> = cmds
        .iter()
        .filter_map(|cmd| cmd.get(3).map(String::as_str))
        .collect();
    assert_eq!(
        labels,
        vec!["sw-docker-prepare", "sw-docker-commit", "sw-docker-cleanup"]
    );
    // Cleanup must remove the exact stage directory name prepared in call 1.
    let prepared_stage = cmds[0].get(6).expect("prepare stage dir arg");
    let cleaned_stage = cmds[2].get(5).expect("cleanup stage dir arg");
    assert_eq!(cleaned_stage, prepared_stage);
    assert_eq!(cmds[2].get(4).map(String::as_str), Some("/app"));
}
