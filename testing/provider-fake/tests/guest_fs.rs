//! Integration tests proving the fake guest supports raw-byte outputs and real temp-dir
//! filesystem execution (`guest_root`) through `Instance::workspace_fs()` (`ExecutorFsFallback`):
//! unquoted file reads, exact digests, symlink escape refusal, structured `patch` + rollback,
//! and verification commands.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: runs host helper commands via a test ProcessRunner against tempdir fixtures"
)]

use std::future::Future;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::workspace_fs::{
    EditOp, PatchEdit, PatchRequest, ReadItem, ReadRequest, WorkspaceFsReply,
};
use sw_compute::{
    Deps, GuestPath, InstanceConfig, InstanceId, InstanceRegistry, ManualClock, OperationContext,
    ProcessError, ProcessOutput, ProcessRequest, ProcessRunner, ProviderKind, RunDir, RunReply,
    RunRequest,
};
use sw_kernel_types::{Attempt, CapabilityName, DaemonId, DaemonIdentity, EffectFuture};

/// Minimal synchronous `ProcessRunner` for fake-guest filesystem tests.
#[derive(Debug)]
struct TestProcessRunner;

impl ProcessRunner for TestProcessRunner {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let result = (|| {
            let mut cmd = Command::new(&request.program);
            cmd.args(&request.args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if request.stdin.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            let mut child = cmd.spawn().map_err(|e| ProcessError::Spawn {
                program: request.program.display().to_string(),
                message: e.to_string(),
            })?;
            if let Some(bytes) = &request.stdin
                && let Some(mut stdin) = child.stdin.take()
            {
                let _ = stdin.write_all(bytes);
            }
            let output = child.wait_with_output().map_err(|e| ProcessError::Io {
                program: request.program.display().to_string(),
                message: e.to_string(),
            })?;
            let status = output.status.code().unwrap_or(1);
            let mut stdout = output.stdout;
            let mut stderr = output.stderr;
            let mut truncated = 0u64;
            if stdout.len() > request.output_cap {
                truncated += (stdout.len() - request.output_cap) as u64;
                stdout.truncate(request.output_cap);
            }
            if stderr.len() > request.output_cap {
                truncated += (stderr.len() - request.output_cap) as u64;
                stderr.truncate(request.output_cap);
            }
            Ok(ProcessOutput {
                status,
                stdout,
                stderr,
                truncated,
            })
        })();
        Box::pin(std::future::ready(result))
    }
}

fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("fake guest test future unexpectedly returned Pending"),
    }
}

fn op(capability: &str) -> OperationContext {
    let attempt: Attempt = serde_json::from_value(json!({
        "operation": "op_01JBQB3C4D5E6F7G8H9J0K1M2N",
        "restart": 0,
        "fence": 1
    }))
    .expect("valid attempt");
    OperationContext::new(
        attempt,
        DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new(capability).expect("valid capability"),
        None,
    )
}

fn build_instance(configuration: serde_json::Value) -> sw_compute::Instance {
    let clock = Arc::new(ManualClock::new(
        "2026-11-10T09:00:00Z".parse().expect("valid timestamp"),
    ));
    let deps = Deps {
        clock,
        process: Some(Arc::new(TestProcessRunner)),
        http: None,
        secrets: None,
    };
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_fake::factory().expect("fake factory"))
        .expect("register factory");
    registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("fake").expect("valid instance id"),
                kind: ProviderKind::new(sw_provider_fake::KIND).expect("valid provider kind"),
                configuration,
            },
            &deps,
        )
        .expect("configure fake instance")
        .clone()
}

#[test]
fn fake_guest_supports_raw_stdout_binary_bytes_stderr_and_preserves_json_default() {
    let instance = build_instance(json!({
        "resources": [{"name": "int-1", "state": "running"}],
        "guest": [
            {"when": ["json-default"], "answer": "quoted\nline"},
            {"when": ["raw-flag"], "answer": "raw line 1\nraw line 2\n", "raw": true},
            {"when": ["stdout-field"], "stdout": "plain\tbytes\n", "stderr": "warn: ok\n", "status": 7},
            {"when": ["binary-bytes"], "raw_bytes": [0, 1, 2, 255, 10]}
        ]
    }));
    let exec = instance.executor.as_ref().unwrap();
    let ctx = op("workspace.run.v1");

    let run = |argv: &[&str]| {
        let req = RunRequest::home(
            "fake/int-1",
            argv.iter().copied(),
            SignedDuration::from_secs(5),
        );
        match block_on_ready(exec.run(&ctx, req)).unwrap() {
            RunReply::Ran(session) => block_on_ready(session.output()).unwrap(),
            RunReply::NotRunning { state } => panic!("unexpected state {state}"),
        }
    };

    // Legacy JSON-serialized string answer remains 100% backward compatible.
    let legacy = run(&["json-default"]);
    assert_eq!(legacy.status, 0);
    assert_eq!(legacy.stdout, br#""quoted\nline""#);

    // `raw: true` prints raw UTF-8 without JSON quotes.
    let raw = run(&["raw-flag"]);
    assert_eq!(raw.status, 0);
    assert_eq!(raw.stdout, b"raw line 1\nraw line 2\n");

    // `stdout` + `stderr` + custom exit status.
    let out = run(&["stdout-field"]);
    assert_eq!(out.status, 7);
    assert_eq!(out.stdout, b"plain\tbytes\n");
    assert_eq!(out.stderr, b"warn: ok\n");

    // `raw_bytes` prints arbitrary binary bytes (including NUL and invalid UTF-8).
    let bin = run(&["binary-bytes"]);
    assert_eq!(bin.status, 0);
    assert_eq!(bin.stdout, vec![0, 1, 2, 255, 10]);
}

#[test]
fn fake_guest_root_backs_workspace_read_patch_verify_revert_and_symlink_confinement() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(work.join("src")).unwrap();
    let app_path = work.join("src/app.ts");
    let original = "export const version = 1;\nexport const mode = \"stable\";\n";
    std::fs::write(&app_path, original).unwrap();
    std::fs::write(work.join("src/bin.dat"), [0u8, 1, 2, 3, 255]).unwrap();

    // Outside file + symlink inside guest root to test real symlink escape confinement.
    let outside = tempfile::tempdir().unwrap();
    let secret_file = outside.path().join("outside.txt");
    std::fs::write(&secret_file, "top-secret\n").unwrap();
    std::os::unix::fs::symlink(&secret_file, work.join("src/escape.txt")).unwrap();

    let instance = build_instance(json!({
        "guest_root": dir.path().to_str().unwrap(),
        "resources": [{"name": "int-9313", "state": "running"}]
    }));
    let fs = instance
        .workspace_fs()
        .expect("ExecutorFsFallback over Fake");
    let ctx = op("workspace.read.v1");
    let root = RunDir::UnderHome(GuestPath::new("work").unwrap());

    // 1. Read real file bytes, binary file, missing file, and symlink escape in one batch.
    let WorkspaceFsReply::Ok(read) = block_on_ready(fs.read(
        &ctx,
        ReadRequest {
            machine: "int-9313".into(),
            root: root.clone(),
            items: vec![
                ReadItem {
                    path: "src/app.ts".into(),
                    ..Default::default()
                },
                ReadItem {
                    path: "src/bin.dat".into(),
                    ..Default::default()
                },
                ReadItem {
                    path: "src/missing.ts".into(),
                    ..Default::default()
                },
                ReadItem {
                    path: "src/escape.txt".into(),
                    ..Default::default()
                },
            ],
            max_total_bytes: None,
            include_line_numbers: false,
            timeout: SignedDuration::from_secs(10),
        },
    ))
    .unwrap() else {
        panic!("expected running machine");
    };

    assert_eq!(read.items.len(), 4);
    assert!(read.items[0].exists);
    assert_eq!(read.items[0].content, original);
    assert!(read.items[0].error.is_none());
    let orig_sha = read.items[0].sha256.clone().expect("sha256 digest");
    assert!(orig_sha.starts_with("sha256:"));

    // Binary file detected cleanly through raw bytes containing NUL.
    assert_eq!(
        read.items[1].error.as_ref().map(|e| e.code.as_str()),
        Some("binary_file")
    );

    // Missing file reported cleanly.
    assert!(!read.items[2].exists);
    assert_eq!(
        read.items[2].error.as_ref().map(|e| e.code.as_str()),
        Some("not_found")
    );

    // Symlink escape refused by real POSIX no_links check.
    assert_eq!(
        read.items[3].error.as_ref().map(|e| e.code.as_str()),
        Some("escape_refused")
    );

    // 2. Apply a structured patch guarded by expected_sha256.
    let patch_ctx = op("workspace.patch.v1");
    let WorkspaceFsReply::Ok(patched) = block_on_ready(fs.patch(
        &patch_ctx,
        PatchRequest {
            machine: "int-9313".into(),
            root: root.clone(),
            edits: vec![PatchEdit {
                path: "src/app.ts".into(),
                expected_sha256: Some(orig_sha.clone()),
                op: EditOp::ReplaceExact {
                    target: "version = 1".into(),
                    replacement: "version = 2".into(),
                    expected_matches: Some(1),
                    replace_all: false,
                },
            }],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: SignedDuration::from_secs(10),
        },
    ))
    .unwrap() else {
        panic!("expected running machine");
    };
    assert!(patched.applied, "patch error: {:?}", patched.error);
    assert_eq!(
        std::fs::read_to_string(&app_path).unwrap(),
        "export const version = 2;\nexport const mode = \"stable\";\n"
    );
    assert_eq!(patched.before_snapshots.len(), 1);
    assert_eq!(
        patched.before_snapshots[0].content.as_deref(),
        Some(original.as_bytes())
    );

    // 3. Simulate verify failure + revert from before_snapshots (the exact revert_on_verify_failure path).
    let exec = instance.executor.as_ref().unwrap();
    let verify_req = RunRequest {
        dir: root.clone(),
        ..RunRequest::home(
            "int-9313",
            ["sh", "-c", "grep -q 'version = 1' src/app.ts"],
            SignedDuration::from_secs(5),
        )
    };
    let verify_out = match block_on_ready(exec.run(&patch_ctx, verify_req)).unwrap() {
        RunReply::Ran(session) => block_on_ready(session.output()).unwrap(),
        RunReply::NotRunning { state } => panic!("unexpected {state}"),
    };
    assert_ne!(verify_out.status, 0, "verify should fail on version = 2");

    let before_bytes = patched.before_snapshots[0].content.clone().unwrap();
    let WorkspaceFsReply::Ok(reverted) = block_on_ready(fs.patch(
        &patch_ctx,
        PatchRequest {
            machine: "int-9313".into(),
            root: root.clone(),
            edits: vec![PatchEdit {
                path: "src/app.ts".into(),
                expected_sha256: None,
                op: EditOp::WriteFile {
                    content: before_bytes,
                    create_parents: false,
                    overwrite: true,
                },
            }],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: SignedDuration::from_secs(10),
        },
    ))
    .unwrap() else {
        panic!("expected running machine");
    };
    assert!(reverted.applied);
    assert_eq!(std::fs::read_to_string(&app_path).unwrap(), original);
}

#[test]
fn fake_guest_root_supports_per_machine_isolation_and_subdirectories() {
    let shared = tempfile::tempdir().unwrap();
    let explicit = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(shared.path().join("m-sub")).unwrap();
    std::fs::write(shared.path().join("m-sub/who.txt"), "from-subdir\n").unwrap();
    std::fs::write(explicit.path().join("who.txt"), "from-explicit\n").unwrap();

    let instance = build_instance(json!({
        "guest_root": shared.path().to_str().unwrap(),
        "resources": [
            {"name": "m-sub", "state": "running"},
            {"name": "m-explicit", "state": "running", "guest_root": explicit.path().to_str().unwrap()}
        ]
    }));
    let exec = instance.executor.as_ref().unwrap();
    let ctx = op("workspace.read.v1");

    let read_who = |machine: &str| {
        let req = RunRequest::home(machine, ["cat", "who.txt"], SignedDuration::from_secs(5));
        match block_on_ready(exec.run(&ctx, req)).unwrap() {
            RunReply::Ran(s) => {
                String::from_utf8(block_on_ready(s.output()).unwrap().stdout).unwrap()
            }
            RunReply::NotRunning { state } => panic!("unexpected {state}"),
        }
    };
    assert_eq!(read_who("fake/m-sub"), "from-subdir\n");
    assert_eq!(read_who("fake/m-explicit"), "from-explicit\n");
}
