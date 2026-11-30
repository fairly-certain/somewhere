//! Workload D's parity proof on Docker (fast-agent-workspace-plan.md, phase 3): the instance's
//! workspace calls are the executor fallback over the docker kind's own executor, and every
//! call reaches real files through it. The fake engine runs each exec for real under a
//! temporary directory that stands for the container's root file system, so the fallback's
//! guest scripts run under the host's `sh` through the kind's exec create, start and inspect,
//! and a patch's content travels as a staged archive on the exec's standard input, binary
//! bytes included. A read, a search and a listing answer what the files hold; a patch changes,
//! creates and deletes files all at once and answers the bytes it replaced; the revert a
//! family makes of that answer puts every file back byte for byte with an executable's mode;
//! warm steps answer each exit code and stream; and a stopped container answers that it is not
//! running, with nothing run.
//!
//! The guest scripts use GNU `stat -c` and `sha256sum`, as the Linux images Forge runs do, so
//! the proof runs on Linux hosts.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use jiff::SignedDuration;
use sha2::{Digest as _, Sha256};
use sw_compute::workspace_fs::{
    EditOp, ExecStep, ListRequest, PatchEdit, PatchReply, PatchRequest, ReadItem, ReadRequest,
    SearchRequest, WarmExecRequest,
};
use sw_compute::{
    GuestPath, LifecycleAction, OperationContext, RunDir, WorkspaceFs, WorkspaceFsReply,
};

use crate::common::{FakeEngine, clock, now};
use crate::kind::{config, context, instance, made, transition};

const TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

/// A logo's bytes: a NUL, a byte that is no UTF-8 and a CR LF, which a text pipe would mangle.
const BLOB: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00forge\r\n";

fn digest(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn root() -> RunDir {
    RunDir::UnderHome(GuestPath::new("work/app").expect("a path"))
}

fn ok<T: std::fmt::Debug>(reply: WorkspaceFsReply<T>) -> T {
    match reply {
        WorkspaceFsReply::Ok(value) => value,
        WorkspaceFsReply::NotRunning(state) => panic!("the machine is {state}"),
    }
}

/// Every file under `dir` and its bytes, by its path under `dir`.
fn tree(dir: &Path) -> BTreeMap<String, (Vec<u8>, u32)> {
    let mut files = BTreeMap::new();
    let mut pending = vec![dir.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let meta = std::fs::metadata(&path).expect("metadata");
                let name = path
                    .strip_prefix(dir)
                    .expect("under the directory")
                    .display()
                    .to_string();
                let bytes = std::fs::read(&path).expect("a file");
                files.insert(name, (bytes, meta.permissions().mode() & 0o7777));
            }
        }
    }
    files
}

/// The edits that put back what `reply` replaced, each guarded by the digest the patch left,
/// and the modes of the files written again, as `workspace.revert.v1` makes them.
fn restoring(reply: &PatchReply) -> (Vec<PatchEdit>, BTreeMap<String, u32>) {
    let mut edits = Vec::new();
    let mut modes = BTreeMap::new();
    for before in &reply.before_snapshots {
        let after = reply
            .after_digests
            .iter()
            .find(|a| a.path == before.path)
            .expect("an after digest");
        let (expected_sha256, op) = match (&before.content, after.exists) {
            (Some(content), true) => (
                after.sha256.clone(),
                EditOp::WriteFile {
                    content: content.clone(),
                    create_parents: true,
                    overwrite: true,
                },
            ),
            (Some(content), false) => {
                if let Some(mode) = before.mode {
                    modes.insert(before.path.clone(), mode & 0o7777);
                }
                (
                    None,
                    EditOp::WriteFile {
                        content: content.clone(),
                        create_parents: true,
                        overwrite: false,
                    },
                )
            }
            (None, true) => (after.sha256.clone(), EditOp::DeleteFile),
            (None, false) => continue,
        };
        edits.push(PatchEdit {
            path: before.path.clone(),
            expected_sha256,
            op,
        });
    }
    (edits, modes)
}

#[test]
fn the_executor_fallback_reads_patches_reverts_and_runs_through_the_docker_kind() {
    let clock = clock();
    let fake = FakeEngine::new(clock.clone());
    let disk = tempfile::tempdir().expect("a directory");
    fake.run_for_real(disk.path());
    let instance = instance(fake.clone(), clock.clone(), config());
    made(&clock, &instance, "m", 1);
    let fs: Arc<dyn WorkspaceFs> = instance
        .workspace_fs()
        .expect("the executor fallback over the kind's executor");

    // The image runs as root, so the checkout under the home is /root/work/app.
    let app = disk.path().join("root/work/app");
    std::fs::create_dir_all(app.join("src")).expect("src");
    std::fs::create_dir_all(app.join("bin")).expect("bin");
    std::fs::write(app.join("src/a.txt"), "alpha\nbeta\n").expect("a.txt");
    std::fs::write(app.join("src/b.txt"), "beta again\n").expect("b.txt");
    std::fs::write(app.join("bin/run.sh"), "#!/bin/sh\nexec make \"$@\"\n").expect("run.sh");
    std::fs::set_permissions(
        app.join("bin/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("executable");
    let before = tree(&app);
    let op = |seed: u128| -> OperationContext { context(&clock, seed) };

    let read = ok(now(fs.read(
        &op(10),
        ReadRequest {
            machine: "m".into(),
            root: root(),
            items: vec![ReadItem {
                path: "src/a.txt".into(),
                start_line: Some(2),
                ..ReadItem::default()
            }],
            max_total_bytes: None,
            include_line_numbers: true,
            timeout: TIMEOUT,
        },
    ))
    .expect("read"));
    assert_eq!(read.items[0].content, "     2\tbeta\n");
    assert_eq!(read.items[0].sha256, Some(digest(b"alpha\nbeta\n")));
    assert_eq!(read.items[0].total_lines, Some(2));

    let search = ok(now(fs.search(
        &op(11),
        SearchRequest {
            machine: "m".into(),
            root: root(),
            pattern: "beta".into(),
            literal: true,
            case_sensitive: None,
            globs: Vec::new(),
            max_matches: None,
            context_lines: None,
            max_bytes: None,
            timeout: TIMEOUT,
        },
    ))
    .expect("search"));
    let mut found: Vec<(String, u64)> = search
        .matches
        .iter()
        .map(|m| (m.path.clone(), m.line))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [("src/a.txt".to_owned(), 2), ("src/b.txt".to_owned(), 1)],
        "{search:?}"
    );

    let list = ok(now(fs.list(
        &op(12),
        ListRequest {
            machine: "m".into(),
            root: root(),
            path: "src".into(),
            depth: None,
            max_entries: None,
            include_hidden: None,
            skip: None,
            timeout: TIMEOUT,
        },
    ))
    .expect("list"));
    let mut listed: Vec<&str> = list.entries.iter().map(|e| e.path.as_str()).collect();
    listed.sort_unstable();
    assert_eq!(listed, ["src/a.txt", "src/b.txt"], "{list:?}");

    // A patch changes, creates a binary file through the staged standard input, and deletes
    // an executable, all at once.
    let patch = ok(now(fs.patch(
        &op(13),
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits: vec![
                PatchEdit {
                    path: "src/a.txt".into(),
                    expected_sha256: read.items[0].sha256.clone(),
                    op: EditOp::ReplaceExact {
                        target: "beta".into(),
                        replacement: "gamma".into(),
                        expected_matches: None,
                        replace_all: false,
                    },
                },
                PatchEdit {
                    path: "assets/logo.png".into(),
                    expected_sha256: None,
                    op: EditOp::WriteFile {
                        content: BLOB.to_vec(),
                        create_parents: true,
                        overwrite: false,
                    },
                },
                PatchEdit {
                    path: "bin/run.sh".into(),
                    expected_sha256: None,
                    op: EditOp::DeleteFile,
                },
            ],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: TIMEOUT,
        },
    ))
    .expect("patch"));
    assert!(patch.applied, "{patch:?}");
    assert_eq!(
        std::fs::read(app.join("src/a.txt")).expect("a.txt"),
        b"alpha\ngamma\n"
    );
    assert_eq!(
        std::fs::read(app.join("assets/logo.png")).expect("the logo"),
        BLOB,
        "binary bytes cross the staged archive unchanged"
    );
    assert!(!app.join("bin/run.sh").exists());
    let run_sh = patch
        .before_snapshots
        .iter()
        .find(|b| b.path == "bin/run.sh")
        .expect("the script's snapshot");
    assert_eq!(run_sh.mode.map(|m| m & 0o7777), Some(0o755));

    // A stale digest refuses the whole batch with nothing written.
    let refused = ok(now(fs.patch(
        &op(14),
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits: vec![
                PatchEdit {
                    path: "src/new.txt".into(),
                    expected_sha256: None,
                    op: EditOp::WriteFile {
                        content: b"x".to_vec(),
                        create_parents: false,
                        overwrite: false,
                    },
                },
                PatchEdit {
                    path: "src/b.txt".into(),
                    expected_sha256: Some(digest(b"old")),
                    op: EditOp::DeleteFile,
                },
            ],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: TIMEOUT,
        },
    ))
    .expect("patch"));
    assert!(
        !refused.applied && refused.touched.is_empty(),
        "{refused:?}"
    );
    assert_eq!(
        refused.error.as_ref().map(|e| e.code.as_str()),
        Some("stale_digest")
    );
    assert!(!app.join("src/new.txt").exists(), "nothing was written");

    // The revert a family makes of the patch's answer, then the modes of the files it wrote
    // again, through warm steps.
    let (edits, modes) = restoring(&patch);
    let reverted = ok(now(fs.patch(
        &op(15),
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits,
            return_before_bytes_limit: None,
            fsync: false,
            timeout: TIMEOUT,
        },
    ))
    .expect("revert"));
    assert!(reverted.applied, "{reverted:?}");
    let chmods: Vec<ExecStep> = modes
        .iter()
        .map(|(path, mode)| ExecStep {
            argv: vec![
                "chmod".into(),
                format!("{mode:04o}"),
                "--".into(),
                path.clone(),
            ],
            env: BTreeMap::new(),
            timeout: None,
            directory: None,
        })
        .collect();
    assert_eq!(chmods.len(), 1, "the deleted script alone is written again");
    let moded = ok(now(fs.warm_exec(
        &op(16),
        WarmExecRequest {
            machine: "m".into(),
            root: root(),
            steps: chmods,
            stop_on_error: None,
            env: BTreeMap::new(),
            step_timeout: None,
            max_output_bytes: None,
            timeout: TIMEOUT,
        },
    ))
    .expect("chmod"));
    assert!(moded.ok, "{moded:?}");
    assert_eq!(
        tree(&app),
        before,
        "every file is back byte for byte, the script executable"
    );
    assert!(
        !app.join("assets/logo.png").exists(),
        "the created file is gone"
    );

    // Warm steps answer each exit code and stream, stopping at the first failure.
    let steps = |argvs: &[&[&str]]| -> Vec<ExecStep> {
        argvs
            .iter()
            .map(|argv| ExecStep {
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                env: BTreeMap::new(),
                timeout: None,
                directory: None,
            })
            .collect()
    };
    let warm = ok(now(fs.warm_exec(
        &op(17),
        WarmExecRequest {
            machine: "m".into(),
            root: root(),
            steps: steps(&[
                &["sh", "-c", "pwd"],
                &["sh", "-c", "echo out; echo err >&2; exit 3"],
                &["sh", "-c", "echo never"],
            ]),
            stop_on_error: None,
            env: BTreeMap::from([("SOMEWHERE_TEST".into(), "1".into())]),
            step_timeout: None,
            max_output_bytes: None,
            timeout: TIMEOUT,
        },
    ))
    .expect("warm"));
    assert!(!warm.ok);
    assert_eq!(warm.steps.len(), 2, "it stopped at the failure: {warm:?}");
    assert!(warm.steps[0].stdout.trim_end().ends_with("root/work/app"));
    assert_eq!(warm.steps[1].exit_code, 3);
    assert_eq!(warm.steps[1].stdout, "out\n");
    assert_eq!(warm.steps[1].stderr, "err\n");

    // A stopped container answers that it is not running, and nothing runs.
    let lifecycle = instance.lifecycle.clone().expect("a lifecycle");
    now(lifecycle.transition(&op(18), transition("m", LifecycleAction::Stop))).expect("stopped");
    let execs = fake.execs().len();
    let stopped = now(fs.read(
        &op(19),
        ReadRequest {
            machine: "m".into(),
            root: root(),
            items: vec![ReadItem {
                path: "src/a.txt".into(),
                ..ReadItem::default()
            }],
            max_total_bytes: None,
            include_line_numbers: false,
            timeout: TIMEOUT,
        },
    ))
    .expect("answered");
    assert!(
        matches!(stopped, WorkspaceFsReply::NotRunning(_)),
        "{stopped:?}"
    );
    assert_eq!(
        fake.execs().len(),
        execs,
        "nothing ran in a stopped container"
    );
}
