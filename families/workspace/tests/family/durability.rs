//! The file verbs' durability and contention through core's real driver loop, over files in
//! memory that can fail as a guest's do:
//!
//! - a patch whose provider fails before it writes leaves every file and the Generation as
//!   they were; one refused at its last edit writes nothing; one that stops part-way commits
//!   the files it wrote as a step, which a revert puts back byte for byte;
//! - patches queue on the workspace's one writer Lease and only one reaches the files at a
//!   time, and a run with `exclusive_write` waits behind a patch while a plain run does not;
//! - a revert puts back patched, created and deleted files byte for byte, a deleted
//!   executable with its mode, for a patch under a root as for one in a repository, and on an
//!   instance with no checkout, as a Docker or cloud instance has; one of a file changed or
//!   made again outside Forge writes nothing;
//! - a patch's snapshot is the log's: a revert after the daemon restarts restores from it.
use crate::common::fs::{NEW_FILE, sha};
use crate::fs::{Rig, rig, rig_with, scoped};

use serde_json::{Value, json};
use sw_family_workspace::{PATCH, REVERT, RUN};
use sw_kernel::{Acquisition, OperationId};

/// The arguments under the root `~/work` rather than a repository.
fn rooted(more: Value) -> Value {
    let mut args = json!({"machine": "local/int-9313", "root": "~/work"});
    if let (Some(args), Some(more)) = (args.as_object_mut(), more.as_object()) {
        args.extend(more.clone());
    }
    args
}

/// A batch that changes, creates and deletes a file.
fn three_edits() -> Value {
    json!({"edits": [
        {"path": "src/a.txt", "op": "replace_exact", "expected_sha256": sha(b"alpha\nbeta\n"),
            "target": "beta", "replacement": "gamma"},
        {"path": "src/new.txt", "op": "write_file", "content": "fresh\n"},
        {"path": "src/gone.txt", "op": "delete_file"},
    ]})
}

impl Rig {
    async fn revert(&self, key: &str, scope: Value, of: OperationId) -> OperationId {
        let mut args = scope;
        args["operation"] = json!(of.to_string());
        self.submit(key, REVERT, args).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_executable_is_restored_with_its_bytes_and_mode() {
    let rig = rig().await;
    {
        let mut state = rig.fs.lock();
        state.files.insert(
            "bin/run.sh".into(),
            b"#!/bin/sh\nexec make \"$@\"\n".to_vec(),
        );
        state.modes.insert("bin/run.sh".into(), 0o755);
    }
    let before = rig.fs.lock().files.clone();
    let patch = rig
        .submit(
            "delete-script",
            PATCH,
            scoped(json!({"edits": [{"path": "bin/run.sh", "op": "delete_file"}]})),
        )
        .await;
    rig.succeeded(patch).await;
    assert_eq!(rig.fs.lock().mode("bin/run.sh"), None, "deleted");

    let revert = rig.revert("revert", scoped(json!({})), patch).await;
    let output = rig.succeeded(revert).await;
    assert_eq!(output["generation"], json!(2));
    assert_eq!(
        rig.fs.lock().files,
        before,
        "the script is back byte for byte"
    );
    assert_eq!(
        rig.fs.lock().mode("bin/run.sh"),
        Some(0o755),
        "the script is executable again, not a new file's {NEW_FILE:o}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_under_a_root_reverts_byte_for_byte_and_only_under_that_root() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    let patch = rig.submit("patch", PATCH, rooted(three_edits())).await;
    let output = rig.succeeded(patch).await;
    assert_eq!(output["workspace"], json!("ws:local/int-9313#~/work"));
    assert_eq!(output["root"], json!("~/work"));
    assert_eq!(rig.fs.file("src/new.txt").as_deref(), Some("fresh\n"));

    // The repository's workspace holds no step of the patch.
    let elsewhere = rig.revert("elsewhere", scoped(json!({})), patch).await;
    let (reason, _) = rig.refused(elsewhere).await;
    assert_eq!(reason, "SW_WORKSPACE_STEP_UNKNOWN");
    // Naming both is refused before anything is read.
    let both = rig
        .revert("both", rooted(json!({"repository": "app"})), patch)
        .await;
    let (reason, message) = rig.refused(both).await;
    assert_eq!(reason, "SW_WORKSPACE_ARGUMENTS", "{message}");

    let revert = rig.revert("revert", rooted(json!({})), patch).await;
    let output = rig.succeeded(revert).await;
    assert_eq!(output["workspace"], json!("ws:local/int-9313#~/work"));
    assert_eq!(output["reverted"], json!(patch.to_string()));
    assert_eq!(
        rig.fs.lock().files,
        before,
        "every file is back byte for byte"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_with_only_workspace_calls_reverts_a_patch() {
    let rig = rig_with(false).await;
    rig.fs.lock().modes.insert("src/gone.txt".into(), 0o600);
    let before = rig.fs.lock().files.clone();
    let patch = rig.submit("patch", PATCH, scoped(three_edits())).await;
    rig.succeeded(patch).await;

    let unknown = rig
        .submit(
            "unknown",
            REVERT,
            scoped(json!({"operation": "op_00000000000000000000000001"})),
        )
        .await;
    let (reason, _) = rig.refused(unknown).await;
    assert_eq!(
        reason, "SW_WORKSPACE_STEP_UNKNOWN",
        "with no checkout to read, the step's standing is the refusal"
    );

    let revert = rig.revert("revert", scoped(json!({})), patch).await;
    rig.succeeded(revert).await;
    assert_eq!(
        rig.fs.lock().files,
        before,
        "every file is back byte for byte"
    );
    assert_eq!(rig.fs.lock().mode("src/gone.txt"), Some(0o600));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_whose_provider_fails_writes_nothing_and_commits_no_step() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    rig.fs.lock().fail_next = true;
    let failed = rig.submit("failed", PATCH, scoped(three_edits())).await;
    let (reason, message) = rig.refused(failed).await;
    assert_eq!(reason, "SW_PROVIDER_FAILED", "{message}");
    assert_eq!(rig.fs.lock().files, before, "nothing was written");

    let refused = rig
        .submit(
            "refused-last",
            PATCH,
            scoped(json!({"edits": [
                {"path": "src/a.txt", "target": "beta", "replacement": "b"},
                {"path": "src/new.txt", "op": "write_file", "content": "x"},
                {"path": "src/dup.txt", "target": "absent", "replacement": "y"},
            ]})),
        )
        .await;
    let (reason, message) = rig.refused(refused).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    assert!(
        message.contains("target_not_found") && message.contains("edit 2"),
        "{message}"
    );
    assert_eq!(
        rig.fs.lock().files,
        before,
        "the first two edits were not written"
    );

    // Neither committed a step: the next patch moves the workspace to Generation 1.
    let next = rig.submit("next", PATCH, scoped(three_edits())).await;
    assert_eq!(rig.succeeded(next).await["generation"], json!(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_stopped_part_way_is_a_step_whose_revert_leaves_no_partial_write() {
    let rig = rig().await;
    let before = rig.fs.lock().files.clone();
    rig.fs.lock().stop_after = Some(1);
    let patch = rig.submit("partial", PATCH, scoped(three_edits())).await;
    let output = rig.succeeded(patch).await;
    assert_eq!(output["applied"], json!(false));
    assert_eq!(output["touched"], json!(["src/a.txt"]));
    assert_eq!(
        output["generation"],
        json!(1),
        "the write it made is a step"
    );
    assert_eq!(output["error"]["code"], json!("io"));
    assert_eq!(rig.fs.file("src/a.txt").as_deref(), Some("alpha\ngamma\n"));
    assert_eq!(rig.fs.file("src/new.txt"), None, "not reached");
    assert!(rig.fs.file("src/gone.txt").is_some(), "not reached");

    let revert = rig.revert("revert", scoped(json!({})), patch).await;
    let output = rig.succeeded(revert).await;
    assert_eq!(output["touched"], json!(["src/a.txt"]));
    assert_eq!(rig.fs.lock().files, before, "no partial write remains");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn patches_queue_on_the_writer_lease_and_only_one_reaches_the_files_at_a_time() {
    let rig = rig().await;
    rig.fs.hold(true);
    let mut writers = Vec::new();
    for n in 0..4 {
        let args = scoped(json!({"edits": [{"path": format!("src/w{n}.txt"),
            "op": "write_file", "content": format!("writer {n}\n")}]}));
        writers.push(rig.submit(&format!("writer-{n}"), PATCH, args).await);
    }
    let mut holders = 0;
    for id in &writers {
        let record = rig
            .until(*id, "ran or waited", |r| {
                r.effect_open || matches!(r.acquisition, Acquisition::Waiting(_))
            })
            .await;
        holders += usize::from(record.effect_open);
    }
    assert_eq!(holders, 1, "one writer holds the Lease");
    rig.fs.entered(1).await;
    assert_eq!(
        rig.fs.lock().entered,
        1,
        "only the holder reached the files"
    );

    // A plain run takes no Lease and runs beside the held patch; an exclusive one waits.
    let plain = rig
        .submit(
            "plain-run",
            RUN,
            scoped(json!({"command": ["make", "lint"]})),
        )
        .await;
    assert_eq!(rig.succeeded(plain).await["ok"], json!(true));
    let exclusive = rig
        .submit(
            "exclusive-run",
            RUN,
            scoped(json!({"command": ["make", "test"], "exclusive_write": true})),
        )
        .await;
    rig.until(exclusive, "waited", |r| {
        matches!(r.acquisition, Acquisition::Waiting(_))
    })
    .await;
    assert_eq!(rig.fs.lock().runs, 1, "the exclusive run has not run");

    rig.fs.hold(false);
    let mut generations = Vec::new();
    for id in &writers {
        generations.push(rig.succeeded(*id).await["generation"].as_u64());
    }
    generations.sort();
    assert_eq!(generations, [Some(1), Some(2), Some(3), Some(4)]);
    assert_eq!(rig.succeeded(exclusive).await["ok"], json!(true));
    assert_eq!(rig.fs.lock().runs, 2);
    assert_eq!(rig.fs.lock().patches, 4);
    for n in 0..4 {
        assert_eq!(
            rig.fs.file(&format!("src/w{n}.txt")),
            Some(format!("writer {n}\n"))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_of_a_file_made_again_outside_forge_writes_nothing() {
    let rig = rig().await;
    let patch = rig.submit("patch", PATCH, scoped(three_edits())).await;
    rig.succeeded(patch).await;
    rig.fs
        .lock()
        .files
        .insert("src/gone.txt".into(), b"made again by a person".to_vec());
    let after = rig.fs.lock().files.clone();
    let revert = rig.revert("revert", scoped(json!({})), patch).await;
    let (reason, message) = rig.refused(revert).await;
    assert_eq!(reason, "SW_WORKSPACE_CHANGED_OUTSIDE", "{message}");
    assert!(message.contains("src/gone.txt"), "{message}");
    assert_eq!(rig.fs.lock().files, after, "nothing was restored");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_after_a_restart_restores_from_the_committed_snapshot() {
    let mut rig = rig().await;
    rig.fs.lock().modes.insert("src/gone.txt".into(), 0o750);
    let before = rig.fs.lock().files.clone();
    let patch = rig.submit("patch", PATCH, scoped(three_edits())).await;
    rig.succeeded(patch).await;
    let patches = rig.fs.lock().patches;

    rig.restart();
    assert_eq!(
        rig.fs.lock().patches,
        patches,
        "the restart ran no patch again"
    );
    let revert = rig.revert("revert", scoped(json!({})), patch).await;
    let output = rig.succeeded(revert).await;
    assert_eq!(
        output["generation"],
        json!(2),
        "the Generation carried over"
    );
    assert_eq!(
        rig.fs.lock().files,
        before,
        "every file is back byte for byte"
    );
    assert_eq!(rig.fs.lock().mode("src/gone.txt"), Some(0o750));
}
