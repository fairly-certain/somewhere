//! What a workspace call names and how its failures read, through core's real driver loop:
//!
//! - a machine qualified by one instance beside an `instance` naming another is refused at
//!   admission, before any policy, Lease or provider, on the Intent and on the fast path;
//!   a kind's qualifier beside its instance's ID is one machine and is admitted;
//! - `repository: "app"` and `root: "stack/app"` are one checkout, so their patches take one
//!   writer Lease in turn, and either spelling reverts the other's step;
//! - a revert whose own batch stops part-way is never reported restored: it exits 1, names no
//!   reverted Operation, says what failed, and its step reverts what it wrote;
//! - a revert of a step a later one overwrote is refused as such before the checkout's git
//!   state is read, so a failing git read never stands in for the step's standing;
//! - a patch's missed target is refused with the fields of its problem on a `patch_problem:`
//!   line of the message.
use crate::common::fs::sha;
use crate::fs::{rig, scoped};

use serde_json::{Value, json};
use sw_family_workspace::{PATCH, READ, REVERT};
use sw_kernel::{
    Acquisition, CapabilityName, DaemonIdentity, Intent, IntentKey, Principal, Submitted,
};

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "agent@test".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_machine_qualified_by_another_instance_is_refused_before_anything_acts() {
    let rig = rig().await;
    let contradictory = json!({"machine": "elsewhere/int-9313", "instance": "local",
        "repository": "app", "edits": [{"path": "src/a.txt", "op": "write_file", "content": "x"}]});
    let refused = rig
        .daemon
        .submit(intent("contradictory", PATCH, contradictory))
        .await
        .expect_err("refused at admission");
    let refusal = refusal(&refused);
    assert_eq!(refusal.0, "SW_WORKSPACE_ARGUMENTS", "{}", refusal.1);
    assert!(refusal.1.contains("elsewhere"), "{}", refusal.1);
    assert_eq!(rig.fs.lock().patches, 0, "no provider was called");

    // The fast path's own reach refuses it too, so no read reaches the other instance.
    let read = json!({"machine": "elsewhere/int-9313", "instance": "local",
        "repository": "app", "items": [{"path": "src/a.txt"}]});
    let calls = rig.fs.lock().calls;
    let error = rig
        .fast
        .call(
            &CapabilityName::new(READ).expect("a name"),
            read,
            DaemonIdentity::alone(rig.daemon.info().id),
            "2026-11-08T09:00:00Z".parse().expect("an instant"),
        )
        .await
        .expect_err("refused");
    assert_eq!(error.reason.as_str(), "SW_WORKSPACE_ARGUMENTS");
    assert_eq!(rig.fs.lock().calls, calls, "no call reached the files");

    // The instance's kind as the qualifier, beside its ID, is one machine.
    let agreeing = scoped(json!({"machine": "test/int-9313", "instance": "local",
        "edits": [{"path": "src/new.txt", "op": "write_file", "content": "x"}]}));
    match rig
        .daemon
        .submit(intent("agreeing", PATCH, agreeing))
        .await
        .expect("admitted")
    {
        Submitted::Accepted { operation, .. } => {
            rig.succeeded(operation).await;
        }
        other => panic!("not accepted: {other:?}"),
    }
}

/// The reason and message of a submission refused at admission.
fn refusal(error: &sw_core::CoreError) -> (String, String) {
    match error {
        sw_core::CoreError::Refused(refusal) => {
            (refusal.reason.as_str().to_owned(), refusal.message.clone())
        }
        other => panic!("not refused: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repository_and_its_root_spelling_take_one_writer_lease() {
    let rig = rig().await;
    rig.fs.hold(true);
    let by_repository = scoped(json!({"edits": [
        {"path": "src/new.txt", "op": "write_file", "content": "one", "overwrite": true}]}));
    let by_root = json!({"machine": "local/int-9313", "root": "~/stack/app/", "edits": [
        {"path": "src/new.txt", "op": "write_file", "content": "two", "overwrite": true}]});
    let first = rig.submit("by-repository", PATCH, by_repository).await;
    let holder = rig.until(first, "ran", |r| r.effect_open).await;
    let second = rig.submit("by-root", PATCH, by_root).await;
    let waiting = rig
        .until(second, "waited", |r| {
            matches!(r.acquisition, Acquisition::Waiting(_))
        })
        .await;
    assert!(
        waiting.leases.is_empty(),
        "the root's patch waits on the Lease"
    );
    rig.fs.entered(1).await;
    assert_eq!(rig.fs.lock().entered, 1, "one writer reached the files");
    rig.fs.hold(false);
    let one = rig.succeeded(first).await;
    let two = rig.succeeded(second).await;
    assert_eq!(one["workspace"], two["workspace"], "one workspace");
    assert_eq!(one["workspace"], json!("ws:local/int-9313#app"));
    assert_eq!(two["generation"], json!(2), "the second follows the first");
    assert!(
        !holder.leases.is_empty(),
        "the repository's patch held the Lease"
    );

    // The root's step reverts under the repository's spelling.
    let revert = rig
        .submit(
            "revert-by-repository",
            REVERT,
            scoped(json!({"operation": second.to_string()})),
        )
        .await;
    rig.succeeded(revert).await;
    assert_eq!(rig.fs.file("src/new.txt").as_deref(), Some("one"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_that_stops_part_way_is_never_reported_restored() {
    let rig = rig().await;
    let edits = json!({"edits": [
        {"path": "src/a.txt", "op": "replace_exact", "expected_sha256": sha(b"alpha\nbeta\n"),
            "target": "beta", "replacement": "gamma"},
        {"path": "src/new.txt", "op": "write_file", "content": "fresh\n"},
        {"path": "src/gone.txt", "op": "delete_file"},
    ]});
    let patch = rig.submit("patch", PATCH, scoped(edits)).await;
    rig.succeeded(patch).await;
    let patched = rig.fs.lock().files.clone();

    rig.fs.lock().stop_after = Some(1);
    let revert = rig
        .submit(
            "revert",
            REVERT,
            scoped(json!({"operation": patch.to_string()})),
        )
        .await;
    let record = rig.settled(revert).await;
    let result = record.result.expect("a result");
    assert_eq!(
        result.output.get("exit_code"),
        Some(&json!(1)),
        "{:?} {:?}",
        result.output,
        result.error
    );
    assert!(
        result.output.get("reverted").is_none_or(Value::is_null),
        "not reported reverted: {:?}",
        result.output
    );
    assert_eq!(result.output["touched"], json!(["src/a.txt"]));
    assert!(
        result.summary.contains("stopped part-way") && result.summary.contains("io:"),
        "{}",
        result.summary
    );
    assert_eq!(
        rig.fs.file("src/a.txt").as_deref(),
        Some("alpha\nbeta\n"),
        "the one file it wrote"
    );

    // Its own step holds what that file was before it, so it reverts.
    let undo = rig
        .submit(
            "undo-partial",
            REVERT,
            scoped(json!({"operation": revert.to_string()})),
        )
        .await;
    let undone = rig.succeeded(undo).await;
    assert_eq!(undone["exit_code"], json!(0));
    assert_eq!(rig.fs.lock().files, patched, "back to the patched files");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missed_target_is_refused_with_its_problem_s_fields() {
    let rig = rig().await;
    let refused = rig
        .submit(
            "missed",
            PATCH,
            scoped(json!({"edits": [
                {"path": "src/a.txt", "target": "beta", "replacement": "b"},
                {"path": "src/dup.txt", "target": "absent", "replacement": "y"},
            ]})),
        )
        .await;
    let (reason, message) = rig.refused(refused).await;
    assert_eq!(reason, "SW_WORKSPACE_PATCH_REFUSED");
    let line = message
        .lines()
        .find_map(|l| l.strip_prefix("patch_problem: "))
        .unwrap_or_else(|| panic!("no patch_problem line: {message}"));
    let fields: Value = serde_json::from_str(line).expect("JSON");
    assert_eq!(fields["code"], json!("target_not_found"));
    assert_eq!(fields["path"], json!("src/dup.txt"));
    assert_eq!(fields["edit_index"], json!(1));
    assert_eq!(fields["count"], json!(0));
    assert!(
        fields["lines"].is_array() && fields["context"].is_array(),
        "{fields}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_s_own_standing_is_refused_before_any_git_state_is_read() {
    let rig = rig().await;
    let write = |to: &str| {
        scoped(json!({"edits": [
            {"path": "src/new.txt", "op": "write_file", "content": to, "overwrite": true}]}))
    };
    let first = rig.submit("first", PATCH, write("one")).await;
    rig.succeeded(first).await;
    let second = rig.submit("second", PATCH, write("two")).await;
    rig.succeeded(second).await;
    // The checkout's state cannot be read: a revert that read it first would fail on it.
    rig.memory.lock().fault = crate::common::Fault::State;
    let revert = rig
        .submit(
            "revert-first",
            REVERT,
            scoped(json!({"operation": first.to_string()})),
        )
        .await;
    let (reason, message) = rig.refused(revert).await;
    assert_eq!(reason, "SW_WORKSPACE_STEP_OVERWRITTEN", "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_kind_qualifier_with_an_explicit_instance_uses_that_instance_history() {
    let (mut rig, second) = crate::fs::sibling_rig();
    let selector = json!({"machine": "test/same", "instance": "second"});
    for verb in [READ, PATCH, REVERT] {
        let decl = rig
            .daemon
            .registry()
            .get(&CapabilityName::new(verb).unwrap())
            .unwrap();
        let resource = decl.resource.as_ref().unwrap();
        assert_eq!(
            resource.pointer(),
            Some("/machine"),
            "carry pointer for {verb}"
        );
        assert_eq!(
            resource.find(&selector, &sw_kernel::AsWritten).as_deref(),
            Some("second/same"),
            "policy resource for {verb}"
        );
    }
    let first = rig
        .submit(
            "first",
            PATCH,
            json!({"machine": "test/same", "instance": "second", "repository": "app",
                "edits": [{"path": "src/new.txt", "op": "write_file", "content": "one"}]}),
        )
        .await;
    let one = rig.succeeded(first).await;
    assert_eq!(
        one["workspace"],
        json!("ws:second/same#app"),
        "the explicit instance owns the workspace Lease: {one:?}"
    );
    assert_eq!(one["generation"], json!(1));
    assert_eq!(rig.fs.lock().patches, 0, "the first sibling was not called");
    assert_eq!(rig.fs.lock().calls, 0, "the first sibling was not called");
    assert_eq!(second.file("src/new.txt").as_deref(), Some("one"));
    assert_eq!(second.lock().patches, 1);

    // The second sibling's own spelling is the same workspace and its same history.
    rig.restart();
    let later = rig
        .submit(
            "later",
            PATCH,
            json!({"machine": "second/same", "repository": "app", "edits": [
                {"path": "src/other.txt", "op": "write_file", "content": "two"}]}),
        )
        .await;
    let two = rig.succeeded(later).await;
    assert_eq!(two["workspace"], json!("ws:second/same#app"));
    assert_eq!(
        two["generation"],
        json!(2),
        "the later call continues the history"
    );
    assert_eq!(second.file("src/other.txt").as_deref(), Some("two"));
    assert_eq!(rig.fs.lock().calls, 0, "only the second sibling acts");

    // The edits touch distinct paths, so neither overwrites the other.
    // Revert each under the other spelling, including the pre-restart step.
    let revert_second = rig
        .submit(
            "revert-second",
            REVERT,
            json!({"machine": "test/same", "instance": "second", "repository": "app",
                "operation": later.to_string()}),
        )
        .await;
    let reverted = rig.succeeded(revert_second).await;
    assert_eq!(reverted["workspace"], json!("ws:second/same#app"));
    assert_eq!(reverted["generation"], json!(3));
    assert_eq!(second.file("src/other.txt"), None);
    assert_eq!(second.file("src/new.txt").as_deref(), Some("one"));

    let revert_first = rig
        .submit(
            "revert-first",
            REVERT,
            json!({"machine": "second/same", "repository": "app",
                "operation": first.to_string()}),
        )
        .await;
    let restored = rig.succeeded(revert_first).await;
    assert_eq!(restored["workspace"], json!("ws:second/same#app"));
    assert_eq!(restored["generation"], json!(4));
    assert_eq!(second.file("src/new.txt"), None);
    assert_eq!(rig.fs.lock().calls, 0, "the first sibling never acts");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ambiguous_kind_only_machine_is_refused_before_any_provider() {
    let (rig, second) = crate::fs::sibling_rig();
    let request = json!({"machine": "test/same", "repository": "app", "edits": [
        {"path": "src/new.txt", "op": "write_file", "content": "x"}]});
    let error = rig
        .daemon
        .submit(intent("ambiguous", PATCH, request))
        .await
        .expect_err("the ambiguous request must fail at admission");
    let (reason, message) = refusal(&error);
    assert_eq!(reason, "SW_WORKSPACE_ARGUMENTS", "{message}");
    assert!(
        message.contains("local") && message.contains("second"),
        "{message}"
    );
    assert_eq!(rig.fs.lock().calls, 0, "no provider was called");
    assert_eq!(second.lock().calls, 0, "no provider was called");
    assert_eq!(rig.fs.lock().patches, 0);
    assert_eq!(second.lock().patches, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_machine_named_only_by_the_machines_view_reaches_that_instance() {
    let (rig, second) = crate::fs::sibling_rig_with_machines(json!([{
        "machine": "second/same",
        "provider_instance": "second",
        "observed": "running",
        "resource": {"id": "res_second_same", "generation": 1}
    }]));
    rig.publish_machines().await;
    let host_before = rig.fs.lock().files.clone();

    let read = rig
        .submit(
            "read-same",
            READ,
            json!({"machine": "same", "repository": "app",
                "items": [{"path": "src/a.txt"}]}),
        )
        .await;
    let output = rig.succeeded(read).await;
    assert_eq!(
        output["items"][0]["content"],
        json!("second\n"),
        "{output:?}"
    );
    assert_eq!(rig.fs.lock().calls, 0, "the host fs was not read");
    assert_eq!(rig.fs.lock().files, host_before, "host files unchanged");

    let patch = rig
        .submit(
            "patch-same",
            PATCH,
            json!({"machine": "same", "repository": "app",
                "edits": [{"path": "src/new.txt", "op": "write_file", "content": "one"}]}),
        )
        .await;
    let output = rig.succeeded(patch).await;
    assert_eq!(
        output["workspace"],
        json!("ws:second/same#app"),
        "{output:?}"
    );
    assert_eq!(output["generation"], json!(1));
    assert_eq!(second.file("src/new.txt").as_deref(), Some("one"));
    assert_eq!(rig.fs.lock().calls, 0, "the host fs was not called");
    assert_eq!(rig.fs.lock().patches, 0, "the host fs was not patched");
    assert_eq!(rig.fs.lock().files, host_before, "host files unchanged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_machine_listed_on_two_instances_is_refused_without_effects() {
    let (rig, second) = crate::fs::sibling_rig_with_machines(json!([
        {
            "machine": "local/same",
            "provider_instance": "local",
            "observed": "running",
            "resource": {"id": "res_local_same", "generation": 1}
        },
        {
            "machine": "second/same",
            "provider_instance": "second",
            "observed": "running",
            "resource": {"id": "res_second_same", "generation": 1}
        }
    ]));
    rig.publish_machines().await;
    let host_before = rig.fs.lock().files.clone();
    let second_before = second.lock().files.clone();

    for (key, capability, arguments) in [
        (
            "read-same",
            READ,
            json!({"machine": "same", "repository": "app",
                "items": [{"path": "src/a.txt"}]}),
        ),
        (
            "patch-same",
            PATCH,
            json!({"machine": "same", "repository": "app",
                "edits": [{"path": "src/new.txt", "op": "write_file", "content": "x"}]}),
        ),
    ] {
        let error = rig
            .daemon
            .submit(intent(key, capability, arguments))
            .await
            .expect_err("the ambiguous bare request must fail at admission");
        let (reason, message) = refusal(&error);
        assert_eq!(reason, "SW_WORKSPACE_ARGUMENTS", "{capability}: {message}");
        assert!(
            message.contains("local") && message.contains("second"),
            "{capability}: {message}"
        );
    }
    assert_eq!(rig.fs.lock().calls, 0, "no host provider was called");
    assert_eq!(rig.fs.lock().patches, 0, "the host was not patched");
    assert_eq!(rig.fs.lock().files, host_before, "host files unchanged");
    assert_eq!(second.lock().calls, 0, "no sibling provider was called");
    assert_eq!(second.lock().patches, 0, "the sibling was not patched");
    assert_eq!(
        second.lock().files,
        second_before,
        "sibling files unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_instance_still_selects_a_machine_listed_twice() {
    let (rig, second) = crate::fs::sibling_rig_with_machines(json!([
        {
            "machine": "local/same",
            "provider_instance": "local",
            "observed": "running",
            "resource": {"id": "res_local_same", "generation": 1}
        },
        {
            "machine": "second/same",
            "provider_instance": "second",
            "observed": "running",
            "resource": {"id": "res_second_same", "generation": 1}
        }
    ]));
    rig.publish_machines().await;
    let host_before = rig.fs.lock().files.clone();

    let read = rig
        .submit(
            "read-second",
            READ,
            json!({"machine": "same", "instance": "second", "repository": "app",
                "items": [{"path": "src/a.txt"}]}),
        )
        .await;
    let output = rig.succeeded(read).await;
    assert_eq!(
        output["items"][0]["content"],
        json!("second\n"),
        "{output:?}"
    );
    assert_eq!(rig.fs.lock().calls, 0, "the host fs was not read");

    let second_patch = rig
        .submit(
            "patch-second",
            PATCH,
            json!({"machine": "same", "instance": "second", "repository": "app",
                "edits": [{"path": "src/new.txt", "op": "write_file", "content": "second"}]}),
        )
        .await;
    let output = rig.succeeded(second_patch).await;
    assert_eq!(
        output["workspace"],
        json!("ws:second/same#app"),
        "{output:?}"
    );
    assert_eq!(second.file("src/new.txt").as_deref(), Some("second"));
    assert_eq!(rig.fs.lock().files, host_before, "host files unchanged");
    assert_eq!(rig.fs.lock().calls, 0, "the host fs was not called");

    let local_patch = rig
        .submit(
            "patch-local",
            PATCH,
            json!({"machine": "same", "instance": "local", "repository": "app",
                "edits": [{"path": "src/new.txt", "op": "write_file", "content": "local"}]}),
        )
        .await;
    let output = rig.succeeded(local_patch).await;
    assert_eq!(
        output["workspace"],
        json!("ws:local/same#app"),
        "{output:?}"
    );
    assert_eq!(rig.fs.file("src/new.txt").as_deref(), Some("local"));
    assert_eq!(second.file("src/new.txt").as_deref(), Some("second"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_workspace_before_the_first_machines_poll_keeps_its_historical_key() {
    let (rig, second) = crate::fs::sibling_rig_with_machines(json!([{
        "machine": "second/same",
        "provider_instance": "second",
        "observed": "running",
        "resource": {"id": "res_second_same", "generation": 1}
    }]));
    let patch = rig
        .submit(
            "historical",
            PATCH,
            json!({"machine": "same", "repository": "app",
                "edits": [{"path": "src/historical.txt", "op": "write_file", "content": "host"}]}),
        )
        .await;
    let output = rig.succeeded(patch).await;
    assert_eq!(output["workspace"], json!("ws:same#app"), "{output:?}");
    assert_eq!(rig.fs.file("src/historical.txt").as_deref(), Some("host"));
    assert_eq!(
        second.lock().calls,
        0,
        "the sibling was not called before the poll"
    );
    assert_eq!(second.file("src/historical.txt"), None);

    rig.publish_machines().await;
    let later = rig
        .submit(
            "after-poll",
            PATCH,
            json!({"machine": "same", "repository": "app",
                "edits": [{"path": "src/after.txt", "op": "write_file", "content": "second"}]}),
        )
        .await;
    let output = rig.succeeded(later).await;
    assert_eq!(
        output["workspace"],
        json!("ws:second/same#app"),
        "{output:?}"
    );
    assert_eq!(second.file("src/after.txt").as_deref(), Some("second"));
    assert_eq!(rig.fs.file("src/historical.txt").as_deref(), Some("host"));
}
