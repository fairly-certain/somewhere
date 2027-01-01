//! Schema-contract and dirty-guard unit tests for `sw-client-cli-workspace`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::{Value, json};
use sw_client_cli_core::context::{CliCtx, CliIo, GlobalOptions};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::CommandRunner;

use crate::tests::test_paths;
use crate::tests_dev::{FakeGitRunner, MockDaemon, run_with_runner};
use crate::{core_commands, legacy_commands};

#[test]
fn down_dirty_guard_requires_exact_checkout_and_confirm_prompts() {
    let row = json!({ "machine": "boat/app", "fleet": { "name": "app", "provider": "boat" } });
    // `app-other` MUST NOT satisfy expected root `/workspace/app`.
    let wrong_checkout = json!({
        "machines_observed": 1,
        "claims": [
            { "machine": "boat/app", "subject": "machine/boat/app/repo/app-other", "type": "dirty", "object": 0 },
            { "machine": "boat/app", "subject": "machine/boat/app/repo/app-other", "type": "ahead", "object": 0 },
            { "machine": "boat/app", "subject": "machine/boat/app/repo/app-other", "type": "checked_out", "object": "machine/boat/app/branch/main" }
        ]
    });
    assert!(
        crate::down::inspect_strict_git_observe_result(
            &wrong_checkout,
            &row,
            &["/workspace/app".to_owned()]
        )
        .is_err(),
        "app-other must not satisfy /workspace/app"
    );

    // Exact match passes.
    let exact_checkout = json!({
        "machines_observed": 1,
        "claims": [
            { "machine": "boat/app", "subject": "machine/boat/app/repo/app", "type": "dirty", "object": 0 },
            { "machine": "boat/app", "subject": "machine/boat/app/repo/app", "type": "ahead", "object": 0 },
            { "machine": "boat/app", "subject": "machine/boat/app/repo/app", "type": "checked_out", "object": "machine/boat/app/branch/main" }
        ]
    });
    assert!(
        crate::down::inspect_strict_git_observe_result(
            &exact_checkout,
            &row,
            &["/workspace/app".to_owned()]
        )
        .is_ok()
    );

    // Confirm helper: yes passes, no/empty cancels, non-interactive refuses.
    let dir = tempfile::tempdir().expect("tempdir");
    let dummy_runner: Arc<dyn CommandRunner> = Arc::new(FakeGitRunner {
        repo_root: dir.path().to_path_buf(),
        git_dir: dir.path().join(".git"),
        head_sha: "abc".to_owned(),
        worktrees: Vec::new(),
    });
    let check_confirm = |input: &[u8], interactive: bool| {
        let mut stdin = std::io::Cursor::new(input);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = CliIo::new(&mut stdin, &mut stdout, &mut stderr);
        io.interactive_stdin = interactive;
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                non_interactive: !interactive,
                format: Format::Table,
                ..GlobalOptions::default()
            },
            daemon: test_paths(dir.path(), "x.sock"),
            runner: Arc::clone(&dummy_runner),
            io,
            cancel: Arc::new(AtomicBool::new(false)),
        };
        crate::down::confirm_destructive_action(&mut ctx, "destroy?", "pass --yes")
    };
    assert!(check_confirm(b"y\n", true).is_ok());
    assert_eq!(
        check_confirm(b"n\n", true).expect_err("no").code,
        "SW_OPERATION_CANCELLED"
    );
    assert_eq!(
        check_confirm(b"\n", true).expect_err("empty").code,
        "SW_OPERATION_CANCELLED"
    );
    assert_eq!(
        check_confirm(b"y\n", false)
            .expect_err("non-interactive")
            .code,
        "SW_CONFIRMATION_REQUIRED"
    );
}

#[cfg(test)]
fn legacy_down_row() -> Value {
    json!({
        "machine": "boat/dup",
        "provider_instance": "boat-android-emu",
        "resource": { "id": "res_3", "generation": 1 },
        "fleet": { "name": "dup", "provider": "boat", "state": "running" },
        "observed": "running"
    })
}

#[cfg(test)]
fn legacy_clean_observe_result(resource_id: &str) -> Value {
    let checkout = format!("{resource_id}/repo/app/checkout/main");
    json!({
        "machines_observed": 1,
        "claims": [
            {
                "subject": checkout,
                "type": "dirty",
                "object": { "kind": "value", "value": 0 }
            },
            {
                "subject": checkout,
                "type": "ahead",
                "object": { "kind": "value", "value": 0 }
            },
            {
                "subject": checkout,
                "type": "checked_out",
                "object": {
                    "kind": "subject",
                    "subject": format!("{resource_id}/repo/app/branch/main")
                }
            },
            {
                "subject": checkout,
                "type": "path",
                "object": { "kind": "value", "value": "/workspace/app" }
            }
        ]
    })
}

#[cfg(test)]
#[test]
fn down_legacy_observer_selector_and_claim_matching_use_resource_id() {
    let row = legacy_down_row();
    assert_eq!(
        crate::down_guard::observer_machine_selector(&row),
        Some("res_3")
    );
    assert!(crate::down_guard::observer_selector_matches_row(
        "res_3", &row
    ));
    let sibling = json!({
        "machine": "daytona/other",
        "provider_instance": "daytona",
        "resource": { "id": "res_4" },
        "fleet": { "name": "other", "provider": "daytona" },
        "observed": "running"
    });
    assert!(!crate::down_guard::observer_selector_matches_row(
        "res_3", &sibling
    ));

    let no_resource = json!({
        "machine": "boat/dup",
        "fleet": { "name": "dup", "provider": "boat" }
    });
    assert_eq!(
        crate::down_guard::observer_machine_selector(&no_resource),
        Some("boat/dup")
    );
    assert!(crate::down_guard::observer_selector_matches_row(
        "dup",
        &no_resource
    ));

    assert!(crate::down_guard::claim_matches_machine(
        &json!({ "subject": "res_3", "type": "workspace.checkout" }),
        &row
    ));
    assert!(crate::down_guard::claim_matches_machine(
        &json!({ "subject": "res_3/repo/app/checkout/main", "type": "dirty" }),
        &row
    ));
    assert!(crate::down_guard::claim_matches_machine(
        &json!({ "subject": "boat-android-emu/dup", "type": "workspace.checkout" }),
        &row
    ));
    assert!(crate::down_guard::claim_matches_machine(
        &json!({ "subject": "boat/dup", "type": "workspace.checkout" }),
        &row
    ));
    assert!(!crate::down_guard::claim_matches_machine(
        &json!({ "subject": "res_4", "type": "workspace.checkout" }),
        &row
    ));
    assert!(!crate::down_guard::claim_matches_machine(
        &json!({ "subject": "daytona/dup", "type": "workspace.checkout" }),
        &row
    ));
}

#[cfg(test)]
#[test]
fn down_guard_accepts_legacy_resource_subject_claims_and_rejects_siblings() {
    let row = legacy_down_row();
    let roots = ["/workspace/app".to_owned()];

    let clean = legacy_clean_observe_result("res_3");
    assert!(
        crate::down::inspect_strict_git_observe_result(&clean, &row, &roots).is_ok(),
        "clean legacy resource-subject claims must pass"
    );

    let mut dirty = clean.clone();
    dirty["claims"][0]["object"]["value"] = json!(2);
    let err = crate::down::inspect_strict_git_observe_result(&dirty, &row, &roots)
        .expect_err("dirty legacy claim must fail closed");
    assert_eq!(err.code, "SW_DOWN_DIRTY_WORKSPACE");

    let sibling_only = legacy_clean_observe_result("res_4");
    assert!(
        crate::down::inspect_strict_git_observe_result(&sibling_only, &row, &roots).is_err(),
        "a sibling's clean claims must not satisfy the legacy target"
    );

    let mut ambiguous = clean.clone();
    ambiguous["machines_observed"] = json!(2);
    let err = crate::down::inspect_strict_git_observe_result(&ambiguous, &row, &roots)
        .expect_err("two observed machines must fail closed");
    assert_eq!(err.code, "SW_DOWN_DIRTY_WORKSPACE");
}

#[cfg(test)]
fn run_legacy_down(
    rows: Vec<Value>,
    observed: u64,
) -> (
    sw_client_cli_core::error::CliResult<bool>,
    Vec<(String, Value)>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let srv = MockDaemon::start(dir.path(), "down.sock", rows);
    let mut result = legacy_clean_observe_result("res_3");
    result["machines_observed"] = json!(observed);
    srv.set_capability_result(sw_names::WORKSPACE_GIT_OBSERVE_V1, result);
    let runner = Arc::new(FakeGitRunner {
        repo_root: dir.path().to_path_buf(),
        git_dir: dir.path().join(".git"),
        head_sha: "abc".to_owned(),
        worktrees: Vec::new(),
    });
    let (res, _, _) = run_with_runner(
        core_commands(),
        &[
            "sw",
            "down",
            "boat/dup",
            "--destroy",
            "--yes",
            "--dir",
            dir.path().to_str().unwrap(),
        ],
        srv.paths.clone(),
        Format::Json,
        runner,
        &[],
        false,
    );
    (res, srv.captured_intents())
}

#[test]
fn down_legacy_row_observes_by_resource_id_and_deletes_canonical() {
    let (res, intents) = run_legacy_down(vec![legacy_down_row()], 1);
    res.expect("delete the clean workspace");
    assert_eq!(intents.len(), 2, "intents={intents:?}");
    assert_eq!(intents[0].0, sw_names::WORKSPACE_GIT_OBSERVE_V1);
    assert_eq!(intents[0].1["machine"], "res_3");
    assert_eq!(intents[1].0, sw_names::MACHINE_DELETE_V1);
    assert_eq!(intents[1].1["machine"], "boat-android-emu/dup");
    assert_eq!(intents[1].1["instance"], "boat-android-emu");
}

#[cfg(test)]
#[test]
fn down_legacy_row_refuses_ambiguous_resource_selector() {
    let sibling = json!({"machine":"daytona/other","provider_instance":"daytona",
        "resource":{"id":"res_3","generation":1},"fleet":{"name":"other","provider":"daytona","state":"running"},"observed":"running"});
    let (res, intents) = run_legacy_down(vec![legacy_down_row(), sibling], 1);
    assert_eq!(res.unwrap_err().code, "SW_DOWN_DIRTY_WORKSPACE");
    assert!(
        intents.is_empty(),
        "must not observe or delete: {intents:?}"
    );
}

#[test]
fn down_legacy_row_refuses_observer_reporting_two_machines() {
    let (res, intents) = run_legacy_down(vec![legacy_down_row()], 2);
    assert_eq!(res.unwrap_err().code, "SW_DOWN_DIRTY_WORKSPACE");
    assert_eq!(
        intents.len(),
        1,
        "only observe may be submitted: {intents:?}"
    );
    assert_eq!(intents[0].0, sw_names::WORKSPACE_GIT_OBSERVE_V1);
}

#[test]
fn strict_daemon_schemas_match_exec_sync_patch_and_offload_payloads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let srv = MockDaemon::start(
        dir.path(),
        "schema.sock",
        vec![json!({
            "machine": "docker/m1",
            "provider_instance": "docker",
            "fleet": { "name": "m1", "provider": "docker" },
            "observed": "running"
        })],
    );
    let runner: Arc<dyn CommandRunner> = Arc::new(FakeGitRunner {
        repo_root: dir.path().to_path_buf(),
        git_dir: dir.path().join(".git"),
        head_sha: "abc".to_owned(),
        worktrees: Vec::new(),
    });

    // exec: no `tty` or `clean_env` keys allowed (`--tty` requires non-structured output).
    let (res, _, _) = run_with_runner(
        legacy_commands(),
        &[
            "sw",
            "exec",
            "docker/m1",
            "--tty",
            "--clean-env",
            "--",
            "ls",
        ],
        srv.paths.clone(),
        Format::Table,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "exec failed: {res:?}");

    // fs sync: exact WorkspaceSyncArguments keys only.
    let (res, _, _) = run_with_runner(
        core_commands(),
        &[
            "sw",
            "fs",
            "sync",
            "docker/m1",
            dir.path().to_str().expect("utf8"),
            "~/work",
        ],
        srv.paths.clone(),
        Format::Json,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "fs sync failed: {res:?}");

    // fs patch: exact EditKind::ReplaceExact.
    let (res, _, _) = run_with_runner(
        core_commands(),
        &[
            "sw",
            "fs",
            "patch",
            "docker/m1",
            "a.txt",
            "--old",
            "foo",
            "--new",
            "bar",
        ],
        srv.paths.clone(),
        Format::Json,
        Arc::clone(&runner),
        &[],
        false,
    );
    assert!(res.is_ok(), "fs patch failed: {res:?}");

    // run: exact OffloadRunArguments (`command`, `timeout_seconds`, no `argv`/`install_if_needed`).
    let (res, _, _) = run_with_runner(
        core_commands(),
        &["sw", "run", "--timeout", "45s", "--", "echo", "hi"],
        srv.paths.clone(),
        Format::Json,
        runner,
        &[],
        false,
    );
    assert!(res.is_ok(), "run failed: {res:?}");

    let intents = srv.captured_intents();
    assert_eq!(intents.len(), 4);
    let exec_args: &Value = &intents[0].1;
    assert!(exec_args.get("tty").is_none());
    assert!(exec_args.get("clean_env").is_none());
    assert!(exec_args.get("terminal").is_some());
    assert_eq!(exec_args["argv"][0], "env");

    let sync_args = &intents[1].1;
    assert!(sync_args.get("local_root").is_some());
    assert!(sync_args.get("dry_run").is_none());
    assert!(sync_args.get("guest_dir").is_none());
    assert!(sync_args.get("archive_base64").is_none());

    let patch_args = &intents[2].1;
    assert_eq!(patch_args["edits"][0]["op"], "replace_exact");
    assert_eq!(patch_args["edits"][0]["target"], "foo");
    assert_eq!(patch_args["edits"][0]["replacement"], "bar");

    let run_args = &intents[3].1;
    assert_eq!(run_args["command"], json!(["echo", "hi"]));
    assert_eq!(run_args["timeout_seconds"], 45);
    assert!(run_args.get("argv").is_none());
    assert!(run_args.get("timeout_secs").is_none());
    assert!(run_args.get("install_if_needed").is_none());
}
