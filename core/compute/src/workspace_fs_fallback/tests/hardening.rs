//! Regression tests for fallback hardening: symlink confinement, exclusive patch staging and
//! mode preservation, `NotRunning` on empty batches, overall `warm_exec` batch deadline and
//! mid-batch stop preservation, safe `./` prefixing (`-` filenames), NUL-delimited `list`
//! records (newlines in filenames), and executor output truncation propagation.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::deps::ManualClock;
use crate::workspace_fs::{EditOp, ExecStep, PatchEdit};

fn edit(path: &str, op: EditOp) -> PatchEdit {
    PatchEdit {
        path: path.into(),
        expected_sha256: None,
        op,
    }
}

fn step(argv: &[&str]) -> ExecStep {
    ExecStep {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        env: BTreeMap::new(),
        timeout: None,
        directory: None,
    }
}

#[test]
fn symlink_escapes_are_refused_in_read_stat_list_patch_and_search() {
    let w = world("symlink-escape");
    // Create a secret file outside the workspace root (`home/outside/secret.txt`).
    let outside_dir = w.local.home.join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let secret = outside_dir.join("secret.txt");
    std::fs::write(&secret, b"outside-secret-needle\n").unwrap();

    // Symlink to outside file and symlink to outside directory inside workspace root.
    std::os::unix::fs::symlink(&secret, path(&w, "link-file")).unwrap();
    std::os::unix::fs::symlink(&outside_dir, path(&w, "link-dir")).unwrap();

    // read refuses both leaf symlink and traversal through symlink directory.
    let read_reply = read(
        &w,
        vec![item("link-file"), item("link-dir/secret.txt")],
        None,
        false,
    );
    assert_eq!(
        read_reply.items[0].error.as_ref().unwrap().code,
        "escape_refused"
    );
    assert_eq!(
        read_reply.items[1].error.as_ref().unwrap().code,
        "escape_refused"
    );

    // stat describes a leaf symlink without following it, but refuses symlink parent traversal.
    let stat_reply = ok(block_on(w.fs.stat(
        &w.op,
        StatRequest {
            machine: "m".into(),
            root: root(),
            paths: vec!["link-file".into(), "link-dir/secret.txt".into()],
            include_sha256: true,
            timeout: T,
        },
    )));
    assert_eq!(stat_reply.items[0].kind.as_deref(), Some("symlink"));
    assert_eq!(stat_reply.items[0].sha256, None);
    assert_eq!(
        stat_reply.items[1].error.as_ref().unwrap().code,
        "escape_refused"
    );

    // list refuses listing a symlink directory.
    let list_reply = ok(block_on(w.fs.list(
        &w.op,
        ListRequest {
            machine: "m".into(),
            root: root(),
            path: "link-dir".into(),
            depth: Some(2),
            max_entries: None,
            include_hidden: None,
            skip: None,
            timeout: T,
        },
    )));
    assert_eq!(list_reply.error.as_ref().unwrap().code, "escape_refused");

    // patch refuses writing through symlink dir or overwriting a symlink target.
    for target in ["link-file", "link-dir/secret.txt", "link-dir/new.txt"] {
        let reply = ok(block_on(w.fs.patch(
            &w.op,
            PatchRequest {
                machine: "m".into(),
                root: root(),
                edits: vec![edit(
                    target,
                    EditOp::WriteFile {
                        content: b"pwned\n".to_vec(),
                        create_parents: true,
                        overwrite: true,
                    },
                )],
                return_before_bytes_limit: None,
                fsync: false,
                timeout: T,
            },
        )));
        assert!(!reply.applied, "{target} should have been refused");
        let code = reply.error.as_ref().unwrap().code.as_str();
        assert!(
            matches!(code, "escape_refused" | "not_regular"),
            "{target}: unexpected error {code}"
        );
    }
    assert_eq!(
        std::fs::read(&secret).unwrap(),
        b"outside-secret-needle\n",
        "outside file untouched"
    );
    assert!(!outside_dir.join("new.txt").exists());

    // search does not follow symlinks pointing outside the root.
    let search_reply = ok(block_on(w.fs.search(
        &w.op,
        SearchRequest {
            machine: "m".into(),
            root: root(),
            pattern: "outside-secret-needle".into(),
            literal: true,
            case_sensitive: None,
            globs: Vec::new(),
            max_matches: None,
            context_lines: None,
            max_bytes: None,
            timeout: T,
        },
    )));
    assert!(
        search_reply.matches.is_empty(),
        "search followed symlink outside root: {:?}",
        search_reply.matches
    );
}

#[test]
fn patch_preserves_mode_uses_exclusive_temp_and_refuses_concurrent_create() {
    let w = world("patch-mode");
    let target_file = path(&w, "src/a.txt");
    std::fs::set_permissions(&target_file, std::fs::Permissions::from_mode(0o750)).unwrap();
    let reply = ok(block_on(w.fs.patch(
        &w.op,
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits: vec![
                edit(
                    "src/a.txt",
                    EditOp::ReplaceExact {
                        target: "gamma".into(),
                        replacement: "GAMMA".into(),
                        expected_matches: None,
                        replace_all: false,
                    },
                ),
                edit(
                    "src/fresh.txt",
                    EditOp::WriteFile {
                        content: b"fresh\n".to_vec(),
                        create_parents: false,
                        overwrite: false,
                    },
                ),
            ],
            return_before_bytes_limit: None,
            fsync: true,
            timeout: T,
        },
    )));
    assert!(reply.applied, "{:?}", reply.error);
    let mode = std::fs::metadata(&target_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o750, "existing executable mode preserved");
    let fresh_mode = std::fs::metadata(path(&w, "src/fresh.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert!(
        fresh_mode & 0o044 != 0,
        "new file uses normal umask permissions rather than mktemp's 0600 (got {fresh_mode:o})"
    );

    // Concurrent creation of a new file before commit is refused via atomic `ln`.
    *w.local.tamper.lock().unwrap() = Some((path(&w, "src/raced.txt"), b"from-other\n".to_vec()));
    let raced = ok(block_on(w.fs.patch(
        &w.op,
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits: vec![edit(
                "src/raced.txt",
                EditOp::WriteFile {
                    content: b"ours\n".to_vec(),
                    create_parents: false,
                    overwrite: false,
                },
            )],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: T,
        },
    )));
    assert!(!raced.applied);
    assert_eq!(raced.error.unwrap().code, "concurrent_modification");
    assert_eq!(
        std::fs::read(path(&w, "src/raced.txt")).unwrap(),
        b"from-other\n"
    );
}

#[test]
fn empty_batches_report_not_running_on_stopped_machine() {
    let w = world("empty-stopped");
    *w.local.state.lock().unwrap() = MachineState::Stopped;
    let stopped = WorkspaceFsReply::NotRunning(MachineState::Stopped);

    assert_eq!(
        block_on(w.fs.read(
            &w.op,
            ReadRequest {
                machine: "m".into(),
                root: root(),
                items: Vec::new(),
                max_total_bytes: None,
                include_line_numbers: false,
                timeout: T,
            },
        ))
        .unwrap()
        .map(|_| ()),
        stopped
    );
    assert_eq!(
        block_on(w.fs.stat(
            &w.op,
            StatRequest {
                machine: "m".into(),
                root: root(),
                paths: Vec::new(),
                include_sha256: false,
                timeout: T,
            },
        ))
        .unwrap()
        .map(|_| ()),
        stopped
    );
    assert_eq!(
        block_on(w.fs.patch(
            &w.op,
            PatchRequest {
                machine: "m".into(),
                root: root(),
                edits: Vec::new(),
                return_before_bytes_limit: None,
                fsync: false,
                timeout: T,
            },
        ))
        .unwrap()
        .map(|_| ()),
        stopped
    );
    assert_eq!(
        block_on(w.fs.warm_exec(
            &w.op,
            WarmExecRequest {
                machine: "m".into(),
                root: root(),
                steps: Vec::new(),
                stop_on_error: None,
                env: BTreeMap::new(),
                step_timeout: None,
                max_output_bytes: None,
                timeout: T,
            },
        ))
        .unwrap()
        .map(|_| ()),
        stopped
    );
}

#[test]
fn warm_exec_enforces_overall_batch_deadline_and_preserves_steps_on_mid_batch_stop() {
    let mut w = world("warm-deadline");
    let clock = Arc::new(ManualClock::new("2026-11-26T09:00:00Z".parse().unwrap()));
    w.fs = ExecutorFsFallback::new(w.local.clone()).with_clock(clock.clone());
    // Each executed step advances the manual clock by 6s; batch timeout is 10s.
    *w.local.advance_clock.lock().unwrap() = Some((clock.clone(), SignedDuration::from_secs(6)));
    let reply = ok(block_on(w.fs.warm_exec(
        &w.op,
        WarmExecRequest {
            machine: "m".into(),
            root: root(),
            steps: vec![
                step(&["sh", "-c", "printf step1"]),
                step(&["sh", "-c", "printf step2"]),
                step(&["sh", "-c", "printf step3"]),
            ],
            stop_on_error: Some(false),
            env: BTreeMap::new(),
            step_timeout: Some(SignedDuration::from_secs(9)),
            max_output_bytes: None,
            timeout: SignedDuration::from_secs(10),
        },
    )));
    assert!(!reply.ok);
    // Step 1 got 9s (clamped from 10s), took 6s; step 2 got remaining 4s, took 6s (total 12s > 10s);
    // step 3 did not run and recorded batch timeout!
    assert_eq!(reply.steps.len(), 3);
    assert_eq!(reply.steps[0].stdout, "step1");
    assert_eq!(reply.steps[1].stdout, "step2");
    assert!(reply.steps[2].timed_out);
    assert_eq!(reply.steps[2].error.as_ref().unwrap().code, "timeout");
    let timeouts = w.local.timeouts.lock().unwrap().clone();
    assert_eq!(
        timeouts,
        [SignedDuration::from_secs(9), SignedDuration::from_secs(4)]
    );

    // Mid-batch stop preserves already-completed steps instead of discarding them.
    *w.local.advance_clock.lock().unwrap() = None;
    w.local.calls.lock().unwrap().clear();
    *w.local.stop_after.lock().unwrap() = Some(1);
    let stopped = ok(block_on(w.fs.warm_exec(
        &w.op,
        WarmExecRequest {
            machine: "m".into(),
            root: root(),
            steps: vec![
                step(&["sh", "-c", "printf kept"]),
                step(&["sh", "-c", "printf never"]),
            ],
            stop_on_error: Some(false),
            env: BTreeMap::new(),
            step_timeout: None,
            max_output_bytes: None,
            timeout: T,
        },
    )));
    assert!(!stopped.ok);
    assert_eq!(stopped.steps.len(), 2);
    assert_eq!(stopped.steps[0].exit_code, 0);
    assert_eq!(stopped.steps[0].stdout, "kept");
    assert_eq!(stopped.steps[1].error.as_ref().unwrap().code, "not_running");
}

#[test]
fn dash_filename_newline_listing_and_output_truncation_are_handled_safely() {
    let w = world("dash-and-nul");
    std::fs::write(path(&w, "-"), b"dash-contents\n").unwrap();
    std::fs::write(path(&w, "line1\nline2.txt"), b"newline-name\n").unwrap();

    // Reading `-` reads `./-` instead of stdin.
    let read_dash = read(&w, vec![item("-")], None, false);
    assert_eq!(read_dash.items[0].content, "dash-contents\n");
    assert_eq!(read_dash.items[0].error, None);

    // Statting `-` describes `./-`.
    let stat_dash = ok(block_on(w.fs.stat(
        &w.op,
        StatRequest {
            machine: "m".into(),
            root: root(),
            paths: vec!["-".into()],
            include_sha256: true,
            timeout: T,
        },
    )));
    assert!(stat_dash.items[0].exists);
    assert_eq!(
        stat_dash.items[0].sha256.as_deref(),
        Some(tagged(b"dash-contents\n").as_str())
    );

    // Patching `-` updates `./-`.
    let patched = ok(block_on(w.fs.patch(
        &w.op,
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits: vec![edit(
                "-",
                EditOp::ReplaceExact {
                    target: "dash-contents".into(),
                    replacement: "dash-updated".into(),
                    expected_matches: None,
                    replace_all: false,
                },
            )],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: T,
        },
    )));
    assert!(patched.applied, "{:?}", patched.error);
    assert_eq!(std::fs::read(path(&w, "-")).unwrap(), b"dash-updated\n");

    // NUL-delimited `list` preserves filenames containing newlines cleanly.
    let listed = ok(block_on(w.fs.list(
        &w.op,
        ListRequest {
            machine: "m".into(),
            root: root(),
            path: String::new(),
            depth: Some(1),
            max_entries: None,
            include_hidden: Some(false),
            skip: None,
            timeout: T,
        },
    )));
    let names: Vec<_> = listed.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(
        names.contains(&"line1\nline2.txt"),
        "newline filename missing or split: {names:?}"
    );
    assert!(names.contains(&"-"), "dash filename missing: {names:?}");
    assert!(!listed.truncated);

    // Executor truncation propagates to both `list` and `search`.
    *w.local.force_truncated.lock().unwrap() = true;
    let list_trunc = ok(block_on(w.fs.list(
        &w.op,
        ListRequest {
            machine: "m".into(),
            root: root(),
            path: String::new(),
            depth: Some(1),
            max_entries: Some(1000),
            include_hidden: Some(true),
            skip: None,
            timeout: T,
        },
    )));
    assert!(
        list_trunc.truncated,
        "list must propagate executor truncation"
    );

    let search_trunc = ok(block_on(w.fs.search(
        &w.op,
        SearchRequest {
            machine: "m".into(),
            root: root(),
            pattern: "needle".into(),
            literal: true,
            case_sensitive: None,
            globs: Vec::new(),
            max_matches: Some(100),
            context_lines: None,
            max_bytes: None,
            timeout: T,
        },
    )));
    assert!(
        search_trunc.truncated,
        "search must propagate executor truncation"
    );
}

#[test]
fn a_warm_step_s_directory_through_a_symlink_is_refused_before_it_runs() {
    let w = world("step-dir-link");
    let outside = w.local.home.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, path(&w, "link-dir")).unwrap();
    std::fs::create_dir_all(path(&w, "real")).unwrap();
    let in_dir = |dir: &str| ExecStep {
        directory: Some(GuestPath::new(dir).unwrap()),
        ..step(&["sh", "-c", "touch ran; pwd"])
    };
    let reply = ok(block_on(w.fs.warm_exec(
        &w.op,
        WarmExecRequest {
            machine: "m".into(),
            root: root(),
            steps: vec![in_dir("link-dir"), in_dir("real")],
            stop_on_error: Some(false),
            env: BTreeMap::new(),
            step_timeout: None,
            max_output_bytes: None,
            timeout: SignedDuration::from_secs(10),
        },
    )));
    assert!(!reply.ok);
    let refused = reply.steps[0].error.as_ref().expect("refused");
    assert_eq!(refused.code, "escape_refused", "{}", refused.message);
    assert_eq!(reply.steps[0].exit_code, -1, "the step never ran");
    assert!(
        !outside.join("ran").exists(),
        "nothing ran outside the root"
    );
    assert_eq!(reply.steps[1].exit_code, 0, "{:?}", reply.steps[1]);
    assert!(path(&w, "real/ran").exists());
}
