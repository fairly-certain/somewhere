//! Regression tests for workspace root/repository symlink confinement (36-F01), absolute-path
//! refusal in `list` (36-F02), and batched `stat` listing on large trees (38-F02).

use std::collections::BTreeMap;

use super::*;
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
fn symlinked_workspace_root_and_repository_are_refused_across_all_verbs() {
    let w = world("root-symlink-escape");
    // Place an outside directory beside the guest home (outside guest_root).
    let outside = w
        .local
        .home
        .parent()
        .unwrap()
        .join(format!("outside-root-escape-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("canary.txt"), b"CANARY-OUTSIDE-GUEST-ROOT\n").unwrap();

    // Symlinked root -> ../outside, symlinked ~/stack/evilrepo -> ../../outside, and -> /etc.
    std::fs::create_dir_all(w.local.home.join("stack")).unwrap();
    std::os::unix::fs::symlink(&outside, w.local.home.join("evil_root")).unwrap();
    std::os::unix::fs::symlink(&outside, w.local.home.join("stack/evilrepo")).unwrap();
    std::os::unix::fs::symlink("/etc", w.local.home.join("dir_escape")).unwrap();

    for (label, bad_root) in [
        (
            "root=evil_root",
            RunDir::UnderHome(GuestPath::new("evil_root").unwrap()),
        ),
        (
            "repository=evilrepo",
            RunDir::UnderHome(GuestPath::new("stack/evilrepo").unwrap()),
        ),
        (
            "root=dir_escape",
            RunDir::UnderHome(GuestPath::new("dir_escape").unwrap()),
        ),
    ] {
        // 1. read
        let read_reply = ok(block_on(w.fs.read(
            &w.op,
            ReadRequest {
                machine: "m".into(),
                root: bad_root.clone(),
                items: vec![item("canary.txt")],
                max_total_bytes: None,
                include_line_numbers: false,
                timeout: T,
            },
        )));
        assert_eq!(
            read_reply.items[0].error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "{label}: read must refuse symlinked root"
        );
        assert!(read_reply.items[0].content.is_empty());

        // 2. stat
        let stat_reply = ok(block_on(w.fs.stat(
            &w.op,
            StatRequest {
                machine: "m".into(),
                root: bad_root.clone(),
                paths: vec!["canary.txt".into()],
                include_sha256: false,
                timeout: T,
            },
        )));
        assert_eq!(
            stat_reply.items[0].error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "{label}: stat must refuse symlinked root"
        );

        // 3. list
        let list_reply = ok(block_on(w.fs.list(
            &w.op,
            ListRequest {
                machine: "m".into(),
                root: bad_root.clone(),
                path: String::new(),
                depth: Some(2),
                max_entries: Some(10),
                include_hidden: None,
                skip: None,
                timeout: T,
            },
        )));
        assert_eq!(
            list_reply.error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "{label}: list must refuse symlinked root"
        );
        assert!(list_reply.entries.is_empty());

        // 4. search
        let search_reply = ok(block_on(w.fs.search(
            &w.op,
            SearchRequest {
                machine: "m".into(),
                root: bad_root.clone(),
                pattern: "CANARY".into(),
                literal: true,
                case_sensitive: None,
                globs: Vec::new(),
                max_matches: None,
                context_lines: None,
                max_bytes: None,
                timeout: T,
            },
        )));
        assert_eq!(
            search_reply.error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "{label}: search must refuse symlinked root"
        );
        assert!(search_reply.matches.is_empty());

        // 5. patch
        let patch_reply = ok(block_on(w.fs.patch(
            &w.op,
            PatchRequest {
                machine: "m".into(),
                root: bad_root.clone(),
                edits: vec![edit(
                    "canary.txt",
                    EditOp::WriteFile {
                        content: "OVERWRITTEN\n".into(),
                        overwrite: true,
                        create_parents: false,
                    },
                )],
                return_before_bytes_limit: None,
                fsync: false,
                timeout: T,
            },
        )));
        assert_eq!(
            patch_reply.error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "{label}: patch must refuse symlinked root"
        );

        // 6. warm_exec (backs workspace.run.v1 and workspace.eval.v1)
        let warm_reply = ok(block_on(w.fs.warm_exec(
            &w.op,
            WarmExecRequest {
                machine: "m".into(),
                root: bad_root.clone(),
                steps: vec![step(&["sh", "-c", "touch escaped && cat canary.txt"])],
                stop_on_error: Some(true),
                env: BTreeMap::new(),
                step_timeout: None,
                max_output_bytes: None,
                timeout: T,
            },
        )));
        assert!(!warm_reply.ok);
        assert_eq!(
            warm_reply.steps[0].error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "{label}: warm_exec must refuse symlinked root"
        );
        assert!(warm_reply.steps[0].stdout.is_empty());
    }

    // Outside canary was never modified and no file was created outside.
    assert_eq!(
        std::fs::read(outside.join("canary.txt")).unwrap(),
        b"CANARY-OUTSIDE-GUEST-ROOT\n"
    );
    assert!(!outside.join("escaped").exists());

    // Absolute paths in workspace.list.v1 ("/" and "/etc") are refused with escape_refused
    // before any trailing-slash trimming.
    for abs in ["/", "///", "/etc", "/etc/"] {
        let abs_list = ok(block_on(w.fs.list(
            &w.op,
            ListRequest {
                machine: "m".into(),
                root: RunDir::Home,
                path: abs.into(),
                depth: Some(1),
                max_entries: Some(10),
                include_hidden: None,
                skip: None,
                timeout: T,
            },
        )));
        assert_eq!(
            abs_list.error.as_ref().map(|e| e.code.as_str()),
            Some("escape_refused"),
            "list({abs:?}) must return escape_refused"
        );
    }

    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn batched_list_handles_large_tree_and_spaces_in_filenames() {
    let w = world("batched-list-perf");
    // Create a 1,000-file nested tree plus filenames with spaces and a skipped `.git` directory.
    for pkg in 0..20 {
        let dir = path(&w, &format!("packages/pkg_{pkg:02}/src"));
        std::fs::create_dir_all(&dir).unwrap();
        for f in 0..50 {
            std::fs::write(dir.join(format!("mod {f:02}.ts")), b"export const x = 1;\n").unwrap();
        }
    }
    std::fs::create_dir_all(path(&w, ".git/objects")).unwrap();
    std::fs::write(path(&w, ".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(path(&w, "with space.txt"), b"hello world\n").unwrap();

    w.local.calls.lock().unwrap().clear();
    let reply = ok(block_on(w.fs.list(
        &w.op,
        ListRequest {
            machine: "m".into(),
            root: root(),
            path: String::new(),
            depth: Some(4),
            max_entries: Some(2000),
            include_hidden: Some(true),
            skip: None,
            timeout: T,
        },
    )));
    assert_eq!(reply.error, None);
    assert!(!reply.truncated);
    assert_eq!(reply.skipped, vec![".git", "node_modules"]);
    assert!(
        reply.entries.iter().any(|e| e.path == "with space.txt"
            && e.kind.as_deref() == Some("file")
            && e.size == Some(12)),
        "space-containing filename must be parsed cleanly"
    );
    assert!(
        reply
            .entries
            .iter()
            .any(|e| e.path == "packages/pkg_19/src/mod 49.ts"
                && e.kind.as_deref() == Some("file")),
        "nested space-containing filename must be listed"
    );
    // 1000 nested files + 41 nested dirs + with space.txt + seeded world files.
    assert!(
        reply.entries.len() >= 1042,
        "expected >= 1042 entries, got {}",
        reply.entries.len()
    );
    assert_eq!(
        w.local.calls.lock().unwrap().len(),
        1,
        "batched list runs as a single guest command"
    );
}
