//! Patches, searches, warm steps and a stopped machine through the fallback.

use std::collections::BTreeMap;

use super::*;
use crate::workspace_fs::{AfterDigest, EditOp, ExecStep, PatchEdit};

fn patch(w: &World, edits: Vec<PatchEdit>) -> PatchReply {
    ok(block_on(w.fs.patch(
        &w.op,
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits,
            return_before_bytes_limit: None,
            fsync: true,
            timeout: T,
        },
    )))
}

fn edit(path: &str, op: EditOp) -> PatchEdit {
    PatchEdit {
        path: path.into(),
        expected_sha256: None,
        op,
    }
}

fn replace(target: &str, replacement: &str) -> EditOp {
    EditOp::ReplaceExact {
        target: target.into(),
        replacement: replacement.into(),
        expected_matches: None,
        replace_all: false,
    }
}

#[test]
fn a_patch_applies_every_edit_or_none() {
    let w = world("patch");
    let before = b"alpha\nbeta\ngamma\nbeta\n";
    let digest = tagged(before);
    let mut first = edit("src/a.txt", replace("gamma", "GAMMA"));
    first.expected_sha256 = Some(digest.clone());
    let reply = patch(
        &w,
        vec![
            first,
            edit(
                "src/a.txt",
                EditOp::ReplaceRange {
                    start_line: 1,
                    end_line: 1,
                    replacement: "ALPHA".into(),
                },
            ),
            edit(
                "new/dir/n.txt",
                EditOp::WriteFile {
                    content: b"new\n".to_vec(),
                    create_parents: true,
                    overwrite: false,
                },
            ),
            edit("bin.dat", EditOp::DeleteFile),
        ],
    );
    assert!(reply.applied, "{:?}", reply.error);
    assert_eq!(reply.touched, ["src/a.txt", "new/dir/n.txt", "bin.dat"]);
    assert_eq!(
        std::fs::read(path(&w, "src/a.txt")).unwrap(),
        b"ALPHA\nbeta\nGAMMA\nbeta\n"
    );
    assert_eq!(std::fs::read(path(&w, "new/dir/n.txt")).unwrap(), b"new\n");
    assert!(!path(&w, "bin.dat").exists());
    let snapshot = &reply.before_snapshots[0];
    assert_eq!(snapshot.content.as_deref(), Some(&before[..]));
    assert_eq!(
        (snapshot.existed, snapshot.sha256.as_deref()),
        (true, Some(digest.as_str()))
    );
    assert!(!reply.before_snapshots[1].existed);
    assert_eq!(
        reply.after_digests[2],
        AfterDigest {
            path: "bin.dat".into(),
            exists: false,
            sha256: None
        }
    );
    // No temporary file stays behind.
    let left: Vec<_> = std::fs::read_dir(path(&w, "src"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left.len(), 2, "{left:?}");

    // A stale digest, an ambiguous target and a missed target each refuse the whole batch.
    let now = std::fs::read(path(&w, "src/a.txt")).unwrap();
    let mut stale = edit("src/a.txt", replace("ALPHA", "x"));
    stale.expected_sha256 = Some(digest);
    for (edits, code, index) in [
        (
            vec![edit("src/deep/b.rs", replace("main", "x")), stale],
            "stale_digest",
            1,
        ),
        (
            vec![edit("src/a.txt", replace("beta", "x"))],
            "ambiguous_match",
            0,
        ),
        (
            vec![edit("src/a.txt", replace("GAMMA!", "x"))],
            "target_not_found",
            0,
        ),
        (
            vec![edit(
                "x/y.txt",
                EditOp::WriteFile {
                    content: vec![],
                    create_parents: false,
                    overwrite: false,
                },
            )],
            "parent_not_found",
            0,
        ),
        (
            vec![edit(
                "src/a.txt",
                EditOp::WriteFile {
                    content: vec![],
                    create_parents: false,
                    overwrite: false,
                },
            )],
            "exists",
            0,
        ),
    ] {
        let reply = patch(&w, edits);
        let error = reply.error.unwrap();
        assert!(!reply.applied);
        assert_eq!(
            (error.code.as_str(), error.edit_index),
            (code, Some(index)),
            "{}",
            error.message
        );
        if code == "ambiguous_match" {
            assert_eq!(
                (error.count, error.lines.as_slice()),
                (Some(2), &[2, 4][..])
            );
        }
        if code == "target_not_found" {
            assert!(
                error.context.iter().any(|c| c.text == "GAMMA"),
                "{:?}",
                error.context
            );
        }
    }
    // A target with no line like it shows the file's first lines.
    let missed = patch(&w, vec![edit("src/a.txt", replace("zzz qqq", "x"))]);
    let error = missed.error.expect("refused");
    assert_eq!(error.code, "target_not_found");
    assert_eq!(
        error
            .context
            .iter()
            .map(|c| (c.line, c.text.as_str()))
            .collect::<Vec<_>>(),
        [(1, "ALPHA"), (2, "beta"), (3, "GAMMA"), (4, "beta")],
        "the file's head"
    );
    assert_eq!(std::fs::read(path(&w, "src/a.txt")).unwrap(), now);
    assert!(
        std::fs::read(path(&w, "src/deep/b.rs"))
            .unwrap()
            .starts_with(b"fn main")
    );
}

#[test]
fn a_patch_refuses_a_file_changed_after_it_was_read() {
    let w = world("race");
    *w.local.tamper.lock().unwrap() = Some((path(&w, "src/a.txt"), b"theirs\n".to_vec()));
    let reply = patch(&w, vec![edit("src/a.txt", replace("gamma", "ours"))]);
    assert!(!reply.applied);
    assert_eq!(reply.error.unwrap().code, "concurrent_modification");
    assert!(reply.touched.is_empty());
    assert_eq!(std::fs::read(path(&w, "src/a.txt")).unwrap(), b"theirs\n");
}

#[test]
fn search_finds_matches_with_context_and_skips_hidden_and_dependencies() {
    let w = world("search");
    let reply = ok(block_on(w.fs.search(
        &w.op,
        SearchRequest {
            machine: "m".into(),
            root: root(),
            pattern: "needle".into(),
            literal: true,
            case_sensitive: None,
            globs: vec!["*.rs".into()],
            max_matches: None,
            context_lines: Some(1),
            max_bytes: None,
            timeout: T,
        },
    )));
    assert_eq!(reply.engine, "rg");
    assert_eq!(reply.matches.len(), 1, "{reply:?}");
    let found = &reply.matches[0];
    assert_eq!(
        (found.path.as_str(), found.line, found.column),
        ("src/deep/b.rs", 2, 15)
    );
    assert_eq!(found.context_before, ["fn main() {"]);
    assert_eq!(found.context_after, ["}"]);
    assert_eq!(reply.files_searched, 1);
}

#[test]
fn grep_output_and_globs_select_as_rg_would() {
    let request = SearchRequest {
        machine: "m".into(),
        root: root(),
        pattern: "needle".into(),
        literal: true,
        case_sensitive: None,
        globs: vec!["*.rs".into(), "!skip/**".into()],
        max_matches: None,
        context_lines: None,
        max_bytes: None,
        timeout: T,
    };
    let out = b"./src/x:1.rs:12:let needle = 1;\n./.git/a.rs:1:needle\n./node_modules/p/i.rs:1:needle\n./skip/a.rs:3:needle\n./a.ts:1:needle\n";
    let found = search::grep_matches(out, &request);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].path.as_str(), found[0].line, found[0].column),
        ("src/x:1.rs", 12, 5)
    );
    assert!(search::glob_match(b"src/**/*.ts", b"src/a/b/c.ts"));
    assert!(search::glob_match(b"src/**/*.ts", b"src/c.ts"));
    assert!(!search::glob_match(b"*.ts", b"a/c.ts"));
}

#[test]
fn warm_steps_run_in_order_and_stop_at_the_first_failure() {
    let w = world("warm");
    let step = |argv: &[&str]| ExecStep {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        env: BTreeMap::new(),
        timeout: None,
        directory: None,
    };
    let mut nested = step(&["pwd"]);
    nested.directory = Some(GuestPath::new("src").unwrap());
    let request = WarmExecRequest {
        machine: "m".into(),
        root: root(),
        steps: vec![
            step(&["sh", "-c", "printf %s \"$V\""]),
            nested,
            step(&["sh", "-c", "echo bad >&2; exit 3"]),
            step(&["true"]),
        ],
        stop_on_error: None,
        env: BTreeMap::from([("V".into(), "value".into())]),
        step_timeout: None,
        max_output_bytes: Some(3),
        timeout: T,
    };
    let reply = ok(block_on(w.fs.warm_exec(&w.op, request)));
    assert!(!reply.ok);
    assert_eq!(reply.steps.len(), 3);
    assert_eq!(
        (
            reply.steps[0].stdout.as_str(),
            reply.steps[0].stdout_truncated
        ),
        ("val", true)
    );
    assert!(
        reply.steps[1]
            .stdout
            .starts_with(path(&w, "src").to_str().unwrap().get(..3).unwrap())
    );
    assert_eq!(
        (reply.steps[2].exit_code, reply.steps[2].stderr.as_str()),
        (3, "bad")
    );
    assert!(reply.steps[2].stderr_truncated);
}

#[test]
fn a_machine_that_is_not_running_answers_its_state_and_nothing_runs_after() {
    let w = world("stopped");
    *w.local.state.lock().unwrap() = MachineState::Stopped;
    let stopped = WorkspaceFsReply::NotRunning(MachineState::Stopped);
    let request = ReadRequest {
        machine: "m".into(),
        root: root(),
        items: vec![item("src/a.txt"), item("src/deep/b.rs")],
        max_total_bytes: None,
        include_line_numbers: false,
        timeout: T,
    };
    assert_eq!(
        block_on(w.fs.read(&w.op, request)).unwrap().map(|_| ()),
        stopped
    );
    let edits = vec![edit("src/a.txt", replace("alpha", "x"))];
    let request = PatchRequest {
        machine: "m".into(),
        root: root(),
        edits,
        return_before_bytes_limit: None,
        fsync: false,
        timeout: T,
    };
    assert_eq!(
        block_on(w.fs.patch(&w.op, request)).unwrap().map(|_| ()),
        stopped
    );
    assert_eq!(
        w.local.calls.lock().unwrap().len(),
        2,
        "one probe per call, then nothing"
    );
    assert_eq!(
        std::fs::read(path(&w, "src/a.txt")).unwrap(),
        b"alpha\nbeta\ngamma\nbeta\n"
    );
}

#[test]
fn an_instance_without_a_native_channel_falls_back_to_its_executor() {
    let factory = crate::Factory {
        kind: crate::ProviderKind::new("local").unwrap(),
        schema: sw_kernel_types::SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
        verbs: Default::default(),
        constraints: crate::Constraints {
            architectures: Vec::new(),
            isolation: crate::Isolation::Vm,
            persistence: crate::Persistence::Persistent,
            max_memory_mib: None,
            allocation: crate::Allocation::Enroll,
            hosts: Vec::new(),
            channel: false,
        },
        class: sw_kernel_types::ProviderClass::EvidenceOnly,
        build: Arc::new(|_, _, _| unreachable!()),
    };
    let mut instance = crate::Instance::new(crate::InstanceId::new("local").unwrap(), &factory);
    assert!(instance.workspace_fs().is_none());
    let w = world("instance");
    instance.executor = Some(w.local.clone());
    let fs = instance.workspace_fs().unwrap();
    let reply = ok(block_on(fs.read(
        &w.op,
        ReadRequest {
            machine: "m".into(),
            root: root(),
            items: vec![item("src/a.txt")],
            max_total_bytes: None,
            include_line_numbers: false,
            timeout: T,
        },
    )));
    assert_eq!(reply.items[0].total_lines, Some(4));
}

/// An executor that yields once before running each command so a concurrent batch visibly
/// overlaps in flight while measuring peak concurrency.
struct YieldingLocal {
    inner: Arc<Local>,
    in_flight: std::sync::atomic::AtomicUsize,
    peak_in_flight: std::sync::atomic::AtomicUsize,
}

impl YieldingLocal {
    fn new(inner: Arc<Local>) -> Self {
        Self {
            inner,
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            peak_in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn reset_peak(&self) {
        self.peak_in_flight
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }

    fn peak(&self) -> usize {
        self.peak_in_flight
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

impl Executor for YieldingLocal {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            let now = self
                .in_flight
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.peak_in_flight
                .fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            YieldOnce(false).await;
            let result = self.inner.run(op, request).await;
            self.in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            result
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        self.inner.reconcile(at, request)
    }
}

#[test]
fn multi_file_read_and_patch_run_with_bounded_concurrency_and_deterministic_order() {
    let w = world("bounded-concurrency");
    let count = 14usize;
    let mut paths = Vec::new();
    for i in 0..count {
        let rel = format!("src/f{i:02}.txt");
        std::fs::write(path(&w, &rel), format!("line-{i:02}\n")).unwrap();
        paths.push(rel);
    }
    let yielding = Arc::new(YieldingLocal::new(w.local.clone()));
    let fs = ExecutorFsFallback::new(yielding.clone());

    // Multi-file read: overlaps up to MAX_CONCURRENT (8) and preserves input order.
    let read_reply = ok(block_on(fs.read(
        &w.op,
        ReadRequest {
            machine: "m".into(),
            root: root(),
            items: paths.iter().map(|p| item(p)).collect(),
            max_total_bytes: None,
            include_line_numbers: false,
            timeout: T,
        },
    )));
    assert!(
        yielding.peak() > 1 && yielding.peak() <= MAX_CONCURRENT,
        "read peak concurrency {} outside 2..={MAX_CONCURRENT}",
        yielding.peak()
    );
    assert_eq!(read_reply.items.len(), count);
    for (i, res) in read_reply.items.iter().enumerate() {
        assert_eq!(res.path, format!("src/f{i:02}.txt"));
        assert_eq!(res.content, format!("line-{i:02}\n"));
    }

    // Multi-file patch: preload and commit phases both run with bounded concurrency and preserve order.
    yielding.reset_peak();
    let edits: Vec<PatchEdit> = (0..count)
        .map(|i| {
            edit(
                &format!("src/f{i:02}.txt"),
                replace(&format!("line-{i:02}"), &format!("LINE-{i:02}")),
            )
        })
        .collect();
    let patch_reply = ok(block_on(fs.patch(
        &w.op,
        PatchRequest {
            machine: "m".into(),
            root: root(),
            edits,
            return_before_bytes_limit: None,
            fsync: false,
            timeout: T,
        },
    )));
    assert!(patch_reply.applied, "{:?}", patch_reply.error);
    assert!(
        yielding.peak() > 1 && yielding.peak() <= MAX_CONCURRENT,
        "patch peak concurrency {} outside 2..={MAX_CONCURRENT}",
        yielding.peak()
    );
    assert_eq!(patch_reply.touched, paths);
    assert_eq!(patch_reply.before_snapshots.len(), count);
    assert_eq!(patch_reply.after_digests.len(), count);
    for i in 0..count {
        let rel = format!("src/f{i:02}.txt");
        assert_eq!(patch_reply.before_snapshots[i].path, rel);
        assert_eq!(patch_reply.after_digests[i].path, rel);
        assert_eq!(
            std::fs::read_to_string(path(&w, &rel)).unwrap(),
            format!("LINE-{i:02}\n")
        );
    }
}
