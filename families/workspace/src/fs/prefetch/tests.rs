//! Prefetch and replay against a real `sh` guest over a temporary home: exact command counts
//! with and without it, and replies identical to the plain fallback's.
//!
//! Commands each verb runs over the executor fallback (asserted in
//! `exec_counts_before_and_after`):
//!
//! | call                                               | plain | prefetched |
//! |----------------------------------------------------|-------|------------|
//! | outline of a directory, 15 sources, tests excluded |    16 |          1 |
//! | outline of a directory, 18 sources with tests      |    19 |          1 |
//! | outline of 6 explicit paths (one invalid)          |     5 |          1 |
//! | capsule, monorepo, max_depth 3                     |     9 |          1 |
//! | capsule, monorepo, default depth                   |     6 |          1 |
//! | read of 5 items (one missing, one `../x`)          |     4 |          1 |
//! | search (the guest has `rg`)                        |     1 |          1 |

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use sw_compute::{InstanceId, MachineState, ProviderKind};
use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};

use super::*;
use crate::failure::WorkspaceFailure;
use crate::fs::{capsule, outline, read};
use crate::{Instances, Reach};

/// A guest whose home is a local directory, running each command with the host's `sh`.
struct Guest {
    home: PathBuf,
    path: Option<OsString>,
    calls: AtomicUsize,
    /// Cuts the mux's standard output at this many bytes, as an executor's output cap does.
    cut_mux_at: Option<usize>,
    /// Refuses the mux as a provider that cannot run so long a command does.
    fail_mux: bool,
    stopped: bool,
}

impl Guest {
    fn new(home: &Path) -> Self {
        Self {
            home: home.to_owned(),
            path: None,
            calls: AtomicUsize::new(0),
            cut_mux_at: None,
            fail_mux: false,
            stopped: false,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Executor for Guest {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.stopped {
                return Ok(RunReply::NotRunning {
                    state: MachineState::Stopped,
                });
            }
            if self.fail_mux && request.argv.get(3).map(String::as_str) == Some(MUX_NAME) {
                return Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: "argument list too long".into(),
                });
            }
            let dir = match &request.dir {
                RunDir::Home => self.home.clone(),
                RunDir::UnderHome(path) => self.home.join(path.as_str()),
            };
            let mut command = Command::new(&request.argv[0]);
            command
                .args(&request.argv[1..])
                .current_dir(dir)
                .envs(&request.env)
                .stdin(if request.stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(path) = &self.path {
                command.env("PATH", path);
            }
            let mut child = command.spawn().unwrap();
            if let Some(stdin) = &request.stdin {
                child.stdin.take().unwrap().write_all(stdin).unwrap();
            }
            let out = child.wait_with_output().unwrap();
            let mut output = RunOutput {
                status: out.status.code().unwrap_or(-1),
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: false,
            };
            if let Some(at) = self.cut_mux_at
                && request.argv.get(3).map(String::as_str) == Some(MUX_NAME)
                && output.stdout.len() > at
            {
                output.stdout.truncate(at);
                output.truncated = true;
            }
            Ok(RunReply::Ran(output.into()))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        unreachable!("a read looks nothing up")
    }
}

fn op() -> OperationContext {
    let now: jiff::Timestamp = "2026-12-05T12:00:00Z".parse().unwrap();
    OperationContext::unleased(
        OperationId::from_parts(now, 1),
        DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
        CapabilityName::new("workspace.read.v1").unwrap(),
        None,
    )
}

/// The instance a cloud sandbox is: the executor fallback, and prefetch when given.
fn instances(guest: Arc<Guest>, prefetch: Option<&dyn Fn(Prefetch) -> Prefetch>) -> Instances {
    let executor: Arc<dyn Executor> = guest;
    let id = InstanceId::new("boat").unwrap();
    Instances {
        all: vec![Reach {
            id: id.clone(),
            kind: ProviderKind::new("boat").unwrap(),
            checkouts: None,
            fs: Some(Arc::new(ExecutorFsFallback::new(executor.clone()))),
            prefetch: prefetch.map(|tune| tune(Prefetch::new(executor))),
            file_transfer: None,
            guest_cas: None,
        }]
        .into(),
        host: Some(id),
    }
}

#[derive(Debug, Clone, Copy)]
enum Verb {
    Read,
    Outline,
    Capsule,
    Search,
}

type Answer = Result<(Value, String), String>;

fn answer<T: serde::Serialize>(ran: Result<sw_verb::Ran<T>, WorkspaceFailure>) -> Answer {
    ran.map(|ran| (serde_json::to_value(ran.output).unwrap(), ran.summary))
        .map_err(|e| e.to_string())
}

async fn serve(instances: &Instances, verb: Verb, args: &Value) -> Answer {
    let op = op();
    let args = args.clone();
    match verb {
        Verb::Read => {
            answer(read::read(instances, &op, serde_json::from_value(args).unwrap()).await)
        }
        Verb::Search => {
            answer(read::search(instances, &op, serde_json::from_value(args).unwrap()).await)
        }
        Verb::Outline => {
            answer(outline::outline(instances, &op, serde_json::from_value(args).unwrap()).await)
        }
        Verb::Capsule => {
            answer(capsule::capsule(instances, &op, serde_json::from_value(args).unwrap()).await)
        }
    }
}

/// One call over `guest`, with prefetch tuned by `tune` when given: its answer and the
/// commands it ran.
async fn once(
    guest: Guest,
    tune: Option<&dyn Fn(Prefetch) -> Prefetch>,
    verb: Verb,
    args: &Value,
) -> (Answer, usize) {
    let guest = Arc::new(guest);
    let instances = instances(guest.clone(), tune);
    let answer = serve(&instances, verb, args).await;
    (answer, guest.calls())
}

/// The call plain and prefetched over guests `guest` makes: asserts both answer alike and
/// returns the commands each ran.
async fn compare(
    guest: &dyn Fn() -> Guest,
    tune: &dyn Fn(Prefetch) -> Prefetch,
    verb: Verb,
    args: &Value,
) -> (usize, usize) {
    let (_, plain, fetched) = compared(guest, tune, verb, args).await;
    (plain, fetched)
}

/// As [`compare`], with the answer both gave.
async fn compared(
    guest: &dyn Fn() -> Guest,
    tune: &dyn Fn(Prefetch) -> Prefetch,
    verb: Verb,
    args: &Value,
) -> (Answer, usize, usize) {
    let (plain, plain_calls) = once(guest(), None, verb, args).await;
    let (fetched, fetched_calls) = once(guest(), Some(tune), verb, args).await;
    assert_eq!(fetched, plain, "{verb:?} {args}");
    (plain, plain_calls, fetched_calls)
}

/// The output of an answer that succeeded.
fn output(answer: Answer) -> Value {
    answer.unwrap().0
}

fn same(p: Prefetch) -> Prefetch {
    p
}

/// File names a shell would read as something else.
const ODD: [&str; 10] = [
    "$(touch pwned).txt",
    "`touch pwned2`.txt",
    "it's \"q\".txt",
    " lead space.txt",
    "-dash.txt",
    "ünï ✓.txt",
    "back\\slash.txt",
    "*.txt",
    "semi;colon&|.txt",
    "'$HOME'.txt",
];

fn write(path: &Path, content: impl AsRef<[u8]>) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// A tree of awkward files under `app`.
fn read_tree(home: &Path) {
    let app = home.join("app");
    write(&app.join("a.txt"), "one\ntwo\nthree\n");
    write(&app.join("empty.txt"), "");
    write(&app.join("nonl.txt"), "no trailing newline");
    let big: String = (0..3000)
        .map(|i| format!("line {i:05} {}\n", "x".repeat(20)))
        .collect();
    write(&app.join("big.txt"), big);
    write(&app.join("bin.dat"), b"abc\0def\n");
    write(&app.join("dir/inner.txt"), "inner\n");
    std::os::unix::fs::symlink("a.txt", app.join("link.txt")).unwrap();
    write(
        &app.join("frame.txt"),
        "c0 0 5 0 0\nhello\ns 0 3 0 0\nd0 0 1 0 0\np0 1 0 0 1\n",
    );
    for name in ODD {
        write(&app.join(name), format!("odd {name}\n"));
    }
}

fn no_injection(home: &Path) {
    for dir in [home.to_owned(), home.join("app"), home.join("app/src")] {
        for name in ["pwned", "pwned2"] {
            assert!(!dir.join(name).exists(), "{} ran", dir.join(name).display());
        }
    }
}

fn read_args(items: Value, extra: Value) -> Value {
    let mut args = json!({"machine": "boat/box", "root": "app", "items": items});
    if let (Some(args), Value::Object(extra)) = (args.as_object_mut(), extra) {
        args.extend(extra);
    }
    args
}

fn five_items() -> Value {
    read_args(
        json!([
            {"path": "a.txt"},
            {"path": "missing.txt"},
            {"path": "../x"},
            {"path": "nonl.txt"},
            {"path": "empty.txt"},
        ]),
        json!({}),
    )
}

/// A directory of 15 sources (two oddly named), tests, and files the outline never takes.
fn outline_tree(home: &Path) {
    let src = home.join("app/src");
    for i in 0..13 {
        write(
            &src.join(format!("f{i:02}.ts")),
            format!("export function fn{i}() {{\n  return {i};\n}}\n"),
        );
    }
    write(
        &src.join("$(touch pwned).ts"),
        "export const odd = 1;\nc0 0 5 0 0\n",
    );
    write(&src.join("it's.RS"), "pub fn quoted() {}\n");
    write(&src.join("f00.test.ts"), "export function t() {}\n");
    write(&src.join("__tests__/x.ts"), "export function x() {}\n");
    write(&src.join("y_test.go"), "package y\nfunc TestY() {}\n");
    write(&src.join(".hidden/h.ts"), "export function h() {}\n");
    write(&src.join("node_modules/m/m.ts"), "export function m() {}\n");
    write(&src.join("target/t.rs"), "pub fn t() {}\n");
    write(&src.join("README.md"), "# readme\n");
    write(&src.join("deep/a/b/c/d/e.ts"), "export function e() {}\n");
    std::os::unix::fs::symlink("f00.ts", src.join("link.ts")).unwrap();
}

fn outline_dir(extra: Value) -> Value {
    let mut args = json!({"machine": "boat/box", "root": "app", "path": "src"});
    if let (Some(args), Value::Object(extra)) = (args.as_object_mut(), extra) {
        args.extend(extra);
    }
    args
}

fn outline_paths() -> Value {
    json!({"machine": "boat/box", "root": "app", "paths": [
        "src/f01.ts", "src/f02.ts", "src/missing.ts", "src/link.ts",
        "src/$(touch pwned).ts", "../x.ts",
    ]})
}

/// A monorepo with root manifests, a hints file and sub-package manifests.
fn capsule_tree(home: &Path) {
    let mono = home.join("mono");
    write(
        &mono.join("package.json"),
        r#"{"name": "mono", "scripts": {"test": "vitest run", "lint": "oxlint ."},
            "devDependencies": {"typescript": "5"}}"#,
    );
    write(&mono.join("Cargo.toml"), "[package]\nname = \"mono-rs\"\n");
    write(
        &mono.join("Makefile"),
        "build:\n\tcargo build\ntest:\n\tcargo test\n",
    );
    write(&mono.join("pnpm-lock.yaml"), "lockfileVersion: 9\n");
    write(
        &mono.join(".somewhere/agent-hints.md"),
        "- use make test\n- c0 0 5 0 0\n",
    );
    write(
        &mono.join("web/package.json"),
        r#"{"name": "web", "scripts": {"build": "vite build"}}"#,
    );
    write(
        &mono.join("apps/admin/package.json"),
        r#"{"name": "admin", "scripts": {"typecheck": "tsc"}}"#,
    );
    write(
        &mono.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\n",
    );
    write(&mono.join("clients/cli/go.mod"), "module example.com/cli\n");
    write(&mono.join("node_modules/x/package.json"), "{}");
    write(&mono.join(".hidden/y/package.json"), "{}");
    write(&mono.join("services/api/setup.py"), "pytest\n");
}

fn capsule_args(extra: Value) -> Value {
    let mut args = json!({"machine": "boat/box", "root": "mono"});
    if let (Some(args), Value::Object(extra)) = (args.as_object_mut(), extra) {
        args.extend(extra);
    }
    args
}

/// A `bin` holding an `rg` that finds nothing, ahead of the host's `PATH`.
fn fake_rg(home: &Path) -> OsString {
    use std::os::unix::fs::PermissionsExt as _;
    let bin = home.join("bin");
    write(&bin.join("rg"), "#!/bin/sh\nexit 1\n");
    std::fs::set_permissions(bin.join("rg"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    path
}

#[tokio::test]
async fn exec_counts_before_and_after() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    outline_tree(home.path());
    capsule_tree(home.path());
    let rg = fake_rg(home.path());
    let guest = || Guest::new(home.path());
    let with_rg = || Guest {
        path: Some(rg.clone()),
        ..Guest::new(home.path())
    };
    let search = json!({"machine": "boat/box", "root": "app", "pattern": "fn"});
    let mut table = Vec::new();
    for (name, verb, args, rg) in [
        (
            "outline directory, tests excluded",
            Verb::Outline,
            outline_dir(json!({"exclude_tests": true})),
            false,
        ),
        (
            "outline directory, with tests",
            Verb::Outline,
            outline_dir(json!({})),
            false,
        ),
        (
            "outline explicit paths",
            Verb::Outline,
            outline_paths(),
            false,
        ),
        (
            "capsule monorepo, max_depth 3",
            Verb::Capsule,
            capsule_args(json!({"max_depth": 3})),
            false,
        ),
        (
            "capsule monorepo, default depth",
            Verb::Capsule,
            capsule_args(json!({})),
            false,
        ),
        ("read 5 items", Verb::Read, five_items(), false),
        ("search", Verb::Search, search.clone(), true),
    ] {
        let make: &dyn Fn() -> Guest = if rg { &with_rg } else { &guest };
        let (answer, plain, fetched) = compared(make, &same, verb, &args).await;
        let out = output(answer);
        match verb {
            Verb::Outline => assert!(out["files"].as_array().unwrap().len() >= 5, "{out}"),
            Verb::Capsule => assert_eq!(out["package_name"], "mono"),
            Verb::Read => assert_eq!(out["items"][0]["content"], "one\ntwo\nthree\n"),
            Verb::Search => assert_eq!(out["engine"], "rg"),
        }
        eprintln!("{name:40} plain {plain:3}  prefetched {fetched:3}");
        table.push((name, plain, fetched));
    }
    assert_eq!(
        table,
        vec![
            ("outline directory, tests excluded", 16, 1),
            ("outline directory, with tests", 19, 1),
            ("outline explicit paths", 5, 1),
            ("capsule monorepo, max_depth 3", 9, 1),
            ("capsule monorepo, default depth", 6, 1),
            ("read 5 items", 4, 1),
            ("search", 1, 1),
        ]
    );
    no_injection(home.path());
}

#[tokio::test]
async fn reads_answer_as_the_plain_fallback_does() {
    let home = tempfile::tempdir().unwrap();
    read_tree(home.path());
    let guest = || Guest::new(home.path());
    let mut items = vec![
        json!({"path": "a.txt", "start_line": 2, "end_line": 3}),
        json!({"path": "a.txt", "start_line": 10}),
        json!({"path": "big.txt"}),
        json!({"path": "big.txt", "byte_offset": 50000}),
        json!({"path": "bin.dat"}),
        json!({"path": "dir"}),
        json!({"path": "dir/inner.txt"}),
        json!({"path": "link.txt"}),
        json!({"path": "frame.txt"}),
        json!({"path": "empty.txt"}),
        json!({"path": "nonl.txt"}),
        json!({"path": "missing.txt"}),
        json!({"path": "/etc/passwd"}),
    ];
    items.extend(ODD.iter().map(|name| json!({"path": name})));
    let valid = items.len() - 1;
    for numbers in [false, true] {
        let args = read_args(
            Value::Array(items.clone()),
            json!({"include_line_numbers": numbers, "max_total_bytes": 131072}),
        );
        let (answer, plain, fetched) = compared(&guest, &same, Verb::Read, &args).await;
        assert_eq!((plain, fetched), (valid, 1));
        let out = output(answer);
        let item = |i: usize| &out["items"][i];
        let code = |i: usize| item(i)["error"]["code"].as_str().map(str::to_owned);
        assert_eq!(item(0)["start_line"], 2);
        assert_eq!(code(1).as_deref(), Some("range_out_of_bounds"));
        assert_eq!(item(2)["truncated"], true);
        assert!(item(2)["next_byte_offset"].as_u64().is_some());
        assert_eq!(code(4).as_deref(), Some("binary_file"));
        assert_eq!(code(5).as_deref(), Some("is_directory"));
        assert_eq!(code(7).as_deref(), Some("escape_refused"));
        let frame = item(8)["content"].as_str().unwrap();
        assert!(frame.contains("c0 0 5 0 0"), "{frame}");
        assert_eq!(item(9)["exists"], true);
        assert_eq!(code(11).as_deref(), Some("not_found"));
        assert_eq!(code(12).as_deref(), Some("escape_refused"));
        for (i, name) in ODD.iter().enumerate() {
            let content = item(13 + i)["content"].as_str().unwrap();
            assert!(content.contains(&format!("odd {name}")), "{content}");
        }
    }
    // The budget runs out across items.
    let budget = read_args(
        json!([{"path": "big.txt"}, {"path": "a.txt"}, {"path": "nonl.txt"}]),
        json!({"max_total_bytes": 1000}),
    );
    assert_eq!(compare(&guest, &same, Verb::Read, &budget).await, (3, 1));
    // Paths relative to the home, as a root of `~` names them.
    let home_root = json!({"machine": "boat/box", "root": "~", "items": [
        {"path": "app/a.txt"}, {"path": "app/link.txt"}, {"path": "app/$(touch pwned).txt"},
    ]});
    assert_eq!(compare(&guest, &same, Verb::Read, &home_root).await, (3, 1));
    // One file is one command either way.
    let one = read_args(json!([{"path": "a.txt"}]), json!({}));
    assert_eq!(compare(&guest, &same, Verb::Read, &one).await, (1, 1));
    no_injection(home.path());
}

#[tokio::test]
async fn outlines_and_capsules_answer_as_the_plain_fallback_does() {
    let home = tempfile::tempdir().unwrap();
    outline_tree(home.path());
    capsule_tree(home.path());
    std::os::unix::fs::symlink("app", home.path().join("lnk")).unwrap();
    let guest = || Guest::new(home.path());
    for (args, counts) in [
        (outline_dir(json!({"max_files": 5})), (6, 1)),
        (
            outline_dir(json!({"depth": 1, "include_imports": true, "exported_only": true})),
            (18, 1),
        ),
        // Nothing within the depth.
        (outline_dir(json!({"path": "src/deep"})), (1, 1)),
        // The home as the root: the speculation changes into no directory.
        (
            json!({"machine": "boat/box", "root": "~", "path": "app/src", "exclude_tests": true}),
            (16, 1),
        ),
        // A missing directory and a symlinked root: the listing fails, nothing is speculated.
        (outline_dir(json!({"path": "nowhere"})), (1, 1)),
        (
            json!({"machine": "boat/box", "root": "lnk", "path": "src"}),
            (1, 1),
        ),
        (outline_dir(json!({"path": "../app"})), (1, 1)),
    ] {
        assert_eq!(
            compare(&guest, &same, Verb::Outline, &args).await,
            counts,
            "{args}"
        );
    }
    for depth in [1, 2, 3] {
        compare(
            &guest,
            &same,
            Verb::Capsule,
            &capsule_args(json!({"max_depth": depth})),
        )
        .await;
    }
    let empty = json!({"machine": "boat/box", "root": "app/src/deep"});
    compare(&guest, &same, Verb::Capsule, &empty).await;
    no_injection(home.path());
}

mod degraded;
