//! The fallback over an executor that runs each command for real in a temporary home, so
//! every guest script here runs under the host's `sh`.

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use jiff::{SignedDuration, Timestamp};
use sw_kernel_types::{
    CapabilityName, DaemonId, DaemonIdentity, Disposition, EffectFuture, Observation, OperationId,
    RestartCount,
};

use super::*;
use crate::run::GuestPath;
use crate::traits::LookupContext;
use crate::workspace_fs::{READ_TOTAL_BYTES, ReadItem};

/// Runs each request's argument vector under `home`, unless the machine is stopped.
struct Local {
    home: PathBuf,
    state: Mutex<MachineState>,
    calls: Mutex<Vec<Vec<String>>>,
    /// Bytes written to a path just before the first patch write, as another writer would.
    tamper: Mutex<Option<(PathBuf, Vec<u8>)>>,
    /// If set, marks the next command's RunOutput as truncated.
    force_truncated: Mutex<bool>,
    /// If set, stops the machine after this many calls have executed.
    stop_after: Mutex<Option<usize>>,
    /// Optional clock advanced by a fixed span on every executed command.
    advance_clock: Mutex<Option<(Arc<crate::deps::ManualClock>, SignedDuration)>>,
    /// Records the timeout passed to each executor run.
    timeouts: Mutex<Vec<SignedDuration>>,
}

impl Executor for Local {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            let count = {
                let mut calls = self.calls.lock().unwrap();
                calls.push(request.argv.clone());
                calls.len()
            };
            self.timeouts.lock().unwrap().push(request.timeout);
            let state = self.state.lock().unwrap().clone();
            if state != MachineState::Running {
                return Ok(RunReply::NotRunning { state });
            }
            if request.argv.get(3).map(String::as_str) == Some("sw-patch")
                && let Some((path, bytes)) = self.tamper.lock().unwrap().take()
            {
                std::fs::write(path, bytes).unwrap();
            }
            let dir = request.dir.under(self.home.to_str().unwrap());
            let mut child = std::process::Command::new(&request.argv[0])
                .args(&request.argv[1..])
                .current_dir(dir)
                .envs(&request.env)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let input = request.stdin.unwrap_or_default();
            std::io::Write::write_all(&mut stdin, &input).unwrap();
            drop(stdin);
            let out = child.wait_with_output().unwrap();
            if let Some((clock, step)) = self.advance_clock.lock().unwrap().as_ref() {
                clock.advance(*step);
            }
            if let Some(after) = *self.stop_after.lock().unwrap()
                && count >= after
            {
                *self.state.lock().unwrap() = MachineState::Stopped;
            }
            let truncated = *self.force_truncated.lock().unwrap();
            Ok(RunReply::Ran(
                RunOutput {
                    status: out.status.code().unwrap_or(-1),
                    stdout: out.stdout,
                    stderr: out.stderr,
                    truncated,
                }
                .into(),
            ))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "local".into(),
                    native: serde_json::Value::Null,
                },
            })
        })
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return value;
        }
    }
}

struct World {
    _dir: tempfile_dir::Dir,
    local: Arc<Local>,
    fs: ExecutorFsFallback,
    op: OperationContext,
}

/// A temporary directory removed on drop, without a crate for it.
mod tempfile_dir {
    use std::path::PathBuf;

    pub(super) struct Dir(pub(super) PathBuf);

    impl Dir {
        pub(super) fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("forge-fs-fallback-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn world(name: &str) -> World {
    let dir = tempfile_dir::Dir::new(name);
    let home = dir.0.clone();
    std::fs::create_dir_all(home.join("work/src/deep")).unwrap();
    std::fs::create_dir_all(home.join("work/node_modules/pkg")).unwrap();
    std::fs::create_dir_all(home.join("work/.hidden")).unwrap();
    let write = |path: &str, data: &[u8]| std::fs::write(home.join(path), data).unwrap();
    write("work/src/a.txt", b"alpha\nbeta\ngamma\nbeta\n");
    write(
        "work/src/deep/b.rs",
        b"fn main() {\n    println!(\"needle\");\n}\n",
    );
    write("work/node_modules/pkg/index.js", b"needle\n");
    write("work/.hidden/c.txt", b"needle\n");
    write("work/bin.dat", b"\x7fELF\0\0");
    let local = Arc::new(Local {
        home,
        state: Mutex::new(MachineState::Running),
        calls: Mutex::new(Vec::new()),
        tamper: Mutex::new(None),
        force_truncated: Mutex::new(false),
        stop_after: Mutex::new(None),
        advance_clock: Mutex::new(None),
        timeouts: Mutex::new(Vec::new()),
    });
    let op = OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
            RestartCount::new(0),
            1,
        ),
        DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("workspace.read.v1").unwrap(),
        None,
    );
    World {
        _dir: dir,
        fs: ExecutorFsFallback::new(local.clone()),
        local,
        op,
    }
}

fn root() -> RunDir {
    RunDir::UnderHome(GuestPath::new("work").unwrap())
}

const T: SignedDuration = SignedDuration::from_secs(10);

fn ok<T>(reply: Result<WorkspaceFsReply<T>, ProviderError>) -> T {
    match reply.unwrap() {
        WorkspaceFsReply::Ok(value) => value,
        WorkspaceFsReply::NotRunning(state) => panic!("not running: {state}"),
    }
}

fn read(w: &World, items: Vec<ReadItem>, max_total: Option<u64>, numbers: bool) -> ReadReply {
    let request = ReadRequest {
        machine: "m".into(),
        root: root(),
        items,
        max_total_bytes: max_total,
        include_line_numbers: numbers,
        timeout: T,
    };
    ok(block_on(w.fs.read(&w.op, request)))
}

fn item(path: &str) -> ReadItem {
    ReadItem {
        path: path.into(),
        ..ReadItem::default()
    }
}

fn path(w: &World, relative: &str) -> PathBuf {
    w.local.home.join("work").join(relative)
}

#[test]
fn a_read_batch_reports_digests_ranges_and_per_item_problems() {
    let w = world("read");
    let reply = read(
        &w,
        vec![
            ReadItem {
                start_line: Some(2),
                end_line: Some(3),
                ..item("src/a.txt")
            },
            item("missing.txt"),
            item("src"),
            item("bin.dat"),
            item("../escape"),
        ],
        None,
        true,
    );
    let a = &reply.items[0];
    assert_eq!(a.content, "     2\tbeta\n     3\tgamma\n");
    assert_eq!(
        (a.start_line, a.end_line, a.total_lines),
        (Some(2), Some(3), Some(4))
    );
    assert_eq!(
        a.sha256.as_deref(),
        Some(tagged(b"alpha\nbeta\ngamma\nbeta\n").as_str())
    );
    let codes: Vec<_> = reply.items[1..]
        .iter()
        .map(|i| (i.exists, i.error.as_ref().map(|e| e.code.as_str())))
        .collect();
    assert_eq!(
        codes,
        [
            (false, Some("not_found")),
            (true, Some("is_directory")),
            (true, Some("binary_file")),
            (false, Some("escape_refused")),
        ]
    );
    assert_eq!(reply.total_bytes, 11);
    // The escape never reached the guest.
    assert!(
        w.local
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|argv| !argv.contains(&"../escape".to_owned()))
    );
    // A budget cuts at a whole line and says where to continue.
    let cut = read(&w, vec![item("src/a.txt")], Some(8), false);
    assert_eq!(cut.items[0].content, "alpha\n");
    assert!(cut.items[0].truncated);
    assert_eq!(cut.items[0].next_byte_offset, Some(6));
    assert_eq!(READ_TOTAL_BYTES, 64 << 10);
}

#[test]
fn stat_and_list_describe_without_following_or_descending_skipped_names() {
    let w = world("meta");
    std::os::unix::fs::symlink("src/a.txt", path(&w, "link")).unwrap();
    let stat = ok(block_on(w.fs.stat(
        &w.op,
        StatRequest {
            machine: "m".into(),
            root: root(),
            paths: vec![
                "src/a.txt".into(),
                "src".into(),
                "link".into(),
                "nope".into(),
                "/etc".into(),
            ],
            include_sha256: true,
            timeout: T,
        },
    )));
    let kinds: Vec<_> = stat
        .items
        .iter()
        .map(|m| (m.exists, m.kind.as_deref()))
        .collect();
    assert_eq!(
        kinds,
        [
            (true, Some("file")),
            (true, Some("directory")),
            (true, Some("symlink")),
            (false, None),
            (false, None),
        ]
    );
    assert_eq!(stat.items[0].size, Some(22));
    assert_eq!(
        stat.items[0].sha256.as_deref(),
        Some(tagged(b"alpha\nbeta\ngamma\nbeta\n").as_str())
    );
    assert!(stat.items[0].mode.is_some_and(|m| m & 0o400 != 0));
    assert!(stat.items[0].mtime_ms.is_some_and(|m| m > 0));
    assert_eq!(stat.items[4].error.as_ref().unwrap().code, "escape_refused");
    let list = |depth, hidden| {
        ok(block_on(w.fs.list(
            &w.op,
            ListRequest {
                machine: "m".into(),
                root: root(),
                path: String::new(),
                depth: Some(depth),
                max_entries: None,
                include_hidden: Some(hidden),
                skip: None,
                timeout: T,
            },
        )))
    };
    let shallow = list(1, true);
    let names: Vec<_> = shallow.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(names, [".hidden", "bin.dat", "link", "src"]);
    assert_eq!(shallow.skipped, ["node_modules"]);
    let deep = list(3, false);
    let names: Vec<_> = deep.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        names,
        [
            "bin.dat",
            "link",
            "src",
            "src/a.txt",
            "src/deep",
            "src/deep/b.rs"
        ]
    );
    assert_eq!(deep.entries[3].kind.as_deref(), Some("file"));
    let missing = ok(block_on(w.fs.list(
        &w.op,
        ListRequest {
            machine: "m".into(),
            root: root(),
            path: "nope".into(),
            depth: None,
            max_entries: None,
            include_hidden: None,
            skip: None,
            timeout: T,
        },
    )));
    assert_eq!(missing.error.unwrap().code, "not_found");
}

mod edits;
mod hardening;
mod root_confinement;
