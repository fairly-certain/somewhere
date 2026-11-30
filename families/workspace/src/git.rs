//! A checkout reached through a machine's guest with git (forge-compute's `Checkout` over
//! `Executor::run`), for an instance whose provider keeps no checkout itself: the
//! Firecracker, Apple and Docker kinds. A repository is `~/stack/<repository>`, the stack's
//! layout, which only this family knows. Every call is one argument vector in the
//! repository's directory, under the attempt of the step that runs it; a script
//! that loops over paths takes them as its own arguments, never interpolated. Content
//! travels as raw bytes on a command's standard output, and into a file as octal escapes
//! `printf` turns back into bytes, so nothing depends on the guest's `base64`, whose flags
//! GNU (`-w0`, `-d`) and BSD (`-b 0`, `-D`) spell differently.
//!
//! - The state is `git rev-parse HEAD` and `git status --porcelain=v1 -z
//!   --untracked-files=all --no-renames`, ignored paths excluded, with each present path's
//!   object ID from `git hash-object --no-filters`.
//! - A read is one command per path: `cat` of a file in the tree, or `git cat-file blob
//!   <rev>:<path>` at a revision, exiting 3 for a path absent there.
//! - A write makes the file's directory and empties the file, then appends its bytes in
//!   chunks under one argument's limit, each through `printf`; a removal is `rm -f`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::{
    Executor, GuestPath, OperationContext, ProviderError, RunOutput, RunReply, RunRequest, reason,
};
use sw_kernel_types::EffectFuture;

use crate::checkout::{Checkout, Contents, PathState, Reached, ReadAt, TreeState, Writes};

/// How long one git call in the guest may take.
const CALL: SignedDuration = SignedDuration::from_secs(60);

/// The most bytes one `printf` appends: four characters each as an octal escape, well under
/// Linux's 128 KiB limit on one argument and macOS's 256 KiB on the whole command line.
const CHUNK: usize = 16 << 10;

/// The exit a read script answers for a path absent where it looked.
const ABSENT: i32 = 3;

/// The guest user's stack checkout, under the home.
const STACK: &str = "stack";

/// A checkout over a machine's executor, under one step's attempt.
#[derive(Clone)]
pub(crate) struct GitCheckout {
    pub(crate) executor: Arc<dyn Executor>,
    pub(crate) op: OperationContext,
}

impl std::fmt::Debug for GitCheckout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GitCheckout")
    }
}

fn failed(message: String) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message,
    }
}

impl GitCheckout {
    /// Runs `argv` in the repository and answers its standard output, refusing a non-zero
    /// exit.
    async fn output(
        &self,
        machine: &str,
        repository: &GuestPath,
        argv: Vec<String>,
    ) -> Result<Reached<Vec<u8>>, ProviderError> {
        let program = argv.first().cloned().unwrap_or_default();
        match self.call(machine, repository, argv, CALL).await? {
            Reached::Answered(out) if out.succeeded() => Ok(Reached::Answered(out.stdout)),
            Reached::Answered(out) => Err(failed(format!(
                "{program} in {repository} exited {}: {}",
                out.status,
                out.last_error_line()
            ))),
            Reached::AtRest { state } => Ok(Reached::AtRest { state }),
        }
    }

    async fn call(
        &self,
        machine: &str,
        repository: &GuestPath,
        argv: Vec<String>,
        timeout: SignedDuration,
    ) -> Result<Reached<RunOutput>, ProviderError> {
        let dir = GuestPath::new(STACK)
            .and_then(|stack| stack.join(repository))
            .map_err(|e| failed(e.to_string()))?;
        let request = RunRequest::home(machine, argv, timeout).under_home(dir);
        Ok(match self.executor.run(&self.op, request).await? {
            RunReply::Ran(session) => Reached::Answered(session.output().await?),
            RunReply::NotRunning { state } => Reached::AtRest {
                state: state.word().to_owned(),
            },
        })
    }
}

fn args(script: &str, rest: impl IntoIterator<Item = String>) -> Vec<String> {
    ["sh", "-c", script, "_"]
        .into_iter()
        .map(str::to_owned)
        .chain(rest)
        .collect()
}

/// `git status --porcelain=v1 -z` records: each a two-letter status, a space and the path.
pub(crate) fn parse_status(text: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(text)
        .split('\0')
        .filter(|r| r.len() >= 4)
        .map(|r| (r[3..].to_owned(), r[..2].to_owned()))
        .collect()
}

/// `bytes` as a `printf` format of octal escapes, one per byte, so every byte, a NUL, a `%`
/// and a backslash among them, comes back as itself through any POSIX `printf`.
pub(crate) fn octal(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4);
    for b in bytes {
        let _ = write!(out, "\\{b:03o}");
    }
    out
}

const HASHES: &str =
    r#"for f; do if [ -f "$f" ]; then git hash-object --no-filters -- "$f"; else echo -; fi; done"#;
/// One file of the tree, or exit 3 when it is absent.
const TREE: &str = r#"if [ -f "$1" ]; then exec cat -- "$1"; else exit 3; fi"#;
/// One file at a revision, as git stores its blob, or exit 3 when the revision has none.
const AT: &str = r#"if git cat-file -e "$1:$2" 2>/dev/null; then exec git cat-file blob "$1:$2"; else exit 3; fi"#;
/// Makes the file's directory and empties the file.
const EMPTY: &str = r#"mkdir -p "$(dirname "$1")" && : > "$1""#;
/// Appends one chunk of octal escapes to the file. The format begins with a backslash, so
/// no `printf` reads it as an option.
const APPEND: &str = r#"printf "$2" >> "$1""#;

impl Checkout for GitCheckout {
    fn state<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
    ) -> EffectFuture<'a, Result<Reached<TreeState>, ProviderError>> {
        Box::pin(async move {
            let revision = match self
                .output(machine, repository, args_of(&["git", "rev-parse", "HEAD"]))
                .await?
            {
                Reached::Answered(out) => String::from_utf8_lossy(&out).trim().to_owned(),
                Reached::AtRest { state } => return Ok(Reached::AtRest { state }),
            };
            let status = match self
                .output(
                    machine,
                    repository,
                    args_of(&[
                        "git",
                        "status",
                        "--porcelain=v1",
                        "-z",
                        "--untracked-files=all",
                        "--no-renames",
                    ]),
                )
                .await?
            {
                Reached::Answered(out) => parse_status(&out),
                Reached::AtRest { state } => return Ok(Reached::AtRest { state }),
            };
            let present: Vec<String> = status
                .iter()
                .filter(|(_, s)| !s.contains('D'))
                .map(|(p, _)| p.clone())
                .collect();
            let mut hashes = BTreeMap::new();
            if !present.is_empty() {
                let out = match self
                    .output(machine, repository, args(HASHES, present.clone()))
                    .await?
                {
                    Reached::Answered(out) => out,
                    Reached::AtRest { state } => return Ok(Reached::AtRest { state }),
                };
                let text = String::from_utf8_lossy(&out);
                let lines: Vec<&str> = text.lines().collect();
                if lines.len() != present.len() {
                    return Err(failed(format!(
                        "{repository} answered {} object IDs for {} paths",
                        lines.len(),
                        present.len()
                    )));
                }
                for (path, line) in present.iter().zip(lines) {
                    if line != "-" {
                        hashes.insert(path.clone(), line.to_owned());
                    }
                }
            }
            let changed = status
                .into_iter()
                .map(|(path, status)| {
                    let digest = hashes.remove(&path);
                    (path, PathState { status, digest })
                })
                .collect();
            Ok(Reached::Answered(TreeState { revision, changed }))
        })
    }

    fn run<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        argv: Vec<String>,
        timeout: SignedDuration,
    ) -> EffectFuture<'a, Result<Reached<RunOutput>, ProviderError>> {
        Box::pin(async move { self.call(machine, repository, argv, timeout).await })
    }

    fn read<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        at: ReadAt,
        paths: Vec<String>,
        limit: usize,
    ) -> EffectFuture<'a, Result<Reached<Contents>, ProviderError>> {
        Box::pin(async move {
            if paths.is_empty() {
                return Ok(Reached::Answered(Contents {
                    files: BTreeMap::new(),
                    complete: true,
                }));
            }
            let mut out = Contents {
                files: BTreeMap::new(),
                complete: true,
            };
            let mut total = 0;
            for path in paths {
                let argv = match &at {
                    ReadAt::Tree => args(TREE, [path.clone()]),
                    ReadAt::Revision(revision) => args(AT, [revision.clone(), path.clone()]),
                };
                let ran = match self.call(machine, repository, argv, CALL).await? {
                    Reached::Answered(ran) => ran,
                    Reached::AtRest { state } => return Ok(Reached::AtRest { state }),
                };
                let content = match ran.status {
                    0 if ran.truncated => {
                        out.complete = false;
                        return Ok(Reached::Answered(out));
                    }
                    0 => Some(ran.stdout),
                    ABSENT => None,
                    status => {
                        return Err(failed(format!(
                            "reading {path} in {repository} exited {status}: {}",
                            ran.last_error_line()
                        )));
                    }
                };
                total += content.as_ref().map_or(0, Vec::len);
                if total > limit {
                    out.complete = false;
                    return Ok(Reached::Answered(out));
                }
                out.files.insert(path, content);
            }
            Ok(Reached::Answered(out))
        })
    }

    fn write<'a>(
        &'a self,
        machine: &'a str,
        repository: &'a GuestPath,
        writes: Writes,
    ) -> EffectFuture<'a, Result<Reached<()>, ProviderError>> {
        Box::pin(async move {
            for (path, content) in writes {
                let commands = match content {
                    None => vec![args_of(&["rm", "-f", "--", &path])],
                    Some(bytes) => std::iter::once(args(EMPTY, [path.clone()]))
                        .chain(
                            bytes
                                .chunks(CHUNK)
                                .map(|chunk| args(APPEND, [path.clone(), octal(chunk)])),
                        )
                        .collect(),
                };
                for argv in commands {
                    if let Reached::AtRest { state } =
                        self.output(machine, repository, argv).await?
                    {
                        return Ok(Reached::AtRest { state });
                    }
                }
            }
            Ok(Reached::Answered(()))
        })
    }
}

fn args_of(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|s| (*s).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    use sw_compute::{LookupContext, RunDir};
    use sw_kernel_types::Disposition;

    /// A guest that runs each command under a local directory that stands for the guest
    /// user's home, as a real guest runs one in `~/stack/<repository>`.
    struct Local(PathBuf);

    impl Executor for Local {
        fn run<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            Box::pin(async move {
                let dir = match &request.dir {
                    RunDir::Home => self.0.clone(),
                    RunDir::UnderHome(path) => self.0.join(path.as_str()),
                };
                let out = Command::new(&request.argv[0])
                    .args(&request.argv[1..])
                    .current_dir(dir)
                    .output()
                    .map_err(|e| failed(e.to_string()))?;
                Ok(RunReply::Ran(
                    RunOutput {
                        status: out.status.code().unwrap_or(-1),
                        stdout: out.stdout,
                        stderr: out.stderr,
                        truncated: false,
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
            unreachable!("a checkout looks nothing up")
        }
    }

    /// A checkout over a local home, whose stack is `<home>/stack`.
    fn local(home: &std::path::Path) -> GitCheckout {
        GitCheckout {
            executor: Arc::new(Local(home.to_owned())),
            op: OperationContext::new(
                sw_kernel_types::faults::attempt(
                    sw_kernel_types::OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                    sw_kernel_types::RestartCount::ZERO,
                    1,
                ),
                sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
                    jiff::Timestamp::UNIX_EPOCH,
                    1,
                )),
                sw_kernel_types::CapabilityName::new("workspace.edit.v1").expect("a name"),
                None,
            ),
        }
    }

    fn git(dir: &std::path::Path, argv: &[&str]) {
        let status = Command::new("git")
            .args(argv)
            .current_dir(dir)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {argv:?}");
    }

    #[tokio::test]
    async fn a_real_repository_reads_writes_and_restores_through_git() {
        let home = tempfile::tempdir().expect("a temporary home");
        let repo = home.path().join("stack/app");
        std::fs::create_dir_all(repo.join("src")).expect("the repository");
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test"]);
        std::fs::write(repo.join("src/a.txt"), "alpha\n").expect("a file");
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "first"]);
        let checkout = local(home.path());
        let app = GuestPath::new("app").expect("a path");

        let Reached::Answered(clean) = checkout.state("m", &app).await.expect("state") else {
            panic!("at rest")
        };
        assert!(clean.changed.is_empty());
        assert_eq!(clean.revision.len(), 40);

        let edit = vec![
            "sh".into(),
            "-c".into(),
            "echo alpha2 > src/a.txt && echo new > b.txt".into(),
        ];
        let Reached::Answered(ran) = checkout.run("m", &app, edit, CALL).await.expect("run") else {
            panic!("at rest")
        };
        assert!(ran.succeeded());
        let Reached::Answered(after) = checkout.state("m", &app).await.expect("state") else {
            panic!("at rest")
        };
        assert_eq!(clean.touched(&after), ["b.txt", "src/a.txt"]);
        assert_eq!(after.changed["b.txt"].status, "??");
        assert!(after.changed["src/a.txt"].digest.is_some());

        let Reached::Answered(at) = checkout
            .read(
                "m",
                &app,
                ReadAt::Revision(clean.revision.clone()),
                vec!["src/a.txt".into(), "b.txt".into()],
                1 << 20,
            )
            .await
            .expect("read")
        else {
            panic!("at rest")
        };
        assert_eq!(at.files["src/a.txt"].as_deref(), Some(&b"alpha\n"[..]));
        assert_eq!(at.files["b.txt"], None);

        let restore = BTreeMap::from([
            ("src/a.txt".to_owned(), Some(b"alpha\n".to_vec())),
            ("b.txt".to_owned(), None),
        ]);
        checkout.write("m", &app, restore).await.expect("write");
        let Reached::Answered(restored) = checkout.state("m", &app).await.expect("state") else {
            panic!("at rest")
        };
        assert!(restored.changed.is_empty(), "{:?}", restored.changed);
    }

    /// Bytes no text tool keeps: NUL, `%`, a backslash, every other byte, CR and LF, in a
    /// file longer than one write chunk with lines longer than a wrapping `base64` breaks.
    fn awkward() -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..=255u8).collect();
        bytes.extend_from_slice(b"%s %d \\n \\000 100% done\r\n");
        bytes.extend(std::iter::repeat_n(b'x', 200));
        bytes.push(b'\n');
        bytes.repeat(80)
    }

    #[tokio::test]
    async fn any_bytes_go_in_and_come_back_without_the_guests_base64() {
        let home = tempfile::tempdir().expect("a temporary home");
        let repo = home.path().join("stack/app");
        std::fs::create_dir_all(&repo).expect("the repository");
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "test@example.com"]);
        git(&repo, &["config", "user.name", "Test"]);
        let content = awkward();
        assert!(content.len() > CHUNK, "more than one chunk");
        std::fs::write(repo.join("blob.bin"), &content).expect("a file");
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "first"]);
        let checkout = local(home.path());
        let app = GuestPath::new("app").expect("a path");
        let Reached::Answered(clean) = checkout.state("m", &app).await.expect("state") else {
            panic!("at rest")
        };

        let written = BTreeMap::from([("deep/dir/copy.bin".to_owned(), Some(content.clone()))]);
        checkout.write("m", &app, written).await.expect("write");
        assert_eq!(
            std::fs::read(repo.join("deep/dir/copy.bin")).expect("written"),
            content,
            "the write is byte for byte"
        );
        for at in [ReadAt::Tree, ReadAt::Revision(clean.revision.clone())] {
            let Reached::Answered(read) = checkout
                .read(
                    "m",
                    &app,
                    at.clone(),
                    vec!["blob.bin".into(), "absent.bin".into()],
                    1 << 20,
                )
                .await
                .expect("read")
            else {
                panic!("at rest")
            };
            assert!(read.complete, "{at:?}");
            assert_eq!(
                read.files["blob.bin"].as_deref(),
                Some(&content[..]),
                "{at:?}"
            );
            assert_eq!(read.files["absent.bin"], None, "{at:?}");
        }
        let Reached::Answered(short) = checkout
            .read("m", &app, ReadAt::Tree, vec!["blob.bin".into()], 100)
            .await
            .expect("read")
        else {
            panic!("at rest")
        };
        assert!(!short.complete, "past the limit the read stops and says so");
    }
}
