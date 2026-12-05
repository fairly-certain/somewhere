//! Workspace calls over files in memory, for the file verbs' tests: reads with digests and
//! line ranges, all-or-nothing patches that return the bytes they replaced, a literal search,
//! a flat listing and warm steps that echo their argument vectors, but for `chmod`, which sets
//! the files' modes, `noisy`, which writes warnings to stderr and exits 0, and `fmt`, which
//! appends a line to each file it names, as a formatter changes what it checks. A patch can be held until the test lets it go, fail before it writes, or
//! stop part-way after writing some files, and the machine can be stopped.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use sha2::{Digest as _, Sha256};
use sw_compute::workspace_fs::{
    AfterDigest, BeforeSnapshot, EditOp, FsFuture, FsMeta, FsProblem, ListReply, ListRequest,
    PatchProblem, PatchReply, PatchRequest, ReadReply, ReadRequest, ReadResult, SearchMatch,
    SearchReply, SearchRequest, StatReply, StatRequest, StepResult, WarmExecReply, WarmExecRequest,
};
use sw_compute::{MachineState, OperationContext, ProviderError, WorkspaceFs, WorkspaceFsReply};

/// `sha256:<hex>` of `bytes`, as a guest answers it.
pub fn sha(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// The mode a new file is written with, as a guest's umask of `022` leaves it.
pub const NEW_FILE: u32 = 0o644;

#[derive(Debug)]
pub struct FsState {
    pub files: BTreeMap<String, Vec<u8>>,
    /// Each file's permission bits; [`NEW_FILE`] when unnamed.
    pub modes: BTreeMap<String, u32>,
    pub running: bool,
    /// Patches that reached the files, held or not: more than one at once means two writers
    /// were let in together.
    pub entered: usize,
    /// Patches applied or refused.
    pub patches: usize,
    /// Warm runs answered.
    pub runs: usize,
    /// Every call answered.
    pub calls: usize,
    /// The next patch fails as its provider would, before it writes anything.
    pub fail_next: bool,
    /// The next patch stops after writing this many files, as a write failing part-way does.
    pub stop_after: Option<usize>,
    /// Mark pre-patch snapshots as omitted (over snapshot size limit).
    pub omit_before_snapshots: bool,
}

impl Default for FsState {
    fn default() -> Self {
        Self {
            files: BTreeMap::new(),
            modes: BTreeMap::new(),
            running: true,
            entered: 0,
            patches: 0,
            runs: 0,
            calls: 0,
            fail_next: false,
            stop_after: None,
            omit_before_snapshots: false,
        }
    }
}

impl FsState {
    /// The permission bits of `path`, none when it does not exist.
    pub fn mode(&self, path: &str) -> Option<u32> {
        self.files
            .contains_key(path)
            .then(|| self.modes.get(path).copied().unwrap_or(NEW_FILE))
    }
}

/// The files, and whether patches are held.
#[derive(Debug)]
pub struct MemoryFs {
    state: Mutex<FsState>,
    held: tokio::sync::watch::Sender<bool>,
    /// How many patches have reached the files, as [`FsState::entered`] counts them.
    entered: tokio::sync::watch::Sender<usize>,
}

impl Default for MemoryFs {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            held: tokio::sync::watch::Sender::new(false),
            entered: tokio::sync::watch::Sender::new(0),
        }
    }
}

impl MemoryFs {
    pub fn with(files: &[(&str, &str)]) -> Self {
        let fs = Self::default();
        for (path, content) in files {
            fs.lock()
                .files
                .insert((*path).to_owned(), content.as_bytes().to_vec());
        }
        fs
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, FsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }

    /// Waits until `n` patches have reached the files: a writer's effect is open before its
    /// patch call arrives here.
    pub async fn entered(&self, n: usize) {
        let _ = self
            .entered
            .subscribe()
            .wait_for(|entered| *entered >= n)
            .await;
    }

    pub fn file(&self, path: &str) -> Option<String> {
        self.lock()
            .files
            .get(path)
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    /// `chmod <octal> -- <paths>`: its exit code and standard error.
    fn chmod(&self, mode: &str, paths: &[String]) -> (i64, String) {
        let Ok(mode) = u32::from_str_radix(mode, 8) else {
            return (1, format!("chmod: invalid mode '{mode}'"));
        };
        let mut state = self.lock();
        for path in paths {
            if !state.files.contains_key(path) {
                return (1, format!("chmod: cannot access '{path}'"));
            }
            state.modes.insert(path.clone(), mode);
        }
        (0, String::new())
    }

    /// The machine's state when it is not running.
    fn stopped(&self) -> Option<MachineState> {
        let mut state = self.lock();
        state.calls += 1;
        (!state.running).then_some(MachineState::Stopped)
    }
}

fn problem(code: &str, index: usize, path: &str, count: Option<u64>) -> Box<PatchProblem> {
    Box::new(PatchProblem {
        code: code.into(),
        message: format!("{code} at {path}"),
        edit_index: Some(index as u64),
        path: Some(path.into()),
        count,
        ..PatchProblem::default()
    })
}

/// The files after a batch, and the paths it touched.
type Applied = (BTreeMap<String, Vec<u8>>, Vec<String>);

/// The files after `request`'s edits, and the paths they touched, or the first problem.
fn apply(
    files: &BTreeMap<String, Vec<u8>>,
    request: &PatchRequest,
) -> Result<Applied, Box<PatchProblem>> {
    let mut next = files.clone();
    let mut touched: Vec<String> = Vec::new();
    for (i, edit) in request.edits.iter().enumerate() {
        let path = edit.path.as_str();
        let current = next.get(path).cloned();
        if let Some(expected) = &edit.expected_sha256
            && current.as_deref().map(sha).as_ref() != Some(expected)
        {
            return Err(problem("stale_digest", i, path, None));
        }
        match &edit.op {
            EditOp::ReplaceExact {
                target,
                replacement,
                expected_matches,
                replace_all,
            } => {
                let text =
                    String::from_utf8(current.ok_or_else(|| problem("not_found", i, path, None))?)
                        .map_err(|_| problem("binary_file", i, path, None))?;
                let count = text.matches(target.as_str()).count() as u64;
                if count == 0 {
                    return Err(problem("target_not_found", i, path, Some(0)));
                }
                let want = expected_matches.unwrap_or(if *replace_all { count } else { 1 });
                if count != want {
                    return Err(problem("ambiguous_match", i, path, Some(count)));
                }
                next.insert(
                    path.to_owned(),
                    text.replace(target.as_str(), replacement).into_bytes(),
                );
            }
            EditOp::ReplaceRange {
                start_line,
                end_line,
                replacement,
            } => {
                let text =
                    String::from_utf8(current.ok_or_else(|| problem("not_found", i, path, None))?)
                        .map_err(|_| problem("binary_file", i, path, None))?;
                let lines: Vec<&str> = text.split_inclusive('\n').collect();
                let (start, end) = (*start_line as usize, *end_line as usize);
                if start == 0 || end + 1 < start || end > lines.len() {
                    return Err(problem("range_out_of_bounds", i, path, None));
                }
                let mut replaced = replacement.clone();
                if !replaced.is_empty() && !replaced.ends_with('\n') {
                    replaced.push('\n');
                }
                let mut out: String = lines[..start - 1].concat();
                out.push_str(&replaced);
                out.push_str(&lines[end..].concat());
                next.insert(path.to_owned(), out.into_bytes());
            }
            EditOp::WriteFile {
                content, overwrite, ..
            } => {
                if current.is_some() && !overwrite {
                    return Err(problem("exists", i, path, None));
                }
                next.insert(path.to_owned(), content.clone());
            }
            EditOp::DeleteFile => {
                if current.is_none() {
                    return Err(problem("not_found", i, path, None));
                }
                next.remove(path);
            }
        }
        if !touched.iter().any(|t| t == path) {
            touched.push(path.to_owned());
        }
    }
    Ok((next, touched))
}

impl WorkspaceFs for MemoryFs {
    fn read<'a>(
        &'a self,
        _: &'a OperationContext,
        request: ReadRequest,
    ) -> FsFuture<'a, ReadReply> {
        Box::pin(async move {
            if let Some(state) = self.stopped() {
                return Ok(WorkspaceFsReply::NotRunning(state));
            }
            let files = self.lock().files.clone();
            let mut total = 0;
            let items = request
                .items
                .into_iter()
                .map(|item| match files.get(&item.path) {
                    None => ReadResult {
                        path: item.path,
                        error: Some(FsProblem::new("not_found", "no such file")),
                        ..ReadResult::default()
                    },
                    Some(bytes) => {
                        let text = String::from_utf8_lossy(bytes);
                        let lines: Vec<&str> = text.split_inclusive('\n').collect();
                        let start = item.start_line.unwrap_or(1).max(1);
                        let end = item.end_line.unwrap_or(lines.len() as u64);
                        let content: String = lines
                            .iter()
                            .enumerate()
                            .filter(|(n, _)| (start..=end).contains(&(*n as u64 + 1)))
                            .map(|(n, l)| {
                                if request.include_line_numbers {
                                    format!("{:>6}\t{l}", n + 1)
                                } else {
                                    (*l).to_owned()
                                }
                            })
                            .collect();
                        total += content.len() as u64;
                        ReadResult {
                            path: item.path,
                            exists: true,
                            size: Some(bytes.len() as u64),
                            sha256: Some(sha(bytes)),
                            total_lines: Some(lines.len() as u64),
                            start_line: Some(start),
                            end_line: Some(end.min(lines.len() as u64)),
                            content,
                            ..ReadResult::default()
                        }
                    }
                })
                .collect();
            Ok(WorkspaceFsReply::Ok(ReadReply {
                items,
                total_bytes: total,
            }))
        })
    }

    fn patch<'a>(
        &'a self,
        _: &'a OperationContext,
        request: PatchRequest,
    ) -> FsFuture<'a, PatchReply> {
        Box::pin(async move {
            let entered = {
                let mut state = self.lock();
                state.entered += 1;
                state.entered
            };
            self.entered.send_replace(entered);
            let _ = self.held.subscribe().wait_for(|held| !*held).await;
            if let Some(state) = self.stopped() {
                return Ok(WorkspaceFsReply::NotRunning(state));
            }
            let mut state = self.lock();
            state.patches += 1;
            if std::mem::take(&mut state.fail_next) {
                return Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: "the guest's patch call failed before it wrote".into(),
                });
            }
            let (next, mut touched) = match apply(&state.files, &request) {
                Ok(applied) => applied,
                Err(problem) => {
                    return Ok(WorkspaceFsReply::Ok(PatchReply {
                        error: Some(*problem),
                        ..PatchReply::default()
                    }));
                }
            };
            // A write failing part-way leaves the files before it written, as a kind's does.
            let stopped = state.stop_after.take().filter(|n| *n < touched.len());
            let error = stopped.map(|n| {
                let path = touched[n].clone();
                touched.truncate(n);
                PatchProblem {
                    code: "io".into(),
                    message: format!("writing {path}: no space left on device"),
                    path: Some(path),
                    ..PatchProblem::default()
                }
            });
            let omit = state.omit_before_snapshots;
            let before_snapshots = touched
                .iter()
                .map(|path| {
                    let before = state.files.get(path);
                    BeforeSnapshot {
                        path: path.clone(),
                        existed: before.is_some(),
                        sha256: before.map(|b| sha(b)),
                        mode: state.mode(path),
                        content: if omit { None } else { before.cloned() },
                        omitted: omit && before.is_some(),
                    }
                })
                .collect();
            let after_digests = touched
                .iter()
                .map(|path| AfterDigest {
                    path: path.clone(),
                    exists: next.contains_key(path),
                    sha256: next.get(path).map(|b| sha(b)),
                })
                .collect();
            for path in &touched {
                match next.get(path) {
                    Some(bytes) => {
                        state.files.insert(path.clone(), bytes.clone());
                    }
                    None => {
                        state.files.remove(path);
                        state.modes.remove(path);
                    }
                }
            }
            Ok(WorkspaceFsReply::Ok(PatchReply {
                applied: error.is_none(),
                touched,
                before_snapshots,
                after_digests,
                error,
            }))
        })
    }

    fn search<'a>(
        &'a self,
        _: &'a OperationContext,
        request: SearchRequest,
    ) -> FsFuture<'a, SearchReply> {
        Box::pin(async move {
            if let Some(state) = self.stopped() {
                return Ok(WorkspaceFsReply::NotRunning(state));
            }
            let files = self.lock().files.clone();
            let raw_subpath = match &request.root {
                sw_compute::RunDir::UnderHome(dir) => dir.as_str().strip_prefix("stack/app/"),
                sw_compute::RunDir::Home => None,
            };
            if let Some(exact) = raw_subpath
                && files.contains_key(exact)
            {
                return Ok(WorkspaceFsReply::Ok(SearchReply {
                    matches: Vec::new(),
                    truncated: false,
                    files_searched: 0,
                    engine: "memory".into(),
                    error: Some(FsProblem::new(
                        "not_a_directory",
                        format!("{exact} is a file"),
                    )),
                }));
            }
            let subpath = raw_subpath.map(|p| format!("{p}/"));
            let mut matches = Vec::new();
            for (path, bytes) in &files {
                let rel = match subpath.as_deref() {
                    Some(prefix) => match path.strip_prefix(prefix) {
                        Some(rest) => rest,
                        None => continue,
                    },
                    None => path.as_str(),
                };
                if !request.globs.is_empty() && !request.globs.iter().any(|g| g == rel) {
                    continue;
                }
                for (n, line) in String::from_utf8_lossy(bytes).lines().enumerate() {
                    if let Some(column) = line.find(request.pattern.as_str()) {
                        matches.push(SearchMatch {
                            path: rel.to_owned(),
                            line: n as u64 + 1,
                            column: column as u64 + 1,
                            text: line.to_owned(),
                            ..SearchMatch::default()
                        });
                    }
                }
            }
            Ok(WorkspaceFsReply::Ok(SearchReply {
                matches,
                truncated: false,
                files_searched: files.len() as u64,
                engine: "memory".into(),
                error: None,
            }))
        })
    }

    fn stat<'a>(
        &'a self,
        _: &'a OperationContext,
        request: StatRequest,
    ) -> FsFuture<'a, StatReply> {
        Box::pin(async move {
            if let Some(state) = self.stopped() {
                return Ok(WorkspaceFsReply::NotRunning(state));
            }
            let files = self.lock().files.clone();
            let items = request
                .paths
                .into_iter()
                .map(|path| FsMeta {
                    exists: files.contains_key(&path),
                    sha256: files.get(&path).map(|b| sha(b)),
                    path,
                    ..FsMeta::default()
                })
                .collect();
            Ok(WorkspaceFsReply::Ok(StatReply { items }))
        })
    }

    fn list<'a>(
        &'a self,
        _: &'a OperationContext,
        request: ListRequest,
    ) -> FsFuture<'a, ListReply> {
        Box::pin(async move {
            if let Some(state) = self.stopped() {
                return Ok(WorkspaceFsReply::NotRunning(state));
            }
            let files = self.lock().files.clone();
            let prefix = if request.path.is_empty() {
                String::new()
            } else {
                format!("{}/", request.path)
            };
            let entries = files
                .iter()
                .filter(|(path, _)| path.starts_with(&prefix))
                .map(|(path, bytes)| FsMeta {
                    path: path.clone(),
                    exists: true,
                    kind: Some("file".into()),
                    size: Some(bytes.len() as u64),
                    ..FsMeta::default()
                })
                .collect();
            Ok(WorkspaceFsReply::Ok(ListReply {
                entries,
                ..ListReply::default()
            }))
        })
    }

    fn warm_exec<'a>(
        &'a self,
        _: &'a OperationContext,
        request: WarmExecRequest,
    ) -> FsFuture<'a, WarmExecReply> {
        Box::pin(async move {
            if let Some(state) = self.stopped() {
                return Ok(WorkspaceFsReply::NotRunning(state));
            }
            let stop = request.stop_on_error.unwrap_or(true);
            let mut steps: Vec<StepResult> = Vec::new();
            self.lock().runs += 1;
            for step in request.steps {
                if stop && steps.last().is_some_and(|s| s.exit_code != 0) {
                    break;
                }
                let mut stdout = step.argv.join(" ");
                let (exit_code, stderr) = match step.argv.as_slice() {
                    [chmod, mode, dashes, paths @ ..] if chmod == "chmod" && dashes == "--" => {
                        self.chmod(mode, paths)
                    }
                    [first, ..] if first == "false" => (1, String::new()),
                    [first, ..] if first == "noisy" => {
                        stdout = "out 1\nout 2\nout 3\n".into();
                        (0, "warn 1\nwarn 2\nwarn 3\n".into())
                    }
                    [first, ..] if first == "noisy-fail" => {
                        stdout = "out 1\nout 2\nout 3\n".into();
                        (2, "err 1\nerr 2\nerr 3\n".into())
                    }
                    [first, ..] if first == "noisy-ansi-pass" => {
                        stdout = "\u{001b}[32mok 16/16 tests passed\u{001b}[0m\n".into();
                        let mut err = String::new();
                        for i in 1..=200 {
                            err.push_str(&format!(
                                "\u{001b}[33mwarn[{i:03}]: verbose passing fixture diagnostic line\u{001b}[0m\n"
                            ));
                        }
                        (0, err)
                    }
                    [first, ..] if first == "noisy-ansi-fail" => {
                        stdout = "\u{001b}[31mnot ok 1 - desk state failed\u{001b}[0m\n".into();
                        (
                            1,
                            "\u{001b}[31mAssertionError: expected 2 to equal 3\u{001b}[0m\n\u{001b}[2m  at test/noisy.test.mjs:42\u{001b}[0m\n"
                                .into(),
                        )
                    }
                    [first, paths @ ..] if first == "fmt" => {
                        let mut state = self.lock();
                        for path in paths {
                            if let Some(bytes) = state.files.get_mut(path) {
                                bytes.extend_from_slice(b"// formatted\n");
                            }
                        }
                        (0, String::new())
                    }
                    _ => (0, String::new()),
                };
                steps.push(StepResult {
                    exit_code,
                    stdout,
                    stderr,
                    argv: step.argv,
                    ..StepResult::default()
                });
            }
            Ok(WorkspaceFsReply::Ok(WarmExecReply {
                ok: steps.iter().all(|s| s.exit_code == 0),
                steps,
                duration_ms: 0,
            }))
        })
    }
}
