//! [`WorkspaceFs`] for any kind that runs commands: each call becomes a few argument
//! vectors through [`Executor::run`], using only `sh`, `cat`, `stat`, `find`, `sha256sum`,
//! `mktemp`, `mv`, `ln` and `rg` or `grep` in the guest. Digests, line ranges, budgets and edit
//! validation are computed here, so a reply has the same shape as a native kind's.
//!
//! The fallback runs as the guest user with the reach of [`Executor::run`]: it refuses `..`,
//! absolute paths, and symbolic link traversals inside its helper scripts. A patch validates
//! every edit before it writes, stages into an exclusively created sibling temp file (`mktemp`),
//! re-verifies symlink confinement, digest and metadata immediately before commit, and preserves
//! file mode; a failure while writing leaves the files already written, which the reply lists.

mod meta;
mod patch;
mod read;
mod search;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use jiff::SignedDuration;

use crate::deps::{Clock, SystemClock};
use crate::error::{ProviderError, reason};
use crate::identity::MachineState;
use crate::run::{RunDir, RunOutput, RunReply, RunRequest};
use crate::traits::{Executor, OperationContext};
use crate::workspace_fs::{
    FsFuture, FsProblem, ListReply, ListRequest, PatchReply, PatchRequest, ReadReply, ReadRequest,
    SearchReply, SearchRequest, StatReply, StatRequest, StepResult, WarmExecReply, WarmExecRequest,
    WorkspaceFs, WorkspaceFsReply,
};

/// POSIX `sh` helper: returns non-zero if any component of relative path `$1` is a symlink.
pub(crate) const NO_LINKS: &str = r#"no_links(){ acc='.'; rest=$1; while [ -n "$rest" ]; do case "$rest" in */*) seg=${rest%%/*}; rest=${rest#*/};; *) seg=$rest; rest='';; esac; [ -z "$seg" ] || [ "$seg" = '.' ] && continue; acc="$acc/$seg"; [ -L "$acc" ] && return 1; done; return 0; };"#;

/// POSIX `sh` helper: returns non-zero if any parent directory component of `$1` is a symlink.
pub(crate) const NO_PARENT_LINKS: &str =
    r#"no_parent_links(){ case "$1" in */*) no_links "${1%/*}";; *) return 0;; esac; };"#;

/// Exit status returned by the root-confinement prelude when any component of the workspace
/// `root` / `repository` is a symbolic link.
pub(crate) const ROOT_ESCAPE_EXIT: i32 = 77;
/// Exit status returned by the root-confinement prelude when the workspace `root` exists on disk
/// but is not a directory.
pub(crate) const ROOT_NOT_DIR_EXIT: i32 = 78;
/// Exit status returned by the root-confinement prelude when `cd` into the workspace `root` fails.
pub(crate) const ROOT_CD_FAILED_EXIT: i32 = 79;

/// Sentinel written to stderr when a `warm_exec` target directory traverses a symbolic link.
const WARM_ESCAPE_MARKER: &[u8] = b"__sw_root_escape__\n";

/// POSIX `sh` prelude that validates every path component of `$1` from `RunDir::Home` before
/// changing directory into it, refusing any symbolic link component with [`ROOT_ESCAPE_EXIT`].
const ROOT_PRELUDE: &str = r#"_sw_root=$1; shift; _sw_acc='.'; _sw_rest=$_sw_root; while [ -n "$_sw_rest" ]; do case "$_sw_rest" in */*) _sw_seg=${_sw_rest%%/*}; _sw_rest=${_sw_rest#*/};; *) _sw_seg=$_sw_rest; _sw_rest='';; esac; [ -z "$_sw_seg" ] || [ "$_sw_seg" = '.' ] && continue; _sw_acc="$_sw_acc/$_sw_seg"; [ -L "$_sw_acc" ] && exit 77; done; if [ -e "./$_sw_root" ] && [ ! -d "./$_sw_root" ]; then exit 78; fi; cd -- "./$_sw_root" || exit 79;"#;

/// POSIX `sh` wrapper for `warm_exec` when the target directory is under `$HOME`: validates every
/// component of `$1` before `cd` and `exec "$@"`.
const WARM_DIR_WRAPPER: &str = r#"_sw_root=$1; shift; _sw_acc='.'; _sw_rest=$_sw_root; while [ -n "$_sw_rest" ]; do case "$_sw_rest" in */*) _sw_seg=${_sw_rest%%/*}; _sw_rest=${_sw_rest#*/};; *) _sw_seg=$_sw_rest; _sw_rest='';; esac; [ -z "$_sw_seg" ] || [ "$_sw_seg" = '.' ] && continue; _sw_acc="$_sw_acc/$_sw_seg"; [ -L "$_sw_acc" ] && { printf '__sw_root_escape__\n' >&2; exit 77; }; done; cd -- "./$_sw_root" || exit 127; exec "$@""#;

/// Serves [`WorkspaceFs`] over an instance's [`Executor`].
#[derive(Clone)]
pub struct ExecutorFsFallback {
    executor: Arc<dyn Executor>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ExecutorFsFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutorFsFallback").finish_non_exhaustive()
    }
}

impl ExecutorFsFallback {
    pub fn new(executor: Arc<dyn Executor>) -> Self {
        Self {
            executor,
            clock: Arc::new(SystemClock),
        }
    }

    /// Times each warm step and enforces the batch deadline on `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

/// Maximum number of concurrent guest commands issued in a multi-file fallback batch.
pub(crate) const MAX_CONCURRENT: usize = 8;

/// Runs futures produced from `items` with at most `limit` in flight at once, preserving the
/// input order. Stops launching and drops remaining in-flight futures on the first `Err`.
pub(crate) async fn try_map_bounded<I, O, E, Fut, F>(
    items: Vec<I>,
    limit: usize,
    mut f: F,
) -> Result<Vec<O>, E>
where
    Fut: Future<Output = Result<O, E>>,
    F: FnMut(I) -> Fut,
{
    let total = items.len();
    if total == 0 {
        return Ok(Vec::new());
    }
    let cap = limit.max(1).min(total);
    let mut pending = items.into_iter().enumerate();
    let mut results: Vec<Option<O>> = (0..total).map(|_| None).collect();
    let mut in_flight: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(cap);

    std::future::poll_fn(|cx| {
        loop {
            while in_flight.len() < cap {
                let Some((idx, item)) = pending.next() else {
                    break;
                };
                in_flight.push((idx, Box::pin(f(item))));
            }
            if in_flight.is_empty() {
                let out = results.iter_mut().filter_map(Option::take).collect();
                return Poll::Ready(Ok(out));
            }
            let mut progressed = false;
            let mut i = 0;
            while i < in_flight.len() {
                let Some(entry) = in_flight.get_mut(i) else {
                    break;
                };
                match entry.1.as_mut().poll(cx) {
                    Poll::Ready(Ok(val)) => {
                        let (idx, _) = in_flight.swap_remove(i);
                        if let Some(slot) = results.get_mut(idx) {
                            *slot = Some(val);
                        }
                        progressed = true;
                    }
                    Poll::Ready(Err(err)) => {
                        in_flight.clear();
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending => {
                        i += 1;
                    }
                }
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}

/// Runs futures produced from `items` with at most `limit` in flight at once, preserving input
/// order. Once any future yields `Err`, no further unstarted items are started, while any
/// futures that have already been polled are drained to completion so side effects are
/// accounted for accurately.
pub(crate) async fn map_bounded_drain_on_err<I, O, E, Fut, F>(
    items: Vec<I>,
    limit: usize,
    mut f: F,
) -> Vec<Option<Result<O, E>>>
where
    Fut: Future<Output = Result<O, E>>,
    F: FnMut(I) -> Fut,
{
    let total = items.len();
    if total == 0 {
        return Vec::new();
    }
    let cap = limit.max(1).min(total);
    let mut pending = items.into_iter().enumerate();
    let mut results: Vec<Option<Result<O, E>>> = (0..total).map(|_| None).collect();
    let mut in_flight: Vec<(usize, bool, Pin<Box<Fut>>)> = Vec::with_capacity(cap);
    let mut failed = false;

    std::future::poll_fn(|cx| {
        loop {
            if !failed {
                while in_flight.len() < cap {
                    let Some((idx, item)) = pending.next() else {
                        break;
                    };
                    in_flight.push((idx, false, Box::pin(f(item))));
                }
            }
            if in_flight.is_empty() {
                return Poll::Ready(std::mem::take(&mut results));
            }
            let mut progressed = false;
            let mut i = 0;
            while i < in_flight.len() {
                let Some(entry) = in_flight.get_mut(i) else {
                    break;
                };
                if failed && !entry.1 {
                    in_flight.swap_remove(i);
                    progressed = true;
                    continue;
                }
                entry.1 = true;
                match entry.2.as_mut().poll(cx) {
                    Poll::Ready(outcome) => {
                        if outcome.is_err() {
                            failed = true;
                        }
                        let (idx, _, _) = in_flight.swap_remove(i);
                        if let Some(slot) = results.get_mut(idx) {
                            *slot = Some(outcome);
                        }
                        progressed = true;
                    }
                    Poll::Pending => {
                        i += 1;
                    }
                }
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}

/// A command's answer: its output, or the state of a machine that is not running.
pub(crate) type Ran = Result<RunOutput, MachineState>;

/// Returns `NotRunning` from the enclosing call when the machine is not running.
macro_rules! ran {
    ($e:expr) => {
        match $e {
            Ok(output) => output,
            Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
        }
    };
}
pub(crate) use ran;

/// One command in the guest, as the fallback runs them.
pub(crate) struct Call<'a> {
    pub(crate) executor: &'a dyn Executor,
    pub(crate) op: &'a OperationContext,
    pub(crate) machine: &'a str,
    pub(crate) root: &'a RunDir,
    pub(crate) timeout: SignedDuration,
}

impl Call<'_> {
    /// Verifies that the target machine is running when a request would otherwise run no command.
    pub(crate) async fn probe_running(&self) -> Result<Ran, ProviderError> {
        self.argv(
            vec!["true".to_owned()],
            Some(RunDir::Home),
            BTreeMap::new(),
            None,
            self.timeout,
        )
        .await
    }

    /// Runs `script` under `sh -c` with `args` as its positional parameters, in the root.
    /// When `self.root` is under `$HOME`, runs from `RunDir::Home` and validates every component
    /// of `self.root` with [`ROOT_PRELUDE`] before `cd`ing into it so a symlinked `root` or
    /// `repository` can never escape the workspace home.
    pub(crate) async fn sh(
        &self,
        name: &str,
        script: &str,
        args: impl IntoIterator<Item = String>,
        stdin: Option<Vec<u8>>,
    ) -> Result<Ran, ProviderError> {
        let mut argv = match self.root {
            RunDir::Home => vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script.to_owned(),
                name.to_owned(),
            ],
            RunDir::UnderHome(rel) => vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("{ROOT_PRELUDE} {script}"),
                name.to_owned(),
                rel.as_str().to_owned(),
            ],
        };
        argv.extend(args);
        self.argv(
            argv,
            Some(RunDir::Home),
            BTreeMap::new(),
            stdin,
            self.timeout,
        )
        .await
    }

    pub(crate) async fn argv(
        &self,
        argv: Vec<String>,
        dir: Option<RunDir>,
        env: BTreeMap<String, String>,
        stdin: Option<Vec<u8>>,
        timeout: SignedDuration,
    ) -> Result<Ran, ProviderError> {
        let mut request = RunRequest::home(self.machine, argv, timeout).with_env(env);
        request.dir = dir.unwrap_or_else(|| self.root.clone());
        request.stdin = stdin;
        match self.executor.run(self.op, request).await? {
            RunReply::Ran(session) => Ok(Ok(session.output().await?)),
            RunReply::NotRunning { state } => Ok(Err(state)),
        }
    }
}

/// Why a workspace path is refused, before anything runs: empty, absolute, holding a `..`
/// part, a NUL or a line break.
pub(crate) fn check_path(path: &str) -> Result<(), FsProblem> {
    if path.starts_with('/') || path.split('/').any(|part| part == "..") {
        return Err(FsProblem::new(
            "escape_refused",
            format!("{path:?} leaves the root; name a path under it with no `..` part"),
        ));
    }
    if path.is_empty() || path.contains(['\0', '\n', '\r']) {
        return Err(FsProblem::new(
            "invalid_path",
            format!("{path:?} is not a workspace path"),
        ));
    }
    Ok(())
}

/// The last line of a failed command's standard error, as an `io` problem.
pub(crate) fn io_problem(what: &str, output: &RunOutput) -> FsProblem {
    FsProblem::new(
        "io",
        format!(
            "{what}: exit {}: {}",
            output.status,
            output.last_error_line()
        ),
    )
}

pub(crate) fn hex_digest(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// A digest in its wire form, `sha256:<hex>`.
pub(crate) fn tagged(data: &[u8]) -> String {
    format!("sha256:{}", hex_digest(data))
}

/// At most `limit` bytes of `data` as text, cut at a character boundary.
fn capped_text(data: &[u8], limit: usize) -> (String, bool) {
    if data.len() <= limit {
        return (String::from_utf8_lossy(data).into_owned(), false);
    }
    let mut cut = limit;
    while cut > 0 && data.get(cut).is_some_and(|b| b & 0xc0 == 0x80) {
        cut -= 1;
    }
    (
        String::from_utf8_lossy(data.get(..cut).unwrap_or_default()).into_owned(),
        true,
    )
}

impl ExecutorFsFallback {
    fn call<'a>(
        &'a self,
        op: &'a OperationContext,
        machine: &'a str,
        root: &'a RunDir,
        timeout: SignedDuration,
    ) -> Call<'a> {
        Call {
            executor: self.executor.as_ref(),
            op,
            machine,
            root,
            timeout,
        }
    }

    fn millis_since(&self, start: jiff::Timestamp) -> u64 {
        u64::try_from(self.clock.now().duration_since(start).as_millis()).unwrap_or(0)
    }

    async fn warm(
        &self,
        op: &OperationContext,
        request: WarmExecRequest,
    ) -> Result<WorkspaceFsReply<WarmExecReply>, ProviderError> {
        let call = self.call(op, &request.machine, &request.root, request.timeout);
        let start = self.clock.now();
        let batch_deadline = start.checked_add(request.timeout).ok();
        let limit = request.max_output_bytes.unwrap_or(64 << 10).min(1 << 20) as usize;
        let stop_on_error = request.stop_on_error.unwrap_or(true);
        let mut reply = WarmExecReply {
            ok: true,
            ..WarmExecReply::default()
        };
        if request.steps.is_empty() {
            ran!(call.probe_running().await?);
            reply.duration_ms = self.millis_since(start);
            return Ok(WorkspaceFsReply::Ok(reply));
        }
        let mut probed = false;
        for step in &request.steps {
            let step_start = self.clock.now();
            let mut result = StepResult {
                argv: step.argv.clone(),
                exit_code: -1,
                ..StepResult::default()
            };
            let remaining = batch_deadline.map(|d| d.duration_since(step_start));
            if remaining.is_some_and(|left| left <= SignedDuration::ZERO) {
                if !probed {
                    ran!(call.probe_running().await?);
                }
                result.timed_out = true;
                result.error = Some(FsProblem::new(
                    "timeout",
                    format!("batch timeout of {} exceeded", request.timeout),
                ));
                reply.ok = false;
                reply.steps.push(result);
                break;
            }
            let dir = match (&request.root, &step.directory) {
                (root, None) => Ok(root.clone()),
                (RunDir::Home, Some(dir)) => Ok(RunDir::UnderHome(dir.clone())),
                (RunDir::UnderHome(root), Some(dir)) => root.join(dir).map(RunDir::UnderHome),
            };
            let mut env = request.env.clone();
            env.extend(step.env.clone());
            let step_limit = step
                .timeout
                .or(request.step_timeout)
                .unwrap_or(request.timeout);
            let timeout = remaining.map_or(step_limit, |left| step_limit.min(left));
            let outcome = match (dir, step.argv.first()) {
                (Err(e), _) => {
                    if !probed {
                        ran!(call.probe_running().await?);
                        probed = true;
                    }
                    Err(FsProblem::new("invalid_path", e.to_string()))
                }
                (_, None) => {
                    if !probed {
                        ran!(call.probe_running().await?);
                        probed = true;
                    }
                    Err(FsProblem::new(
                        "invalid_step",
                        "a step names its executable",
                    ))
                }
                (Ok(dir), Some(_)) => {
                    probed = true;
                    let (exec_argv, under_rel) = match &dir {
                        RunDir::Home => (step.argv.clone(), None),
                        RunDir::UnderHome(rel) => {
                            let mut wrapped = Vec::with_capacity(step.argv.len() + 5);
                            wrapped.push("sh".to_owned());
                            wrapped.push("-c".to_owned());
                            wrapped.push(WARM_DIR_WRAPPER.to_owned());
                            wrapped.push("forge-warm".to_owned());
                            wrapped.push(rel.as_str().to_owned());
                            wrapped.extend(step.argv.iter().cloned());
                            (wrapped, Some(rel.clone()))
                        }
                    };
                    let ran = call
                        .argv(exec_argv, Some(RunDir::Home), env, None, timeout)
                        .await;
                    match ran {
                        Ok(Ok(output)) => {
                            if let Some(rel) = under_rel
                                && output.status == ROOT_ESCAPE_EXIT
                                && output.stderr == WARM_ESCAPE_MARKER
                            {
                                Err(FsProblem::new(
                                    "escape_refused",
                                    format!(
                                        "workspace directory {rel} traverses or names a symbolic link"
                                    ),
                                ))
                            } else {
                                Ok(output)
                            }
                        }
                        Ok(Err(state)) => {
                            if reply.steps.is_empty() {
                                return Ok(WorkspaceFsReply::NotRunning(state));
                            }
                            result.error = Some(FsProblem::new(
                                "not_running",
                                format!("the machine stopped ({state}) before this step ran"),
                            ));
                            result.duration_ms = self.millis_since(step_start);
                            reply.ok = false;
                            reply.steps.push(result);
                            break;
                        }
                        Err(ProviderError::Failed {
                            reason: why,
                            message,
                        }) if why == reason::SW_PROVIDER_TIMEOUT => {
                            result.timed_out = true;
                            Err(FsProblem::new("timeout", message))
                        }
                        Err(other) => Err(FsProblem::new("io", other.to_string())),
                    }
                }
            };
            match outcome {
                Ok(output) => {
                    result.exit_code = i64::from(output.status);
                    (result.stdout, result.stdout_truncated) = capped_text(&output.stdout, limit);
                    (result.stderr, result.stderr_truncated) = capped_text(&output.stderr, limit);
                    result.stdout_truncated |= output.truncated;
                }
                Err(problem) => result.error = Some(problem),
            }
            result.duration_ms = self.millis_since(step_start);
            let failed = result.exit_code != 0;
            reply.ok &= !failed;
            reply.steps.push(result);
            if failed && stop_on_error {
                break;
            }
        }
        reply.ok &= reply.steps.len() == request.steps.len();
        reply.duration_ms = self.millis_since(start);
        Ok(WorkspaceFsReply::Ok(reply))
    }
}

impl WorkspaceFs for ExecutorFsFallback {
    fn read<'a>(
        &'a self,
        op: &'a OperationContext,
        request: ReadRequest,
    ) -> FsFuture<'a, ReadReply> {
        Box::pin(async move {
            let call = self.call(op, &request.machine, &request.root, request.timeout);
            read::read(&call, &request).await
        })
    }

    fn patch<'a>(
        &'a self,
        op: &'a OperationContext,
        request: PatchRequest,
    ) -> FsFuture<'a, PatchReply> {
        Box::pin(async move {
            let call = self.call(op, &request.machine, &request.root, request.timeout);
            patch::patch(&call, &request).await
        })
    }

    fn search<'a>(
        &'a self,
        op: &'a OperationContext,
        request: SearchRequest,
    ) -> FsFuture<'a, SearchReply> {
        Box::pin(async move {
            let call = self.call(op, &request.machine, &request.root, request.timeout);
            search::search(&call, &request).await
        })
    }

    fn stat<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StatRequest,
    ) -> FsFuture<'a, StatReply> {
        Box::pin(async move {
            let call = self.call(op, &request.machine, &request.root, request.timeout);
            let items = ran!(meta::stat(&call, &request.paths, request.include_sha256).await?);
            Ok(WorkspaceFsReply::Ok(StatReply { items }))
        })
    }

    fn list<'a>(
        &'a self,
        op: &'a OperationContext,
        request: ListRequest,
    ) -> FsFuture<'a, ListReply> {
        Box::pin(async move {
            let call = self.call(op, &request.machine, &request.root, request.timeout);
            meta::list(&call, &request).await
        })
    }

    fn warm_exec<'a>(
        &'a self,
        op: &'a OperationContext,
        request: WarmExecRequest,
    ) -> FsFuture<'a, WarmExecReply> {
        Box::pin(self.warm(op, request))
    }
}

#[cfg(test)]
mod tests;
