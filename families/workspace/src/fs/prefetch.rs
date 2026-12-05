//! Prefetch and replay for an instance whose workspace calls are core's executor fallback
//! ([`ExecutorFsFallback`]), as a cloud sandbox's are: every [`Executor::run`] there costs a
//! round trip, and the fallback runs one command per file read.
//!
//! The family asks the fallback, over a [`Recorder`] that runs nothing, which commands a batch
//! of reads would run; runs them all in the guest in one command (the mux, [`MUX`]); and hands
//! the fallback a [`Replay`] executor that answers each of those commands with what it printed
//! and exited with. The fallback still does every parse, digest, slice, budget and error
//! mapping itself, so a reply is the one it would build from separate commands. A command the
//! mux did not answer whole (not asked, over a size cap, or cut by the executor's own output
//! cap) passes through to the real executor, so a miss costs a command and never an answer.
//!
//! Loads that depend on a listing (an outline of a directory, a capsule) are speculated: the
//! guest picks the files itself after the listing in the same command ([`Speculate`]), and runs
//! the fallback's own load command for each, learned by recording a load of a sentinel path.
//! Only [`WorkspaceFs::read`], `list`, `stat` and `search` are ever replayed: never a patch or
//! a warm command.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use sw_compute::workspace_fs::{ListRequest, ReadItem, ReadRequest, SearchRequest, StatRequest};
use sw_compute::{
    ExecIo, Executor, ExecutorFsFallback, LookupContext, OperationContext, ProviderError, RunDir,
    RunOutput, RunReply, RunRequest, WorkspaceFs, WorkspaceFsReply,
};
use sw_kernel_types::{Disposition, EffectFuture};

/// The most bytes one prefetched command may print (stdout and stderr together); a larger one
/// is flagged skipped and runs on its own.
pub(crate) const FRAME_BYTES: u64 = 1 << 20;
/// The most bytes the mux prints in all; commands past it are flagged skipped.
pub(crate) const TOTAL_BYTES: u64 = 4 << 20;
/// The most bytes of arguments the mux is given, and the most commands and loads: a batch
/// past either runs as the plain fallback runs it, so a guest's or a provider's limit on a
/// command's length never refuses a read the fallback would have answered.
pub(crate) const ARGV_BYTES: usize = 96 << 10;
pub(crate) const MAX_COMMANDS: usize = 256;
/// The path whose recorded load shows the fallback's load command.
const SENTINEL: &str = "sw-prefetch-sentinel";
/// The mux's `$0`.
const MUX_NAME: &str = "sw-prefetch";

/// POSIX `sh` mux. Arguments: the per-frame cap, the total cap, the count of whole commands and
/// each as one shell-quoted string; the load template (the fallback's load command without its
/// path, shell-quoted), the count of direct loads and each path; then, optionally, a
/// speculation: the root under the home, the most files found, the count of exact paths and
/// each, the count of find groups and each as a directory under the root and a shell-quoted
/// `find` command.
///
/// Each command runs from the home with no standard input, eight at a time, its standard
/// output and its standard error each cut one byte past the frame cap, and its exit status,
/// each `head`'s status and both byte counts each kept in a file of its own under one private
/// temporary directory. When the mux ends or is told to stop it stops the commands still
/// running and removes the directory, again if one of them was still writing. Once all have
/// ended the mux prints one frame for each in order with a single `cat`: a header line `<key>
/// <status> <stdout bytes> <stderr bytes> <skipped>` and exactly those bytes. A failed `head`,
/// an unreadable status or size, or a cap passed flags the frame skipped with no bytes, so a
/// frame never claims bytes it did not capture. Keys are `c<i>` for whole commands, `d<i>` for
/// direct loads, `s` for the speculated paths (one per line) and `p<i>` for their loads.
/// The speculation runs only when the first whole command (the listing) exits 0, in the
/// background as the commands do so that a signal to stop is heeded at once; it changes
/// into the root only after checking that no part of it is a symbolic link, never follows one,
/// and picks only readable regular files.
const MUX: &str = r#"fc=$1; tc=$2; nc=$3; shift 3
D=$(mktemp -d) || exit 125
J=
_swrm(){ if [ -n "$J" ]; then kill $J 2>/dev/null; fi; _n=0; while [ -d "$D" ] && [ "$_n" -lt 5 ]; do rm -rf -- "$D" 2>/dev/null; _n=$((_n + 1)); done; }
trap _swrm EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
_swnl(){ _a=.; _r=$1; while [ -n "$_r" ]; do case $_r in */*) _s=${_r%%/*}; _r=${_r#*/};; *) _s=$_r; _r=;; esac; if [ -z "$_s" ] || [ "$_s" = . ]; then continue; fi; _a="$_a/$_s"; if [ -L "$_a" ]; then return 1; fi; done; return 0; }
_swok(){ _swnl "$1" || return 1; [ -f "./$1" ] && [ ! -L "./$1" ] && [ -r "./$1" ]; }
live=0
_swgo(){ k=$1; shift
{ { { "$@" </dev/null 2>&3; echo "$?" >"$D/$k.x"; } | head -c "$((fc + 1))" >"$D/$k.o"; echo "$?" >"$D/$k.h"; } 3>&1 | head -c "$((fc + 1))" >"$D/$k.e"; echo "$?" >"$D/$k.g"; wc -c <"$D/$k.o" >"$D/$k.n"; wc -c <"$D/$k.e" >"$D/$k.m"; } 2>/dev/null &
J="$J $!"; live=$((live + 1)); if [ "$live" -ge 8 ]; then wait; live=0; J=; fi; }
used=0
_swhd(){ k=$1; r=; h=; g=; n=; m=; ok=0
read -r r <"$D/$k.x" 2>/dev/null || :; read -r h <"$D/$k.h" 2>/dev/null || :
read -r g <"$D/$k.g" 2>/dev/null || :
if [ "$g" != 0 ]; then h=1; fi
read -r n <"$D/$k.n" 2>/dev/null || :; read -r m <"$D/$k.m" 2>/dev/null || :
case $r in ''|*[!0-9]*) r=0; h=1;; esac
case $h in ''|*[!0-9]*) h=1;; esac
case $n in ''|*[!0-9]*) h=1;; esac
case $m in ''|*[!0-9]*) h=1;; esac
if [ "$h" -ne 0 ] || [ "$used" -ge "$tc" ] || [ $((n + m)) -gt "$fc" ] || [ $((used + n + m)) -gt "$tc" ]; then printf '%s %s 0 0 1\n' "$k" "$r" >"$D/$k.hd"; return 0; fi
printf '%s %s %s %s 0\n' "$k" "$r" "$n" "$m" >"$D/$k.hd"; used=$((used + n + m)); ok=1; }
i=0
while [ "$i" -lt "$nc" ]; do c=$1; shift; _swgo "c$i" sh -c "$c"; i=$((i + 1)); done
t=$1; nl=$2; shift 2
i=0
while [ "$i" -lt "$nl" ]; do p=$1; shift; _swgo "d$i" sh -c "$t"' "$1"' sw-load "$p"; i=$((i + 1)); done
wait; live=0; J=
first=; if [ "$nc" -gt 0 ]; then read -r first <"$D/c0.x" 2>/dev/null || :; fi
spec=0; np=0
if [ "$#" -gt 0 ] && [ "$first" = 0 ]; then
spec=1
(
root=$1; m=$2; ne=$3; shift 3
if [ -n "$root" ]; then _swnl "$root" || exit 0; [ -d "./$root" ] || exit 0; cd -- "./$root" || exit 0; fi
while [ "$ne" -gt 0 ]; do p=$1; shift; ne=$((ne - 1)); if _swok "$p"; then printf '%s\n' "$p"; fi; done
ng=$1; shift
while [ "$ng" -gt 0 ]; do d=$1; g=$2; shift 2; ng=$((ng - 1)); if _swnl "$d"; then sh -c "$g" </dev/null 2>/dev/null | LC_ALL=C sort; fi; done | head -n "$m" | while IFS= read -r p; do p=${p#./}; if _swok "$p"; then printf '%s\n' "$p"; fi; done
) >"$D/l" 2>/dev/null &
J=$!; wait; J=
wc -c <"$D/l" >"$D/sl"
while IFS= read -r p; do _swgo "p$np" sh -c "$t"' "$1"' sw-load "$p"; np=$((np + 1)); done <"$D/l"
wait; J=
fi
set --
i=0
while [ "$i" -lt "$nc" ]; do _swhd "c$i"; set -- "$@" "$D/c$i.hd"; if [ "$ok" -eq 1 ]; then set -- "$@" "$D/c$i.o" "$D/c$i.e"; fi; i=$((i + 1)); done
i=0
while [ "$i" -lt "$nl" ]; do _swhd "d$i"; set -- "$@" "$D/d$i.hd"; if [ "$ok" -eq 1 ]; then set -- "$@" "$D/d$i.o" "$D/d$i.e"; fi; i=$((i + 1)); done
if [ "$spec" -eq 1 ]; then
sl=; read -r sl <"$D/sl" 2>/dev/null || :
case $sl in ''|*[!0-9]*) sl=;; esac
if [ -n "$sl" ]; then
printf 's 0 %s 0 0\n' "$sl" >"$D/s.hd"; set -- "$@" "$D/s.hd" "$D/l"
i=0
while [ "$i" -lt "$np" ]; do _swhd "p$i"; set -- "$@" "$D/p$i.hd"; if [ "$ok" -eq 1 ]; then set -- "$@" "$D/p$i.o" "$D/p$i.e"; fi; i=$((i + 1)); done
fi
fi
if [ "$#" -gt 0 ]; then cat -- "$@"; fi"#;

/// One call whose commands are prefetched.
#[derive(Debug, Clone)]
pub(crate) enum Wanted {
    List(ListRequest),
    Read(ReadRequest),
    #[allow(
        dead_code,
        reason = "the recorder answers every call the fallback makes"
    )]
    Stat(StatRequest),
    #[allow(
        dead_code,
        reason = "the recorder answers every call the fallback makes"
    )]
    Search(SearchRequest),
}

/// One `find` the guest runs to pick files under the root: regular files only, never
/// following a symbolic link, pruning names at every level.
#[derive(Debug, Clone, Default)]
pub(crate) struct Find {
    /// The directory under the root the walk starts in; empty for the root itself.
    pub(crate) dir: String,
    /// The deepest level walked, 1 for the directory's own entries.
    pub(crate) max_depth: u64,
    /// Only files at exactly `max_depth`.
    pub(crate) only_deepest: bool,
    /// `find -name` patterns pruned at every level.
    pub(crate) prune: Vec<String>,
    /// File-name patterns a picked file matches one of; any file when empty.
    pub(crate) names: Vec<String>,
    /// Whether `names` and `exclude` ignore case.
    pub(crate) fold_case: bool,
    /// Path patterns a picked file matches none of.
    pub(crate) exclude: Vec<String>,
}

impl Find {
    /// The `find` argument vector, run in the root.
    pub(crate) fn argv(&self) -> Vec<String> {
        let start = if self.dir.is_empty() {
            ".".to_owned()
        } else {
            format!("./{}", self.dir)
        };
        let mut argv: Vec<String> = vec![
            "find".into(),
            "-P".into(),
            start.clone(),
            "-mindepth".into(),
            "1".into(),
            "-maxdepth".into(),
            self.max_depth.max(1).to_string(),
            "(".into(),
            "-name".into(),
            "*\n*".into(),
        ];
        for name in &self.prune {
            argv.extend(["-o".into(), "-name".into(), name.clone()]);
        }
        argv.extend([
            ")".into(),
            "-prune".into(),
            "-o".into(),
            "-type".into(),
            "f".into(),
        ]);
        if self.only_deepest {
            let mut deep = glob_escaped(&start);
            for _ in 0..self.max_depth.max(1) {
                deep.push_str("/*");
            }
            argv.extend(["-path".into(), deep]);
        }
        let (name, path) = if self.fold_case {
            ("-iname", "-ipath")
        } else {
            ("-name", "-path")
        };
        if !self.names.is_empty() {
            argv.push("(".into());
            for (index, pattern) in self.names.iter().enumerate() {
                if index > 0 {
                    argv.push("-o".into());
                }
                argv.extend([name.into(), pattern.clone()]);
            }
            argv.push(")".into());
        }
        for pattern in &self.exclude {
            argv.extend(["!".into(), path.into(), pattern.clone()]);
        }
        argv.push("-print".into());
        argv
    }
}

/// `text` with the characters a `find -path` pattern gives meaning escaped.
fn glob_escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The loads the guest speculates after the listing: the `exact` paths in order, then the
/// files each [`Find`] picks, each group sorted bytewise, at most `max_files` of them.
#[derive(Debug, Clone)]
pub(crate) struct Speculate {
    pub(crate) root: RunDir,
    pub(crate) exact: Vec<String>,
    pub(crate) finds: Vec<Find>,
    pub(crate) max_files: usize,
}

/// Whether `path` is one the guest may be handed: relative, with no `..` part and no NUL or
/// line break (the fallback's own check refuses the rest before it runs anything).
fn plain(path: &str) -> bool {
    !path.starts_with('/')
        && !path.split('/').any(|part| part == "..")
        && !path.contains(['\0', '\n', '\r'])
}

/// `word` as one single-quoted shell word.
pub(crate) fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// `argv` as one shell command string that runs exactly it.
pub(crate) fn command(argv: &[String]) -> String {
    argv.iter().map(|w| quoted(w)).collect::<Vec<_>>().join(" ")
}

/// Records the commands the fallback asks it to run and runs none: each answers exit 0 with
/// no output.
#[derive(Default)]
pub(crate) struct Recorder {
    seen: Mutex<Vec<RunRequest>>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder").finish_non_exhaustive()
    }
}

impl Recorder {
    fn take(&self) -> Vec<RunRequest> {
        std::mem::take(&mut *self.seen.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Executor for Recorder {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
        Box::pin(async {
            Ok(RunReply::Ran(
                RunOutput {
                    status: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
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
        Box::pin(async {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                message: "a recorded command has nothing to look up".into(),
            })
        })
    }
}

/// Whether the mux can run `request` as it would run alone: from the home, on `machine`,
/// with no standard input, environment, terminal or credential channel.
fn muxable(request: &RunRequest, machine: &str) -> bool {
    request.machine == machine
        && request.dir == RunDir::Home
        && request.stdin.is_none()
        && request.env.is_empty()
        && !request.credentials
        && request.terminal.is_none()
        && matches!(request.io, ExecIo::Batch)
        && !request.argv.is_empty()
}

/// Answers each prefetched command with what it printed in the mux; passes every other
/// command, and every lookup, to the real executor.
pub(crate) struct Replay {
    real: Arc<dyn Executor>,
    machine: String,
    answers: HashMap<Vec<String>, RunOutput>,
}

impl std::fmt::Debug for Replay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replay")
            .field("answers", &self.answers.len())
            .finish_non_exhaustive()
    }
}

impl Executor for Replay {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let answer = muxable(&request, &self.machine)
            .then(|| self.answers.get(&request.argv))
            .flatten()
            .cloned();
        match answer {
            Some(output) => Box::pin(async move { Ok(RunReply::Ran(output.into())) }),
            None => self.real.run(op, request),
        }
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        self.real.reconcile(at, request)
    }
}

/// One frame the mux printed whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) key: String,
    pub(crate) status: i32,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) skipped: bool,
}

/// The whole frames at the start of `out`, stopping at the first one cut short or malformed.
pub(crate) fn frames(out: &[u8]) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut rest = out;
    while let Some(end) = rest.iter().position(|b| *b == b'\n') {
        let Some(header) = rest.get(..end).and_then(|h| std::str::from_utf8(h).ok()) else {
            break;
        };
        let fields: Vec<&str> = header.split(' ').collect();
        let [key, status, n, m, flag] = fields.as_slice() else {
            break;
        };
        let (Ok(status), Ok(n), Ok(m)) = (
            status.parse::<i32>(),
            n.parse::<usize>(),
            m.parse::<usize>(),
        ) else {
            break;
        };
        let skipped = match *flag {
            "0" => false,
            "1" if n == 0 && m == 0 => true,
            _ => break,
        };
        let body = rest.get(end + 1..).unwrap_or_default();
        let (Some(stdout), Some(stderr)) = (body.get(..n), body.get(n..n.saturating_add(m))) else {
            break;
        };
        frames.push(Frame {
            key: (*key).to_owned(),
            status,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
            skipped,
        });
        rest = body.get(n + m..).unwrap_or_default();
    }
    frames
}

/// The load command without its path, from the one command a recorded load of [`SENTINEL`]
/// ran; none unless exactly one ran, it ends with the sentinel and the mux can run it.
pub(crate) fn template_of(recorded: &[RunRequest], machine: &str) -> Option<Vec<String>> {
    let [only] = recorded else {
        return None;
    };
    if !muxable(only, machine) || only.argv.last().map(String::as_str) != Some(SENTINEL) {
        return None;
    }
    let mut template = only.argv.clone();
    template.pop();
    Some(template)
}

/// The path of a load command, when it is the template's with one more argument.
fn load_path<'a>(argv: &'a [String], template: &[String]) -> Option<&'a String> {
    (argv.len() == template.len() + 1 && argv.starts_with(template))
        .then(|| argv.last())
        .flatten()
}

/// What each prefetched command printed, by its argument vector, from the frames the mux
/// printed. A frame is taken only for a command the mux was given: `c<i>` for a whole command,
/// `d<i>` for a direct load, and `p<i>` for the `i`th path of the one `s` frame, which counts
/// only when a speculation was asked for and names plain paths, no more than it may pick. A
/// frame the guest made up answers nothing, and a skipped one leaves its command to run alone.
pub(crate) fn answers_of(
    frames: Vec<Frame>,
    commands: &[Vec<String>],
    loads: &[String],
    template: Option<&[String]>,
    speculate: Option<&Speculate>,
) -> HashMap<Vec<String>, RunOutput> {
    let with_path = |path: &str| {
        template.map(|template| {
            let mut argv = template.to_vec();
            argv.push(path.to_owned());
            argv
        })
    };
    let most_picked = speculate.map_or(0, |s| s.exact.len().saturating_add(s.max_files));
    let mut answers = HashMap::new();
    let mut picked: Option<Vec<Option<String>>> = None;
    for frame in frames {
        let mut key = frame.key.chars();
        let kind = key.next();
        let index = key.as_str().parse::<usize>().ok();
        let argv = match (kind, index) {
            (Some('c'), Some(i)) => commands.get(i).cloned(),
            (Some('d'), Some(i)) => loads.get(i).and_then(|p| with_path(p)),
            (Some('p'), Some(i)) => picked
                .as_ref()
                .and_then(|picked| picked.get(i))
                .and_then(Option::as_deref)
                .and_then(with_path),
            (Some('s'), None)
                if frame.key == "s"
                    && !frame.skipped
                    && picked.is_none()
                    && speculate.is_some()
                    && template.is_some() =>
            {
                // One name a line, in the order of the `p` frames. A name that is not UTF-8
                // keeps its place and answers nothing, so no load is told under another name.
                let paths: Vec<Option<String>> = frame
                    .stdout
                    .split(|b| *b == b'\n')
                    .filter(|line| !line.is_empty())
                    .map(|line| std::str::from_utf8(line).ok().map(str::to_owned))
                    .collect();
                let sound = paths.len() <= most_picked && paths.iter().flatten().all(|p| plain(p));
                picked = Some(if sound { paths } else { Vec::new() });
                None
            }
            _ => None,
        };
        if let Some(argv) = argv
            && !frame.skipped
        {
            answers.entry(argv).or_insert(RunOutput {
                status: frame.status,
                stdout: frame.stdout,
                stderr: frame.stderr,
                truncated: false,
            });
        }
    }
    answers
}

/// Runs batches of reads over the executor fallback in one guest command each.
#[derive(Clone)]
pub(crate) struct Prefetch {
    executor: Arc<dyn Executor>,
    frame_bytes: u64,
    total_bytes: u64,
    /// Tests only: refuse every template, as a fallback whose load command changed shape.
    #[cfg(test)]
    pub(crate) no_template: bool,
}

impl std::fmt::Debug for Prefetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prefetch").finish_non_exhaustive()
    }
}

impl Prefetch {
    pub(crate) fn new(executor: Arc<dyn Executor>) -> Self {
        Self {
            executor,
            frame_bytes: FRAME_BYTES,
            total_bytes: TOTAL_BYTES,
            #[cfg(test)]
            no_template: false,
        }
    }

    /// The same with other caps.
    #[cfg(test)]
    pub(crate) fn with_caps(mut self, frame_bytes: u64, total_bytes: u64) -> Self {
        self.frame_bytes = frame_bytes;
        self.total_bytes = total_bytes;
        self
    }

    /// The plain fallback over the real executor.
    fn plain(&self) -> Arc<dyn WorkspaceFs> {
        Arc::new(ExecutorFsFallback::new(self.executor.clone()))
    }

    /// The commands the fallback runs for `wanted`, in the order it asks for them.
    async fn record(
        op: &OperationContext,
        wanted: &[Wanted],
    ) -> Result<Vec<RunRequest>, ProviderError> {
        let recorder = Arc::new(Recorder::default());
        let fs = ExecutorFsFallback::new(recorder.clone());
        for call in wanted {
            match call {
                Wanted::List(r) => drop(fs.list(op, r.clone()).await?),
                Wanted::Read(r) => drop(fs.read(op, r.clone()).await?),
                Wanted::Stat(r) => drop(fs.stat(op, r.clone()).await?),
                Wanted::Search(r) => drop(fs.search(op, r.clone()).await?),
            }
        }
        Ok(recorder.take())
    }

    /// The fallback's load command in `root`, without its path.
    async fn template(
        &self,
        op: &OperationContext,
        machine: &str,
        root: &RunDir,
        timeout: SignedDuration,
    ) -> Result<Option<Vec<String>>, ProviderError> {
        #[cfg(test)]
        if self.no_template {
            return Ok(None);
        }
        let probe = ReadRequest {
            machine: machine.to_owned(),
            root: root.clone(),
            items: vec![ReadItem {
                path: SENTINEL.to_owned(),
                ..ReadItem::default()
            }],
            max_total_bytes: None,
            include_line_numbers: false,
            timeout,
        };
        let recorded = Self::record(op, &[Wanted::Read(probe)]).await?;
        Ok(template_of(&recorded, machine))
    }

    /// Workspace calls that answer `wanted`, and the loads `speculate` picks, from one guest
    /// command, and run anything else as the fallback does. The plain fallback when that
    /// would be one command anyway.
    pub(crate) async fn fetch(
        &self,
        op: &OperationContext,
        machine: &str,
        timeout: SignedDuration,
        wanted: &[Wanted],
        speculate: Option<&Speculate>,
    ) -> Result<WorkspaceFsReply<Arc<dyn WorkspaceFs>>, ProviderError> {
        let recorded = Self::record(op, wanted).await?;
        let mut seen = HashSet::new();
        let asked: Vec<Vec<String>> = recorded
            .into_iter()
            .filter(|r| muxable(r, machine))
            .map(|r| r.argv)
            .collect();
        // One command asked several times (ranges of one file) is still several round trips.
        let repeats = asked.len();
        let unique: Vec<Vec<String>> = asked
            .into_iter()
            .filter(|argv| seen.insert(argv.clone()))
            .collect();
        let speculate = speculate
            .filter(|s| s.exact.iter().all(|p| plain(p)) && s.finds.iter().all(|f| plain(&f.dir)));
        // The load command, from the speculation's root, else the first read's.
        let root = speculate.map(|s| &s.root).or_else(|| {
            wanted.iter().find_map(|w| match w {
                Wanted::Read(r) => Some(&r.root),
                _ => None,
            })
        });
        let template = match root {
            Some(root) => self.template(op, machine, root, timeout).await?,
            None => None,
        };
        let speculate = speculate.filter(|_| template.is_some());
        // The listing runs first, as a whole command, so the speculation can wait on it.
        let (mut commands, mut loads) = (Vec::new(), Vec::new());
        for argv in unique {
            match template.as_deref().and_then(|t| load_path(&argv, t)) {
                Some(path) if !commands.is_empty() || speculate.is_none() => {
                    loads.push(path.clone());
                }
                _ => commands.push(argv),
            }
        }
        if speculate.is_none() && repeats <= 1 {
            return Ok(WorkspaceFsReply::Ok(self.plain()));
        }
        if commands.len() + loads.len() > MAX_COMMANDS {
            return Ok(WorkspaceFsReply::Ok(self.plain()));
        }
        let loading = template.is_some();
        let template = template.unwrap_or_default();
        let mut argv: Vec<String> = vec![
            "sh".into(),
            "-c".into(),
            MUX.into(),
            MUX_NAME.into(),
            self.frame_bytes.to_string(),
            self.total_bytes.to_string(),
            commands.len().to_string(),
        ];
        argv.extend(commands.iter().map(|c| command(c)));
        argv.push(command(&template));
        argv.push(loads.len().to_string());
        argv.extend(loads.iter().cloned());
        if let Some(s) = speculate {
            argv.push(match &s.root {
                RunDir::Home => String::new(),
                RunDir::UnderHome(path) => path.as_str().to_owned(),
            });
            argv.push(s.max_files.to_string());
            argv.push(s.exact.len().to_string());
            argv.extend(s.exact.iter().cloned());
            argv.push(s.finds.len().to_string());
            for find in &s.finds {
                argv.push(find.dir.clone());
                argv.push(command(&find.argv()));
            }
        }
        if argv.iter().map(|word| word.len() + 1).sum::<usize>() > ARGV_BYTES {
            return Ok(WorkspaceFsReply::Ok(self.plain()));
        }
        let request = RunRequest::home(machine, argv, timeout);
        // The mux only saves round trips: when it cannot be run, the fallback runs each
        // command itself and answers or refuses as it always did.
        let output = match self.executor.run(op, request).await {
            Ok(RunReply::Ran(session)) => match session.output().await {
                Ok(output) => output,
                Err(_) => return Ok(WorkspaceFsReply::Ok(self.plain())),
            },
            Ok(RunReply::NotRunning { state }) => return Ok(WorkspaceFsReply::NotRunning(state)),
            Err(_) => return Ok(WorkspaceFsReply::Ok(self.plain())),
        };
        let answers = answers_of(
            frames(&output.stdout),
            &commands,
            &loads,
            loading.then_some(template.as_slice()),
            speculate,
        );
        let replay = Replay {
            real: self.executor.clone(),
            machine: machine.to_owned(),
            answers,
        };
        Ok(WorkspaceFsReply::Ok(Arc::new(ExecutorFsFallback::new(
            Arc::new(replay),
        ))))
    }
}

#[cfg(test)]
mod tests;
