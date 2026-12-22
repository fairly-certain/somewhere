//! `fs.search` in the workspace worker: the guest's `rg --json`, run by argument vector (no
//! shell) in the root, with its stream folded into compact matches and their context lines. A
//! guest without `rg` gets the built-in literal search in [`crate::search_builtin`].

use crate::exec_warm::Latch;
use crate::path_guard::{self, Root};
use crate::search_builtin;
use crate::{fsys, json};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;
use sw_guest_protocol::b64;
use sw_guest_protocol::json::Value;
use sw_guest_protocol::wire::fs_search::{
    DEFAULT_MAX_BYTES, DEFAULT_MAX_MATCHES, MAX_BYTES_CAP, MAX_CONTEXT_LINES, MAX_MATCHES_CAP,
};
use sw_guest_protocol::wire::{Problem, SearchMatch, SearchRequest, SearchResponse};

const SEARCH_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MAX_LINE_TEXT: usize = 1000;
/// The longest line of `rg --json` kept; a longer one (a match in a huge line) is skipped.
const MAX_JSON_LINE: usize = 2 << 20;
/// The most globs one search takes.
const MAX_GLOBS: usize = 64;
/// The most bytes of rg's error output kept.
const MAX_STDERR: u64 = 4096;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) matches: usize,
    pub(crate) context: u64,
    pub(crate) bytes: usize,
}

impl Limits {
    fn of(request: &SearchRequest) -> Self {
        Self {
            matches: request
                .max_matches
                .unwrap_or(DEFAULT_MAX_MATCHES)
                .clamp(1, MAX_MATCHES_CAP) as usize,
            context: request.context_lines.unwrap_or(0).min(MAX_CONTEXT_LINES),
            bytes: request
                .max_bytes
                .unwrap_or(DEFAULT_MAX_BYTES)
                .min(MAX_BYTES_CAP) as usize,
        }
    }
}

/// A line's text without its line ending, cut to [`MAX_LINE_TEXT`] bytes.
pub(crate) fn line_text(text: &str) -> String {
    let text = text.trim_end_matches(['\n', '\r']);
    let mut end = text.len().min(MAX_LINE_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Gathers one file's matched and context lines, then emits its matches, each with the
/// adjacent context lines, within the limits.
#[derive(Default)]
pub(crate) struct Collector {
    lines: BTreeMap<u64, String>,
    hits: Vec<(u64, u64)>,
    path: String,
    used: usize,
    pub(crate) response: SearchResponse,
}

impl Collector {
    /// Adds one line of `path`; `column` marks a match. False once a limit cut the output.
    pub(crate) fn line(
        &mut self,
        path: &str,
        number: u64,
        text: &str,
        column: Option<u64>,
        limits: Limits,
    ) -> bool {
        let mut fits = true;
        if path != self.path {
            fits = self.flush(limits);
            self.path = path.to_owned();
        }
        self.lines.insert(number, line_text(text));
        if let Some(column) = column {
            self.hits.push((number, column));
        }
        fits
    }

    /// Matches gathered so far, emitted or pending.
    pub(crate) fn count(&self) -> usize {
        self.response.matches.len() + self.hits.len()
    }

    /// Emits the current file's matches; false once a limit cut the output.
    pub(crate) fn flush(&mut self, limits: Limits) -> bool {
        let mut fits = true;
        for (number, column) in std::mem::take(&mut self.hits) {
            let mut context_before: Vec<String> = (1..=limits.context)
                .map_while(|back| self.lines.get(&number.checked_sub(back)?).cloned())
                .collect();
            context_before.reverse();
            let context_after: Vec<String> = (1..=limits.context)
                .map_while(|ahead| self.lines.get(&(number + ahead)).cloned())
                .collect();
            let found = SearchMatch {
                path: self.path.clone(),
                line: number,
                column,
                text: self.lines.get(&number).cloned().unwrap_or_default(),
                context_before,
                context_after,
            };
            let context: usize = found
                .context_before
                .iter()
                .chain(&found.context_after)
                .map(|l| l.len() + 3)
                .sum();
            let size = found.path.len() + found.text.len() + context + 48;
            if self.response.matches.len() >= limits.matches || self.used + size > limits.bytes {
                fits = false;
                break;
            }
            self.used += size;
            self.response.matches.push(found);
        }
        self.lines.clear();
        fits
    }
}

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn number(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(text) => text.parse().ok(),
        _ => None,
    }
}

/// rg's `{"text": ...}` or, for bytes that are not UTF-8, `{"bytes": <base64>}`.
fn data_text(value: Option<&Value>) -> Option<String> {
    let value = value?;
    match get(value, "text") {
        Some(Value::String(text)) => Some(text.clone()),
        _ => match get(value, "bytes")? {
            Value::String(coded) => {
                Some(String::from_utf8_lossy(&b64::decode(coded)?).into_owned())
            }
            _ => None,
        },
    }
}

/// The executable `rg` the worker's `PATH` finds (resolved once per worker at startup).
pub(crate) fn find_rg(path: &str) -> Option<String> {
    path.split(':')
        .filter(|dir| dir.starts_with('/'))
        .find_map(|dir| {
            let candidate = format!("{}/rg", dir.trim_end_matches('/'));
            let meta = std::fs::metadata(&candidate).ok()?;
            (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(candidate)
        })
}

pub(crate) fn handle(
    home: &str,
    path: &str,
    rg: Option<&str>,
    request: &SearchRequest,
) -> Result<SearchResponse, Problem> {
    if request.globs.len() > MAX_GLOBS
        || request
            .globs
            .iter()
            .any(|g| g.len() > search_builtin::MAX_GLOB)
    {
        return Err(path_guard::problem(
            "invalid_params",
            format!(
                "at most {MAX_GLOBS} globs of at most {} bytes each",
                search_builtin::MAX_GLOB
            ),
        ));
    }
    let root = path_guard::open_root(home, &request.root)?;
    let limits = Limits::of(request);
    match request.engine.as_deref().unwrap_or("auto") {
        "builtin" => Ok(search_builtin::search(&root, request, limits)),
        engine @ ("auto" | "rg") => match rg {
            Some(rg) => run_rg(rg, &root, (home, path), request, limits, SEARCH_TIMEOUT),
            None if engine == "auto" => Ok(search_builtin::search(&root, request, limits)),
            None => Err(path_guard::problem(
                "rg_unavailable",
                "rg is not on the guest user's PATH",
            )),
        },
        other => Err(path_guard::problem(
            "invalid_params",
            format!("unknown search engine {other:?}"),
        )),
    }
}

/// Reads one line into `line`, without its newline. A line over `cap` bytes is read to its end
/// and dropped: `Some(false)`. `None` at the end of the stream.
fn read_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    cap: usize,
) -> io::Result<Option<bool>> {
    line.clear();
    let (mut over, mut any) = (false, false);
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(any.then_some(!over));
        }
        any = true;
        let (chunk, used, ended) = match buffer.iter().position(|b| *b == b'\n') {
            Some(at) => (&buffer[..at], at + 1, true),
            None => (buffer, buffer.len(), false),
        };
        if !over && line.len() + chunk.len() > cap {
            over = true;
            line.clear();
        } else if !over {
            line.extend_from_slice(chunk);
        }
        reader.consume(used);
        if ended {
            return Ok(Some(!over));
        }
    }
}

fn run_rg(
    rg: &str,
    root: &Root,
    (home, path): (&str, &str),
    request: &SearchRequest,
    limits: Limits,
    timeout: Duration,
) -> Result<SearchResponse, Problem> {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(process): the worker's rg, killed by group on timeout"
    )]
    let mut command = Command::new(rg);
    command.args(["--json", "--no-config", "--no-messages"]);
    if request.literal {
        command.arg("--fixed-strings");
    }
    command.arg(if request.case_sensitive == Some(false) {
        "--ignore-case"
    } else {
        "--case-sensitive"
    });
    if limits.context > 0 {
        command.arg("--context").arg(limits.context.to_string());
    }
    // As the built-in search and fs.list do; a later glob of the caller's can include it again.
    command.args(["--glob", "!node_modules"]);
    for glob in &request.globs {
        command.arg("--glob").arg(glob);
    }
    command
        .arg("--regexp")
        .arg(&request.pattern)
        .args(["--", "."]);
    // The root's descriptor names the directory itself; chdir happens before exec.
    command
        .current_dir(format!("/proc/self/fd/{}", root.fd().as_raw_fd()))
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let failed = |e: std::io::Error| path_guard::problem("search_failed", format!("rg: {e}"));
    let mut child = command.spawn().map_err(failed)?;
    let group = child.id() as libc::pid_t;
    let (stdout, mut stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(out), Some(err)) => (out, err),
        _ => return Err(path_guard::problem("search_failed", "rg pipes are missing")),
    };
    let stop = Latch::default();
    let (collected, cut, message) = std::thread::scope(|scope| {
        let watchdog = scope.spawn(|| {
            if !stop.wait(1, Some(timeout)) {
                fsys::kill_group(group, libc::SIGKILL);
            }
        });
        // Drain stderr concurrently to EOF so a noisy rg (or wrapper) cannot fill the OS pipe
        // buffer and deadlock while the main thread reads stdout or awaits exit.
        let stderr_reader = scope.spawn(move || {
            let cap = MAX_STDERR as usize;
            let mut kept = Vec::new();
            let mut buffer = [0u8; 8 << 10];
            while let Ok(n @ 1..) = stderr.read(&mut buffer) {
                let room = cap.saturating_sub(kept.len());
                if room > 0 {
                    kept.extend_from_slice(&buffer[..n.min(room)]);
                }
            }
            String::from_utf8_lossy(&kept).into_owned()
        });
        let mut collected = Collector::default();
        let mut cut = false;
        let mut begun_files: u64 = 0;
        let mut reader = BufReader::new(stdout);
        let mut line = Vec::new();
        while let Ok(Some(kept)) = read_line(&mut reader, &mut line, MAX_JSON_LINE) {
            if !kept {
                continue;
            }
            let Some(message) = json::whole_value(&line) else {
                continue;
            };
            let data = get(&message, "data");
            let kind = match get(&message, "type") {
                Some(Value::String(kind)) => kind.as_str(),
                _ => continue,
            };
            let file = data
                .and_then(|d| data_text(get(d, "path")))
                .unwrap_or_default();
            let file = file.strip_prefix("./").unwrap_or(&file).to_owned();
            let line_number = data.and_then(|d| number(get(d, "line_number")));
            let text = data
                .and_then(|d| data_text(get(d, "lines")))
                .unwrap_or_default();
            match (kind, line_number) {
                ("begin", _) => {
                    begun_files += 1;
                }
                ("match", Some(n)) => {
                    if collected.count() >= limits.matches {
                        cut = true;
                        break;
                    }
                    let column = match data.and_then(|d| get(d, "submatches")) {
                        Some(Value::Array(items)) => {
                            items.first().and_then(|s| number(get(s, "start")))
                        }
                        _ => None,
                    };
                    if !collected.line(&file, n, &text, Some(column.unwrap_or(0) + 1), limits) {
                        cut = true;
                        break;
                    }
                }
                ("context", Some(n)) => {
                    collected.line(&file, n, &text, None, limits);
                }
                ("end", _) => {
                    if !collected.flush(limits) {
                        cut = true;
                        break;
                    }
                }
                ("summary", _) => {
                    let stats = data.and_then(|d| get(d, "stats"));
                    collected.response.files_searched =
                        number(stats.and_then(|s| get(s, "searches"))).unwrap_or(0);
                }
                _ => {}
            }
        }
        // Matches pending when the count cut the stream are within the limit.
        if !collected.flush(limits) {
            cut = true;
        }
        if collected.response.files_searched == 0 && begun_files > 0 {
            collected.response.files_searched = begun_files;
        }
        drop(reader);
        if cut {
            fsys::kill_group(group, libc::SIGKILL);
        }
        // The watchdog stays armed until rg has exited and both its streams have ended. rg is reaped
        // only after that, so a late kill can never reach a reused group ID.
        let _ = fsys::await_exit(group);
        let message = stderr_reader.join().unwrap_or_default();
        stop.raise();
        let _ = watchdog.join();
        (collected, cut, message)
    });
    let status = child.wait().map_err(failed)?;
    let mut response = collected.response;
    response.truncated = cut;
    response.engine = "rg".into();
    if !cut && status.code() == Some(2) && response.matches.is_empty() {
        response.error = Some(path_guard::problem(
            "search_failed",
            line_text(message.trim()),
        ));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const PATH: &str = "/usr/local/bin:/usr/bin:/bin";

    fn fixture(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("forge-search-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in ["src/ui", "node_modules/pkg", ".hidden", "dist"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        let write = |path: &str, data: &[u8]| std::fs::write(base.join(path), data).unwrap();
        write(
            "src/a.ts",
            b"import x;\nconst deskPhase = 1;\nexport { deskPhase };\n",
        );
        write("src/ui/b.tsx", b"// DeskPhase\nfn other() {}\n");
        write("src/c.rs", b"let deskPhase = 2;\n");
        write("node_modules/pkg/i.ts", b"deskPhase\n");
        write(".hidden/h.ts", b"deskPhase\n");
        write("dist/out.ts", b"deskPhase\n");
        write("src/bin.dat", b"deskPhase\0\0");
        base
    }

    /// A runnable fake rg. `cp` writes it, so no other test's child, forked at that moment,
    /// can hold it open for writing and make running it fail with "Text file busy".
    fn fake_rg(base: &Path, name: &str, script: &str) -> PathBuf {
        let (source, fake) = (base.join(format!("{name}.sh")), base.join(name));
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        std::fs::write(&source, script).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).unwrap();
        let copied = Command::new("cp").arg("-p").args([&source, &fake]).status();
        assert!(copied.unwrap().success());
        fake
    }

    fn search(
        base: &std::path::Path,
        engine: &str,
        edit: impl FnOnce(&mut SearchRequest),
    ) -> SearchResponse {
        let mut request = SearchRequest {
            root: base.to_str().unwrap().into(),
            pattern: "deskPhase".into(),
            literal: true,
            engine: Some(engine.into()),
            ..SearchRequest::default()
        };
        edit(&mut request);
        let rg = find_rg(PATH);
        handle("/", PATH, rg.as_deref(), &request).unwrap()
    }

    fn engines() -> Vec<&'static str> {
        let mut all = vec!["builtin"];
        if find_rg(PATH).is_some() {
            all.push("rg");
        }
        all
    }

    fn hits(response: &SearchResponse) -> Vec<(String, u64, u64)> {
        let mut found: Vec<_> = response
            .matches
            .iter()
            .map(|m| (m.path.clone(), m.line, m.column))
            .collect();
        found.sort();
        found
    }

    #[test]
    fn both_engines_find_the_same_matches_with_context() {
        let base = fixture("same");
        for engine in engines() {
            let response = search(&base, engine, |r| {
                r.globs = vec!["*.ts".into(), "!dist/**".into()];
                r.context_lines = Some(1);
            });
            assert_eq!(response.engine, engine);
            assert_eq!(
                hits(&response),
                [
                    ("src/a.ts".to_owned(), 2, 7),
                    ("src/a.ts".to_owned(), 3, 10)
                ],
                "{engine}"
            );
            let first = response.matches.iter().find(|m| m.line == 2).unwrap();
            assert_eq!(first.text, "const deskPhase = 1;");
            assert_eq!(first.context_before, ["import x;"], "{engine}");
            assert_eq!(first.context_after, ["export { deskPhase };"], "{engine}");
            assert!(!response.truncated && response.files_searched >= 1);
            // Cutting early on max_matches must still report files_searched >= 1.
            let cut_early = search(&base, engine, |r| {
                r.globs = vec!["*.ts".into(), "!dist/**".into()];
                r.max_matches = Some(1);
            });
            assert!(
                cut_early.truncated && cut_early.files_searched >= 1,
                "{engine}: truncated={} files_searched={}",
                cut_early.truncated,
                cut_early.files_searched
            );
            // Case folding reaches the comment in b.tsx.
            let folded = search(&base, engine, |r| r.case_sensitive = Some(false));
            assert!(
                hits(&folded)
                    .iter()
                    .any(|(p, l, _)| p == "src/ui/b.tsx" && *l == 1),
                "{engine}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_watchdog_outlives_an_rg_that_closes_its_output_early() {
        let base = fixture("watchdog");
        // It ends its output and keeps running.
        let fake = fake_rg(&base, "rg", "#!/bin/sh\nexec >&-\nsleep 30\n");
        let root = path_guard::open_root("/", base.to_str().unwrap()).unwrap();
        let request = SearchRequest {
            pattern: "x".into(),
            ..SearchRequest::default()
        };
        let limits = Limits::of(&request);
        #[expect(
            clippy::disallowed_methods,
            reason = "test: the search must end by its own timeout, not the fake's sleep"
        )]
        // ast-grep-ignore: no-real-time-in-tests -- ok(time): times the kill at rg's real deadline
        let started = std::time::Instant::now();
        let found = run_rg(
            fake.to_str().unwrap(),
            &root,
            ("/", PATH),
            &request,
            limits,
            Duration::from_millis(300),
        )
        .unwrap();
        assert!(found.matches.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn overlong_json_lines_are_skipped_whole() {
        let input = format!("short\n{}\nafter\nlast", "x".repeat(100));
        let mut reader = std::io::BufReader::with_capacity(16, input.as_bytes());
        let mut line = Vec::new();
        let mut seen = Vec::new();
        while let Some(kept) = read_line(&mut reader, &mut line, 10).unwrap() {
            seen.push((kept, String::from_utf8(line.clone()).unwrap()));
        }
        let expected = [
            (true, "short"),
            (false, ""),
            (true, "after"),
            (true, "last"),
        ];
        let expected: Vec<_> = expected.iter().map(|(k, t)| (*k, t.to_string())).collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn too_many_or_too_long_globs_are_refused() {
        let base = fixture("globs");
        for globs in [vec!["*".to_owned(); MAX_GLOBS + 1], vec!["*".repeat(2000)]] {
            let request = SearchRequest {
                root: base.to_str().unwrap().into(),
                pattern: "x".into(),
                globs,
                ..SearchRequest::default()
            };
            assert_eq!(
                handle("/", PATH, None, &request).unwrap_err().code,
                "invalid_params"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn limits_truncate_and_errors_are_reported() {
        let base = fixture("limits");
        for engine in engines() {
            let one = search(&base, engine, |r| r.max_matches = Some(1));
            assert_eq!((one.matches.len(), one.truncated), (1, true), "{engine}");
            let small = search(&base, engine, |r| r.max_bytes = Some(10));
            assert!(small.matches.is_empty() && small.truncated, "{engine}");
        }
        if engines().contains(&"rg") {
            let bad = search(&base, "rg", |r| {
                r.literal = false;
                r.pattern = "(".into();
            });
            assert_eq!(bad.error.unwrap().code, "search_failed");
        }
        let regex = search(&base, "builtin", |r| r.literal = false);
        assert_eq!(regex.engine, "builtin-literal");
        let missing = handle(
            "/",
            "/nowhere",
            None,
            &SearchRequest {
                root: base.to_str().unwrap().into(),
                pattern: "x".into(),
                engine: Some("rg".into()),
                ..SearchRequest::default()
            },
        );
        assert_eq!(missing.unwrap_err().code, "rg_unavailable");
        // Cached `None` skips PATH scanning even if PATH contains a real rg.
        let cached_none = handle(
            "/",
            PATH,
            None,
            &SearchRequest {
                root: base.to_str().unwrap().into(),
                pattern: "deskPhase".into(),
                literal: true,
                engine: Some("auto".into()),
                ..SearchRequest::default()
            },
        )
        .unwrap();
        assert_eq!(cached_none.engine, "builtin");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn large_stderr_output_is_drained_concurrently_without_deadlocking() {
        let base = fixture("stderr-drain");
        // Write 256 KiB (> Linux 64 KiB pipe buffer) to stderr BEFORE emitting a JSON match.
        let noisy_match = fake_rg(
            &base,
            "rg-match",
            concat!(
                "#!/bin/sh\n",
                "head -c 262144 /dev/zero | tr '\\0' 'E' >&2\n",
                "printf '%s\\n' '{\"type\":\"begin\",\"data\":{\"path\":{\"text\":\"./src/a.ts\"}}}'\n",
                "printf '%s\\n' '{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"./src/a.ts\"},\"lines\":{\"text\":\"const deskPhase = 1;\\n\"},\"line_number\":2,\"submatches\":[{\"start\":6,\"end\":15}]}}'\n",
                "printf '%s\\n' '{\"type\":\"end\",\"data\":{\"path\":{\"text\":\"./src/a.ts\"}}}'\n",
            ),
        );
        let noisy_err = fake_rg(
            &base,
            "rg-err",
            "#!/bin/sh\nhead -c 262144 /dev/zero | tr '\\0' 'X' >&2\nexit 2\n",
        );

        let root = path_guard::open_root("/", base.to_str().unwrap()).unwrap();
        let request = SearchRequest {
            pattern: "deskPhase".into(),
            ..SearchRequest::default()
        };
        let limits = Limits::of(&request);

        let matched = run_rg(
            noisy_match.to_str().unwrap(),
            &root,
            ("/", PATH),
            &request,
            limits,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(matched.matches.len(), 1);
        assert_eq!(matched.matches[0].path, "src/a.ts");
        assert!(matched.error.is_none());

        let failed = run_rg(
            noisy_err.to_str().unwrap(),
            &root,
            ("/", PATH),
            &request,
            limits,
            Duration::from_secs(10),
        )
        .unwrap();
        let err = failed.error.expect("exit 2 should surface search_failed");
        assert_eq!(err.code, "search_failed");
        assert!(!err.message.is_empty());
        assert!(err.message.len() <= MAX_LINE_TEXT);

        let _ = std::fs::remove_dir_all(&base);
    }
}
