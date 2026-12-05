//! `workspace.eval.v1` ("Code Mode"): runs a short JavaScript (Node.js) or Python script
//! inside the running machine with a pre-loaded typed `ws` SDK (`ws.list`, `ws.search`,
//! `ws.read`, `ws.readMany`, `ws.outline`, `ws.json`, `ws.run`, and when `write: true`,
//! transactional `ws.write` / `ws.replace` with automatic all-or-nothing rollback on throw).
//!
//! Compresses multi-turn codebase exploration and repetitive multi-file transforms into 1
//! round-trip inside the VM or cloud sandbox. Takes no Lease when `write: false`; takes the
//! workspace `ExclusiveWrite` Lease when `write: true`.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_compute::OperationContext;
use sw_compute::workspace_fs::{AfterDigest, ExecStep, WarmExecRequest};
use sw_kernel_types::EffectCall;
use sw_verb::{Described, NonReplayable, Plain, Ran, Verb};

use super::ansi::strip_ansi;
use super::args::{EvalArguments, EvalLanguage, seconds};
use super::out::EvalOut;
use super::read::{RUNNING, SCOPE};
use super::running;
use crate::failure::WorkspaceFailure;
use crate::{Instances, writer};

use js::JS_HARNESS;
use py::PY_HARNESS;

mod js;
mod py;

/// Default and maximum timeout for one `workspace.eval.v1` script.
const EVAL_DEFAULT_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
const EVAL_MAX_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);
/// Default and maximum output bytes kept.
const EVAL_OUTPUT_DEFAULT: u64 = 24 << 10;
const EVAL_OUTPUT_CAP: u64 = 64 << 10;
/// Output captured from the harness before it is parsed, whatever the caller keeps: the
/// envelope comes last on stdout, so a smaller capture would cut it off a chatty script.
const EVAL_CAPTURE_BYTES: u64 = 128 << 10;
/// Maximum inline bytes for `result` + `stdout` + `stderr` so `EvalOut` never spills to
/// an opaque `sw://evidence` artifact over the kernel's 32 KiB inline payload cap.
const INLINE_PAYLOAD_BUDGET: usize = 24 << 10;
/// Maximum script source length accepted (256 KiB).
const MAX_CODE_BYTES: usize = 256 << 10;
/// Maximum bytes placed into any single `SOMEWHERE_EVAL_CODE*` environment variable so scripts up
/// to [`MAX_CODE_BYTES`] never trip Linux's 128 KiB `MAX_ARG_STRLEN` (`E2BIG`) limit.
const CODE_CHUNK_MAX_BYTES: usize = 60 << 10;
/// Sentinel prefix separating script stdout from the harness JSON envelope.
const ENVELOPE_SENTINEL: &str = "\n__SW_EVAL_ENVELOPE__";

/// Encodes `code` into `env` without exceeding [`CODE_CHUNK_MAX_BYTES`] in any single variable.
fn encode_eval_code_env(code: &str, env: &mut BTreeMap<String, String>) {
    if code.len() <= CODE_CHUNK_MAX_BYTES {
        env.insert("SOMEWHERE_EVAL_CODE".into(), code.to_owned());
        return;
    }
    let mut start = 0usize;
    let mut chunk_idx = 0usize;
    while start < code.len() {
        let mut end = (start + CODE_CHUNK_MAX_BYTES).min(code.len());
        while end > start && !code.is_char_boundary(end) {
            end -= 1;
        }
        env.insert(
            format!("SOMEWHERE_EVAL_CODE_{chunk_idx}"),
            code[start..end].to_owned(),
        );
        start = end;
        chunk_idx += 1;
    }
    env.insert("SOMEWHERE_EVAL_CODE_CHUNKS".into(), chunk_idx.to_string());
}

#[derive(Debug, Deserialize)]
struct EvalEnvelope {
    ok: bool,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    touched: Vec<String>,
    #[serde(default)]
    after_digests: Vec<AfterDigest>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    rolled_back: bool,
}

/// `workspace.eval.v1`.
pub(crate) struct Eval {
    pub(crate) instances: Instances,
}

impl Verb for Eval {
    const NAME: &'static str = "workspace.eval.v1";
    type Input = EvalArguments;
    type Output = EvalOut;
    type Class = NonReplayable;
    type Failure = WorkspaceFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Run a short JavaScript (Node.js) or Python Code-Mode script inside a running machine with a pre-loaded typed `ws` SDK (list, search, read, readMany, outline, json, run, and transactional write/replace when write: true).",
            "Compressing multi-file exploration, structural analysis, or repetitive mechanical refactors into one fast call instead of 5-15 sequential read/search/patch round-trips.",
        )
        .avoid_when("Simple single-file reads (workspace.read.v1) or targeted hand-written edits where revertable workspace.patch.v1 steps are preferred.")
        .prerequisite(RUNNING, None)
        .example(json!({
            "machine": "docker/dev-box",
            "repository": "packages/web",
            "language": "js",
            "code": "const files = ws.list('src/routes/billing', { ext: ['tsx'] }); return files.map(f => ws.outline(f.path));"
        }))
        .arguments(
            &[
                &SCOPE[..],
                &[
                    ("repositories", "Further repositories the workspace spans."),
                    (
                        "code",
                        "Script body: async JS with only `ws` in scope and `return value;` (require what else it needs, such as require('node:fs')), or Python with `ws` and `ws.emit(value)`. Return shapes: ws.list(dir?, {depth?, ext?, hidden?, maxEntries?}) -> {path, kind, size?}[] (files only when ext is set); ws.search(pattern, {path?, literal?, ignoreCase?, globs?, maxMatches?}) -> {path, line, column, text}[]; ws.read(path, {startLine?, endLine?, includeLineNumbers?}) -> string; ws.readMany(paths, {includeLineNumbers?}) -> Record<path, string>; ws.readMeta(path) -> {path, content, sha256, lines, size}; ws.outline(fileOrDirOrPaths) -> {path, lines, sha256, symbols: {kind, name, line, exported, signature}[]} for a file, an array of them for a directory or array; ws.json(path) -> any; ws.run(argv, {cwd?, timeoutMs?, tailLines?, grep?, contextLines?}) -> {exitCode, stdout, stderr}; ws.fs and ws.path are Node's fs and path modules. With write: true: ws.write(path, content) -> {path, bytes} and ws.replace(path, target, replacement, {all?}) -> {path, replacements}, rolled back if the script throws. Keep returned data under 24 KB.",
                    ),
                    ("language", "Runtime language: \"js\" (default, Node.js) or \"python\"."),
                    (
                        "write",
                        "False by default (read-only). Set true to enable transactional ws.write/ws.replace under the workspace ExclusiveWrite Lease.",
                    ),
                    (
                        "strip_ansi",
                        "True by default: strip ANSI escape codes and carriage-return progress redraws from stdout and stderr.",
                    ),
                    (
                        "omit_stderr_on_success",
                        "False by default, since a script's stderr is its own console.error output: when true, drop stderr of a script that succeeds. A failing script's stderr is always kept.",
                    ),
                    ("timeout_seconds", "Script timeout in seconds (default 30, max 120)."),
                    ("max_output_bytes", "Maximum stdout/stderr bytes kept before the inline limits of 8 KiB and 4 KiB (default 24576, at most 65536)."),
                ],
            ]
            .concat(),
        )
    }

    async fn run(
        &self,
        arguments: EvalArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<EvalOut>, WorkspaceFailure> {
        let scope = arguments.scope();
        let root = scope.dir()?;
        if arguments.code.trim().is_empty() {
            return Err(WorkspaceFailure::Arguments(
                "workspace.eval.v1 requires non-empty code".into(),
            ));
        }
        if arguments.code.len() > MAX_CODE_BYTES {
            return Err(WorkspaceFailure::Arguments(format!(
                "workspace.eval.v1 code exceeds {MAX_CODE_BYTES}-byte limit"
            )));
        }
        if arguments.write {
            writer(&call)?;
        }
        let reached = self.instances.fs(&scope)?;
        let timeout = seconds(
            arguments.timeout_seconds,
            EVAL_DEFAULT_TIMEOUT,
            EVAL_MAX_TIMEOUT,
        );
        let max_output = arguments
            .max_output_bytes
            .unwrap_or(EVAL_OUTPUT_DEFAULT)
            .min(EVAL_OUTPUT_CAP);
        let command = match arguments.language {
            EvalLanguage::Js => vec!["node".into(), "-e".into(), JS_HARNESS.into()],
            EvalLanguage::Python => vec!["python3".into(), "-c".into(), PY_HARNESS.into()],
        };
        let mut env = BTreeMap::new();
        encode_eval_code_env(&arguments.code, &mut env);
        env.insert(
            "SOMEWHERE_EVAL_WRITE".into(),
            if arguments.write { "1" } else { "0" }.into(),
        );
        let request = WarmExecRequest {
            machine: reached.name.clone(),
            root,
            steps: vec![ExecStep {
                argv: command,
                env: BTreeMap::new(),
                timeout: Some(timeout),
                directory: None,
            }],
            stop_on_error: Some(true),
            env,
            step_timeout: Some(timeout),
            max_output_bytes: Some(EVAL_CAPTURE_BYTES.max(max_output)),
            timeout,
        };
        let op = OperationContext::of(&call, None);
        let reply = running(&reached.machine, reached.fs.warm_exec(&op, request).await?)?;
        let step = reply.steps.into_iter().next();
        let (raw_stdout, raw_stderr, exit_code) = match step {
            Some(s) => (s.stdout, s.stderr, s.exit_code),
            None => (String::new(), String::new(), -1),
        };
        let stderr = clean(&raw_stderr, arguments.strip_ansi);
        if !raw_stdout.contains(ENVELOPE_SENTINEL) && exit_code < 0 {
            let detail = if stderr.trim().is_empty() {
                format!("eval runtime failed to start (status {exit_code})")
            } else {
                format!(
                    "eval runtime failed to start (status {exit_code}): {}",
                    stderr.trim()
                )
            };
            return Err(WorkspaceFailure::Provider(
                sw_compute::ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: detail,
                },
            ));
        }
        let parsed = parse_eval_output(
            &raw_stdout,
            &stderr,
            reply.ok,
            exit_code,
            arguments.strip_ansi,
        );
        let (mut stdout, ok, mut result, touched, after_digests, mut error, rolled_back) = (
            parsed.stdout,
            parsed.ok,
            parsed.result,
            parsed.touched,
            parsed.after_digests,
            parsed.error,
            parsed.rolled_back,
        );
        let keep = usize::try_from(max_output).unwrap_or(usize::MAX);
        let mut stderr = kept_stderr(stderr, arguments.omit_stderr_on_success, ok, exit_code);
        for (stream, name, inline) in [
            (&mut stdout, "stdout", 8usize << 10),
            (&mut stderr, "stderr", 4 << 10),
        ] {
            let limit = keep.min(inline);
            if stream.len() > limit {
                let total = stream.len();
                let mut end = limit;
                while end > 0 && !stream.is_char_boundary(end) {
                    end -= 1;
                }
                stream.truncate(end);
                stream.push_str(&format!(
                    "\n... ({name} truncated: {total} bytes > {limit} byte inline limit)"
                ));
            }
        }
        if let Some(ref mut err_text) = error
            && err_text.len() > 4 << 10
        {
            let mut end = 4 << 10;
            while end > 0 && !err_text.is_char_boundary(end) {
                end -= 1;
            }
            err_text.truncate(end);
        }
        if let Some(val) = result.take() {
            let serialized = serde_json::to_string(&val).unwrap_or_default();
            let budget = INLINE_PAYLOAD_BUDGET.saturating_sub(stdout.len() + stderr.len() + 2048);
            if serialized.len() > budget {
                let preview_len = budget.min(6 << 10);
                let mut end = preview_len.min(serialized.len());
                while end > 0 && !serialized.is_char_boundary(end) {
                    end -= 1;
                }
                result = Some(json!({
                    "__truncated__": true,
                    "byte_length": serialized.len(),
                    "inline_budget_bytes": budget,
                    "hint": "Filter or project fields inside your script so the returned JSON stays under 20 KB.",
                    "preview": &serialized[..end],
                }));
            } else {
                result = Some(val);
            }
        }
        let summary = if ok {
            format!(
                "Evaluated {} script in {} on {} in {} ms{}.",
                match arguments.language {
                    EvalLanguage::Js => "js",
                    EvalLanguage::Python => "python",
                },
                scope.label(),
                reached.machine,
                reply.duration_ms,
                if touched.is_empty() {
                    String::new()
                } else {
                    format!(" ({} files touched)", touched.len())
                }
            )
        } else {
            format!(
                "Eval failed in {} on {}{}.",
                scope.label(),
                reached.machine,
                if rolled_back {
                    " (all writes rolled back)"
                } else {
                    ""
                }
            )
        };
        let output = EvalOut {
            machine: reached.machine,
            root: scope.label(),
            ok,
            result,
            stdout,
            stderr,
            touched,
            after_digests,
            rolled_back,
            error,
            duration_ms: reply.duration_ms,
        };
        let native = json!({"ok": output.ok, "touched": output.touched.len()});
        Ok(Ran::new(output, native, summary))
    }
}

struct ParsedEval {
    stdout: String,
    ok: bool,
    result: Option<Value>,
    touched: Vec<String>,
    after_digests: Vec<AfterDigest>,
    error: Option<String>,
    rolled_back: bool,
}

/// `text` with its ANSI escapes and carriage-return redraws removed when `strip` is set.
fn clean(text: &str, strip: bool) -> String {
    if strip {
        strip_ansi(text)
    } else {
        text.to_owned()
    }
}

/// The stderr an eval answers: nothing for a script that succeeded when the caller asked to
/// omit it, and always the whole of it for one that failed or exited non-zero.
fn kept_stderr(stderr: String, omit_on_success: bool, ok: bool, exit_code: i64) -> String {
    if omit_on_success && ok && exit_code == 0 {
        String::new()
    } else {
        stderr
    }
}

fn parse_eval_output(
    raw_stdout: &str,
    stderr: &str,
    reply_ok: bool,
    exit_code: i64,
    strip: bool,
) -> ParsedEval {
    match raw_stdout.rsplit_once(ENVELOPE_SENTINEL) {
        Some((prefix, json_tail)) => match serde_json::from_str::<EvalEnvelope>(json_tail) {
            Ok(env) => ParsedEval {
                stdout: clean(prefix, strip),
                ok: env.ok,
                result: env.result,
                touched: env.touched,
                after_digests: env.after_digests,
                error: env.error,
                rolled_back: env.rolled_back,
            },
            Err(parse_err) => ParsedEval {
                stdout: clean(prefix, strip),
                ok: false,
                result: None,
                touched: Vec::new(),
                after_digests: Vec::new(),
                error: Some(format!(
                    "eval harness envelope was truncated or malformed: {parse_err}"
                )),
                rolled_back: false,
            },
        },
        None => {
            let err = if !reply_ok || exit_code != 0 {
                if stderr.is_empty() {
                    format!("eval exited with status {exit_code} without emitting result envelope")
                } else {
                    stderr.to_owned()
                }
            } else {
                "eval harness envelope missing from stdout (output may have been truncated or script exited early)".to_owned()
            };
            ParsedEval {
                stdout: clean(raw_stdout, strip),
                ok: false,
                result: None,
                touched: Vec::new(),
                after_digests: Vec::new(),
                error: Some(err),
                rolled_back: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_truncated_envelope_never_reports_ok_true() {
        let missing = parse_eval_output("lots of output", "", true, 0, true);
        assert!(!missing.ok);
        assert!(
            missing
                .error
                .as_deref()
                .is_some_and(|e| e.contains("envelope missing")),
            "{:?}",
            missing.error
        );

        let truncated = parse_eval_output(
            "prefix\n__SW_EVAL_ENVELOPE__{\"ok\":true,\"result\":\"cut off",
            "",
            true,
            0,
            true,
        );
        assert!(!truncated.ok);
        assert_eq!(truncated.stdout, "prefix");
        assert!(
            truncated
                .error
                .as_deref()
                .is_some_and(|e| e.contains("truncated or malformed")),
            "{:?}",
            truncated.error
        );

        let valid = parse_eval_output(
            "hello\n__SW_EVAL_ENVELOPE__{\"ok\":true,\"result\":42}",
            "",
            true,
            0,
            true,
        );
        assert!(valid.ok);
        assert_eq!(valid.stdout, "hello");
        assert_eq!(valid.result, Some(json!(42)));
        assert_eq!(valid.error, None);
    }

    #[test]
    fn an_eval_strips_ansi_by_default_and_never_drops_a_failing_scripts_stderr() {
        let noisy: String = (1..=200)
            .map(|i| format!("\u{1b}[33mwarn[{i:03}]: deprecated call\u{1b}[0m\r\n"))
            .collect();
        let stripped = clean(&noisy, true);
        assert!(!stripped.contains('\u{1b}') && !stripped.contains('\r'));
        assert_eq!(stripped.lines().count(), 200);
        assert_eq!(
            (noisy.len(), stripped.len()),
            (7400, 5400),
            "ANSI and CR stripped"
        );
        assert_eq!(
            clean(&noisy, false),
            noisy,
            "strip_ansi: false keeps it raw"
        );

        let raw = "\u{1b}[32mdone\u{1b}[0m\n__SW_EVAL_ENVELOPE__{\"ok\":true,\"result\":1}";
        assert_eq!(parse_eval_output(raw, "", true, 0, true).stdout, "done");
        assert_eq!(
            parse_eval_output(raw, "", true, 0, false).stdout,
            "\u{1b}[32mdone\u{1b}[0m"
        );

        // Kept by default on success; dropped only when asked, and never for a failure.
        assert_eq!(kept_stderr(stripped.clone(), false, true, 0), stripped);
        assert_eq!(kept_stderr(stripped.clone(), true, true, 0), "");
        assert_eq!(kept_stderr(stripped.clone(), true, false, 0), stripped);
        assert_eq!(kept_stderr(stripped.clone(), true, true, 1), stripped);
        assert_eq!(kept_stderr(stripped.clone(), true, false, -1), stripped);

        let defaults: EvalArguments =
            serde_json::from_value(json!({"machine": "m", "code": "return 1;"})).expect("decodes");
        assert!(defaults.strip_ansi && !defaults.omit_stderr_on_success);
    }

    #[test]
    fn js_and_python_harnesses_preserve_envelope_for_chatty_scripts() {
        // Test JS harness with >200 KiB of console.log output if node is present.
        if let Ok(out) = std::process::Command::new("node")
            .args(["-e", JS_HARNESS])
            .env(
                "SOMEWHERE_EVAL_CODE",
                "for (let i = 0; i < 4000; i++) console.log('x'.repeat(64)); return { done: true };",
            )
            .env("SOMEWHERE_EVAL_WRITE", "0")
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stdout.len() < EVAL_CAPTURE_BYTES as usize,
                "JS harness output ({} B) must stay below {} B capture cap",
                stdout.len(),
                EVAL_CAPTURE_BYTES
            );
            let parsed = parse_eval_output(&stdout, &stderr, out.status.success(), 0, true);
            assert!(parsed.ok, "JS chatty eval failed: {:?}", parsed.error);
            assert_eq!(parsed.result, Some(json!({"done": true})));
            assert!(parsed.stdout.contains("stdout capped"));
        }

        // Test Python harness with >200 KiB of print output if python3 is present.
        if let Ok(out) = std::process::Command::new("python3")
            .args(["-c", PY_HARNESS])
            .env(
                "SOMEWHERE_EVAL_CODE",
                "for _ in range(4000):\n    print('y' * 64)\nws.emit({'done': True})\n",
            )
            .env("SOMEWHERE_EVAL_WRITE", "0")
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stdout.len() < EVAL_CAPTURE_BYTES as usize,
                "Python harness output ({} B) must stay below {} B capture cap",
                stdout.len(),
                EVAL_CAPTURE_BYTES
            );
            let parsed = parse_eval_output(&stdout, &stderr, out.status.success(), 0, true);
            assert!(parsed.ok, "Python chatty eval failed: {:?}", parsed.error);
            assert_eq!(parsed.result, Some(json!({"done": true})));
            assert!(parsed.stdout.contains("stdout capped"));
        }
    }

    #[test]
    fn large_180kib_eval_script_chunks_env_under_64kib_and_executes_in_js_and_python() {
        let mut js_code = String::from("// ");
        js_code.push_str(&"é".repeat(90 * 1024)); // ~180 KiB multi-byte UTF-8 (> 128 KiB MAX_ARG_STRLEN)
        js_code.push_str("\nreturn { len: 180, ok: true };");
        assert!(js_code.len() > 150 * 1024 && js_code.len() <= MAX_CODE_BYTES);

        let mut js_env = BTreeMap::new();
        encode_eval_code_env(&js_code, &mut js_env);
        assert!(
            js_env.contains_key("SOMEWHERE_EVAL_CODE_CHUNKS"),
            "large code must use chunked env vars: {:?}",
            js_env.keys().collect::<Vec<_>>()
        );
        assert!(
            !js_env.contains_key("SOMEWHERE_EVAL_CODE"),
            "large code must not put >64 KiB into SOMEWHERE_EVAL_CODE"
        );
        for (k, v) in &js_env {
            assert!(
                k.len() + 1 + v.len() <= 64 * 1024,
                "env var {k} exceeded 64 KiB ({} B)",
                v.len()
            );
        }
        if let Ok(out) = std::process::Command::new("node")
            .args(["-e", JS_HARNESS])
            .envs(&js_env)
            .env("SOMEWHERE_EVAL_WRITE", "0")
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let parsed = parse_eval_output(&stdout, &stderr, out.status.success(), 0, true);
            assert!(parsed.ok, "180 KiB JS eval failed: {:?}", parsed.error);
            assert_eq!(parsed.result, Some(json!({"len": 180, "ok": true})));
        }

        let mut py_code = String::from("# ");
        py_code.push_str(&"p".repeat(180 * 1024));
        py_code.push_str("\nws.emit({'len': 180, 'ok': True})\n");
        let mut py_env = BTreeMap::new();
        encode_eval_code_env(&py_code, &mut py_env);
        for (k, v) in &py_env {
            assert!(
                k.len() + 1 + v.len() <= 64 * 1024,
                "env var {k} exceeded 64 KiB ({} B)",
                v.len()
            );
        }
        if let Ok(out) = std::process::Command::new("python3")
            .args(["-c", PY_HARNESS])
            .envs(&py_env)
            .env("SOMEWHERE_EVAL_WRITE", "0")
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let parsed = parse_eval_output(&stdout, &stderr, out.status.success(), 0, true);
            assert!(parsed.ok, "180 KiB Python eval failed: {:?}", parsed.error);
            assert_eq!(parsed.result, Some(json!({"len": 180, "ok": true})));
        }
    }
}
