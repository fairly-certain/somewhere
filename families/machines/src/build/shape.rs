//! How a run's output is told in its receipt: each stream's tail after ANSI stripping, a
//! passing run's stderr dropped, and the findings and summary a failure names by its error
//! line.

use serde_json::{Value, json};
use sw_compute::RunOutput;

use super::ansi;
use super::run::Stability;

/// The most of each output stream a run's result keeps, from its end. A result small
/// enough for its entry stays inline, where a client reads whether it passed; the build
/// records keep each build's log, and `build.records.observe.v1` reads them.
const OUTPUT_TAIL: usize = 768;

/// The most builds a run's findings name.
const FINDINGS: usize = 8;

/// The last `OUTPUT_TAIL` bytes of `text`, on a character boundary.
fn tail_str(text: &str) -> String {
    let mut start = text.len().saturating_sub(OUTPUT_TAIL);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

/// The last non-empty line of standard error, for a message, as `RunOutput::last_error_line`
/// reads it but from text already stripped of ANSI escapes.
fn last_error_line(text: &str) -> String {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no message")
        .to_owned()
}

/// A run's output shaped for its receipt: each stream's tail after ANSI stripping and, when
/// the run passed, the stderr omitted, plus the error line a failure's summary and finding
/// name.
pub(super) struct Shaped {
    stdout: String,
    stderr: String,
    error_line: String,
}

/// Shapes `output` into [`Shaped`]: `strip_ansi` on removes ANSI CSI/OSC escapes and
/// carriage-return redraws before the byte tail, and `omit_stderr_on_success` on drops a
/// passing run's stderr whole. A failing run always keeps its stderr tail.
pub(super) fn shape(output: &RunOutput, strip_ansi: bool, omit_stderr_on_success: bool) -> Shaped {
    let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if strip_ansi {
        stdout = ansi::strip_ansi(&stdout);
        stderr = ansi::strip_ansi(&stderr);
    }
    let passed = output.succeeded();
    let error_line = if passed {
        String::new()
    } else {
        last_error_line(&stderr)
    };
    let stderr = if omit_stderr_on_success && passed {
        String::new()
    } else {
        tail_str(&stderr)
    };
    Shaped {
        stdout: tail_str(&stdout),
        stderr,
        error_line,
    }
}

/// The run's `output` member: the two shaped tails and whether output past the cap was
/// dropped.
pub(super) fn output_json(output: &RunOutput, shaped: &Shaped) -> Value {
    json!({"stdout": shaped.stdout, "stderr": shaped.stderr, "truncated": output.truncated})
}

/// A run's findings and its one-sentence summary: its build records as findings, else the
/// run itself, a failure named by the error line of its shaped output, so neither carries an
/// escape code the output was stripped of.
pub(super) fn told(
    what: &str,
    machine: &str,
    output: &RunOutput,
    shaped: &Shaped,
    records: &[Value],
    stability: &Stability,
) -> (Vec<Value>, String) {
    let passed = output.succeeded();
    let mut findings: Vec<Value> = records
        .iter()
        .take(FINDINGS)
        .map(|r| json!({"kind": "build", "name": r.get("name"), "class": r.get("class"), "exit_code": r.get("exit_code"), "failure": r.get("failure"), "reason": r.get("reason")}))
        .collect();
    if findings.is_empty() {
        findings.push(json!({"kind": "run", "name": what, "exit_code": output.status, "passed": passed, "reason": (!passed).then(|| shaped.error_line.clone())}));
    }
    let summary = if passed {
        format!(
            "{} passed in {machine}; {}.",
            capitalised(what),
            stability.summary()
        )
    } else {
        format!(
            "{} in {machine} exited {}: {}; {}. Read the records with build.records.observe.v1 and the output in this run's evidence.",
            capitalised(what),
            output.status,
            shaped.error_line,
            stability.summary()
        )
    };
    (findings, summary)
}

fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hundreds of ANSI-coloured warning lines and CR progress redraws: the noise a passing
    /// run's stderr would otherwise carry.
    fn noisy_stderr() -> String {
        let mut stderr = String::new();
        for i in 0..300 {
            stderr.push_str(&format!("\x1b[33mwarning\x1b[0m: noisy line {i}\n"));
        }
        for i in 0..40 {
            stderr.push_str(&format!("progress {i}/40\r"));
        }
        stderr.push('\n');
        stderr
    }

    /// A passing run drops its stderr by default and strips the ANSI noise, so its serialized
    /// output is far smaller than the raw tail today's code returned.
    #[test]
    fn passing_run_omits_and_strips_noisy_stderr() {
        let output = RunOutput {
            status: 0,
            stdout: b"built\n".to_vec(),
            stderr: noisy_stderr().into_bytes(),
            truncated: false,
        };
        let shaped = shape(&output, true, true);
        assert_eq!(shaped.stdout, "built\n");
        assert_eq!(shaped.stderr, "", "a passing run's stderr is dropped whole");

        let raw = shape(&output, false, false);
        let raw_stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(raw.stdout, "built\n");
        assert_eq!(
            raw.stderr,
            raw_stderr[raw_stderr.len() - OUTPUT_TAIL..],
            "an explicit false keeps the raw tail byte-for-byte"
        );

        let default_len = serde_json::to_string(&output_json(&output, &shaped))
            .expect("json")
            .len();
        let raw_len = serde_json::to_string(&output_json(&output, &raw))
            .expect("json")
            .len();
        eprintln!("passing run: default output {default_len} bytes, raw output {raw_len} bytes");
        assert_eq!(
            default_len, 50,
            "the default output keeps only the passing stdout"
        );
        assert_eq!(
            raw_len, 915,
            "the raw output carries the full ANSI-noisy stderr tail"
        );
    }

    /// A failing run's summary and finding name its error line as the output was shaped:
    /// free of escape codes by default, raw when `strip_ansi` is off; a passing run names none.
    #[test]
    fn a_failing_runs_summary_and_finding_carry_no_escape_codes() {
        let output = RunOutput {
            status: 2,
            stdout: Vec::new(),
            stderr: b"\x1b[33mwarning\x1b[0m: noise\n\x1b[31merror\x1b[0m: boom at lib.rs:7\r\n"
                .to_vec(),
            truncated: false,
        };
        let told_with = |output: &RunOutput, strip: bool| {
            told(
                "the test script",
                "fc/int-1",
                output,
                &shape(output, strip, true),
                &[],
                &Stability::Unchanged,
            )
        };
        let (findings, summary) = told_with(&output, true);
        assert_eq!(findings[0]["reason"], json!("error: boom at lib.rs:7"));
        assert_eq!(findings[0]["passed"], json!(false));
        assert_eq!(
            summary,
            "The test script in fc/int-1 exited 2: error: boom at lib.rs:7; inputs unchanged. Read the records with build.records.observe.v1 and the output in this run's evidence."
        );
        let (findings, summary) = told_with(&output, false);
        assert_eq!(
            findings[0]["reason"],
            json!("\u{1b}[31merror\u{1b}[0m: boom at lib.rs:7")
        );
        assert!(summary.contains('\u{1b}'), "strip_ansi: false keeps it raw");
        let passing = RunOutput {
            status: 0,
            ..output
        };
        let (findings, summary) = told_with(&passing, true);
        assert_eq!(findings[0]["reason"], Value::Null);
        assert_eq!(
            summary,
            "The test script passed in fc/int-1; inputs unchanged."
        );
    }

    /// A failing run always keeps its stderr tail: 768 bytes of stripped text by default, the
    /// byte-for-byte raw tail when `strip_ansi: false`, and no escape bytes in the reason.
    #[test]
    fn failing_run_keeps_stderr_tail_and_strips_reason() {
        let output = RunOutput {
            status: 1,
            stdout: b"failed\n".to_vec(),
            stderr: noisy_stderr().into_bytes(),
            truncated: false,
        };
        let shaped = shape(&output, true, true);
        assert_eq!(
            shaped.stderr.len(),
            OUTPUT_TAIL,
            "the stripped tail is kept in full"
        );
        assert!(
            !shaped.stderr.as_bytes().contains(&0x1b),
            "no escape bytes in the stripped tail"
        );
        assert!(
            !shaped.error_line.as_bytes().contains(&0x1b),
            "no escape bytes in the failure reason"
        );
        assert!(!shaped.error_line.is_empty());

        let raw = shape(&output, false, false);
        let raw_stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(
            raw.stderr,
            raw_stderr[raw_stderr.len() - OUTPUT_TAIL..],
            "an explicit false keeps the raw tail byte-for-byte"
        );

        // omit_stderr_on_success never drops a failing run's stderr.
        let stripped_kept = shape(&output, true, false);
        assert_eq!(stripped_kept.stderr, shaped.stderr);
    }
}
