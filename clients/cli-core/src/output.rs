//! Structured CLI output formatting (JSON, YAML with YAML 1.1 scalar quoting, compact JSON/JSONL).

use std::io::Write;
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::error::{CliError, CliResult};

/// Output format selected via `-o` / `--output`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// Human-readable table or prose output.
    #[default]
    Table,
    /// Pretty-printed JSON (2-space indent + trailing newline).
    Json,
    /// YAML 1.2 with YAML 1.1 ambiguous scalars double-quoted.
    Yaml,
    /// Compact single-line JSON (or minimal output for commands that honour quiet).
    Quiet,
    /// Newline-delimited compact JSON stream.
    Jsonl,
}

impl Format {
    /// Parses a user-supplied output format string (empty defaults to `Table`).
    pub fn parse(value: &str) -> CliResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "table" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "yaml" => Ok(Self::Yaml),
            "quiet" => Ok(Self::Quiet),
            "jsonl" => Ok(Self::Jsonl),
            _ => Err(CliError::new(
                "SW_OUTPUT_INVALID",
                format!("unsupported output format {value:?}"),
            )
            .with_suggestions([
                "--output table",
                "--output json",
                "--output yaml",
                "--output quiet",
            ])),
        }
    }

    /// Canonical lowercase name of this format.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Quiet => "quiet",
            Self::Jsonl => "jsonl",
        }
    }

    /// Returns true if this format expects machine-readable structured output.
    pub fn is_structured(self) -> bool {
        matches!(self, Self::Json | Self::Yaml | Self::Jsonl)
    }
}

fn write_output_bytes(w: &mut dyn Write, bytes: &[u8]) -> CliResult<()> {
    match w.write_all(bytes) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(CliError::new("SW_OUTPUT_ENCODE", e.to_string())),
    }
}

/// Relay both streams verbatim, using the same pipe convention as structured output.
pub fn write_exec_streams(
    io: &mut crate::context::CliIo<'_>,
    output: &sw_client_core::exec_output::ExecOutput,
) -> CliResult<()> {
    write_output_bytes(io.stdout, output.stdout.as_bytes())?;
    write_output_bytes(io.stderr, output.stderr.as_bytes())
}

/// Encodes `value` in `format` (`Json`, `Yaml`, or `Quiet`/`Jsonl`) to `w`.
pub fn encode<T: Serialize + ?Sized>(
    w: &mut dyn Write,
    format: Format,
    value: &T,
) -> CliResult<()> {
    match format {
        Format::Json => {
            let mut buf = serde_json::to_vec_pretty(value)
                .map_err(|e| CliError::new("SW_OUTPUT_ENCODE", e.to_string()))?;
            buf.push(b'\n');
            write_output_bytes(w, &buf)
        }
        Format::Quiet | Format::Jsonl => {
            let mut buf = serde_json::to_vec(value)
                .map_err(|e| CliError::new("SW_OUTPUT_ENCODE", e.to_string()))?;
            buf.push(b'\n');
            write_output_bytes(w, &buf)
        }
        Format::Yaml => {
            let json_val = serde_json::to_value(value)
                .map_err(|e| CliError::new("SW_OUTPUT_ENCODE", e.to_string()))?;
            let mut yaml = render_yaml_value(&json_val, 0);
            if !yaml.ends_with('\n') {
                yaml.push('\n');
            }
            write_output_bytes(w, yaml.as_bytes())
        }
        Format::Table => Err(CliError::new(
            "SW_OUTPUT_RENDERER_REQUIRED",
            "table output requires a command renderer",
        )),
    }
}

fn sexagesimal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[+-]?[0-9]+(:[0-5]?[0-9])+(\.[0-9]*)?$").unwrap_or_else(|_| unreachable!())
    })
}

fn legacy_octal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[+-]?0[0-7_]+$").unwrap_or_else(|_| unreachable!()))
}

fn radix_int_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[+-]?0([bB][01_]+|[oO][0-7_]+|[xX][0-9a-fA-F_]+)$")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn iso_timestamp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt ][0-9]{1,2}:[0-9]{2}(:[0-9]{2}(\.[0-9]*)?)?([ \t]*(Z|z|[+-][0-9]{1,2}(:[0-9]{2})?))?)?$",
        )
        .unwrap_or_else(|_| unreachable!())
    })
}

/// Reports whether `s` is a string scalar that YAML 1.1 parsers (such as PyYAML or Ruby Psych)
/// would coerce to a boolean, null, float, timestamp, or number if emitted unquoted.
pub fn needs_yaml11_quote(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "y" | "yes"
            | "n"
            | "no"
            | "true"
            | "false"
            | "on"
            | "off"
            | "null"
            | "~"
            | ".inf"
            | "+.inf"
            | "-.inf"
            | ".nan"
            | "+.nan"
            | "-.nan"
    ) || sexagesimal_re().is_match(s)
        || legacy_octal_re().is_match(s)
        || radix_int_re().is_match(s)
        || iso_timestamp_re().is_match(s)
}

fn needs_yaml_quote(s: &str) -> bool {
    if s.is_empty() || needs_yaml11_quote(s) {
        return true;
    }
    if s.trim() != s {
        return true;
    }
    if s.parse::<f64>().is_ok() || s.starts_with("0x") || s.starts_with("0X") {
        return true;
    }
    let first = s.as_bytes()[0];
    if matches!(
        first,
        b'-' | b'?'
            | b':'
            | b','
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'#'
            | b'&'
            | b'*'
            | b'!'
            | b'|'
            | b'>'
            | b'\''
            | b'"'
            | b'%'
            | b'@'
            | b'`'
    ) {
        return true;
    }
    s.contains(": ")
        || s.contains(" #")
        || s.ends_with(':')
        || s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn format_yaml_scalar(s: &str) -> String {
    if needs_yaml_quote(s) {
        serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}"))
    } else {
        s.to_owned()
    }
}

fn render_yaml_value(value: &Value, indent: usize) -> String {
    let pad = " ".repeat(indent);
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format_yaml_scalar(s),
        Value::Array(items) => {
            if items.is_empty() {
                return "[]".to_owned();
            }
            let mut out = String::new();
            for item in items {
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        let rendered = render_yaml_map(map, indent + 2);
                        let mut lines = rendered.lines();
                        if let Some(first) = lines.next() {
                            out.push_str(&pad);
                            out.push_str("- ");
                            out.push_str(first.trim_start());
                            out.push('\n');
                        }
                        for rest in lines {
                            out.push_str(rest);
                            out.push('\n');
                        }
                    }
                    Value::Array(sub) if !sub.is_empty() => {
                        out.push_str(&pad);
                        out.push_str("-\n");
                        out.push_str(&render_yaml_value(item, indent + 2));
                    }
                    _ => {
                        out.push_str(&pad);
                        out.push_str("- ");
                        out.push_str(&render_yaml_value(item, indent + 2));
                        out.push('\n');
                    }
                }
            }
            out
        }
        Value::Object(map) => {
            if map.is_empty() {
                "{}".to_owned()
            } else {
                render_yaml_map(map, indent)
            }
        }
    }
}

fn render_yaml_map(map: &serde_json::Map<String, Value>, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let mut out = String::new();
    for (k, v) in map {
        let key = format_yaml_scalar(k);
        match v {
            Value::Object(sub) if !sub.is_empty() => {
                out.push_str(&pad);
                out.push_str(&key);
                out.push_str(":\n");
                out.push_str(&render_yaml_map(sub, indent + 2));
            }
            Value::Array(sub) if !sub.is_empty() => {
                out.push_str(&pad);
                out.push_str(&key);
                out.push_str(":\n");
                out.push_str(&render_yaml_value(v, indent + 2));
            }
            _ => {
                out.push_str(&pad);
                out.push_str(&key);
                out.push_str(": ");
                out.push_str(&render_yaml_value(v, indent + 2));
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn yaml11_scalars_are_double_quoted_and_round_trip() {
        let cases = [
            "y",
            "yes",
            "YES",
            "n",
            "no",
            "true",
            "false",
            "on",
            "off",
            "null",
            "~",
            ".inf",
            ".Inf",
            "+.inf",
            "-.inf",
            ".nan",
            ".NaN",
            "0b1010",
            "0B11",
            "0o755",
            "0O10",
            "0x1f",
            "+0x1f",
            "0755",
            "-0755",
            "12:30",
            "12:34",
            "1:23:45.6",
            "2026-12-29",
            "2026-12-29T15:30:00Z",
            "2026-12-29T15:30:00.123+01:00",
            "2026-12-29 15:30:00",
        ];
        for s in cases {
            assert!(needs_yaml11_quote(s), "expected quote for {s}");
        }
        for s in ["somewhere", "running", "v1.2.3", "2026-12-29-backup"] {
            assert!(!needs_yaml11_quote(s), "did not expect quote for {s}");
        }

        let input = json!({
            "confirm": "yes",
            "mode": "0755",
            "bin": "0b1010",
            "oct": "0o755",
            "clock": "12:34",
            "inf": ".inf",
            "ninf": "-.INF",
            "pinf": "+.Inf",
            "nan": ".NaN",
            "date": "2026-12-29",
            "ts": "2026-12-29T15:30:00Z",
            "ts_space": "2026-12-29 15:30:00",
            "name": "alpha"
        });
        let mut buf = Vec::new();
        encode(&mut buf, Format::Yaml, &input).expect("yaml");
        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains("confirm: \"yes\""));
        assert!(text.contains("mode: \"0755\""));
        assert!(text.contains("bin: \"0b1010\""));
        assert!(text.contains("oct: \"0o755\""));
        assert!(text.contains("clock: \"12:34\""));
        assert!(text.contains("\"inf\": \".inf\""));
        assert!(text.contains("ninf: \"-.INF\""));
        assert!(text.contains("pinf: \"+.Inf\""));
        assert!(text.contains("\"nan\": \".NaN\""));
        assert!(text.contains("date: \"2026-12-29\""));
        assert!(text.contains("ts: \"2026-12-29T15:30:00Z\""));
        assert!(text.contains("ts_space: \"2026-12-29 15:30:00\""));
        assert!(text.contains("name: alpha"));

        let parsed: Value = serde_saphyr::from_str(&text).expect("yaml round trip");
        assert_eq!(parsed, input);
    }

    #[test]
    fn stream_writes_preserve_unicode_and_fail_on_a_short_sink() {
        let output = sw_client_core::exec_output::ExecOutput {
            stdout: "é\r\n".repeat(900),
            stderr: "stderr without a newline".repeat(120),
            exit_code: Some(0),
        };
        let mut input = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut io = crate::context::CliIo::new(&mut input, &mut stdout, &mut stderr);
        write_exec_streams(&mut io, &output).unwrap();
        assert_eq!(stdout, output.stdout.as_bytes());
        assert_eq!(stderr, output.stderr.as_bytes());
        let mut short = &mut [0u8; 1][..];
        let mut io = crate::context::CliIo::new(&mut input, &mut stdout, &mut short);
        assert_eq!(
            write_exec_streams(&mut io, &output).unwrap_err().code,
            "SW_OUTPUT_ENCODE"
        );
    }

    #[test]
    fn encode_buffers_single_write_and_ignores_broken_pipe() {
        struct CountingBrokenPipe {
            writes: usize,
            fail_with_broken_pipe: bool,
        }
        impl Write for CountingBrokenPipe {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                if self.fail_with_broken_pipe {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "broken pipe",
                    ));
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let payload = json!({"version": "v1.0.0", "commit": "abc1234"});
        for format in [Format::Json, Format::Yaml, Format::Quiet, Format::Jsonl] {
            let mut single = CountingBrokenPipe {
                writes: 0,
                fail_with_broken_pipe: false,
            };
            encode(&mut single, format, &payload).expect("buffered encode");
            assert_eq!(single.writes, 1, "format {format:?} should use one write");

            let mut broken = CountingBrokenPipe {
                writes: 0,
                fail_with_broken_pipe: true,
            };
            encode(&mut broken, format, &payload).expect("broken pipe should succeed cleanly");
        }
    }
}
