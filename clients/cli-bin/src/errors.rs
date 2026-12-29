//! Startup flag prescanning, clap error translation, and structured refusal emission.

use std::io::Write;
use std::path::PathBuf;

use clap::Command;
use clap::error::ErrorKind;
use sw_client_cli_core::error::{CliError, CliResult, EXIT_ERR, TrackingWriter, print_refusal};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::usage::{delegation_flag_hint, flag_next_hint, unknown_command_error};

/// Pre-parsed global flags inspected before dynamic registry mounting or clap error reporting.
#[derive(Default)]
pub(crate) struct Prescan {
    pub(crate) config: Option<PathBuf>,
    pub(crate) context: Option<String>,
    pub(crate) output: Option<String>,
    pub(crate) quiet: bool,
}

impl Prescan {
    /// Returns the requested structured format (`json`/`yaml`/`jsonl`) if explicitly passed.
    pub(crate) fn requested_structured_format(&self) -> Option<Format> {
        if let Some(raw) = &self.output
            && let Ok(fmt) = Format::parse(raw)
        {
            return matches!(fmt, Format::Json | Format::Yaml | Format::Jsonl).then_some(fmt);
        }
        let _ = self.quiet;
        None
    }
}

/// Scans `args` for global `--config`, `--context`, `-o`/`--output`, and `-q`/`--quiet` flags
/// prior to `--`.
pub(crate) fn prescan_global_flags(args: &[String]) -> Prescan {
    let mut out = Prescan::default();
    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            break;
        }
        if let Some(v) = s.strip_prefix("--config=") {
            out.config = Some(PathBuf::from(v));
        } else if s == "--config" && i + 1 < args.len() {
            out.config = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        } else if let Some(v) = s.strip_prefix("--context=") {
            out.context = Some(v.to_owned());
        } else if s == "--context" && i + 1 < args.len() {
            out.context = Some(args[i + 1].clone());
            i += 2;
            continue;
        } else if let Some(v) = s.strip_prefix("--output=") {
            out.output = Some(v.to_owned());
        } else if let Some(v) = s.strip_prefix("-o").filter(|v| !v.is_empty()) {
            out.output = Some(v.strip_prefix('=').unwrap_or(v).to_owned());
        } else if (s == "--output" || s == "-o") && i + 1 < args.len() {
            out.output = Some(args[i + 1].clone());
            i += 2;
            continue;
        } else if s == "-q" || s == "--quiet" {
            out.quiet = true;
        }
        i += 1;
    }
    out
}

/// Resolves the effective [`Format`] from `-o/--output` and `-q/--quiet`.
pub(crate) fn resolve_output_format(raw: &str, quiet: bool) -> CliResult<Format> {
    if !raw.trim().is_empty() {
        return Format::parse(raw);
    }
    if quiet {
        return Ok(Format::Quiet);
    }
    Ok(Format::Table)
}

/// Collects visible subcommand names under `cmd` for fuzzy suggestion lists.
pub(crate) fn collect_subcommand_names(cmd: &Command) -> Vec<String> {
    cmd.get_subcommands()
        .filter(|s| !s.is_hide_set())
        .map(|s| s.get_name().to_owned())
        .collect()
}

/// Converts a `clap::Error` into a structured Somewhere [`CliError`] with fuzzy command
/// suggestions, `--delegation` hints, and preserved `"unknown flag"` wording.
pub(crate) fn convert_clap_error(
    root: &Command,
    binary_name: &str,
    args: &[String],
    err: &clap::Error,
) -> CliError {
    let raw = err.to_string();
    let first_line = raw.lines().next().unwrap_or(&raw);
    let stripped = first_line
        .strip_prefix("error: ")
        .unwrap_or(first_line)
        .trim();

    let (target_cmd, cmd_path, first_unknown) = resolve_error_target(root, binary_name, args);

    match err.kind() {
        ErrorKind::InvalidSubcommand => {
            let bad = first_unknown
                .or_else(|| extract_quoted_token(stripped))
                .unwrap_or_else(|| stripped.to_owned());
            let candidates = collect_subcommand_names(target_cmd);
            unknown_command_error(&cmd_path, &bad, &candidates)
        }
        ErrorKind::UnknownArgument => {
            let flag = extract_quoted_token(stripped).unwrap_or_default();
            if flag == "--delegation"
                && let Some(deleg_err) = delegation_flag_hint(&cmd_path)
            {
                return deleg_err;
            }
            let msg = if flag.is_empty() {
                format!("unknown flag: {stripped}")
            } else {
                format!("unknown flag: {flag}")
            };
            let mut cli_err = CliError::new("SW_USAGE", msg.clone());
            if let Some(hint) = flag_next_hint(&cmd_path, &msg) {
                cli_err = cli_err.with_hint(hint);
            } else {
                cli_err = cli_err.with_hint(format!("run `{cmd_path} --help` for usage"));
            }
            cli_err
        }
        _ => CliError::new("SW_USAGE", stripped.to_owned())
            .with_hint(format!("run `{cmd_path} --help` for usage")),
    }
}

fn resolve_error_target<'a>(
    root: &'a Command,
    binary_name: &str,
    args: &[String],
) -> (&'a Command, String, Option<String>) {
    let mut cur = root;
    let mut path = vec![binary_name.to_owned()];
    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        if s == "--" {
            break;
        }
        if matches!(
            s,
            "--config" | "--context" | "--backend" | "--output" | "-o"
        ) {
            i += 2;
            continue;
        }
        if s.starts_with('-') {
            i += 1;
            continue;
        }
        if let Some(sub) = cur.find_subcommand(s) {
            path.push(sub.get_name().to_owned());
            cur = sub;
            i += 1;
        } else {
            return (cur, path.join(" "), Some(s.to_owned()));
        }
    }
    (cur, path.join(" "), None)
}

fn extract_quoted_token(text: &str) -> Option<String> {
    let start = text.find('\'')?;
    let rest = &text[start + 1..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_owned())
}

/// Emits structured v9 refusal on stdout (when requested and nothing was written yet) plus
/// human-readable error text on stderr, returning the process exit code.
pub(crate) fn emit_error(
    tracker: &mut TrackingWriter<'_>,
    stderr: &mut dyn Write,
    structured_format: Option<Format>,
    err: &CliError,
) -> i32 {
    if !err.quiet
        && !tracker.has_written()
        && let Some(fmt) = structured_format
    {
        let _ = print_refusal(tracker, fmt, err);
    }
    if !err.quiet {
        let _ = writeln!(stderr, "{err}");
    }
    if err.status > 0 { err.status } else { EXIT_ERR }
}
