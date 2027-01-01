//! Shared helpers for provider, machine, mobile, fleet, and compute commands.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
pub(crate) use sw_client_cli_core::daemon::machines::{
    ResolvedMachine, resolve_machine, resolve_machine_from_list, unwrap_view_row,
};
use sw_client_cli_core::daemon::{
    DaemonClient, FollowOptions, ViewDocument, is_terminal_state, new_intent_key,
    operation_failure_error, submission_outcome_error,
};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::shorthand::parse_go_duration;
use sw_client_core::{HostClock as _, OperationRecord, Outcome, SystemClock};

static UUID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Common `--key` flag definition.
pub(crate) fn key_arg() -> Arg {
    Arg::new("key")
        .long("key")
        .value_name("KEY")
        .help("Intent key; repeat it to follow the Operation it names without submitting twice")
}

/// Common `--no-wait` flag definition.
pub(crate) fn no_wait_arg() -> Arg {
    Arg::new("no-wait")
        .long("no-wait")
        .action(ArgAction::SetTrue)
        .help("Return once the daemon accepts the Intent")
}

/// Common `--host` flag definition.
pub(crate) fn host_arg() -> Arg {
    Arg::new("host")
        .long("host")
        .value_name("HOST")
        .help("Host the machine is on, as sw fleet names it, when its name is on more than one")
}

/// Common `--refresh` flag definition.
pub(crate) fn refresh_arg(help: &'static str) -> Arg {
    Arg::new("refresh")
        .long("refresh")
        .action(ArgAction::SetTrue)
        .help(help)
}

/// Parses an optional Go duration flag value (also accepting bare integer seconds).
pub(crate) fn parse_optional_duration(
    matches: &ArgMatches,
    name: &str,
) -> CliResult<Option<Duration>> {
    match matches.get_one::<String>(name) {
        Some(raw) => Ok(Some(parse_go_duration(raw)?)),
        None => Ok(None),
    }
}

/// Generates an RFC 4122 v4 UUID string without spawning an external `uuidgen` binary.
pub(crate) fn generate_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    let filled = fill_os_random(&mut bytes);
    if !filled {
        let now = SystemClock.now_ms() as u64;
        let seq = UUID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let mix_a = splitmix64(now ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mix_b = splitmix64(pid ^ now.rotate_left(17) ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9));
        bytes[..8].copy_from_slice(&mix_a.to_le_bytes());
        bytes[8..].copy_from_slice(&mix_b.to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

fn fill_os_random(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
            return file.read_exact(buf).is_ok();
        }
    }
    let _ = buf;
    false
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Generates a short lowercase hex nonce using `generate_uuid_v4`.
pub(crate) fn random_hex_nonce(len: usize) -> String {
    let mut out = String::new();
    while out.len() < len {
        out.push_str(&generate_uuid_v4().replace('-', ""));
    }
    out.truncate(len);
    out
}

/// Resolves the active config file path (explicit `--config` or default global path).
pub(crate) fn resolve_config_path(ctx: &CliCtx<'_>) -> PathBuf {
    if let Some(p) = &ctx.opts.config_path {
        return p.clone();
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    sw_client_cli_core::config::global_path(&home)
}

/// Writes `value` in structured format (`json`, `yaml`, `jsonl`, or compact `quiet`) to stdout.
pub(crate) fn write_structured<T: Serialize + ?Sized>(
    ctx: &mut CliCtx<'_>,
    value: &T,
) -> CliResult<()> {
    encode(&mut *ctx.io.stdout, ctx.opts.format, value)
}

/// Writes a line to stdout.
pub(crate) fn write_line(out: &mut dyn Write, text: impl AsRef<str>) -> CliResult<()> {
    writeln!(out, "{}", text.as_ref())
        .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))
}

/// Builds default [`FollowOptions`] from `CliCtx`.
pub(crate) fn follow_opts(ctx: &CliCtx<'_>, timeout: Option<Duration>) -> FollowOptions {
    FollowOptions {
        non_interactive: ctx.opts.non_interactive,
        quiet: ctx.opts.quiet || ctx.opts.format == Format::Quiet,
        timeout,
        poll_interval_ms: 50,
    }
}

/// Opens a [`DaemonClient`] for `ctx`.
pub(crate) fn open_daemon(ctx: &CliCtx<'_>) -> CliResult<DaemonClient> {
    DaemonClient::open(&ctx.daemon)
}

/// Reads a View from `swd` (optionally requesting fresh telemetry via `max_age=0`).
pub(crate) fn read_view(
    client: &DaemonClient,
    name: &str,
    refresh: bool,
    extra: HashMap<String, String>,
) -> CliResult<ViewDocument> {
    let mut args = extra;
    if refresh {
        args.insert("max_age".to_owned(), "0".to_owned());
    }
    client.view_all_pages(name, &args)
}

/// Extracts the parsed JSON body from an [`OperationRecord`].
pub(crate) fn parse_operation_body(op: &OperationRecord) -> Value {
    serde_json::from_str(&op.body).unwrap_or_else(|_| {
        json!({
            "id": op.id,
            "state": op.state,
            "capability": op.capability,
            "terminal": op.terminal,
        })
    })
}

/// Extracts the `result` object from an [`OperationRecord`] body.
pub(crate) fn operation_result_value(op: &OperationRecord) -> Value {
    let doc = parse_operation_body(op);
    doc.get("result").cloned().unwrap_or(Value::Null)
}

/// Submits an intent and either returns immediately (`no_wait = true`) or follows it to
/// settlement with full F205 output hydration guaranteed.
pub(crate) fn submit_intent_cmd(
    ctx: &mut CliCtx<'_>,
    capability: &str,
    args: &Value,
    key: Option<&str>,
    no_wait: bool,
    timeout: Option<Duration>,
) -> CliResult<OperationRecord> {
    let client = open_daemon(ctx)?;
    let args_json = serde_json::to_string(args)
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", e.to_string()))?;
    if no_wait {
        let key_owned = key.map(str::to_owned).unwrap_or_else(new_intent_key);
        let sub = client.submit_intent(capability, &args_json, Some(&key_owned), None)?;
        if sub.outcome != Outcome::Accepted {
            return Err(submission_outcome_error(
                &key_owned,
                sub.outcome,
                sub.reason,
                sub.operation.as_ref(),
                sub.refusal.as_ref(),
            ));
        }
        let op = sub.operation.ok_or_else(|| {
            CliError::new(
                "SW_DAEMON_PROTOCOL",
                format!("accepted intent {key_owned} carried no operation record"),
            )
        })?;
        if !ctx.opts.quiet && ctx.opts.format != Format::Quiet {
            let verb = if sub.new_operation {
                "Accepted"
            } else {
                "Following"
            };
            let _ = writeln!(
                ctx.io.stderr,
                "{verb} {}: {capability} (key {key_owned})",
                op.id
            );
        }
        if op.terminal {
            let hydrated = client.hydrated_operation(&op.id)?;
            if hydrated.state != "succeeded" {
                return Err(operation_failure_error(&hydrated));
            }
            return Ok(hydrated);
        }
        return Ok(op);
    }

    let opts = follow_opts(ctx, timeout);
    let cancel = ctx.cancel.clone();
    client.submit_and_follow(
        capability,
        &args_json,
        key,
        None,
        opts,
        &mut ctx.io,
        &cancel,
    )
}

/// Submits a statically typed root Intent using [`sw_intent_types::TypedIntent::CAPABILITY`].
pub(crate) fn submit_typed_cmd<T: sw_intent_types::TypedIntent>(
    ctx: &mut CliCtx<'_>,
    args: &T,
    key: Option<&str>,
    no_wait: bool,
    timeout: Option<Duration>,
) -> CliResult<OperationRecord> {
    let value = serde_json::to_value(args)
        .map_err(|e| CliError::new("SW_ARGUMENTS_INVALID", e.to_string()))?;
    submit_intent_cmd(ctx, T::CAPABILITY, &value, key, no_wait, timeout)
}

/// Renders an [`OperationRecord`] in structured mode or calls `human` for table/text mode.
pub(crate) fn render_operation_outcome<F>(
    ctx: &mut CliCtx<'_>,
    op: &OperationRecord,
    human: F,
) -> CliResult<()>
where
    F: FnOnce(&mut CliCtx<'_>, &OperationRecord) -> CliResult<()>,
{
    if ctx.opts.format.is_structured() {
        let doc = parse_operation_body(op);
        return write_structured(ctx, &doc);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return write_line(&mut *ctx.io.stdout, &op.id);
    }
    if is_terminal_state(&op.state) && op.state != "succeeded" {
        return Err(operation_failure_error(op));
    }
    human(ctx, op)
}

/// Asks for interactive confirmation unless `yes` is set; fails cleanly when non-interactive.
pub(crate) fn confirm_destructive(
    ctx: &mut CliCtx<'_>,
    yes: bool,
    prompt: &str,
    hint: &str,
) -> CliResult<()> {
    if yes {
        return Ok(());
    }
    if ctx.opts.non_interactive || !ctx.io.interactive_stdin {
        return Err(CliError::new("SW_MACHINE_CONFIRMATION_REQUIRED", prompt).with_hint(hint));
    }
    write!(ctx.io.stderr, "{prompt} [y/N] ")
        .and_then(|()| ctx.io.stderr.flush())
        .map_err(|e| CliError::new("SW_IO", format!("prompt: {e}")))?;
    let mut line = String::new();
    let mut br = BufReader::new(&mut *ctx.io.stdin);
    br.read_line(&mut line)
        .map_err(|e| CliError::new("SW_IO", format!("read confirmation: {e}")))?;
    if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(CliError::new("SW_MACHINE_CANCELLED", "aborted by user"));
    }
    Ok(())
}

/// Splits `<machine>:<path>` remote syntax, returning `(Some(machine), path)` or `(None, raw)`.
/// Supports provider-qualified `<instance>/<machine>:<path>` while treating local paths
/// (`/abs`, `./rel`, `../rel`, Windows drive letters) as local.
pub(crate) fn parse_remote_path(raw: &str) -> (Option<&str>, &str) {
    let Some((left, right)) = raw.split_once(':') else {
        return (None, raw);
    };
    if left.is_empty()
        || left.starts_with('/')
        || left.starts_with("./")
        || left.starts_with("../")
        || left.contains('\\')
        || (left.len() == 1 && left.as_bytes()[0].is_ascii_alphabetic())
        || left.split('/').count() > 2
        || left.split('/').any(str::is_empty)
    {
        return (None, raw);
    }
    (Some(left), right)
}

/// Formats `value` or `"-"` when empty.
pub(crate) fn or_dash(value: &str) -> &str {
    if value.trim().is_empty() { "-" } else { value }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Command;

    #[test]
    fn parse_optional_duration_accepts_go_durations_and_integer_seconds() {
        let cmd = Command::new("t").arg(Arg::new("timeout").long("timeout"));
        let m1 = cmd.clone().get_matches_from(["t", "--timeout", "1m30s"]);
        assert_eq!(
            parse_optional_duration(&m1, "timeout").expect("1m30s"),
            Some(Duration::from_secs(90))
        );
        let m2 = cmd.clone().get_matches_from(["t", "--timeout", "45"]);
        assert_eq!(
            parse_optional_duration(&m2, "timeout").expect("45"),
            Some(Duration::from_secs(45))
        );
        let m3 = cmd.clone().get_matches_from(["t"]);
        assert_eq!(parse_optional_duration(&m3, "timeout").expect("none"), None);
        let m4 = cmd.get_matches_from(["t", "--timeout", "bad"]);
        assert!(parse_optional_duration(&m4, "timeout").is_err());
    }

    #[test]
    fn parse_remote_path_preserves_a_provider_qualified_machine() {
        assert_eq!(
            parse_remote_path("boat-android-emu/x:/tmp/a"),
            (Some("boat-android-emu/x"), "/tmp/a")
        );
    }

    #[test]
    fn parse_remote_path_distinguishes_local_and_remote() {
        assert_eq!(parse_remote_path("./local.txt"), (None, "./local.txt"));
        assert_eq!(parse_remote_path("/abs/path"), (None, "/abs/path"));
        assert_eq!(parse_remote_path("/abs/dir:file"), (None, "/abs/dir:file"));
        assert_eq!(parse_remote_path("./dir:file"), (None, "./dir:file"));
        assert_eq!(parse_remote_path("C:\\tmp\\file"), (None, "C:\\tmp\\file"));
        assert_eq!(
            parse_remote_path("boat/vm-1:/tmp/a.tgz"),
            (Some("boat/vm-1"), "/tmp/a.tgz")
        );
        assert_eq!(parse_remote_path("vm-1:app.apk"), (Some("vm-1"), "app.apk"));
    }
}
