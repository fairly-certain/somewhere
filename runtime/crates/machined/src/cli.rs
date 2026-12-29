//! CLI entrypoint, global option parsing, and top-level command dispatch.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Result, bail};
use clap::ArgMatches;
use sw_machined_core::fs::read_regular_bounded;
use sw_machined_core::protocol::MAX_MESSAGE_SIZE;

use crate::cmd_tree::build_root_command;
use crate::output::{OutputFormat, VersionInfo, write_line, write_structured};
use crate::{dispatch_base, dispatch_internal, dispatch_runtime, dispatch_storage};

/// Error carrying a process exit code (`2` for usage errors, `1` for runtime errors).
#[derive(Debug)]
pub(crate) struct CliError {
    pub(crate) source: anyhow::Error,
    pub(crate) exit_code: u8,
    pub(crate) quiet: bool,
}

impl CliError {
    pub(crate) fn runtime(source: anyhow::Error) -> Self {
        Self {
            source,
            exit_code: 1,
            quiet: false,
        }
    }

    pub(crate) fn usage(source: anyhow::Error) -> Self {
        Self {
            source,
            exit_code: 2,
            quiet: false,
        }
    }
}

/// Shared execution context passed to every command handler.
pub(crate) struct Ctx<'a> {
    pub(crate) format: OutputFormat,
    pub(crate) config_path: Option<String>,
    pub(crate) backend: Option<String>,
    pub(crate) stdin: &'a mut dyn Read,
    pub(crate) stdout: &'a mut dyn Write,
}

/// Parses `args` and runs the selected `sw-machined` command.
pub(crate) fn run<I, T, R, W1, W2>(
    args: I,
    mut stdin: R,
    mut stdout: W1,
    _stderr: W2,
) -> std::result::Result<(), CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    R: Read,
    W1: Write,
    W2: Write,
{
    let cmd = build_root_command();
    let matches = match cmd.try_get_matches_from(args) {
        Ok(m) => m,
        Err(err) => {
            use clap::error::ErrorKind;
            let code = match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = stdout.write_all(err.to_string().as_bytes());
                    return Ok(());
                }
                _ => 2,
            };
            return Err(CliError {
                source: anyhow::Error::new(err),
                exit_code: code,
                quiet: false,
            });
        }
    };

    let format_raw = matches
        .get_one::<String>("output")
        .map_or("table", String::as_str);
    let format = format_raw
        .parse::<OutputFormat>()
        .map_err(CliError::usage)?;

    let mut ctx = Ctx {
        format,
        config_path: matches.get_one::<String>("config").cloned(),
        backend: matches.get_one::<String>("backend").cloned(),
        stdin: &mut stdin,
        stdout: &mut stdout,
    };

    dispatch_root(&matches, &mut ctx).map_err(CliError::runtime)
}

fn dispatch_root(matches: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    match matches.subcommand() {
        Some(("version", _)) => cmd_version(ctx),
        Some(("host", sub)) => match sub.subcommand() {
            Some(("runtime", rt)) => dispatch_runtime_group(rt, ctx),
            Some(("setup", setup)) => dispatch_runtime::cmd_host_setup(setup, ctx),
            _ => bail!("missing host subcommand"),
        },
        Some(("machine", sub)) => match sub.subcommand() {
            Some(("base", base)) => dispatch_runtime::cmd_machine_base(base, ctx),
            _ => bail!("missing machine subcommand"),
        },
        Some(("internal", internal)) => dispatch_internal::dispatch(internal, ctx),
        _ => bail!("missing command"),
    }
}

fn dispatch_runtime_group(rt: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<()> {
    let Some((name, sub)) = rt.subcommand() else {
        bail!("missing host runtime subcommand");
    };
    if dispatch_runtime::try_dispatch(name, sub, ctx)? {
        return Ok(());
    }
    if dispatch_storage::try_dispatch(name, sub, ctx)? {
        return Ok(());
    }
    if dispatch_base::try_dispatch(name, sub, ctx)? {
        return Ok(());
    }
    bail!("unknown host runtime subcommand: {name}")
}

fn cmd_version(ctx: &mut Ctx<'_>) -> Result<()> {
    let info = VersionInfo::current();
    match ctx.format {
        OutputFormat::Json | OutputFormat::Yaml => write_structured(ctx.stdout, ctx.format, &info),
        OutputFormat::Quiet => write_line(ctx.stdout, &info.version),
        OutputFormat::Table => write_line(
            ctx.stdout,
            &format!(
                "sw-machined {} (commit: {}, built: {}, {}/{}, {})",
                info.version, info.commit, info.build_date, info.os, info.arch, info.go_version
            ),
        ),
    }
}

/// Reads the `--socket` flag (defaulting to `DEFAULT_SOCKET`).
pub(crate) fn socket_of(m: &ArgMatches) -> &str {
    m.get_one::<String>("socket")
        .map_or(sw_machined_core::protocol::DEFAULT_SOCKET, String::as_str)
}

/// Reads `--input` JSON body from a file or `-` (stdin), or returns `{}` if omitted.
pub(crate) fn read_json_body(m: &ArgMatches, stdin: &mut dyn Read) -> Result<serde_json::Value> {
    let mut value = match m.get_one::<String>("input").map(String::as_str) {
        None => serde_json::json!({}),
        Some("-") => {
            let mut buf = Vec::new();
            stdin
                .take((MAX_MESSAGE_SIZE as u64).saturating_add(1))
                .read_to_end(&mut buf)?;
            if buf.len() > MAX_MESSAGE_SIZE {
                bail!("input JSON exceeds {} byte limit", MAX_MESSAGE_SIZE);
            }
            if buf.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_slice(&buf)?
            }
        }
        Some(path) => {
            let buf = read_regular_bounded(Path::new(path), MAX_MESSAGE_SIZE)?;
            serde_json::from_slice(&buf)?
        }
    };
    if let Some(req_id) = m.try_get_one::<String>("request-id").ok().flatten()
        && let Some(obj) = value.as_object_mut()
    {
        obj.insert(
            "request_id".to_owned(),
            serde_json::Value::String(req_id.clone()),
        );
    }
    Ok(value)
}

/// Issues a `GET` request and renders the JSON response according to `ctx.format`.
pub(crate) fn get_and_print(socket: &str, endpoint: &str, ctx: &mut Ctx<'_>) -> Result<()> {
    let client = sw_machined_core::client::Client::new(socket);
    let value: serde_json::Value = client.get_json(endpoint)?;
    write_structured(ctx.stdout, ctx.format, &value)
}

/// Issues a `POST` request with `body` and renders the JSON response according to `ctx.format`.
pub(crate) fn post_and_print(
    socket: &str,
    endpoint: &str,
    body: &serde_json::Value,
    ctx: &mut Ctx<'_>,
) -> Result<()> {
    let client = sw_machined_core::client::Client::new(socket);
    let value: serde_json::Value = client.post_json(endpoint, body)?;
    write_structured(ctx.stdout, ctx.format, &value)
}
