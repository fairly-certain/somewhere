//! `sw config` (`show`, `get`, `set`, `explain`, `validate`, `schema`, `path`, `edit`, `reference`).

use std::io::Write;
use std::path::PathBuf;

use clap::{Arg, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Map, Value};
use sw_client_cli_core::config::{self, Options, Resolved, Setting, SkippedKey};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::process::CommandSpec;
use sw_client_cli_core::role::Role;
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{opt_str, write_line};

#[derive(Debug, Serialize)]
struct ConfigShowReport {
    files: Vec<String>,
    settings: Vec<Setting>,
}

#[derive(Debug, Serialize)]
struct ConfigValidationReport {
    valid: bool,
    files: Vec<String>,
    unknown: Vec<SkippedKey>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Builds the `config` command tree.
pub(crate) fn command() -> Command {
    Command::new("config")
        .about("Inspect, explain and validate Somewhere configuration without touching machines")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(Command::new("show").about("Show every resolved setting and its source"))
        .subcommand(
            Command::new("get")
                .about("Print the effective value of one setting")
                .arg(Arg::new("key").required(true).help("Setting key")),
        )
        .subcommand(
            Command::new("set")
                .about("Set a configuration key in the target config file")
                .arg(Arg::new("key").required(true).help("Dotted setting key"))
                .arg(
                    Arg::new("value")
                        .required(true)
                        .help("Value (JSON literal or plain string)"),
                ),
        )
        .subcommand(
            Command::new("explain")
                .about("Explain one setting: meaning, value, source, override and when a change applies")
                .arg(Arg::new("key").required(true).help("Setting key")),
        )
        .subcommand(
            Command::new("validate")
                .alias("check")
                .about("Check that the configuration files and environment resolve to a valid configuration"),
        )
        .subcommand(
            Command::new("schema")
                .about("Print the JSON Schema of the configuration file bundled with this build"),
        )
        .subcommand(
            Command::new("path")
                .about("Print the resolved configuration file path"),
        )
        .subcommand(
            Command::new("edit")
                .about("Open the configuration file in $EDITOR or $VISUAL"),
        )
        .subcommand(
            Command::new("reference")
                .about("Print the generated Markdown reference for every setting"),
        )
}

/// Dispatches `config <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("show", _)) => cmd_show(ctx),
        Some(("get", sub)) => cmd_get(ctx, req_key(sub)?),
        Some(("set", sub)) => {
            let key = req_key(sub)?;
            let raw = opt_str(sub, "value")
                .ok_or_else(|| CliError::new("SW_ARGUMENTS_INVALID", "value is required"))?;
            cmd_set(ctx, key, raw)
        }
        Some(("explain", sub)) => cmd_explain(ctx, req_key(sub)?),
        Some(("validate", _)) => cmd_validate(ctx),
        Some(("schema", _)) => cmd_schema(ctx),
        Some(("path", _)) => cmd_path(ctx),
        Some(("edit", _)) => cmd_edit(ctx),
        Some(("reference", _)) => cmd_reference(ctx),
        _ => Err(CliError::new(
            "SW_USAGE",
            "choose a config subcommand (show, get, set, explain, validate, schema, path, edit, reference)",
        )),
    }
}

fn req_key(m: &ArgMatches) -> CliResult<&str> {
    opt_str(m, "key")
        .ok_or_else(|| CliError::new("SW_ARGUMENTS_INVALID", "setting key is required"))
}

fn resolve_ctx(ctx: &CliCtx<'_>) -> CliResult<Resolved> {
    let explicit = ctx.opts.config_path.as_deref();
    let role = Some(ctx.opts.role);
    config::resolve(&Options {
        explicit_path: explicit,
        global_path: None,
        home_dir: None,
        role,
        lookup_env: None,
    })
}

fn target_config_path(ctx: &CliCtx<'_>) -> CliResult<PathBuf> {
    if let Some(p) = &ctx.opts.config_path {
        return Ok(p.clone());
    }
    let home = crate::helpers::user_home()?;
    Ok(config::global_path(&home))
}

fn cmd_show(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let resolved = resolve_ctx(ctx)?;
    let report = ConfigShowReport {
        files: resolved.files.clone(),
        settings: config::describe(&resolved),
    };
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &report);
    }
    let files_str = if report.files.is_empty() {
        "none".to_owned()
    } else {
        report.files.join(", ")
    };
    write_line(ctx.io.stdout, &format!("files: {files_str}"))?;
    let mut table = HumanTable::new(ctx.opts.no_color, ["KEY", "VALUE", "SOURCE"]);
    for s in &report.settings {
        table.add_row([s.key.clone(), s.display(), s.source.to_string()]);
    }
    table
        .render(ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn cmd_get(ctx: &mut CliCtx<'_>, key: &str) -> CliResult<()> {
    let resolved = resolve_ctx(ctx)?;
    let setting = config::explain(&resolved, key)?;
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &setting);
    }
    write_line(ctx.io.stdout, &setting.display())
}

fn cmd_set(ctx: &mut CliCtx<'_>, key: &str, raw_value: &str) -> CliResult<()> {
    if config::lookup(key).is_none() {
        return Err(config::unknown_key(key));
    }
    let parsed: Value =
        serde_json::from_str(raw_value).unwrap_or_else(|_| Value::String(raw_value.to_owned()));
    let path = target_config_path(ctx)?;
    let parts: Vec<&str> = key.split('.').collect();
    config::edit(&path, |root| {
        let mut cursor = root;
        for seg in &parts[..parts.len() - 1] {
            let entry = cursor
                .entry((*seg).to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if !entry.is_object() {
                *entry = Value::Object(Map::new());
            }
            let Some(next) = entry.as_object_mut() else {
                return Err(CliError::new(
                    "SW_CONFIG_EDIT",
                    format!("cannot descend into non-object key {seg}"),
                ));
            };
            cursor = next;
        }
        if let Some(leaf) = parts.last() {
            cursor.insert((*leaf).to_owned(), parsed.clone());
        }
        Ok(())
    })?;
    let report = serde_json::json!({
        "file": path.display().to_string(),
        "key": key,
        "value": parsed,
    });
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &report);
    }
    write_line(ctx.io.stdout, &format!("set {key} in {}", path.display()))
}

fn cmd_explain(ctx: &mut CliCtx<'_>, key: &str) -> CliResult<()> {
    let resolved = resolve_ctx(ctx)?;
    let setting = config::explain(&resolved, key)?;
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &setting);
    }
    render_explain(ctx.io.stdout, &setting)
}

fn render_explain(out: &mut dyn Write, s: &Setting) -> CliResult<()> {
    let mut table = HumanTable::new(true, ["", ""]);
    table.add_row([format!("{}:", s.key), s.display()]);
    table.add_row(["type:", &s.kind]);
    table.add_row(["source:", &s.source.to_string()]);
    table.add_row(["default:", &s.default]);
    let over = if s.environment.is_empty() {
        "none"
    } else {
        s.environment.as_str()
    };
    table.add_row(["override:", over]);
    table.add_row(["scope:", s.scope.as_str()]);
    table.add_row(["applies:", &s.applies]);
    if s.sensitive {
        table.add_row(["sensitive:", "yes; the value is never printed"]);
    }
    let mut buf = Vec::new();
    table
        .render(&mut buf)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    let text = String::from_utf8_lossy(&buf);
    for line in text.lines().skip(1) {
        write_line(out, line)?;
    }
    write_line(out, "")?;
    write_line(out, &s.description)
}

fn cmd_validate(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let res = resolve_ctx(ctx);
    let (valid, files, unknown, err_opt) = match res {
        Ok(resolved) => (true, resolved.files, resolved.unknown, None),
        Err(err) => (false, Vec::new(), Vec::new(), Some(err)),
    };
    let report = ConfigValidationReport {
        valid,
        files: files.clone(),
        unknown: unknown.clone(),
        warnings: Vec::new(),
        error: err_opt.as_ref().map(ToString::to_string),
    };
    if ctx.opts.format.is_structured() {
        encode(ctx.io.stdout, ctx.opts.format, &report)?;
        return match err_opt {
            Some(e) => Err(e),
            None => Ok(()),
        };
    }
    if let Some(e) = err_opt {
        return Err(e);
    }
    for skipped in &unknown {
        let _ = writeln!(ctx.io.stderr, "sw: {}", skipped.to_error());
    }
    let files_str = if files.is_empty() {
        "none".to_owned()
    } else {
        files.join(", ")
    };
    if ctx.opts.format == Format::Quiet {
        return Ok(());
    }
    write_line(
        ctx.io.stdout,
        &format!("configuration valid (files: {files_str})"),
    )
}

fn cmd_schema(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let bytes = config::schema()?;
    ctx.io
        .stdout
        .write_all(&bytes)
        .and_then(|()| ctx.io.stdout.write_all(b"\n"))
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn cmd_path(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let path = target_config_path(ctx)?;
    let path_str = path.display().to_string();
    if ctx.opts.format.is_structured() {
        return encode(
            ctx.io.stdout,
            ctx.opts.format,
            &serde_json::json!({ "path": path_str, "exists": path.exists() }),
        );
    }
    write_line(ctx.io.stdout, &path_str)
}

fn cmd_edit(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let path = target_config_path(ctx)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        sw_client_cli_core::fs::ensure_dir(parent, 0o700)?;
    }
    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "vi".to_owned());
    let spec = CommandSpec::new(editor).arg(path.as_os_str());
    let code = ctx.runner.run_interactive(&spec)?;
    if code != 0 {
        return Err(CliError::new(
            "SW_CONFIG_EDIT",
            format!("editor exited with status {code}"),
        ));
    }
    Ok(())
}

fn cmd_reference(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let md = config::reference_markdown();
    ctx.io
        .stdout
        .write_all(md.as_bytes())
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

/// Validates a configuration file path directly (helper for tests and callers).
#[allow(dead_code)]
pub(crate) fn validate_file(path: &std::path::Path, role: Role) -> CliResult<Resolved> {
    config::resolve(&Options {
        explicit_path: Some(path),
        global_path: None,
        home_dir: None,
        role: Some(role),
        lookup_env: Some(&|_| None),
    })
}
