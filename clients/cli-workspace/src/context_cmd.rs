//! `sw context` command: `list`, `show`/`status`, `use`, `create`, `remove`, `map`, `unmap`,
//! `current`, `clear`.

use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::config::{
    clear_active_context, edit, global_path, read_active_context, valid_context_name,
    write_active_context,
};
use sw_client_cli_core::context::{
    CliCtx, canonical_dir, config_error_to_cli, resolve_context_at_dir,
};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{emit_structured_or, open_daemon, opt_str, writeln_out};

#[derive(Debug, Clone, Serialize)]
struct ContextListRow {
    name: String,
    active: bool,
    default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    directory: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    directories: Vec<String>,
    vpn_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blueprint: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    providers: Vec<String>,
}

/// Builds the `sw context` clap command.
pub fn command() -> Command {
    Command::new("context")
        .about("List, switch, create, remove, map, and inspect Somewhere workspace contexts")
        .subcommand_required(true)
        .subcommand(
            Command::new("list")
                .alias("ls")
                .about("List configured workspace contexts"),
        )
        .subcommand(
            Command::new("show")
                .alias("status")
                .about("Show the resolved active context and boundaries"),
        )
        .subcommand(Command::new("current").about("Print the active context name"))
        .subcommand(Command::new("clear").about("Clear the persisted active-context override"))
        .subcommand(
            Command::new("use")
                .about("Persist the active workspace context")
                .arg(Arg::new("name").required(true)),
        )
        .subcommand(
            Command::new("create")
                .about("Add a new workspace context to config.toml")
                .arg(Arg::new("name").required(true))
                .arg(Arg::new("blueprint").long("blueprint"))
                .arg(Arg::new("directory").long("directory"))
                .arg(Arg::new("vpn-mode").long("vpn-mode"))
                .arg(Arg::new("vpn-profile").long("vpn-profile"))
                .arg(
                    Arg::new("provider")
                        .long("provider")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("destination")
                        .long("destination")
                        .action(ArgAction::Append),
                )
                .arg(Arg::new("accounts-namespace").long("accounts-namespace"))
                .arg(Arg::new("bundles-lock").long("bundles-lock"))
                .arg(Arg::new("workspace-dir").long("workspace-dir"))
                .arg(
                    Arg::new("default")
                        .long("default")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("remove")
                .alias("rm")
                .about("Remove a workspace context from config.toml")
                .arg(Arg::new("name").required(true)),
        )
        .subcommand(
            Command::new("map")
                .about("Bind a directory prefix to a context")
                .arg(Arg::new("name").required(true))
                .arg(Arg::new("directory").required(true)),
        )
        .subcommand(
            Command::new("unmap")
                .about("Remove a directory binding from a context")
                .arg(Arg::new("directory").required(true)),
        )
}

/// Dispatches `sw context <subcommand>`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((sub, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify a context subcommand"));
    };
    let (config_path, config_dir) = resolve_config_paths(ctx)?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match sub {
        "list" => run_list(ctx, &config_path, &config_dir, &cwd),
        "show" => run_show(ctx, &config_path, &config_dir, &cwd),
        "current" => run_current(ctx, &config_path, &config_dir, &cwd),
        "clear" => run_clear(ctx, &config_dir),
        "use" => run_use(ctx, &config_path, &config_dir, sub_m),
        "create" => run_create(ctx, &config_path, sub_m),
        "remove" => run_remove(ctx, &config_path, sub_m),
        "map" => run_map(ctx, &config_path, sub_m),
        "unmap" => run_unmap(ctx, &config_path, sub_m),
        other => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown context subcommand {other:?}"),
        )),
    }
}

fn resolve_config_paths(ctx: &CliCtx<'_>) -> CliResult<(PathBuf, PathBuf)> {
    if let Some(explicit) = &ctx.opts.config_path {
        let dir = explicit
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        return Ok((explicit.clone(), dir));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| CliError::new("SW_HOME_UNAVAILABLE", "cannot determine user home"))?;
    let cfg = global_path(&home);
    let dir = cfg
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(sw_client_cli_core::context::default_config_dir);
    Ok((cfg, dir))
}

fn read_raw_config_doc(config_path: &Path) -> CliResult<Value> {
    let text = match std::fs::read_to_string(config_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Value::Object(serde_json::Map::new()));
        }
        Err(e) => {
            return Err(CliError::new(
                "SW_CONFIG_READ_FAILED",
                format!("cannot read configuration {}: {e}", config_path.display()),
            ));
        }
    };
    let ext = config_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("json") => serde_json::from_str::<Value>(&text).map_err(|e| {
            CliError::new(
                "SW_CONFIG_INVALID",
                format!(
                    "cannot parse JSON configuration {}: {e}",
                    config_path.display()
                ),
            )
        }),
        _ => sw_client_cli_core::config::parse_document_value(config_path, &text),
    }
}

fn active_name(
    ctx: &CliCtx<'_>,
    config_path: &Path,
    config_dir: &Path,
    cwd: &Path,
) -> CliResult<String> {
    let active_file = config_dir.join(sw_client_cli_core::config::ACTIVE_CONTEXT_FILE);
    let env_ctx = std::env::var("SOMEWHERE_CONTEXT").ok();
    resolve_context_at_dir(
        ctx.opts.context_name.as_deref().unwrap_or(""),
        env_ctx.as_deref(),
        cwd,
        Some(config_path),
        &active_file,
    )
}

fn run_list(
    ctx: &mut CliCtx<'_>,
    config_path: &Path,
    config_dir: &Path,
    cwd: &Path,
) -> CliResult<()> {
    let doc = read_raw_config_doc(config_path)?;
    let active = active_name(ctx, config_path, config_dir, cwd)?;
    let default_ctx = doc
        .get("default_context")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut rows = Vec::new();
    if let Some(contexts) = doc.get("contexts").and_then(Value::as_object) {
        let mut names: Vec<&String> = contexts.keys().collect();
        names.sort();
        for name in names {
            let c = &contexts[name];
            rows.push(ContextListRow {
                name: name.clone(),
                active: name == &active,
                default: name == default_ctx,
                directory: c
                    .get("directory")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                directories: c
                    .get("directories")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                vpn_mode: c
                    .get("vpn")
                    .and_then(|v| v.get("mode"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("none")
                    .to_owned(),
                vpn_profile: c
                    .get("vpn")
                    .and_then(|v| v.get("profile"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                blueprint: c
                    .get("blueprint")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                providers: c
                    .get("providers")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            });
        }
    }
    emit_structured_or(ctx, &rows, |ctx| {
        if rows.is_empty() {
            return writeln_out(
                ctx,
                &format!(
                    "No contexts defined in {} (active: {active})",
                    config_path.display()
                ),
            );
        }
        let mut table = HumanTable::new(
            ctx.opts.no_color,
            ["ACTIVE", "NAME", "VPN", "PROVIDERS", "DIRECTORY"],
        );
        for row in &rows {
            let marker = if row.active { "*" } else { "" };
            let prov = if row.providers.is_empty() {
                "any".to_owned()
            } else {
                row.providers.join(",")
            };
            let dir = row.directory.as_deref().unwrap_or("");
            table.add_row([
                marker,
                row.name.as_str(),
                row.vpn_mode.as_str(),
                prov.as_str(),
                dir,
            ]);
        }
        table
            .render(ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))
    })
}

fn run_show(
    ctx: &mut CliCtx<'_>,
    config_path: &Path,
    config_dir: &Path,
    cwd: &Path,
) -> CliResult<()> {
    let active_file = config_dir.join(sw_client_cli_core::config::ACTIVE_CONTEXT_FILE);
    let env_ctx = std::env::var("SOMEWHERE_CONTEXT").ok();
    let binding = sw_client_cli_core::context::resolve_context_binding_at_dir(
        ctx.opts.context_name.as_deref().unwrap_or(""),
        env_ctx.as_deref(),
        cwd,
        Some(config_path),
        &active_file,
    )
    .map_err(config_error_to_cli)?;
    let active = binding.name.clone();
    let source = binding.source.as_str();
    let doc = read_raw_config_doc(config_path)?;
    let cfg_obj = doc
        .get("contexts")
        .and_then(Value::as_object)
        .and_then(|m| m.get(&active))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let payload = json!({
        "name": active,
        "source": source,
        "config_path": config_path.display().to_string(),
        "active_file": read_active_context(config_dir).ok().flatten(),
        "context": cfg_obj,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("context: {active}"))?;
        writeln_out(ctx, &format!("source: {source}"))?;
        writeln_out(ctx, &format!("config: {}", config_path.display()))
    })
}

fn run_current(
    ctx: &mut CliCtx<'_>,
    config_path: &Path,
    config_dir: &Path,
    cwd: &Path,
) -> CliResult<()> {
    let active = active_name(ctx, config_path, config_dir, cwd)?;
    let payload = json!({ "context": active });
    emit_structured_or(ctx, &payload, |ctx| writeln_out(ctx, &active))
}

fn run_clear(ctx: &mut CliCtx<'_>, config_dir: &Path) -> CliResult<()> {
    clear_active_context(config_dir)?;
    let payload = json!({ "cleared": true, "config_dir": config_dir.display().to_string() });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, "Cleared active context override")
    })
}

fn run_use(
    ctx: &mut CliCtx<'_>,
    config_path: &Path,
    config_dir: &Path,
    matches: &ArgMatches,
) -> CliResult<()> {
    let name = matches
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if !valid_context_name(name) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("invalid context name {name:?} (must match ^[a-z][a-z0-9-]{{0,62}}$)"),
        ));
    }
    let doc = read_raw_config_doc(config_path)?;
    if let Some(contexts) = doc.get("contexts").and_then(Value::as_object)
        && !contexts.is_empty()
        && !contexts.contains_key(name)
    {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!(
                "context {name:?} is not defined in {}",
                config_path.display()
            ),
        ));
    }
    let written = write_active_context(config_dir, name)?;
    refresh_daemon_contexts_best_effort(ctx);
    let payload = json!({ "context": name, "path": written.display().to_string() });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(
            ctx,
            &format!("Active context set to {name} ({})", written.display()),
        )
    })
}

fn run_create(ctx: &mut CliCtx<'_>, config_path: &Path, matches: &ArgMatches) -> CliResult<()> {
    let name = matches
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if !valid_context_name(name) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("invalid context name {name:?} (must match ^[a-z][a-z0-9-]{{0,62}}$)"),
        ));
    }
    let mut entry = serde_json::Map::new();
    if let Some(v) = opt_str(matches, "blueprint") {
        entry.insert("blueprint".to_owned(), json!(v));
    }
    if let Some(v) = opt_str(matches, "directory") {
        entry.insert("directory".to_owned(), json!(v));
    }
    if let Some(v) = opt_str(matches, "accounts-namespace") {
        entry.insert("accounts_namespace".to_owned(), json!(v));
    }
    if let Some(v) = opt_str(matches, "bundles-lock") {
        entry.insert("bundles_lock".to_owned(), json!(v));
    }
    if let Some(v) = opt_str(matches, "workspace-dir") {
        entry.insert("workspace_dir".to_owned(), json!(v));
    }
    let vpn_mode = opt_str(matches, "vpn-mode");
    let vpn_profile = opt_str(matches, "vpn-profile");
    if vpn_mode.is_some() || vpn_profile.is_some() {
        let mut vpn = serde_json::Map::new();
        if let Some(m) = vpn_mode {
            vpn.insert("mode".to_owned(), json!(m));
        }
        if let Some(p) = vpn_profile {
            vpn.insert("profile".to_owned(), json!(p));
        }
        entry.insert("vpn".to_owned(), Value::Object(vpn));
    }
    if let Some(provs) = matches.get_many::<String>("provider") {
        entry.insert("providers".to_owned(), json!(provs.collect::<Vec<_>>()));
    }
    if let Some(dests) = matches.get_many::<String>("destination") {
        entry.insert("destinations".to_owned(), json!(dests.collect::<Vec<_>>()));
    }
    let set_default = matches.get_flag("default");
    let name_owned = name.to_owned();
    let entry_val = Value::Object(entry.clone());
    edit(config_path, move |root| {
        if !root.get("contexts").is_some_and(Value::is_object) {
            root.insert("contexts".to_owned(), json!({}));
        }
        if let Some(contexts) = root.get_mut("contexts").and_then(Value::as_object_mut) {
            if contexts.contains_key(&name_owned) {
                return Err(CliError::new(
                    "SW_CONFIG_VALIDATION_FAILED",
                    format!("context {name_owned:?} already exists"),
                ));
            }
            contexts.insert(name_owned.clone(), entry_val.clone());
        }
        if set_default {
            root.insert("default_context".to_owned(), json!(name_owned));
        }
        Ok(())
    })?;
    refresh_daemon_contexts_best_effort(ctx);
    let payload = json!({
        "name": name,
        "config_path": config_path.display().to_string(),
        "default": set_default,
        "context": Value::Object(entry),
    });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(
            ctx,
            &format!("Created context {name} in {}", config_path.display()),
        )
    })
}

fn run_remove(ctx: &mut CliCtx<'_>, config_path: &Path, matches: &ArgMatches) -> CliResult<()> {
    let name = matches
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let name_owned = name.to_owned();
    edit(config_path, move |root| {
        let Some(contexts) = root.get_mut("contexts").and_then(Value::as_object_mut) else {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                format!("context {name_owned:?} does not exist"),
            ));
        };
        if contexts.remove(&name_owned).is_none() {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                format!("context {name_owned:?} does not exist"),
            ));
        }
        Ok(())
    })?;
    refresh_daemon_contexts_best_effort(ctx);
    let payload = json!({ "removed": name, "config_path": config_path.display().to_string() });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("Removed context {name}"))
    })
}

fn run_map(ctx: &mut CliCtx<'_>, config_path: &Path, matches: &ArgMatches) -> CliResult<()> {
    let name = matches
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let dir = matches
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let canon = canonical_dir(Path::new(dir)).display().to_string();
    let name_owned = name.to_owned();
    let canon_owned = canon.clone();
    edit(config_path, move |root| {
        if !root.get("contexts").is_some_and(Value::is_object) {
            root.insert("contexts".to_owned(), json!({}));
        }
        if let Some(contexts) = root.get_mut("contexts").and_then(Value::as_object_mut) {
            let entry = contexts
                .entry(name_owned.clone())
                .or_insert_with(|| json!({}));
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("directory".to_owned(), json!(canon_owned));
            }
        }
        Ok(())
    })?;
    let payload = json!({ "context": name, "directory": canon });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("Mapped {canon} -> {name}"))
    })
}

fn run_unmap(ctx: &mut CliCtx<'_>, config_path: &Path, matches: &ArgMatches) -> CliResult<()> {
    let dir = matches
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let canon = canonical_dir(Path::new(dir)).display().to_string();
    let canon_owned = canon.clone();
    edit(config_path, move |root| {
        if let Some(contexts) = root.get_mut("contexts").and_then(Value::as_object_mut) {
            for (_, val) in contexts.iter_mut() {
                if let Some(obj) = val.as_object_mut() {
                    if obj.get("directory").and_then(Value::as_str) == Some(canon_owned.as_str()) {
                        obj.remove("directory");
                    }
                    if let Some(arr) = obj.get_mut("directories").and_then(Value::as_array_mut) {
                        arr.retain(|v| v.as_str() != Some(canon_owned.as_str()));
                    }
                }
            }
        }
        Ok(())
    })?;
    let payload = json!({ "unmapped": canon });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("Unmapped {canon}"))
    })
}

fn refresh_daemon_contexts_best_effort(ctx: &CliCtx<'_>) {
    if !ctx.daemon.socket.exists() {
        return;
    }
    if let Ok(client) = open_daemon(ctx) {
        let fast = client.with_timeout(std::time::Duration::from_secs(3));
        let _ = fast.submit_intent(sw_names::HOST_CONTEXTS_OBSERVE_V1, "{}", None, None);
    }
}
