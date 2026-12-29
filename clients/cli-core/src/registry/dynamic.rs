//! Dynamic `clap::Command` construction from registry entries and execution dispatch.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, OnceLock};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Map, Value};

use super::{
    RegistryEntry, derive_command_path, is_suppressed_dynamic_capability, select_highest_versions,
};
use crate::context::CliCtx;
use crate::daemon::{DaemonClient, FollowOptions, is_valid_intent_key, new_intent_key};
use crate::error::{CliError, CliResult};
use crate::output::{Format, encode};
use crate::table::HumanTable;

/// Flag names reserved by global flags and dynamic-command control flags.
pub const RESERVED_FLAG_NAMES: &[&str] = &[
    "config",
    "context",
    "backend",
    "output",
    "quiet",
    "non-interactive",
    "verbose",
    "no-color",
    "input",
    "key",
    "no-wait",
    "help",
];

#[derive(Default)]
pub(super) struct CommandNode {
    pub(super) leaf: Option<RegistryEntry>,
    pub(super) children: BTreeMap<String, CommandNode>,
}

pub(super) fn build_entry_tree(
    entries: &[RegistryEntry],
    static_names: Option<&HashSet<String>>,
) -> BTreeMap<String, CommandNode> {
    let mut selected = select_highest_versions(entries);
    selected.sort_by(|a, b| a.capability.cmp(&b.capability));

    let mut roots: BTreeMap<String, CommandNode> = BTreeMap::new();
    for entry in selected {
        if is_suppressed_dynamic_capability(&entry) {
            continue;
        }
        let path = derive_command_path(&entry);
        let Some(first) = path.first() else {
            continue;
        };
        if let Some(statics) = static_names
            && (statics.contains(first) || statics.contains(&path.join(" ")))
        {
            continue;
        }
        let mut node = roots.entry(first.clone()).or_default();
        for seg in &path[1..] {
            node = node.children.entry(seg.clone()).or_default();
        }
        if node.leaf.is_none() {
            node.leaf = Some(entry);
        }
    }
    roots
}

/// Builds owned `clap::Command` trees for dynamic registry entries, skipping suppressed
/// entries and any top-level or path colliding with `static_names`.
pub fn build_dynamic_commands(
    entries: &[RegistryEntry],
    static_names: &HashSet<String>,
) -> Vec<Command> {
    build_entry_tree(entries, Some(static_names))
        .into_iter()
        .map(|(name, node)| build_node(name, node))
        .collect()
}

/// Interns a dynamic command/flag name for `clap` (whose workspace feature set omits `string`).
/// Deduplicated so repeated registry mounts allocate each unique name at most once.
pub(super) fn intern_clap_str(value: String) -> &'static str {
    static INTERNED: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut set = INTERNED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = set.get(value.as_str()) {
        return existing;
    }
    let leaked: &'static str = Box::leak(value.into_boxed_str());
    set.insert(leaked);
    leaked
}

fn build_node(name: String, node: CommandNode) -> Command {
    if node.children.is_empty()
        && let Some(entry) = node.leaf
    {
        return build_leaf_command(name, &entry);
    }
    let mut cmd = Command::new(intern_clap_str(name.clone()))
        .about(format!("Commands for {name}"))
        .arg_required_else_help(node.leaf.is_none());
    if let Some(entry) = node.leaf {
        let leaf = build_leaf_command(name, &entry);
        cmd = leaf;
    }
    for (child_name, child_node) in node.children {
        cmd = cmd.subcommand(build_node(child_name, child_node));
    }
    cmd
}

pub(super) fn build_leaf_command(leaf_name: String, entry: &RegistryEntry) -> Command {
    let props = schema_properties(entry.schema.as_ref());
    let required = schema_required_set(entry.schema.as_ref());
    let pos_set: HashSet<&str> = entry.positional.iter().map(String::as_str).collect();

    let mut long_parts = Vec::new();
    if !entry.summary.is_empty() {
        long_parts.push(entry.summary.clone());
    }
    if let Some(u) = entry.use_when.as_deref().filter(|s| !s.is_empty()) {
        long_parts.push(format!("Use when: {u}"));
    }
    if let Some(a) = entry.avoid_when.as_deref().filter(|s| !s.is_empty()) {
        long_parts.push(format!("Avoid when: {a}"));
    }
    long_parts.push(format!(
        "Capability: {} ({})",
        entry.capability, entry.effect
    ));

    let short = if entry.summary.is_empty() {
        entry.capability.clone()
    } else {
        entry.summary.clone()
    };

    let mut cmd = Command::new(intern_clap_str(leaf_name))
        .about(short)
        .long_about(long_parts.join("\n\n"))
        .arg(
            Arg::new("input")
                .long("input")
                .value_name("JSON")
                .help("Full JSON object payload (inline JSON or @file.json)"),
        )
        .arg(
            Arg::new("key")
                .long("key")
                .value_name("KEY")
                .help("Explicit Intent key; repeating it reads the same Operation"),
        )
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue)
                .help("Submit the Intent and print the Operation without waiting"),
        );

    for pos in &entry.positional {
        let mut arg = Arg::new(intern_clap_str(pos.clone()))
            .value_name(intern_clap_str(pos.to_ascii_uppercase()))
            .required(false);
        if required.contains(pos.as_str()) {
            arg = arg.help(format!("{pos} [required unless passed via --input]"));
        }
        cmd = cmd.arg(arg);
    }

    let mut used: HashSet<String> = RESERVED_FLAG_NAMES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    for pos in &entry.positional {
        used.insert(pos.clone());
    }

    let mut prop_names: Vec<String> = props
        .map(|m| {
            m.keys()
                .filter(|k| !pos_set.contains(k.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    prop_names.sort();

    for prop_name in prop_names {
        let prop_schema = props.and_then(|m| m.get(&prop_name));
        let ptype = property_type(prop_schema);
        let desc = property_description(prop_schema, required.contains(prop_name.as_str()));
        let needs_json_suffix = !matches!(ptype, "boolean" | "integer" | "number" | "string")
            && !(ptype == "array"
                && matches!(
                    property_type(prop_schema.and_then(|p| p.get("items"))),
                    "string" | "integer" | "number" | "boolean"
                ));
        let flag_name = allocate_flag_name(&mut used, &prop_name, needs_json_suffix);
        let arg_id = intern_clap_str(format!("prop:{prop_name}"));
        let mut arg = Arg::new(arg_id).long(intern_clap_str(flag_name)).help(desc);
        if ptype == "boolean" {
            arg = arg.action(ArgAction::SetTrue);
        } else if ptype == "array" && !needs_json_suffix {
            arg = arg.action(ArgAction::Append).value_name("VALUE");
        } else {
            arg = arg.value_name(if needs_json_suffix { "JSON" } else { "VALUE" });
        }
        cmd = cmd.arg(arg);
    }

    cmd
}

/// Collects JSON arguments for a dynamic capability from `--input`, positionals, and flags.
pub fn collect_dynamic_arguments(entry: &RegistryEntry, matches: &ArgMatches) -> CliResult<Value> {
    let props = schema_properties(entry.schema.as_ref());
    let mut out = Map::new();

    if let Some(input_spec) = matches.get_one::<String>("input") {
        let loaded = load_json_object_input(input_spec)?;
        for (k, v) in loaded {
            out.insert(k, v);
        }
    }

    for pos in &entry.positional {
        if let Some(raw) = matches.get_one::<String>(pos) {
            let ptype = property_type(props.and_then(|m| m.get(pos)));
            out.insert(pos.clone(), parse_scalar(pos, ptype, raw)?);
        }
    }

    if let Some(prop_map) = props {
        let pos_set: HashSet<&str> = entry.positional.iter().map(String::as_str).collect();
        for (name, prop_schema) in prop_map {
            if pos_set.contains(name.as_str()) {
                continue;
            }
            let arg_id = format!("prop:{name}");
            let Some(src) = matches.value_source(&arg_id) else {
                continue;
            };
            if src != clap::parser::ValueSource::CommandLine {
                continue;
            }
            let ptype = property_type(Some(prop_schema));
            if ptype == "boolean" {
                out.insert(name.clone(), Value::Bool(matches.get_flag(&arg_id)));
            } else if ptype == "array" {
                let item_type = property_type(prop_schema.get("items"));
                if matches!(item_type, "string" | "integer" | "number" | "boolean") {
                    let items: Vec<String> = matches
                        .get_many::<String>(&arg_id)
                        .map(|vals| vals.cloned().collect())
                        .unwrap_or_default();
                    let mut parsed = Vec::with_capacity(items.len());
                    for item in &items {
                        parsed.push(parse_scalar(name, item_type, item)?);
                    }
                    out.insert(name.clone(), Value::Array(parsed));
                } else if let Some(raw) = matches.get_one::<String>(&arg_id) {
                    out.insert(name.clone(), parse_json_value(name, raw)?);
                }
            } else if matches!(ptype, "integer" | "number" | "string") {
                if let Some(raw) = matches.get_one::<String>(&arg_id) {
                    out.insert(name.clone(), parse_scalar(name, ptype, raw)?);
                }
            } else if let Some(raw) = matches.get_one::<String>(&arg_id) {
                out.insert(name.clone(), parse_json_value(name, raw)?);
            }
        }
    }

    Ok(Value::Object(out))
}

/// Executes a dynamically mounted registry capability via `DaemonClient`.
pub fn run_dynamic_capability(
    ctx: &mut CliCtx<'_>,
    entry: &RegistryEntry,
    matches: &ArgMatches,
) -> CliResult<()> {
    let args = collect_dynamic_arguments(entry, matches)?;
    let args_json = serde_json::to_string(&args)
        .map_err(|e| CliError::new("SW_INPUT_INVALID", e.to_string()))?;

    let key = match matches.get_one::<String>("key").map(String::as_str) {
        Some(k) if !k.is_empty() => {
            if !is_valid_intent_key(k) {
                return Err(CliError::new(
                    "SW_INTENT_KEY",
                    "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit",
                ));
            }
            k.to_owned()
        }
        _ => new_intent_key(),
    };

    let no_wait = matches
        .try_get_one::<bool>("no-wait")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);

    let client = DaemonClient::open(&ctx.daemon)?;
    let active_ctx = ctx.daemon.effective_context().to_owned();
    let ctx_arg = (active_ctx != "default").then_some(active_ctx.as_str());

    if no_wait {
        let sub = client.submit_intent(&entry.capability, &args_json, Some(&key), ctx_arg)?;
        if sub.outcome != sw_client_core::Outcome::Accepted {
            return Err(crate::daemon::submission_outcome_error(
                &key,
                sub.outcome,
                sub.reason,
                sub.operation.as_ref(),
                sub.refusal.as_ref(),
            ));
        }
        let op = sub.operation.ok_or_else(|| {
            CliError::new(
                "SW_DAEMON_PROTOCOL",
                "accepted intent returned no operation",
            )
        })?;
        let val: Value = serde_json::from_str(&op.body).unwrap_or(Value::Null);
        return render_value(ctx, entry, &val);
    }

    let opts = FollowOptions {
        non_interactive: ctx.opts.non_interactive,
        quiet: ctx.opts.quiet || ctx.opts.format == Format::Quiet,
        timeout: None,
        poll_interval_ms: 50,
    };
    let settled = client.submit_and_follow(
        &entry.capability,
        &args_json,
        Some(&key),
        ctx_arg,
        opts,
        &mut ctx.io,
        &ctx.cancel,
    )?;

    if matches!(ctx.opts.format, Format::Quiet | Format::Jsonl) {
        return Ok(());
    }
    let body: Value = serde_json::from_str(&settled.body).unwrap_or(Value::Null);
    let payload = body.get("result").unwrap_or(&body);
    render_value(ctx, entry, payload)
}

fn render_value(ctx: &mut CliCtx<'_>, entry: &RegistryEntry, value: &Value) -> CliResult<()> {
    if ctx.opts.format.is_structured() {
        return encode(&mut *ctx.io.stdout, ctx.opts.format, value);
    }
    if ctx.opts.format == Format::Quiet {
        return Ok(());
    }
    if let Some(summary) = value
        .get("summary")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        writeln!(ctx.io.stdout, "{summary}")
            .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))?;
        return Ok(());
    }
    if let Some(obj) = value.as_object() {
        if !entry.columns.is_empty()
            && let Some(rows) = find_row_slice(obj)
        {
            let mut table = HumanTable::new(
                ctx.opts.no_color,
                entry.columns.iter().map(|c| c.to_ascii_uppercase()),
            );
            for row in rows {
                let cells: Vec<String> = entry
                    .columns
                    .iter()
                    .map(|c| format_cell(row.get(c)))
                    .collect();
                table.add_row(cells);
            }
            return table
                .render(&mut *ctx.io.stdout)
                .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")));
        }
        let mut table = HumanTable::new(ctx.opts.no_color, ["FIELD", "VALUE"]);
        for (k, v) in obj {
            table.add_row([k.to_ascii_uppercase(), format_cell(Some(v))]);
        }
        return table
            .render(&mut *ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")));
    }
    writeln!(ctx.io.stdout, "{}", format_cell(Some(value)))
        .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))
}

fn find_row_slice(obj: &Map<String, Value>) -> Option<&[Value]> {
    for key in ["rows", "items", "entries", "repositories", "machines"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array)
            && arr.iter().all(Value::is_object)
        {
            return Some(arr.as_slice());
        }
    }
    None
}

fn format_cell(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "-".to_owned(),
        Some(Value::String(s)) if s.is_empty() => "-".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn schema_properties(schema: Option<&Value>) -> Option<&Map<String, Value>> {
    schema?.get("properties")?.as_object()
}

fn schema_required_set(schema: Option<&Value>) -> HashSet<&str> {
    schema
        .and_then(|s| s.get("required"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn property_type(prop: Option<&Value>) -> &str {
    let Some(t) = prop.and_then(|p| p.get("type")) else {
        return "";
    };
    if let Some(s) = t.as_str() {
        return s;
    }
    if let Some(arr) = t.as_array() {
        for item in arr {
            if let Some(s) = item.as_str()
                && s != "null"
            {
                return s;
            }
        }
    }
    ""
}

fn property_description(prop: Option<&Value>, is_required: bool) -> String {
    let mut desc = prop
        .and_then(|p| p.get("description"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if let Some(vals) = prop
        .and_then(|p| p.get("enum"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        let joined: Vec<String> = vals
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect();
        let suffix = format!("allowed: {}", joined.join(", "));
        if desc.is_empty() {
            desc = suffix;
        } else {
            desc = format!("{desc} ({suffix})");
        }
    }
    if is_required {
        if desc.is_empty() {
            desc = "[required]".to_owned();
        } else {
            desc.push_str(" [required]");
        }
    }
    desc
}

fn allocate_flag_name(used: &mut HashSet<String>, prop_name: &str, json_suffix: bool) -> String {
    let mut name = prop_name
        .replace(['_', '=', '\0'], "-")
        .trim_start_matches('-')
        .to_owned();
    if name.is_empty() {
        name = "prop".to_owned();
    }
    if RESERVED_FLAG_NAMES.contains(&name.as_str()) {
        name = format!("arg-{name}");
    }
    if json_suffix {
        name.push_str("-json");
        if RESERVED_FLAG_NAMES.contains(&name.as_str()) {
            name = format!("arg-{name}");
        }
    }
    if used.insert(name.clone()) {
        return name;
    }
    if !name.starts_with("arg-") {
        let cand = format!("arg-{name}");
        if used.insert(cand.clone()) {
            return cand;
        }
    }
    let mut idx = 2usize;
    loop {
        let cand = format!("{name}-{idx}");
        if used.insert(cand.clone()) {
            return cand;
        }
        idx += 1;
    }
}

fn load_json_object_input(spec: &str) -> CliResult<Map<String, Value>> {
    let raw = if let Some(path) = spec.strip_prefix('@') {
        std::fs::read(path).map_err(|e| {
            CliError::new("SW_INPUT_READ", format!("cannot read --input {path}: {e}"))
        })?
    } else {
        spec.as_bytes().to_vec()
    };
    let val: Value = serde_json::from_slice(&raw)
        .map_err(|e| CliError::new("SW_INPUT_INVALID", format!("--input must be JSON: {e}")))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(CliError::new(
            "SW_INPUT_INVALID",
            "--input must be a JSON object",
        )),
    }
}

fn parse_scalar(name: &str, schema_type: &str, raw: &str) -> CliResult<Value> {
    match schema_type {
        "integer" => raw
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .map_err(|_| {
                CliError::new(
                    "SW_ARGUMENT_INVALID",
                    format!("{name} expects an integer, got {raw:?}"),
                )
            }),
        "number" => raw
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .ok_or_else(|| {
                CliError::new(
                    "SW_ARGUMENT_INVALID",
                    format!("{name} expects a number, got {raw:?}"),
                )
            }),
        "boolean" => raw.parse::<bool>().map(Value::Bool).map_err(|_| {
            CliError::new(
                "SW_ARGUMENT_INVALID",
                format!("{name} expects a boolean, got {raw:?}"),
            )
        }),
        _ => Ok(Value::String(raw.to_owned())),
    }
}

fn parse_json_value(name: &str, raw: &str) -> CliResult<Value> {
    serde_json::from_str(raw).map_err(|e| {
        CliError::new(
            "SW_ARGUMENT_INVALID",
            format!("--{name} must be valid JSON: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn build_dynamic_commands_dedups_versions_skips_static_and_binds_flags() {
        let entries = vec![
            RegistryEntry {
                capability: "widget.deploy.v1".to_owned(),
                summary: "Old deploy".to_owned(),
                effect: "write".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:old".to_owned(),
                cli_path: vec!["widget".to_owned(), "deploy".to_owned()],
                positional: vec!["target".to_owned()],
                columns: vec![],
                schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "count": {"type": "integer"}
                    },
                    "required": ["target"]
                })),
            },
            RegistryEntry {
                capability: "widget.deploy.v2".to_owned(),
                summary: "New deploy".to_owned(),
                effect: "write".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:new".to_owned(),
                cli_path: vec!["widget".to_owned(), "deploy".to_owned()],
                positional: vec!["target".to_owned()],
                columns: vec![],
                schema: Some(json!({
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "count": {"type": "integer"},
                        "output": {"type": "string"},
                        "dry_run": {"type": "boolean"}
                    },
                    "required": ["target"]
                })),
            },
            RegistryEntry {
                capability: "status.show.v1".to_owned(),
                summary: "Collides with static status".to_owned(),
                effect: "read".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:x".to_owned(),
                cli_path: vec!["status".to_owned()],
                positional: vec![],
                columns: vec![],
                schema: None,
            },
            RegistryEntry {
                capability: sw_names::CLAIMS_ASSERT_V1.to_owned(),
                summary: "Suppressed".to_owned(),
                effect: "write".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: "sha256:y".to_owned(),
                cli_path: vec!["link".to_owned()],
                positional: vec![],
                columns: vec![],
                schema: None,
            },
        ];

        let mut statics = HashSet::new();
        statics.insert("status".to_owned());

        let cmds = build_dynamic_commands(&entries, &statics);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].get_name(), "widget");
        let deploy = cmds[0].find_subcommand("deploy").expect("deploy subcmd");
        assert_eq!(
            deploy.get_about().map(ToString::to_string).as_deref(),
            Some("New deploy")
        );
        // Reserved flag `output` gets prefixed with `arg-`.
        assert!(
            deploy
                .get_arguments()
                .any(|a| a.get_long() == Some("arg-output"))
        );
        assert!(
            deploy
                .get_arguments()
                .any(|a| a.get_long() == Some("dry-run"))
        );

        let root = Command::new("sw").subcommands(cmds);
        let m = root
            .try_get_matches_from([
                "sw",
                "widget",
                "deploy",
                "prod",
                "--count",
                "3",
                "--dry-run",
                "--arg-output",
                "/tmp/out",
            ])
            .expect("parse");
        let (_, widget_m) = m.subcommand().expect("widget");
        let (_, deploy_m) = widget_m.subcommand().expect("deploy");
        let collected = collect_dynamic_arguments(&entries[1], deploy_m).expect("collect");
        assert_eq!(
            collected,
            json!({
                "target": "prod",
                "count": 3,
                "dry_run": true,
                "output": "/tmp/out"
            })
        );
    }
}
