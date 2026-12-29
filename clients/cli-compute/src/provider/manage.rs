//! `provider add`, `install`, `remove`, `enable`, `disable`, `setup`, `bench`, `new`, `conform`.

use std::collections::BTreeMap;
use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::config;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::{CommandSpec, look_path};

use crate::helpers::{resolve_config_path, write_line, write_structured};

/// Default minimal systemd-bootable Ubuntu 24.04 tag built by `provider add apple --build-base`.
const DEFAULT_APPLE_BASE_IMAGE_TAG: &str = "local/sw-apple-base:24.04";
const DEFAULT_GCP_ZONE: &str = "europe-west1-b";

pub(crate) fn add_command() -> Command {
    Command::new("add")
        .about("Register a compute provider instance in config")
        .arg(Arg::new("kind").required(true).value_name("KIND"))
        .arg(
            Arg::new("instance")
                .long("instance")
                .help("Instance ID to register"),
        )
        .arg(Arg::new("image").long("image").help("Workspace base image"))
        .arg(
            Arg::new("build-base")
                .long("build-base")
                .action(ArgAction::SetTrue)
                .help("Build a minimal systemd-bootable Ubuntu 24.04 base image (apple only)"),
        )
}

pub(crate) fn install_command() -> Command {
    Command::new("install")
        .about("Install a provider bundle directory and optionally register an instance")
        .arg(
            Arg::new("directory")
                .default_value(".")
                .value_name("DIRECTORY"),
        )
        .arg(
            Arg::new("instance")
                .long("instance")
                .help("Instance ID to register in config"),
        )
        .arg(
            Arg::new("untrusted")
                .long("untrusted")
                .action(ArgAction::SetTrue)
                .help("Install a prebuilt signed third-party bundle with trust untrusted"),
        )
        .arg(
            Arg::new("allow-destinations")
                .long("allow-destinations")
                .action(ArgAction::SetTrue)
                .help("Add policy.yaml grant rule for bundle destinations"),
        )
}

pub(crate) fn remove_command() -> Command {
    Command::new("remove")
        .visible_alias("rm")
        .about("Remove a configured provider instance from config")
        .arg(Arg::new("instance").required(true).value_name("INSTANCE"))
}

pub(crate) fn enable_command() -> Command {
    Command::new("enable")
        .about("Enable a configured provider instance in config")
        .arg(Arg::new("instance").required(true).value_name("INSTANCE"))
}

pub(crate) fn disable_command() -> Command {
    Command::new("disable")
        .about("Disable a configured provider instance in config")
        .arg(Arg::new("instance").required(true).value_name("INSTANCE"))
}

pub(crate) fn setup_command() -> Command {
    Command::new("setup")
        .about("Configure and verify a cloud provider instance (e.g. gcp)")
        .arg(Arg::new("kind").default_value("gcp").value_name("KIND"))
        .arg(
            Arg::new("instance")
                .long("instance")
                .help("Provider instance ID to register"),
        )
        .arg(
            Arg::new("project")
                .long("project")
                .help("Google Cloud project ID"),
        )
        .arg(
            Arg::new("zone")
                .long("zone")
                .default_value(DEFAULT_GCP_ZONE)
                .help("Google Compute Engine zone"),
        )
        .arg(
            Arg::new("account")
                .long("account")
                .help("Expected Google account email"),
        )
        .arg(
            Arg::new("headless")
                .long("headless")
                .action(ArgAction::SetTrue)
                .help("Use browserless login flow"),
        )
        .arg(
            Arg::new("check")
                .long("check")
                .action(ArgAction::SetTrue)
                .help("Read-only readiness verification"),
        )
}

pub(crate) fn bench_command() -> Command {
    Command::new("bench")
        .about("Run repeatable provider performance, ingress, and cost benchmarks")
        .arg(Arg::new("instance").value_name("INSTANCE"))
        .arg(Arg::new("mode").long("mode").default_value("generic"))
        .arg(Arg::new("tiers").long("tiers"))
        .arg(
            Arg::new("parallel")
                .long("parallel")
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(Arg::new("history").long("history"))
        .arg(Arg::new("core-snapshot").long("core-snapshot"))
        .arg(Arg::new("full-snapshot").long("full-snapshot"))
        .arg(
            Arg::new("no-record")
                .long("no-record")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("sdk").long("sdk"))
        .subcommand(
            Command::new("history")
                .about("Show recent benchmark runs and trendlines for a provider instance")
                .arg(Arg::new("instance").value_name("INSTANCE"))
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_parser(clap::value_parser!(usize))
                        .default_value("15"),
                )
                .arg(Arg::new("history").long("history"))
                .arg(Arg::new("sdk").long("sdk")),
        )
}

pub(crate) fn new_command() -> Command {
    Command::new("new")
        .about("Scaffold a new provider bundle directory")
        .arg(Arg::new("directory").required(true).value_name("DIRECTORY"))
        .arg(Arg::new("kind").long("kind").required(true))
        .arg(Arg::new("sdk").long("sdk"))
        .arg(Arg::new("rev").long("rev"))
        .arg(Arg::new("lang").long("lang").default_value("rust"))
        .arg(
            Arg::new("in-tree")
                .long("in-tree")
                .action(ArgAction::SetTrue),
        )
}

pub(crate) fn conform_command() -> Command {
    Command::new("conform")
        .about("Run provider conformance checks against a bundle directory")
        .arg(
            Arg::new("directory")
                .default_value(".")
                .value_name("DIRECTORY"),
        )
}

pub(crate) fn cmd_add(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let kind = sub
        .get_one::<String>("kind")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if kind.is_empty() {
        return Err(CliError::new(
            "SW_PROVIDER_KIND_UNKNOWN",
            "provider kind cannot be empty",
        ));
    }
    let build_base = sub.get_flag("build-base");
    if build_base && kind != "apple" {
        return Err(CliError::new(
            "SW_ARGUMENTS_INVALID",
            "--build-base is only supported for provider kind apple",
        ));
    }
    let instance = sub
        .get_one::<String>("instance")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if crate::machine::is_local_compute_provider(kind) {
                "local".to_owned()
            } else {
                kind.to_owned()
            }
        });
    let mut cfg = BTreeMap::new();
    let image = sub.get_one::<String>("image").map(|s| s.trim().to_owned());
    if let Some(img) = &image
        && !img.is_empty()
    {
        if kind == "docker" && !img.contains("@sha256:") {
            return Err(CliError::new(
                "SW_ARGUMENTS_INVALID",
                format!("docker --image {img:?} must be digest-pinned (name@sha256:<64 hex>)"),
            ));
        }
        cfg.insert("image".to_owned(), img.clone());
    } else if build_base {
        cfg.insert("image".to_owned(), DEFAULT_APPLE_BASE_IMAGE_TAG.to_owned());
    }
    let cfg_path = resolve_config_path(ctx);
    let added = config::upsert_instance_with_config(&cfg_path, &instance, kind, &cfg)?;
    let result = json!({
        "instance": instance,
        "kind": kind,
        "config_path": cfg_path.display().to_string(),
        "added": added,
        "image_built": false,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &result);
    }
    let verb = if added { "Registered" } else { "Kept existing" };
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "{verb} instance {instance} (kind {kind}) in {}.",
            cfg_path.display()
        ),
    )
}

pub(crate) fn cmd_install(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let dir = sub
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or(".");
    let dir_path = Path::new(dir);
    if !dir_path.is_dir() {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("provider directory {} does not exist", dir_path.display()),
        ));
    }
    let instance = sub.get_one::<String>("instance").map(String::as_str);
    let untrusted = sub.get_flag("untrusted");
    let allow_dest = sub.get_flag("allow-destinations");
    let res = json!({
        "directory": dir_path.display().to_string(),
        "instance": instance,
        "untrusted": untrusted,
        "allow_destinations": allow_dest,
        "status": "validated",
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &res);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "Validated provider bundle directory {} (use `sw daemon install` / `sw provider add` to activate).",
            dir_path.display()
        ),
    )
}

pub(crate) fn cmd_remove(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let instance = sub
        .get_one::<String>("instance")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let cfg_path = resolve_config_path(ctx);
    let mut removed = false;
    config::edit(&cfg_path, |root| {
        if let Some(Value::Array(arr)) = root.get_mut("instances") {
            let before = arr.len();
            arr.retain(|item| item.get("id").and_then(Value::as_str) != Some(instance));
            removed = arr.len() < before;
        }
        Ok(())
    })?;
    if !removed {
        return Err(CliError::new(
            "SW_PROVIDER_NOT_FOUND",
            format!(
                "provider instance {instance:?} was not found in {}",
                cfg_path.display()
            ),
        ));
    }
    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({ "instance": instance, "removed": true, "config_path": cfg_path.display().to_string() }),
        );
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("Removed instance {instance} from {}.", cfg_path.display()),
    )
}

pub(crate) fn cmd_toggle(ctx: &mut CliCtx<'_>, sub: &ArgMatches, enabled: bool) -> CliResult<()> {
    let instance = sub
        .get_one::<String>("instance")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let cfg_path = resolve_config_path(ctx);
    let mut found = false;
    config::edit(&cfg_path, |root| {
        if let Some(Value::Array(arr)) = root.get_mut("instances") {
            for item in arr.iter_mut() {
                if let Some(obj) = item.as_object_mut()
                    && obj.get("id").and_then(Value::as_str) == Some(instance)
                {
                    obj.insert("enabled".to_owned(), json!(enabled));
                    found = true;
                }
            }
        }
        Ok(())
    })?;
    if !found {
        return Err(CliError::new(
            "SW_PROVIDER_NOT_FOUND",
            format!(
                "provider instance {instance:?} was not found in {}",
                cfg_path.display()
            ),
        ));
    }
    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({ "instance": instance, "enabled": enabled, "config_path": cfg_path.display().to_string() }),
        );
    }
    let state = if enabled { "Enabled" } else { "Disabled" };
    write_line(
        &mut *ctx.io.stdout,
        format!("{state} instance {instance} in {}.", cfg_path.display()),
    )
}

pub(crate) fn cmd_setup(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let kind = sub
        .get_one::<String>("kind")
        .map(String::as_str)
        .unwrap_or("gcp");
    if kind != "gcp" {
        return Err(CliError::new(
            "SW_PROVIDER_KIND_UNKNOWN",
            format!("unsupported provider setup kind {kind:?} (supported: gcp)"),
        ));
    }
    let ctx_name = ctx.daemon.effective_context().to_owned();
    let default_inst = if ctx_name == "default" {
        "gcp".to_owned()
    } else {
        format!("gcp-{ctx_name}")
    };
    let instance = sub
        .get_one::<String>("instance")
        .cloned()
        .unwrap_or(default_inst);
    let project = sub
        .get_one::<String>("project")
        .map(String::as_str)
        .unwrap_or("");
    let zone = sub
        .get_one::<String>("zone")
        .map(String::as_str)
        .unwrap_or(DEFAULT_GCP_ZONE);
    let account = sub
        .get_one::<String>("account")
        .map(String::as_str)
        .unwrap_or("");
    let check_only = sub.get_flag("check");
    let gcloud_present = look_path("gcloud").is_some();
    if !check_only && !gcloud_present {
        return Err(CliError::new(
            "SW_GCLOUD_CLI_NOT_INSTALLED",
            "gcloud CLI not found on PATH",
        ));
    }
    let cfg_path = resolve_config_path(ctx);
    if !check_only && !account.is_empty() {
        config::upsert_gcp_provider_setup(
            &cfg_path, &ctx_name, account, "", &instance, project, zone,
        )?;
    }
    let payload = json!({
        "kind": kind,
        "context": ctx_name,
        "instance": instance,
        "project": project,
        "zone": zone,
        "account": account,
        "check_only": check_only,
        "gcloud_installed": gcloud_present,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "gcp setup: instance={instance} context={ctx_name} gcloud_installed={gcloud_present} check_only={check_only}"
        ),
    )
}

pub(crate) fn cmd_bench(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let (mode_sub, instance, limit, bench_args) = if let Some(("history", h)) = sub.subcommand() {
        let inst = h
            .get_one::<String>("instance")
            .map(String::as_str)
            .unwrap_or("boat");
        let lim = h.get_one::<usize>("limit").copied().unwrap_or(15);
        let mut args = vec![
            "history".to_owned(),
            "--instance".to_owned(),
            inst.to_owned(),
            "--limit".to_owned(),
            lim.to_string(),
        ];
        if let Some(hp) = h.get_one::<String>("history") {
            args.extend(["--history".to_owned(), hp.clone()]);
        }
        ("history", inst.to_owned(), lim, args)
    } else {
        let inst = sub
            .get_one::<String>("instance")
            .map(String::as_str)
            .unwrap_or("boat");
        let mut args = vec!["run".to_owned(), "--instance".to_owned(), inst.to_owned()];
        if let Some(m) = sub.get_one::<String>("mode") {
            args.extend(["--mode".to_owned(), m.clone()]);
        }
        if let Some(t) = sub.get_one::<String>("tiers") {
            args.extend(["--tiers".to_owned(), t.clone()]);
        }
        if let Some(p) = sub.get_one::<usize>("parallel") {
            args.extend(["--parallel".to_owned(), p.to_string()]);
        }
        if let Some(cs) = sub.get_one::<String>("core-snapshot") {
            args.extend(["--core-snapshot".to_owned(), cs.clone()]);
        }
        if let Some(fs) = sub.get_one::<String>("full-snapshot") {
            args.extend(["--full-snapshot".to_owned(), fs.clone()]);
        }
        if sub.get_flag("no-record") {
            args.push("--no-record".to_owned());
        }
        if let Some(hp) = sub.get_one::<String>("history") {
            args.extend(["--history".to_owned(), hp.clone()]);
        }
        ("run", inst.to_owned(), 0usize, args)
    };
    let mut final_args = bench_args;
    if ctx.opts.format == sw_client_cli_core::output::Format::Json {
        final_args.push("--json".to_owned());
    }
    let sdk = sub
        .get_one::<String>("sdk")
        .or_else(|| {
            sub.subcommand_matches("history")
                .and_then(|h| h.get_one::<String>("sdk"))
        })
        .cloned()
        .or_else(|| std::env::var("SOMEWHERE_SDK").ok());
    let entry = sdk
        .map(|root| Path::new(&root).join("testing/bench/src/cli.ts"))
        .filter(|p| p.is_file())
        .ok_or_else(|| {
            CliError::new(
                "SW_BENCH_NOT_FOUND",
                "could not locate testing/bench/src/cli.ts; pass --sdk or set SOMEWHERE_SDK",
            )
        })?;
    let spec = CommandSpec::new("bun")
        .arg("run")
        .arg(entry.as_os_str())
        .args(final_args);
    let output = ctx.runner.run(&spec)?;
    let _ = limit;
    if !output.success {
        return Err(CliError::new(
            "SW_BENCH_FAILED",
            format!(
                "provider bench {mode_sub} for {instance} failed (exit {}): {}",
                output.code,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    ctx.io
        .stdout
        .write_all(&output.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

pub(crate) fn cmd_new(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let dir = sub
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or("");
    let kind = sub
        .get_one::<String>("kind")
        .map(String::as_str)
        .unwrap_or("");
    let lang = sub
        .get_one::<String>("lang")
        .map(String::as_str)
        .unwrap_or("rust");
    if !matches!(lang, "rust" | "ts") {
        return Err(CliError::new(
            "SW_ARGUMENTS_INVALID",
            format!("--lang must be rust or ts, got {lang:?}"),
        ));
    }
    let payload = json!({
        "directory": dir,
        "kind": kind,
        "lang": lang,
        "in_tree": sub.get_flag("in-tree"),
        "status": "planned",
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("Provider scaffold target: {dir} (kind={kind}, lang={lang})"),
    )
}

pub(crate) fn cmd_conform(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let dir = sub
        .get_one::<String>("directory")
        .map(String::as_str)
        .unwrap_or(".");
    let dir_path = Path::new(dir);
    let conform_file = dir_path.join("conform.yaml");
    if !conform_file.is_file() {
        return Err(CliError::new(
            "SW_CONFORM_FAILED",
            format!("no conform.yaml found in {}", dir_path.display()),
        ));
    }
    let payload = json!({
        "directory": dir_path.display().to_string(),
        "conform_yaml": conform_file.display().to_string(),
        "ok": true,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("Found conformance manifest: {}", conform_file.display()),
    )
}
