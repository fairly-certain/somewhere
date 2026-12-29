//! `sw bundle` (`list`, `install`, `remove`, `enable`, `disable`, `verify`, `trust`,
//! `inspect`, `update`, `registries`, `search`, `outdated`, `rollback`, `lock`, `sign`, `signer`).

use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::config;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;

use crate::helpers::{
    emit_json_default, emit_view, observe_view, opt_str, submit_and_emit, user_home,
};

const BUNDLE_NAMESPACE: &str = "sw-bundle";
const BUNDLE_SIGNERS_FILE: &str = "bundle-signers";

/// Builds the `bundle` command tree.
pub(crate) fn command() -> Command {
    Command::new("bundle")
        .about("Search, install, verify, trust, sign, update, and roll back capability and provider bundles")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(Command::new("list").alias("ls").about("List installed bundles"))
        .subcommand(
            Command::new("install")
                .about("Install a bundle into the canonical bundles store")
                .arg(Arg::new("source").required(true)),
        )
        .subcommand(
            Command::new("remove")
                .alias("rm")
                .about("Remove a bundle from config.toml")
                .arg(Arg::new("name").required(true)),
        )
        .subcommand(
            Command::new("enable")
                .about("Enable a bundle in config.toml")
                .arg(Arg::new("name").required(true)),
        )
        .subcommand(
            Command::new("disable")
                .about("Disable a bundle in config.toml")
                .arg(Arg::new("name").required(true)),
        )
        .subcommand(
            Command::new("verify")
                .about("Compute and verify SHA-256 digest of a bundle path")
                .arg(Arg::new("path").required(true))
                .arg(Arg::new("digest").long("digest")),
        )
        .subcommand(
            Command::new("trust")
                .about("Add a trusted bundle signer to bundle-signers")
                .arg(Arg::new("principal").required(true))
                .arg(Arg::new("key-file").required(true)),
        )
        .subcommand(
            Command::new("inspect")
                .about("Inspect a bundle manifest or installed bundle")
                .arg(Arg::new("target").required(true)),
        )
        .subcommand(
            Command::new("update")
                .about("Update one or all installed bundles")
                .arg(Arg::new("bundle"))
                .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue)),
        )
        .subcommand(Command::new("registries").about("List configured bundle registries"))
        .subcommand(
            Command::new("search")
                .about("Search configured bundle registries")
                .arg(Arg::new("query")),
        )
        .subcommand(Command::new("outdated").about("Show bundles with newer releases"))
        .subcommand(
            Command::new("rollback")
                .about("Roll back a bundle to its previous release")
                .arg(Arg::new("bundle").required(true)),
        )
        .subcommand(Command::new("lock").about("Write/verify the bundle lock file"))
        .subcommand(
            Command::new("sign")
                .about("Sign a bundle directory")
                .arg(Arg::new("directory").required(true))
                .arg(Arg::new("key").long("key")),
        )
        .subcommand(
            Command::new("signer")
                .about("Manage trusted bundle signers")
                .subcommand_required(true)
                .subcommand(Command::new("list"))
                .subcommand(
                    Command::new("add")
                        .arg(Arg::new("principal").required(true))
                        .arg(Arg::new("key-file").required(true)),
                )
                .subcommand(Command::new("remove").arg(Arg::new("principal").required(true))),
        )
}

fn config_path_for(ctx: &CliCtx<'_>) -> CliResult<PathBuf> {
    match &ctx.opts.config_path {
        Some(p) => Ok(p.clone()),
        None => Ok(config::global_path(&user_home()?)),
    }
}

fn signers_path_for(ctx: &CliCtx<'_>) -> CliResult<PathBuf> {
    let cfg = config_path_for(ctx)?;
    let dir = cfg.parent().unwrap_or_else(|| Path::new("."));
    Ok(dir.join(BUNDLE_SIGNERS_FILE))
}

/// Dispatches `bundle <sub>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("list", _)) => {
            let doc = observe_view(ctx, "bundles", false, &[])?;
            emit_view(
                ctx,
                &doc,
                &[
                    ("BUNDLE", "bundle"),
                    ("VERSION", "version"),
                    ("STATE", "state"),
                ],
            )
        }
        Some(("install", sub)) => {
            let src = opt_str(sub, "source").unwrap_or_default();
            submit_and_emit(
                ctx,
                sw_names::BUNDLE_SYNC_V1,
                &json!({ "source": src }),
                None,
                false,
            )?;
            Ok(())
        }
        Some(("remove", sub)) => {
            let name = opt_str(sub, "name").unwrap_or_default().to_owned();
            let cfg_path = config_path_for(ctx)?;
            let mut removed = false;
            config::edit(&cfg_path, |root| {
                if let Some(bundles) = root.get_mut("bundles").and_then(Value::as_object_mut) {
                    removed = bundles.remove(&name).is_some();
                }
                Ok(())
            })?;
            emit_json_default(
                ctx,
                &json!({ "bundle": name, "removed": removed, "config": cfg_path.display().to_string() }),
            )
        }
        Some(("enable", sub)) => {
            set_bundle_enabled(ctx, opt_str(sub, "name").unwrap_or_default(), true)
        }
        Some(("disable", sub)) => {
            set_bundle_enabled(ctx, opt_str(sub, "name").unwrap_or_default(), false)
        }
        Some(("verify", sub)) => cmd_verify(ctx, sub),
        Some(("trust", sub)) => cmd_signer_add(
            ctx,
            opt_str(sub, "principal").unwrap_or_default(),
            opt_str(sub, "key-file").unwrap_or_default(),
        ),
        Some(("inspect", sub)) => cmd_inspect(ctx, opt_str(sub, "target").unwrap_or_default()),
        Some(("update", sub)) => {
            let payload = match opt_str(sub, "bundle") {
                Some(b) => json!({ "bundle": b }),
                None => json!({}),
            };
            submit_and_emit(
                ctx,
                sw_names::KERNEL_MODULE_UPGRADE_V1,
                &payload,
                None,
                false,
            )?;
            Ok(())
        }
        Some(("registries", _)) => {
            let doc = observe_view(ctx, "bundles", false, &[])?;
            emit_view(ctx, &doc, &[("REGISTRY", "registry"), ("URL", "url")])
        }
        Some(("signer", sub)) => match sub.subcommand() {
            Some(("list", _)) => cmd_signer_list(ctx),
            Some(("add", s)) => cmd_signer_add(
                ctx,
                opt_str(s, "principal").unwrap_or_default(),
                opt_str(s, "key-file").unwrap_or_default(),
            ),
            Some(("remove", s)) => {
                cmd_signer_remove(ctx, opt_str(s, "principal").unwrap_or_default())
            }
            _ => Err(CliError::new(
                "SW_USAGE",
                "choose signer list, add, or remove",
            )),
        },
        Some((verb @ ("search" | "outdated" | "rollback" | "lock" | "sign"), _)) => {
            Err(CliError::new(
                "SW_BUNDLE_UNSUPPORTED",
                format!("`sw bundle {verb}` is not yet implemented in the Rust CLI"),
            ))
        }
        _ => Err(CliError::new("SW_USAGE", "choose a bundle subcommand")),
    }
}

fn set_bundle_enabled(ctx: &mut CliCtx<'_>, name: &str, enabled: bool) -> CliResult<()> {
    if name.trim().is_empty() {
        return Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            "bundle name must not be empty",
        ));
    }
    let cfg_path = config_path_for(ctx)?;
    config::edit(&cfg_path, |root| {
        let bundles = root
            .entry("bundles".to_owned())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| CliError::new("SW_CONFIG_INVALID", "bundles must be a table"))?;
        let entry = bundles
            .entry(name.to_owned())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| {
                CliError::new(
                    "SW_CONFIG_INVALID",
                    format!("bundles.{name} must be a table"),
                )
            })?;
        entry.insert("enabled".to_owned(), json!(enabled));
        Ok(())
    })?;
    emit_json_default(
        ctx,
        &json!({ "bundle": name, "enabled": enabled, "config": cfg_path.display().to_string() }),
    )
}

fn format_allowed_signer_line(principal: &str, key_text: &str) -> CliResult<String> {
    let principal = principal.trim();
    if principal.is_empty() || principal.contains(char::is_whitespace) {
        return Err(CliError::new(
            "SW_BUNDLE_SIGNER",
            "signer principal must be non-empty without whitespace",
        ));
    }
    let fields: Vec<&str> = key_text.split_whitespace().collect();
    if fields.len() < 2
        || (!fields[0].starts_with("ssh-")
            && !fields[0].starts_with("ecdsa-")
            && !fields[0].starts_with("sk-"))
    {
        return Err(CliError::new(
            "SW_BUNDLE_SIGNER",
            "the key file is not one OpenSSH public key: <type> <base64> [comment]",
        ));
    }
    Ok(format!(
        "{principal} namespaces=\"{BUNDLE_NAMESPACE}\" {} {}",
        fields[0], fields[1]
    ))
}

fn read_signers(path: &Path) -> CliResult<Vec<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(CliError::new("SW_BUNDLE_SIGNER", e.to_string())),
    }
}

fn cmd_signer_list(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let path = signers_path_for(ctx)?;
    let signers = read_signers(&path)?;
    emit_json_default(
        ctx,
        &json!({ "path": path.display().to_string(), "signers": signers }),
    )
}

fn cmd_signer_add(ctx: &mut CliCtx<'_>, principal: &str, key_file: &str) -> CliResult<()> {
    let key_text = std::fs::read_to_string(key_file)
        .map_err(|e| CliError::new("SW_BUNDLE_SIGNER", format!("read {key_file}: {e}")))?;
    let line = format_allowed_signer_line(principal, &key_text)?;
    let path = signers_path_for(ctx)?;
    let mut lines = read_signers(&path)?;
    lines.retain(|l| l.split_whitespace().next() != Some(principal.trim()));
    lines.push(line.clone());
    let body = format!("{}\n", lines.join("\n"));
    write_atomic(&path, body.as_bytes(), 0o600, 0o700)?;
    emit_json_default(
        ctx,
        &json!({ "principal": principal.trim(), "path": path.display().to_string(), "entry": line }),
    )
}

fn cmd_signer_remove(ctx: &mut CliCtx<'_>, principal: &str) -> CliResult<()> {
    let path = signers_path_for(ctx)?;
    let mut lines = read_signers(&path)?;
    let before = lines.len();
    lines.retain(|l| l.split_whitespace().next() != Some(principal.trim()));
    let removed = lines.len() != before;
    if removed {
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        write_atomic(&path, body.as_bytes(), 0o600, 0o700)?;
    }
    emit_json_default(
        ctx,
        &json!({ "principal": principal.trim(), "removed": removed, "path": path.display().to_string() }),
    )
}

fn cmd_verify(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let raw_path = opt_str(sub, "path").unwrap_or_default();
    let bytes = std::fs::read(raw_path)
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("read {raw_path}: {e}")))?;
    let digest = format!("sha256:{}", lower_hex(&Sha256::digest(&bytes)));
    if let Some(expected) = opt_str(sub, "digest")
        && expected != digest
    {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("digest mismatch: expected {expected}, got {digest}"),
        ));
    }
    emit_json_default(
        ctx,
        &json!({ "path": raw_path, "digest": digest, "verified": true }),
    )
}

fn cmd_inspect(ctx: &mut CliCtx<'_>, target: &str) -> CliResult<()> {
    let p = Path::new(target);
    let manifest_path = if p.is_dir() {
        p.join("bundle.json")
    } else {
        p.to_path_buf()
    };
    if !manifest_path.is_file() {
        return Err(CliError::new(
            "SW_BUNDLE_NOT_FOUND",
            format!("no bundle manifest at {}", manifest_path.display()),
        ));
    }
    let bytes = std::fs::read(&manifest_path)
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", e.to_string()))?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| CliError::new("SW_BUNDLE_INVALID", e.to_string()))?;
    emit_json_default(ctx, &val)
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
