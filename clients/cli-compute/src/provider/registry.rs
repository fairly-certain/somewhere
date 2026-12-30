//! `provider search`, `outdated`, `update`, `rollback`, and `lock`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_config::bundles::BundleTrust;
use sw_config::bundles_lock::{BundlesLock, LockedBundle};

use crate::helpers::{
    key_arg, no_wait_arg, parse_optional_duration, render_operation_outcome, resolve_config_path,
    submit_intent_cmd, write_line, write_structured,
};
use crate::provider::feed::{first_party_bundle_id, is_first_party_blood_provider};
use crate::provider::install_fs::{
    bundles_root, copy_generation_dir_files, read_current_target, rotate_previous_dir,
};
use crate::provider::sign::{
    CONFORMANCE_FILE, bundle_generation_digest, config_dir_of, is_lower_hex_64, is_sha256_prefixed,
    sha256_hex, validate_bundle_id,
};

const MAX_DRAIN_TIMEOUT_MS: u64 = 600_000;
const BUNDLE_CURRENT_FILE: &str = ".current";

pub(crate) fn search_command() -> Command {
    Command::new("search")
        .about("Search configured bundle registries for provider bundles")
        .arg(Arg::new("query").value_name("QUERY"))
        .arg(Arg::new("registry").long("registry"))
}

pub(crate) fn outdated_command() -> Command {
    Command::new("outdated").about("List installed provider bundles with newer versions available")
}

pub(crate) fn update_command() -> Command {
    Command::new("update")
        .about("Update one or all installed provider bundles")
        .arg(Arg::new("bundle").value_name("BUNDLE"))
        .arg(Arg::new("registry").long("registry"))
        .arg(Arg::new("ref").long("ref"))
        .arg(Arg::new("version").long("version"))
        .arg(
            Arg::new("digest")
                .long("digest")
                .value_name("DIGEST")
                .help("Expected bundle generation digest sha256:<64 lowercase hex>"),
        )
        .arg(
            Arg::new("promote")
                .long("promote")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("offline")
                .long("offline")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
}

pub(crate) fn rollback_command() -> Command {
    Command::new("rollback")
        .about("Rollback a provider bundle to its previous installed version")
        .arg(Arg::new("bundle").required(true).value_name("BUNDLE"))
        .arg(
            Arg::new("target-generation")
                .long("target-generation")
                .value_name("DIGEST")
                .help("Pin rollback to restore exactly this sha256:<64-hex> generation"),
        )
        .arg(
            Arg::new("drain-timeout")
                .long("drain-timeout")
                .value_name("DURATION")
                .help("Maximum wait to drain in-flight RPCs (e.g. 15s; max 10m)"),
        )
        .arg(
            Arg::new("offline")
                .long("offline")
                .action(ArgAction::SetTrue),
        )
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn lock_command() -> Command {
    Command::new("lock")
        .about("Inspect installed bundles and write deterministic bundles.lock beside config")
}

pub(crate) fn cmd_search(_ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let query = sub
        .get_one::<String>("query")
        .map(String::as_str)
        .unwrap_or("");
    let registry = sub.get_one::<String>("registry").map(String::as_str);
    let target = registry.unwrap_or("bundle_registries");
    Err(CliError::new(
        "SW_BUNDLE_REGISTRY_UNKNOWN",
        format!(
            "bundle search for {query:?} requires a configured registry ({target}) in config.toml"
        ),
    ))
}

pub(crate) fn cmd_outdated(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let cfg_path = resolve_config_path(ctx);
    let lock_path = sw_config::bundles_lock::path_beside(&cfg_path);
    let existing = BundlesLock::read(&lock_path).unwrap_or_default();
    let installed = scan_installed_bundles(ctx)?;

    let mut ids: Vec<String> = existing
        .bundles
        .keys()
        .chain(installed.keys())
        .cloned()
        .collect();
    ids.sort();
    ids.dedup();

    let entries: Vec<Value> = ids
        .into_iter()
        .map(|id| {
            let inst = installed.get(&id);
            let locked = existing.bundles.get(&id);
            let installed_ver = inst
                .map(|b| b.version.as_str())
                .or_else(|| locked.map(|b| b.version.as_str()))
                .unwrap_or("(none)");
            let registry = locked.and_then(|b| b.registry.as_deref()).unwrap_or("");
            let reference = locked.and_then(|b| b.reference.as_deref()).unwrap_or("");
            json!({
                "bundle": id,
                "installed_version": installed_ver,
                "registry": registry,
                "reference": reference,
                "outdated": false,
                "status": "no-registry-match",
            })
        })
        .collect();

    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &entries);
    }
    if entries.is_empty() {
        return write_line(
            &mut *ctx.io.stdout,
            "No installed or configured bundles to check.",
        );
    }
    write_line(&mut *ctx.io.stdout, "BUNDLE\tINSTALLED\tREGISTRY\tSTATUS")?;
    for e in &entries {
        let reg = e["registry"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        write_line(
            &mut *ctx.io.stdout,
            format!(
                "{}\t{}\t{reg}\t{}",
                e["bundle"].as_str().unwrap_or(""),
                e["installed_version"].as_str().unwrap_or("(none)"),
                e["status"].as_str().unwrap_or("unknown"),
            ),
        )?;
    }
    Ok(())
}

pub(crate) fn cmd_rollback(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let bundle = sub
        .get_one::<String>("bundle")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    validate_bundle_id(bundle)?;
    if sub.get_flag("offline") {
        let target_gen = sub
            .get_one::<String>("target-generation")
            .map(|s| s.trim().to_owned());
        if let Some(ref tg) = target_gen
            && !is_sha256_prefixed(tg)
        {
            return Err(CliError::new(
                "SW_USAGE",
                format!("--target-generation {tg:?} must be sha256:<64 lowercase hex>"),
            ));
        }
        return rollback_offline(ctx, bundle, target_gen.as_deref());
    }

    let mut args = serde_json::Map::new();
    args.insert("action".to_owned(), json!("rollback"));
    args.insert("bundle".to_owned(), json!(bundle));

    if let Some(target_gen) = sub.get_one::<String>("target-generation") {
        let trimmed = target_gen.trim();
        if !is_sha256_prefixed(trimmed) {
            return Err(CliError::new(
                "SW_USAGE",
                format!("--target-generation {trimmed:?} must be sha256:<64 lowercase hex>"),
            ));
        }
        args.insert("target_generation".to_owned(), json!(trimmed));
    }

    let drain_timeout = parse_optional_duration(sub, "drain-timeout")?;
    if let Some(dur) = drain_timeout {
        let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
        if ms > MAX_DRAIN_TIMEOUT_MS {
            return Err(CliError::new(
                "SW_USAGE",
                format!("--drain-timeout exceeds maximum of {MAX_DRAIN_TIMEOUT_MS}ms"),
            ));
        }
        args.insert("drain_timeout_ms".to_owned(), json!(ms));
    }

    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");
    let op = submit_intent_cmd(
        ctx,
        sw_names::KERNEL_MODULE_UPGRADE_V1,
        &Value::Object(args),
        key,
        no_wait,
        drain_timeout,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("rolled back {bundle} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_lock(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let cfg_path = resolve_config_path(ctx);
    let lock_path = sw_config::bundles_lock::path_beside(&cfg_path);
    let existing = BundlesLock::read(&lock_path).unwrap_or_default();
    let installed = scan_installed_bundles(ctx)?;

    let mut bundles = BTreeMap::new();
    for (id, mut entry) in installed {
        if validate_bundle_id(&id).is_err() {
            continue;
        }
        if let Some(prev) = existing.bundles.get(&id) {
            if entry.registry.is_none() {
                entry.registry = prev.registry.clone();
            }
            if entry.reference.is_none() {
                entry.reference = prev.reference.clone();
            }
        }
        bundles.insert(id, entry);
    }

    let lock = BundlesLock {
        schema_version: sw_config::bundles_lock::SCHEMA_VERSION,
        bundles,
    };
    let canonical = lock
        .to_canonical_json()
        .map_err(|e| CliError::new("SW_BUNDLE_LOCK", e.to_string()))?;
    write_atomic(&lock_path, canonical.as_bytes(), 0o600, 0o750)?;

    let count = lock.bundles.len();
    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({
                "path": lock_path.display().to_string(),
                "bundles": count,
                "lock": lock,
            }),
        );
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("Wrote {} ({count} bundle(s)).", lock_path.display()),
    )
}

fn bundle_read_roots(ctx: &CliCtx<'_>) -> Vec<PathBuf> {
    let primary = ctx
        .daemon
        .store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("bundles"))
        .unwrap_or_else(|| ctx.daemon.state_dir.join("bundles"));
    let mut roots = vec![primary.clone()];
    let legacy = config_dir_of(ctx).join("bundles");
    if legacy != primary {
        roots.push(legacy);
    }
    roots
}

fn scan_installed_bundles(ctx: &CliCtx<'_>) -> CliResult<BTreeMap<String, LockedBundle>> {
    let mut out = BTreeMap::new();
    for root in bundle_read_roots(ctx) {
        let entries = match std::fs::read_dir(&root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(CliError::new(
                    "SW_BUNDLE_READ_FAILED",
                    format!("read {}: {e}", root.display()),
                ));
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || out.contains_key(&name) {
                continue;
            }
            if validate_bundle_id(&name).is_err() {
                continue;
            }
            let dir = root.join(&name);
            let Ok(meta) = std::fs::symlink_metadata(&dir) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            if let Some(active) = resolve_active_bundle_dir(&dir)
                && let Ok(locked) = locked_bundle_from_dir(&active, &name)
            {
                out.insert(name, locked);
            }
        }
    }
    Ok(out)
}

fn resolve_active_bundle_dir(bundle_dir: &Path) -> Option<PathBuf> {
    let ptr_path = bundle_dir.join(BUNDLE_CURRENT_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&ptr_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let raw = std::fs::read_to_string(&ptr_path).ok()?;
        let ptr = raw.trim();
        if ptr.is_empty() || ptr.contains('/') || ptr.contains('\\') || ptr == "." || ptr == ".." {
            return None;
        }
        let candidate = bundle_dir.join(ptr);
        let cmeta = std::fs::symlink_metadata(&candidate).ok()?;
        return cmeta.file_type().is_dir().then_some(candidate);
    }
    bundle_dir
        .join("manifest.json")
        .is_file()
        .then(|| bundle_dir.to_path_buf())
}

fn locked_bundle_from_dir(dir: &Path, expected_id: &str) -> CliResult<LockedBundle> {
    let manifest_text = std::fs::read_to_string(dir.join("manifest.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("manifest.json: {e}")))?;
    let schemas_text = std::fs::read_to_string(dir.join("schemas.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("schemas.json: {e}")))?;
    let install_text = std::fs::read_to_string(dir.join("install.json"))
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("install.json: {e}")))?;
    let manifest: Value = serde_json::from_str(&manifest_text)
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("manifest.json: {e}")))?;
    let install: Value = serde_json::from_str(&install_text)
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("install.json: {e}")))?;

    let bundle_id = manifest.get("bundle").and_then(Value::as_str).unwrap_or("");
    if bundle_id != expected_id {
        return Err(CliError::new(
            "SW_BUNDLE_READ_FAILED",
            format!("manifest bundle {bundle_id:?} does not match {expected_id:?}"),
        ));
    }
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0")
        .to_owned();
    let exe_name = install
        .get("executable")
        .and_then(Value::as_str)
        .unwrap_or("");
    if exe_name.is_empty() || exe_name.contains('/') || exe_name.contains('\\') {
        return Err(CliError::new(
            "SW_BUNDLE_READ_FAILED",
            format!("install.json executable {exe_name:?} is invalid"),
        ));
    }
    let exe_bytes = std::fs::read(dir.join(exe_name))
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", format!("{exe_name}: {e}")))?;
    let actual_sha = sha256_hex(&exe_bytes);
    if let Some(want) = install.get("executable_sha256").and_then(Value::as_str)
        && !want.is_empty()
        && want != actual_sha
    {
        return Err(CliError::new(
            "SW_MODULE_UPGRADE_DIGEST_MISMATCH",
            format!("{expected_id} executable sha256 mismatch"),
        ));
    }
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(&manifest_text)
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", e.to_string()))?
        .to_string();
    let schemas_digest = sw_digest::digest::<sw_digest::Payload>(&schemas_text)
        .map_err(|e| CliError::new("SW_BUNDLE_READ_FAILED", e.to_string()))?
        .to_string();
    let bundle_generation = bundle_generation_digest(&manifest_digest, &actual_sha)?;
    let trust = match install.get("trust").and_then(Value::as_str) {
        Some("trusted") => BundleTrust::Trusted,
        _ => BundleTrust::Untrusted,
    };
    let signer = install
        .get("signer")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let conformance_digest = install
        .get("conformance")
        .and_then(Value::as_str)
        .filter(|s| is_sha256_prefixed(s))
        .map(str::to_owned)
        .or_else(|| {
            std::fs::read(dir.join(CONFORMANCE_FILE))
                .ok()
                .map(|bytes| format!("sha256:{}", sha256_hex(&bytes)))
                .filter(|s| is_sha256_prefixed(s))
        });
    if !is_lower_hex_64(&actual_sha) {
        return Err(CliError::new(
            "SW_BUNDLE_READ_FAILED",
            "invalid executable sha256",
        ));
    }
    Ok(LockedBundle {
        version,
        registry: None,
        reference: None,
        platform: format!(
            "{}/{}",
            sw_client_cli_core::version::go_os(),
            sw_client_cli_core::version::go_arch()
        ),
        trust,
        signer,
        bundle_generation,
        manifest_digest,
        schemas_digest,
        executable_sha256: actual_sha,
        conformance_digest,
    })
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;

fn rollback_offline(
    ctx: &mut CliCtx<'_>,
    bundle: &str,
    target_generation: Option<&str>,
) -> CliResult<()> {
    let resolved = if bundles_root(ctx).join(bundle).is_dir() {
        bundle.to_owned()
    } else if is_first_party_blood_provider(bundle) {
        first_party_bundle_id(bundle)
    } else {
        bundle.to_owned()
    };
    let bundle_dir = bundles_root(ctx).join(&resolved);
    let prev_dir = bundle_dir.join(".previous");
    let prev_meta = std::fs::symlink_metadata(&prev_dir).map_err(|_| {
        CliError::new(
            "SW_MODULE_UPGRADE_NO_PREVIOUS",
            format!("no previous generation stored for bundle {resolved:?}"),
        )
    })?;
    if prev_meta.file_type().is_symlink() || !prev_meta.file_type().is_dir() {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("{} is not a regular directory", prev_dir.display()),
        ));
    }
    let locked = locked_bundle_from_dir(&prev_dir, &resolved)?;
    if let Some(want) = target_generation
        && locked.bundle_generation != want
    {
        return Err(CliError::new(
            "SW_MODULE_UPGRADE_DIGEST_MISMATCH",
            format!(
                "previous generation {} does not match --target-generation {want}",
                locked.bundle_generation
            ),
        ));
    }
    let slot = locked
        .bundle_generation
        .strip_prefix("sha256:")
        .unwrap_or(&locked.bundle_generation)
        .to_owned();
    if !is_lower_hex_64(&slot) {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!(
                "invalid previous generation digest {:?}",
                locked.bundle_generation
            ),
        ));
    }
    let target_slot_dir = bundle_dir.join(&slot);
    if !target_slot_dir.is_dir() {
        copy_generation_dir_files(&prev_dir, &target_slot_dir)?;
    }
    let prior_current = read_current_target(&bundle_dir).filter(|(name, _)| name != &slot);
    if let Some((_, ref cur_dir)) = prior_current {
        rotate_previous_dir(&bundle_dir, cur_dir)?;
    }
    write_atomic(
        &bundle_dir.join(BUNDLE_CURRENT_FILE),
        format!("{slot}\n").as_bytes(),
        0o600,
        0o750,
    )?;
    #[derive(serde::Serialize)]
    struct OfflineRollbackReport {
        bundle: String,
        version: String,
        generation: String,
        current_slot: String,
        previous_slot: Option<String>,
        status: &'static str,
    }
    let report = OfflineRollbackReport {
        bundle: resolved,
        version: locked.version,
        generation: locked.bundle_generation,
        current_slot: slot,
        previous_slot: prior_current.map(|(name, _)| name),
        status: "rolled_back",
    };
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &report);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "Rolled back {} offline to {} ({}).",
            report.bundle, report.version, report.generation,
        ),
    )
}
