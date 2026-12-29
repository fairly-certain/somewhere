//! Instance registration, bootstrap, and GCP provider setup helpers under the config lock.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::resolve::parse_document_value;
use super::validate_dynamic::{valid_context_name, valid_gcp_account, valid_gcp_config_dir};
use super::write::{CODE_NO_OP, edit, ensure_object, read_bytes_or_empty};
use crate::error::{CliError, CliResult};

/// Default digest-pinned Ubuntu 24.04 image seeded for new Docker instances.
pub const DEFAULT_DOCKER_WORKSPACE_IMAGE: &str =
    "ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac";

fn default_instance_config(kind: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if kind == "docker" {
        map.insert(
            "image".to_owned(),
            DEFAULT_DOCKER_WORKSPACE_IMAGE.to_owned(),
        );
    }
    map
}

fn implicit_host_backend(root: &Map<String, Value>) -> Option<(String, Map<String, Value>)> {
    let named = root
        .get("backend")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let specs: &[(&str, &[&str])] = &[
        ("firecracker", &["socket", "arch", "imported_machine_ids"]),
        ("apple", &["image"]),
    ];
    let (kind, allowed) = if !named.is_empty() {
        specs.iter().copied().find(|(k, _)| *k == named)?
    } else {
        specs
            .iter()
            .copied()
            .find(|(k, _)| matches!(root.get(*k), Some(Value::Object(_))))?
    };
    let mut cfg = Map::new();
    if let Some(Value::Object(sec)) = root.get(kind) {
        for &key in allowed {
            if let Some(v) = sec.get(key) {
                cfg.insert(key.to_owned(), v.clone());
            }
        }
    }
    Some((kind.to_owned(), cfg))
}

fn has_configured_provider_node(root: &Map<String, Value>) -> bool {
    if let Some(Value::Array(arr)) = root.get("instances")
        && !arr.is_empty()
    {
        return true;
    }
    if let Some(Value::String(b)) = root.get("backend")
        && !b.trim().is_empty()
    {
        return true;
    }
    matches!(root.get("firecracker"), Some(Value::Object(_)))
        || matches!(root.get("apple"), Some(Value::Object(_)))
}

fn upsert_instance_in_root(
    path: &Path,
    root: &mut Map<String, Value>,
    instance_id: &str,
    kind: &str,
    cfg: &BTreeMap<String, String>,
    explicit_cfg: &BTreeMap<String, String>,
) -> CliResult<Option<bool>> {
    let had_instances = matches!(root.get("instances"), Some(v) if !v.is_null());
    let implicit = if !had_instances {
        implicit_host_backend(root)
    } else {
        None
    };
    if !matches!(root.get("instances"), Some(Value::Array(_))) {
        if had_instances {
            return Err(CliError::new(
                "SW_CONFIG_INVALID",
                format!("{}: instances must be a sequence", path.display()),
            ));
        }
        root.insert("instances".to_owned(), Value::Array(Vec::new()));
    }
    let instances = root
        .get_mut("instances")
        .and_then(Value::as_array_mut)
        .unwrap_or_else(|| unreachable!());

    if let Some((imp_kind, mut imp_cfg)) = implicit {
        if instance_id == "local" && kind != imp_kind {
            return Err(CliError::new(
                "SW_INSTANCE_CONFLICT",
                format!(
                    "{} already defines instance \"local\" (implicit host backend) with kind {imp_kind:?} (cannot overwrite with {kind:?})",
                    path.display()
                ),
            ));
        }
        if instance_id == "local" && kind == imp_kind {
            for (k, v) in explicit_cfg {
                imp_cfg.insert(k.clone(), Value::String(v.clone()));
            }
            instances.push(json!({
                "id": "local",
                "kind": imp_kind,
                "configuration": Value::Object(imp_cfg),
            }));
            return Ok(Some(true));
        }
        instances.push(json!({
            "id": "local",
            "kind": imp_kind,
            "configuration": Value::Object(imp_cfg),
        }));
    }

    for item in instances.iter_mut() {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        if obj.get("id").and_then(Value::as_str) != Some(instance_id) {
            continue;
        }
        let existing_kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
        if !existing_kind.is_empty() && existing_kind != kind {
            return Err(CliError::new(
                "SW_INSTANCE_CONFLICT",
                format!(
                    "{} already defines instance {instance_id:?} with kind {existing_kind:?} (cannot overwrite with {kind:?})",
                    path.display()
                ),
            ));
        }
        if explicit_cfg.is_empty() {
            return Ok(None);
        }
        let cfg_obj = ensure_object(obj, "configuration");
        let mut changed = false;
        for (k, v) in explicit_cfg {
            if cfg_obj.get(k).and_then(Value::as_str) != Some(v.as_str()) {
                cfg_obj.insert(k.clone(), Value::String(v.clone()));
                changed = true;
            }
        }
        return if changed { Ok(Some(true)) } else { Ok(None) };
    }

    let mut cfg_obj = Map::new();
    for (k, v) in cfg {
        cfg_obj.insert(k.clone(), Value::String(v.clone()));
    }
    instances.push(json!({
        "id": instance_id,
        "kind": kind,
        "configuration": Value::Object(cfg_obj),
    }));
    Ok(Some(true))
}

/// Inserts or updates an instance entry under the exclusive config lock.
pub fn upsert_instance(path: &Path, instance_id: &str, kind: &str) -> CliResult<bool> {
    upsert_instance_with_config(path, instance_id, kind, &BTreeMap::new())
}

/// Inserts or updates an instance entry with explicit configuration keys.
pub fn upsert_instance_with_config(
    path: &Path,
    instance_id: &str,
    kind: &str,
    explicit_cfg: &BTreeMap<String, String>,
) -> CliResult<bool> {
    let default_cfg = default_instance_config(kind);
    let cfg = if explicit_cfg.is_empty() {
        &default_cfg
    } else {
        explicit_cfg
    };
    let mut added = false;
    let res = edit(path, |root| {
        match upsert_instance_in_root(path, root, instance_id, kind, cfg, explicit_cfg)? {
            Some(a) => {
                added = a;
                Ok(())
            }
            None => Err(CliError::new(CODE_NO_OP, "no-op")),
        }
    });
    match res {
        Ok(()) => Ok(added),
        Err(e) if e.code == CODE_NO_OP => Ok(false),
        Err(e) => Err(e),
    }
}

/// Atomically seeds `(instance_id, kind)` only if no provider instance or host backend is set.
pub fn bootstrap_instance_if_unconfigured(
    path: &Path,
    instance_id: &str,
    kind: &str,
) -> CliResult<bool> {
    let cfg = default_instance_config(kind);
    let empty = BTreeMap::new();
    let mut added = false;
    let res = edit(path, |root| {
        if has_configured_provider_node(root) {
            return Err(CliError::new(CODE_NO_OP, "already configured"));
        }
        if let Some(a) = upsert_instance_in_root(path, root, instance_id, kind, &cfg, &empty)? {
            added = a;
        }
        Ok(())
    });
    match res {
        Ok(()) => Ok(added),
        Err(e) if e.code == CODE_NO_OP => Ok(false),
        Err(e) => Err(e),
    }
}

fn find_provider_owner_context(
    root: &Map<String, Value>,
    instance_id: &str,
    exclude_ctx: &str,
) -> Option<String> {
    let contexts = root.get("contexts")?.as_object()?;
    for (other, val) in contexts {
        if other == exclude_ctx {
            continue;
        }
        let Some(providers) = val.get("providers").and_then(Value::as_array) else {
            continue;
        };
        if providers
            .iter()
            .filter_map(Value::as_str)
            .any(|p| p.trim() == instance_id)
        {
            return Some(other.clone());
        }
    }
    None
}

/// Atomically updates an optional `gcp` instance and `contexts.<ctx>.integrations.{gcp_account,gcp_config_dir}`.
pub fn upsert_gcp_provider_setup(
    path: &Path,
    context_name: &str,
    gcp_account: &str,
    gcp_config_dir: &str,
    instance_id: &str,
    project: &str,
    zone: &str,
) -> CliResult<()> {
    let ctx_name = context_name.trim();
    if !valid_context_name(ctx_name) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("invalid context name {context_name:?}"),
        ));
    }
    let acct = gcp_account.trim();
    if !valid_gcp_account(acct) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("invalid gcp_account {gcp_account:?}"),
        ));
    }
    let dir = gcp_config_dir.trim();
    if !dir.is_empty() && !valid_gcp_config_dir(dir) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("invalid gcp_config_dir {gcp_config_dir:?}"),
        ));
    }
    let res = edit(path, |root| {
        let mut changed = false;
        let trimmed_inst = instance_id.trim();
        let trimmed_proj = project.trim();
        let mut registered = "";
        if !trimmed_proj.is_empty() && !trimmed_inst.is_empty() {
            if let Some(other) = find_provider_owner_context(root, trimmed_inst, ctx_name) {
                return Err(CliError::new(
                    "SW_PROVIDER_INSTANCE_CONFLICT",
                    format!("instance {trimmed_inst:?} is already owned by context {other:?}"),
                )
                .with_hint("Pass --instance <id> to register GCP under a distinct instance ID."));
            }
            let mut inst_cfg = BTreeMap::new();
            inst_cfg.insert("project".to_owned(), trimmed_proj.to_owned());
            inst_cfg.insert("zone".to_owned(), zone.trim().to_owned());
            if upsert_instance_in_root(path, root, trimmed_inst, "gcp", &inst_cfg, &inst_cfg)?
                .is_some()
            {
                changed = true;
            }
            registered = trimmed_inst;
        }
        let contexts = ensure_object(root, "contexts");
        let ctx_node = ensure_object(contexts, ctx_name);
        let int_node = ensure_object(ctx_node, "integrations");
        if int_node.get("gcp_account").and_then(Value::as_str) != Some(acct) {
            int_node.insert("gcp_account".to_owned(), json!(acct));
            changed = true;
        }
        if !dir.is_empty() && int_node.get("gcp_config_dir").and_then(Value::as_str) != Some(dir) {
            int_node.insert("gcp_config_dir".to_owned(), json!(dir));
            changed = true;
        }
        if !registered.is_empty() {
            let needs_bind = ctx_name != "default"
                || ctx_node
                    .get("providers")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
            if needs_bind {
                let mut list: Vec<Value> = ctx_node
                    .get("providers")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if !list
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| s.trim() == registered)
                {
                    list.push(json!(registered));
                    ctx_node.insert("providers".to_owned(), Value::Array(list));
                    changed = true;
                }
            }
        }
        if !changed {
            return Err(CliError::new(CODE_NO_OP, "no-op"));
        }
        Ok(())
    });
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.code == CODE_NO_OP => Ok(()),
        Err(e) => Err(e),
    }
}

/// Convenience wrapper for updating GCP integration metadata without modifying an instance.
pub fn upsert_context_gcp_integration(
    path: &Path,
    context_name: &str,
    gcp_account: &str,
    gcp_config_dir: &str,
    instance_id: &str,
) -> CliResult<()> {
    upsert_gcp_provider_setup(
        path,
        context_name,
        gcp_account,
        gcp_config_dir,
        instance_id,
        "",
        "",
    )
}

/// Returns true if `path` defines at least one instance or host backend section.
pub fn has_configured_provider(path: &Path) -> CliResult<bool> {
    let text = String::from_utf8(read_bytes_or_empty(path)?)
        .map_err(|e| CliError::new("SW_CONFIG_INVALID", e.to_string()))?;
    let doc = parse_document_value(path, &text)?;
    Ok(doc.as_object().is_some_and(has_configured_provider_node))
}

/// Returns the configured kind for `instance_id` (or implicit `"local"` host backend).
pub fn instance_kind(path: &Path, instance_id: &str) -> CliResult<Option<String>> {
    let text = String::from_utf8(read_bytes_or_empty(path)?)
        .map_err(|e| CliError::new("SW_CONFIG_INVALID", e.to_string()))?;
    let doc = parse_document_value(path, &text)?;
    let Some(root) = doc.as_object() else {
        return Ok(None);
    };
    if let Some(Value::Array(arr)) = root.get("instances") {
        for item in arr {
            if item.get("id").and_then(Value::as_str) == Some(instance_id) {
                return Ok(item.get("kind").and_then(Value::as_str).map(str::to_owned));
            }
        }
        return Ok(None);
    }
    if instance_id == "local"
        && let Some((kind, _)) = implicit_host_backend(root)
    {
        return Ok(Some(kind));
    }
    Ok(None)
}

/// Returns `(kind, string_config_values)` for `instance_id` in `path`.
pub fn instance_config_values(
    path: &Path,
    instance_id: &str,
) -> CliResult<Option<(String, BTreeMap<String, String>)>> {
    let text = String::from_utf8(read_bytes_or_empty(path)?)
        .map_err(|e| CliError::new("SW_CONFIG_INVALID", e.to_string()))?;
    let doc = parse_document_value(path, &text)?;
    let Some(arr) = doc.get("instances").and_then(Value::as_array) else {
        return Ok(None);
    };
    for item in arr {
        if item.get("id").and_then(Value::as_str) != Some(instance_id) {
            continue;
        }
        let kind = item
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut vals = BTreeMap::new();
        if let Some(Value::Object(cfg)) = item.get("configuration") {
            for (k, v) in cfg {
                if let Some(s) = v.as_str() {
                    vals.insert(k.clone(), s.to_owned());
                } else if !v.is_object() && !v.is_array() && !v.is_null() {
                    vals.insert(k.clone(), v.to_string());
                }
            }
        }
        return Ok(Some((kind, vals)));
    }
    Ok(None)
}
