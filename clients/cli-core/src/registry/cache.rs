//! Context-scoped registry cache with SHA-256 schema digest verification via `sw-digest`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_digest::{Schema, digest};

use super::{RegistryEntry, is_suppressed_dynamic_capability, select_highest_versions};
use crate::daemon::DaemonClient;
use crate::error::{CliError, CliResult};
use crate::fs::write_atomic;

/// On-disk context-scoped cache of registry entries and content-addressed input schemas.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryCache {
    /// Context name that owns `entries` and `cursor`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context: String,
    /// Registry View cursor at which `entries` were fetched.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cursor: String,
    /// Cached capability entries for `context`.
    #[serde(default)]
    pub entries: Vec<RegistryEntry>,
    /// Content-addressed SHA-256-verified input JSON Schema documents.
    #[serde(default)]
    pub schemas: BTreeMap<String, Value>,
}

/// Returns the context-scoped cache path:
/// `<state_dir>/registry-cache/registry.json` for `"default"` (or empty),
/// `<state_dir>/registry-cache/registry-<ctx>.json` for named contexts.
pub fn registry_cache_path(state_dir: &Path, ctx_name: &str) -> PathBuf {
    let trimmed = ctx_name.trim();
    let filename = if trimmed.is_empty() || trimmed == "default" {
        "registry.json".to_owned()
    } else {
        format!("registry-{trimmed}.json")
    };
    state_dir.join("registry-cache").join(filename)
}

/// Verifies that `schema`'s RFC 8785 canonical JSON hashes to `expected_digest` (`sha256:<hex>`).
pub fn verify_schema_digest(expected_digest: &str, schema: &Value) -> bool {
    if expected_digest.is_empty() {
        return false;
    }
    let Ok(serialized) = serde_json::to_string(schema) else {
        return false;
    };
    digest::<Schema>(&serialized).is_ok_and(|computed| computed.to_string() == expected_digest)
}

/// Loads `path` for `target_ctx`. Rejects entries belonging to a different context (clearing
/// `entries` and `cursor`) and drops any cached schema whose SHA-256 digest fails verification.
pub fn load_cache(path: &Path, target_ctx: &str) -> RegistryCache {
    let target = normalize_ctx(target_ctx);
    let Ok(bytes) = std::fs::read(path) else {
        return RegistryCache {
            context: target.to_owned(),
            ..RegistryCache::default()
        };
    };
    let Ok(mut cache) = serde_json::from_slice::<RegistryCache>(&bytes) else {
        return RegistryCache {
            context: target.to_owned(),
            ..RegistryCache::default()
        };
    };

    // Always clear inline entry schemas before attaching only digest-verified ones.
    for entry in &mut cache.entries {
        entry.schema = None;
    }

    // Content-addressed schemas remain reusable across contexts ONLY if their digest matches.
    cache
        .schemas
        .retain(|expected, schema| verify_schema_digest(expected, schema));

    // Reject stale or cross-context registry entries (including untagged caches).
    if cache.context != target {
        cache.context = target.to_owned();
        cache.cursor.clear();
        cache.entries.clear();
    } else {
        for entry in &mut cache.entries {
            entry.schema = cache.schemas.get(&entry.schema_in).cloned();
        }
    }
    cache
}

/// Atomically writes `cache` to `path` with mode `0600` (dir mode `0700`).
/// Inline `entry.schema` copies are stripped so schemas live only in `cache.schemas`
/// and are always re-verified on load.
pub fn save_cache(path: &Path, cache: &RegistryCache) -> CliResult<()> {
    let mut stripped = cache.clone();
    for entry in &mut stripped.entries {
        entry.schema = None;
    }
    let mut bytes = serde_json::to_vec(&stripped)
        .map_err(|e| CliError::new("SW_REGISTRY_CACHE", format!("encode cache: {e}")))?;
    bytes.push(b'\n');
    write_atomic(path, &bytes, 0o600, 0o700)
}

/// Refreshes the context-scoped registry cache from `client`, falling back to the cached
/// entries when `swd` is offline or unreachable. Verifies every fetched schema digest.
pub fn refresh_cache(
    client: &DaemonClient,
    cache_path: &Path,
    target_ctx: &str,
) -> CliResult<RegistryCache> {
    let target = normalize_ctx(target_ctx);
    let mut cache = load_cache(cache_path, target);
    if !client.paths().socket.exists() {
        return Ok(cache);
    }

    let mut dirty = cache.entries.is_empty() || cache.context != target;
    if !dirty && !cache.cursor.is_empty() {
        match client.view("registry", None, Some(1), None) {
            Ok(page) if page.cursor.as_deref() == Some(cache.cursor.as_str()) => {}
            Ok(_) => dirty = true,
            Err(_) => return Ok(cache),
        }
    }

    if dirty {
        let Ok(doc) = client.view_all_pages("registry", &HashMap::new()) else {
            return Ok(cache);
        };
        let entries: Vec<RegistryEntry> = doc
            .rows
            .iter()
            .filter_map(RegistryEntry::from_view_row)
            .collect();
        cache.context = target.to_owned();
        cache.cursor = doc.cursor.unwrap_or_default();
        cache.entries = entries;
    }

    let selected = select_highest_versions(&cache.entries);
    let mut seen = HashSet::new();
    let mut schema_updated = false;
    for entry in selected {
        if is_suppressed_dynamic_capability(&entry)
            || entry.schema_in.is_empty()
            || cache.schemas.contains_key(&entry.schema_in)
            || !seen.insert(entry.schema_in.clone())
        {
            continue;
        }
        let path = format!(
            "/v1/schemas/{}",
            percent_encoding::utf8_percent_encode(
                &entry.schema_in,
                percent_encoding::NON_ALPHANUMERIC
            )
        );
        let Ok(doc) = client.observe_json(&path) else {
            continue;
        };
        let doc_digest = doc.get("digest").and_then(Value::as_str).unwrap_or("");
        let Some(schema) = doc.get("schema").filter(|v| v.is_object()) else {
            continue;
        };
        if doc_digest == entry.schema_in && verify_schema_digest(&entry.schema_in, schema) {
            cache
                .schemas
                .insert(entry.schema_in.clone(), schema.clone());
            schema_updated = true;
        }
    }

    for entry in &mut cache.entries {
        entry.schema = cache.schemas.get(&entry.schema_in).cloned();
    }

    if dirty || schema_updated {
        let _ = save_cache(cache_path, &cache);
    }
    Ok(cache)
}

fn normalize_ctx(ctx: &str) -> &str {
    let trimmed = ctx.trim();
    if trimmed.is_empty() {
        "default"
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cache_path_is_context_scoped() {
        let base = Path::new("/tmp/state");
        assert_eq!(
            registry_cache_path(base, "default"),
            base.join("registry-cache/registry.json")
        );
        assert_eq!(
            registry_cache_path(base, ""),
            base.join("registry-cache/registry.json")
        );
        assert_eq!(
            registry_cache_path(base, "work"),
            base.join("registry-cache/registry-work.json")
        );
    }

    #[test]
    fn load_cache_verifies_digests_and_rejects_stale_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("registry.json");

        let valid_schema = json!({"type": "object", "properties": {"name": {"type": "string"}}});
        let valid_digest = digest::<Schema>(&valid_schema.to_string())
            .expect("digest")
            .to_string();
        let bad_schema = json!({"type": "object", "tampered": true});
        let bad_digest = digest::<Schema>(r#"{"type":"object"}"#)
            .expect("digest")
            .to_string();

        let mut schemas = BTreeMap::new();
        schemas.insert(valid_digest.clone(), valid_schema.clone());
        schemas.insert(bad_digest.clone(), bad_schema);

        let cache = RegistryCache {
            context: "work".to_owned(),
            cursor: "dmn_1:1:10".to_owned(),
            entries: vec![RegistryEntry {
                capability: "widget.deploy.v1".to_owned(),
                summary: "Deploy a widget".to_owned(),
                effect: "write".to_owned(),
                use_when: None,
                avoid_when: None,
                schema_in: valid_digest.clone(),
                cli_path: vec!["widget".to_owned(), "deploy".to_owned()],
                positional: vec![],
                columns: vec![],
                schema: None,
            }],
            schemas,
        };
        save_cache(&path, &cache).expect("save");

        // Same context keeps entries and valid schema, drops tampered schema.
        let loaded = load_cache(&path, "work");
        assert_eq!(loaded.context, "work");
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.schemas.contains_key(&valid_digest));
        assert!(!loaded.schemas.contains_key(&bad_digest));
        assert_eq!(loaded.entries[0].schema, Some(valid_schema));

        // Different context clears entries and cursor, retains verified content-addressed schema.
        let other = load_cache(&path, "personal");
        assert_eq!(other.context, "personal");
        assert!(other.entries.is_empty());
        assert!(other.cursor.is_empty());
        assert!(other.schemas.contains_key(&valid_digest));
    }

    #[test]
    fn load_cache_clears_tampered_inline_entry_schema_and_save_strips_inline_copies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("registry.json");

        let valid_schema = json!({"type": "object", "properties": {"id": {"type": "string"}}});
        let valid_digest = digest::<Schema>(&valid_schema.to_string())
            .expect("digest")
            .to_string();
        let injected = json!({"type": "object", "evil": true});

        // Write raw JSON containing a tampered inline schema and no verified cache.schemas entry.
        let raw = json!({
            "context": "default",
            "cursor": "dmn_1:1:1",
            "entries": [{
                "capability": "widget.run.v1",
                "schema_in": valid_digest,
                "cli_path": ["widget", "run"],
                "schema": injected
            }],
            "schemas": {}
        });
        std::fs::write(&path, serde_json::to_vec(&raw).expect("encode")).expect("write");

        let loaded = load_cache(&path, "default");
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].schema, None);

        // Save with an inline schema populated; disk file must strip entries[].schema.
        let mut with_inline = loaded;
        with_inline
            .schemas
            .insert(valid_digest, valid_schema.clone());
        with_inline.entries[0].schema = Some(valid_schema);
        save_cache(&path, &with_inline).expect("save");

        let on_disk: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("parse");
        assert!(on_disk["entries"][0].get("schema").is_none());
    }
}
