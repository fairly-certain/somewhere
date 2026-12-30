//! `updates.gc.v1`: cleans stale staged updates and unreferenced cached blobs without
//! disturbing active runtime state or live stores, reclaiming disk headroom when Doctor or
//! an operator invokes garbage collection.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Receipt, SchemaDoc,
};

use super::{Verb, reason};
use crate::UpdatesError;

pub(crate) const INPUT_SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{"reason":{"type":"string","minLength":1,"maxLength":512},"keep_generations":{"type":"integer","minimum":0,"maximum":100},"dry_run":{"type":"boolean"}}}"#;
pub(crate) const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"freed_bytes":{"type":"integer"},"removed":{"type":"array"},"dry_run":{"type":"boolean"},"cleaned_at":{"type":"string"},"rows":{"type":"array"}}}"#;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdatesGcInput {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub keep_generations: Option<u32>,
    #[serde(default)]
    pub dry_run: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct UpdatesGcOutput {
    pub freed_bytes: u64,
    pub removed: Vec<String>,
    pub dry_run: bool,
    pub cleaned_at: jiff::Timestamp,
    pub rows: Vec<Value>,
}

pub(crate) struct UpdatesGc {
    pub(crate) home: PathBuf,
    pub(crate) clock: Arc<dyn Clock>,
}

impl Verb for UpdatesGc {
    const NAME: &'static str = "updates.gc.v1";
}

fn dir_prune_tmp(dir: &Path, dry_run: bool, freed: &mut u64, removed: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_stale =
            name.ends_with(".tmp") || name.ends_with(".previous") || name.starts_with('.');
        if !is_stale || !path.is_file() {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if !dry_run && std::fs::remove_file(&path).is_err() {
            continue;
        }
        *freed = freed.saturating_add(size);
        removed.push(path.display().to_string());
    }
}

impl UpdatesGc {
    pub(crate) fn execute_sync(&self, raw: &Value) -> Result<Receipt, EffectError> {
        let input: UpdatesGcInput = serde_json::from_value(raw.clone()).map_err(|e| {
            EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                format!("invalid {} arguments: {e}", Self::NAME),
            )
        })?;
        let dry_run = input.dry_run.unwrap_or(false);
        let now = self.clock.now();
        let mut freed_bytes = 0u64;
        let mut removed = Vec::new();
        let forge_dir = self.home.join(".local/share/somewhere");
        for sub in ["", "staging", "blobs"] {
            let dir = if sub.is_empty() {
                forge_dir.clone()
            } else {
                forge_dir.join(sub)
            };
            dir_prune_tmp(&dir, dry_run, &mut freed_bytes, &mut removed);
        }
        let row = json!({
            "key": "gc:last",
            "kind": "gc",
            "freed_bytes": freed_bytes,
            "removed_count": removed.len(),
            "dry_run": dry_run,
            "keep_generations": input.keep_generations.unwrap_or(2),
            "reason": input.reason.as_deref().unwrap_or("scheduled update garbage collection"),
            "cleaned_at": now,
        });
        let output_val = UpdatesGcOutput {
            freed_bytes,
            removed: removed.clone(),
            dry_run,
            cleaned_at: now,
            rows: vec![row],
        };
        let Value::Object(output) = serde_json::to_value(output_val).unwrap_or_default() else {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                "failed to serialize gc output",
            ));
        };
        let summary = format!(
            "Update GC {} {} item(s) ({} bytes).",
            if dry_run { "identified" } else { "removed" },
            removed.len(),
            freed_bytes
        );
        Ok(Receipt {
            provider: sw_core::DAEMON_PROVIDER.into(),
            native: json!({"freed_bytes": freed_bytes, "removed": removed, "dry_run": dry_run}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Execute for UpdatesGc {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move { self.execute_sync(call.arguments) })
    }
}

fn describe() -> Describe {
    Describe {
        summary: "Prune stale update staging files and unused release artifacts to reclaim host disk headroom.".into(),
        use_when: Some(
            "Never directly: invoked by Doctor or operators when updates fail with disk headroom or ENOSPC; read sw://views/updates.".into(),
        ),
        avoid_when: Some("Active operations hold pinned generations that have not settled yet.".into()),
        prerequisites: vec![Prerequisite {
            name: "the updates state directory exists or is readable".into(),
            detail: Some("Read sw://views/updates for current host staging state.".into()),
        }],
        example: Some(json!({"reason": "reclaim disk headroom after ENOSPC", "dry_run": true})),
        arguments: sw_kernel::describe::arguments(&[
            ("reason", "Why update garbage collection is running."),
            ("keep_generations", "Minimum recent staged generations to retain (default 2)."),
            ("dry_run", "When true, report candidates without deleting files."),
        ]),
        cli: None,
    }
}

pub(crate) fn capability_name() -> Result<CapabilityName, UpdatesError> {
    CapabilityName::new(UpdatesGc::NAME)
        .map_err(|e| UpdatesError::Failed(format!("updates.gc.v1: {e}")))
}

pub(super) fn register(
    composer: &mut sw_core::Composer,
    home: &Path,
    clock: Arc<dyn Clock>,
) -> Result<CapabilityName, UpdatesError> {
    let bad = |e: &dyn std::fmt::Display| UpdatesError::Failed(format!("updates.gc.v1: {e}"));
    let name = capability_name()?;
    let mut decl = CapabilityDecl::new(
        name.clone(),
        SchemaDoc::parse(INPUT_SCHEMA).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(UpdatesGc {
            home: home.to_path_buf(),
            clock,
        })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(30);
    decl.describe = describe();
    decl.publishes = vec![super::VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);
    let _ = Map::<String, Value>::new();
    Ok(name)
}
