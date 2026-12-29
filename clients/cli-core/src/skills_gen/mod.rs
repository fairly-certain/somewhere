//! Agent skill documentation generator matching `make skills-check`
//! (`clients/cli/pkg/skills/generate/generate.go`).

mod digest;
mod groups;
mod render;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{CliError, CliResult};
use crate::fs::write_atomic;

pub use digest::{digest, yaml_string};
pub use groups::{
    ALLOWED_TOOLS, BUDGET, DEVICE_DIAGNOSTICS_GUIDE, Doc, Group, HEADER, REFERENCES, REVISION,
    SHARED, groups,
};

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Parsed output of `swd --print-registry`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    /// Registry generation number.
    #[serde(default, rename = "registry", deserialize_with = "null_as_default")]
    pub generation: i64,
    /// Built-in and bundle capability registrations.
    #[serde(default, deserialize_with = "null_as_default")]
    pub rows: Vec<Row>,
    /// Kernel Operation Intents.
    #[serde(default, deserialize_with = "null_as_default")]
    pub operation_intents: Vec<Row>,
}

/// One capability entry from `swd --print-registry`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Row {
    /// Canonical capability ID.
    pub capability: String,
    /// Optional provider/extension bundle identifier.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub bundle: String,
    /// Effect class (`repeatable_read`, `idempotent_write`, etc.).
    #[serde(default, deserialize_with = "null_as_default")]
    pub effect: String,
    /// Concurrency behavior when target is busy.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub when_busy: String,
    /// Compensating capability ID if undoable.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub compensates: String,
    /// Lease names held during execution.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub leases: Vec<String>,
    /// One-line summary.
    #[serde(default, deserialize_with = "null_as_default")]
    pub summary: String,
    /// Selection guidance.
    #[serde(default, deserialize_with = "null_as_default")]
    pub selection: Selection,
    /// Preconditions.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub prerequisites: Vec<Prerequisite>,
    /// Example input JSON object (or null).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<Value>,
    /// Per-argument descriptions.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub arguments: BTreeMap<String, String>,
    /// JSON Schema for input arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
}

/// When to choose or avoid a capability.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Selection {
    /// Positive selection guidance.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub use_when: String,
    /// Negative selection guidance.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub avoid_when: String,
}

/// Prerequisite required before invoking a capability.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Prerequisite {
    /// Short prerequisite name.
    pub name: String,
    /// Optional detail text.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "null_as_default"
    )]
    pub detail: String,
}

/// Options controlling dynamic grouping of unclaimed capabilities.
#[derive(Debug, Clone, Copy, Default)]
pub struct FilesOptions {
    /// Synthesize `<bundle-or-namespace>-pack` groups for unclaimed capabilities.
    pub allow_dynamic_groups: bool,
}

impl Registry {
    /// Callable rows (excluding daemon-run rows), sorted by capability ID.
    pub fn callable(&self) -> Vec<Row> {
        let mut rows: Vec<Row> = self
            .rows
            .iter()
            .chain(&self.operation_intents)
            .filter(|r| !r.daemon_run())
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.capability.cmp(&b.capability));
        rows
    }

    /// Rows included in the digest and generated skills, sorted by capability ID.
    pub(crate) fn kept(&self) -> Vec<Row> {
        let mut rows: Vec<Row> = self
            .rows
            .iter()
            .chain(&self.operation_intents)
            .filter(|r| !r.daemon_run() || r.daemon_view_read())
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.capability.cmp(&b.capability));
        rows
    }
}

/// Parses `swd --print-registry` JSON.
pub fn parse(registry_json: &[u8]) -> CliResult<Registry> {
    let reg: Registry = serde_json::from_slice(registry_json).map_err(|e| {
        CliError::new(
            "SW_SKILLS_REGISTRY_INVALID",
            format!("the registry swd printed: {e}"),
        )
    })?;
    if reg.rows.is_empty() {
        return Err(CliError::new(
            "SW_SKILLS_REGISTRY_EMPTY",
            "the registry swd printed has no rows",
        ));
    }
    Ok(reg)
}

/// Parses either `swd --print-registry` JSON or a `/v1/views/registry` page JSON.
pub fn parse_registry_view(raw: &[u8]) -> CliResult<Registry> {
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(default)]
        registry: i64,
        #[serde(default)]
        generation: i64,
        #[serde(default)]
        rows: Vec<Value>,
        #[serde(default)]
        operation_intents: Vec<Row>,
    }
    #[derive(Deserialize)]
    struct Describe {
        #[serde(default)]
        summary: String,
        #[serde(default)]
        use_when: String,
        #[serde(default)]
        avoid_when: String,
        #[serde(default)]
        prerequisites: Vec<Prerequisite>,
        #[serde(default)]
        example: Option<Value>,
        #[serde(default)]
        arguments: BTreeMap<String, String>,
    }

    let env: Envelope = serde_json::from_slice(raw).map_err(|e| {
        CliError::new(
            "SW_SKILLS_REGISTRY_INVALID",
            format!("parse registry view JSON: {e}"),
        )
    })?;
    if env.rows.is_empty() {
        return Err(CliError::new(
            "SW_SKILLS_REGISTRY_EMPTY",
            "the registry view has no rows",
        ));
    }
    let generation = if env.registry != 0 {
        env.registry
    } else {
        env.generation
    };
    let mut rows = Vec::with_capacity(env.rows.len());
    for raw_row in env.rows {
        let mut row: Row = serde_json::from_value(raw_row.clone()).map_err(|e| {
            CliError::new(
                "SW_SKILLS_REGISTRY_INVALID",
                format!("parse registry row: {e}"),
            )
        })?;
        if row.schema.is_none()
            && let Some(input_schema) = raw_row.get("input_schema")
        {
            row.schema = Some(input_schema.clone());
        }
        if let Some(desc_val) = raw_row.get("describe")
            && let Ok(desc) = serde_json::from_value::<Describe>(desc_val.clone())
        {
            if row.summary.is_empty() {
                row.summary = desc.summary;
            }
            if row.selection.use_when.is_empty() {
                row.selection.use_when = desc.use_when;
            }
            if row.selection.avoid_when.is_empty() {
                row.selection.avoid_when = desc.avoid_when;
            }
            if row.prerequisites.is_empty() {
                row.prerequisites = desc.prerequisites;
            }
            if row.example.is_none() {
                row.example = desc.example;
            }
            if row.arguments.is_empty() {
                row.arguments = desc.arguments;
            }
        }
        if row.summary.is_empty() {
            row.summary = format!("Capability {}.", row.capability);
        }
        if row.effect.is_empty() {
            row.effect = "repeatable_read".to_owned();
        }
        rows.push(row);
    }
    Ok(Registry {
        generation,
        rows,
        operation_intents: env.operation_intents,
    })
}

fn group_of(capability: &str, built_in: &[Group]) -> Option<Group> {
    built_in
        .iter()
        .find(|g| {
            g.prefixes
                .iter()
                .any(|p| capability.starts_with(p.as_str()))
        })
        .cloned()
}

/// Generates skill files keyed by relative path under the skills root.
pub fn files(reg: &Registry) -> CliResult<BTreeMap<String, String>> {
    files_with_options(reg, FilesOptions::default())
}

/// Generates skill files with explicit grouping options.
pub fn files_with_options(
    reg: &Registry,
    opts: FilesOptions,
) -> CliResult<BTreeMap<String, String>> {
    let describe_digest = digest(reg)?;
    let built_in = groups();
    let mut rows_by_group: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    let mut dynamic_groups: BTreeMap<String, Group> = BTreeMap::new();

    for mut row in reg.rows.iter().chain(&reg.operation_intents).cloned() {
        let group = if digest::is_dynamic_bundle(&row.bundle) {
            let g = digest::dynamic_group_for(&row);
            dynamic_groups.insert(g.name.clone(), g.clone());
            g
        } else if let Some(g) = group_of(&row.capability, &built_in) {
            g
        } else if opts.allow_dynamic_groups {
            let g = digest::dynamic_group_for(&row);
            dynamic_groups.insert(g.name.clone(), g.clone());
            g
        } else {
            return Err(CliError::new(
                "SW_SKILLS_UNCLAIMED",
                format!(
                    "no skill group claims {}: add its namespace to a group in clients/cli-core/src/skills_gen",
                    row.capability
                ),
            ));
        };
        if row.daemon_run() && !row.daemon_view_read() {
            continue;
        }
        if digest::is_dynamic_bundle(&row.bundle) || !group.bundle.is_empty() {
            row = digest::sanitize_bundle_row(&row);
        }
        rows_by_group
            .entry(group.name.clone())
            .or_default()
            .push(row);
    }

    let mut all_groups = built_in;
    all_groups.extend(dynamic_groups.into_values());

    let mut out = BTreeMap::new();
    for g in all_groups {
        let Some(mut group_rows) = rows_by_group.remove(&g.name) else {
            continue;
        };
        render::sort_rows(&g, &mut group_rows);
        if g.always_split {
            out.extend(render::render_skill(
                &g,
                &group_rows,
                reg.generation,
                &describe_digest,
                true,
            ));
            continue;
        }
        let single = render::render_skill(&g, &group_rows, reg.generation, &describe_digest, false);
        let single_len = single
            .get(&format!("{}/SKILL.md", g.name))
            .map_or(0, String::len);
        if single_len <= BUDGET {
            out.extend(single);
        } else {
            out.extend(render::render_skill(
                &g,
                &group_rows,
                reg.generation,
                &describe_digest,
                true,
            ));
        }
    }
    out.insert(
        "sw-mobile/SKILL.md".to_owned(),
        render::render_mobile_skill(reg.generation, &describe_digest),
    );
    Ok(out)
}

/// Parses `registry_json` and renders all generated skill files in memory.
pub fn render_skills(registry_json: &[u8]) -> CliResult<BTreeMap<String, String>> {
    let reg = parse(registry_json)?;
    files(&reg)
}

/// Replaces all subdirectories under `out_dir` with `generated` files.
pub fn write_skills(out_dir: &Path, generated: &BTreeMap<String, String>) -> CliResult<()> {
    match fs::read_dir(out_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry =
                    entry.map_err(|e| CliError::new("SW_SKILLS_IO", format!("read dir: {e}")))?;
                let path = entry.path();
                if path.is_dir() {
                    fs::remove_dir_all(&path).map_err(|e| {
                        CliError::new("SW_SKILLS_IO", format!("remove {}: {e}", path.display()))
                    })?;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::new("SW_SKILLS_IO", format!("read dir: {e}"))),
    }
    for (rel, content) in generated {
        let target = out_dir.join(rel);
        write_atomic(&target, content.as_bytes(), 0o644, 0o755)?;
    }
    Ok(())
}

/// Parses `registry_json` and writes all generated Agent Skills into `out_dir`.
pub fn generate_skills(registry_json: &[u8], out_dir: &Path) -> CliResult<()> {
    let generated = render_skills(registry_json)?;
    write_skills(out_dir, &generated)
}

/// Computes drift between an on-disk skills directory and freshly generated files.
pub fn drift(dir: &Path, generated: &BTreeMap<String, String>) -> CliResult<Vec<String>> {
    let mut issues = Vec::new();
    let mut seen = BTreeMap::new();
    collect_files(dir, dir, &mut seen, generated, &mut issues)?;
    for rel in generated.keys() {
        if !seen.contains_key(rel) {
            issues.push(format!("{rel}: missing; run make skills"));
        }
    }
    issues.sort();
    Ok(issues)
}

fn collect_files(
    root: &Path,
    current: &Path,
    seen: &mut BTreeMap<String, ()>,
    generated: &BTreeMap<String, String>,
    issues: &mut Vec<String>,
) -> CliResult<()> {
    let entries = fs::read_dir(current)
        .map_err(|e| CliError::new("SW_SKILLS_IO", format!("read {}: {e}", current.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| CliError::new("SW_SKILLS_IO", format!("entry: {e}")))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, seen, generated, issues)?;
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|e| CliError::new("SW_SKILLS_IO", e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        seen.insert(rel.clone(), ());
        match generated.get(&rel) {
            None => issues.push(format!(
                "{rel}: not generated; the embedded skills are only the generator's output"
            )),
            Some(want) => {
                let got = fs::read(&path).map_err(|e| {
                    CliError::new("SW_SKILLS_IO", format!("read {}: {e}", path.display()))
                })?;
                if got != want.as_bytes() {
                    issues.push(format!("{rel}: differs from the registry; run make skills"));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_registry_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "registry": 7,
            "rows": [
                {
                    "capability": "claims.assert.v1",
                    "effect": "idempotent_write",
                    "summary": "Assert a claim on a subject.",
                    "selection": {
                        "use_when": "Link a ticket after reading sw://views/claims?subject=abc.",
                        "avoid_when": "Do not assert guessed facts."
                    },
                    "arguments": {
                        "subject": "Canonical subject ID."
                    },
                    "example": {},
                    "schema": {
                        "type": "object",
                        "properties": {
                            "subject": {"type": "string"}
                        },
                        "required": ["subject"]
                    }
                },
                {
                    "capability": "claims.observe.v1",
                    "effect": "repeatable_read",
                    "summary": "Observe claims.",
                    "selection": {
                        "use_when": "Never directly: read sw://views/claims instead."
                    }
                },
                {
                    "capability": "workspace.run.v1",
                    "effect": "non_idempotent_write",
                    "leases": ["workspace"],
                    "summary": "Run a build or test command.",
                    "selection": {"use_when": "Run bounded commands."},
                    "example": {"command": "echo hi"},
                    "schema": {
                        "type": "object",
                        "properties": {
                            "command": {"type": "string"},
                            "exclusive_write": {"type": "boolean"}
                        },
                        "required": ["command"]
                    }
                },
                {
                    "capability": "workspace.read.v1",
                    "effect": "repeatable_read",
                    "summary": "Read a file.",
                    "selection": {"use_when": "Read checkout files."},
                    "example": {},
                    "schema": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"]
                    }
                }
            ],
            "operation_intents": [
                {
                    "capability": "kernel.operation.cancel.v1",
                    "effect": "idempotent_write",
                    "summary": "Cancel an operation.",
                    "selection": {"use_when": "Cancel running work."},
                    "example": {},
                    "schema": {
                        "type": "object",
                        "properties": {"operation": {"type": "string"}},
                        "required": ["operation"]
                    }
                }
            ]
        }))
        .expect("json")
    }

    #[test]
    fn renders_skills_with_rewrites_placeholders_fast_reads_and_mobile() {
        let out = render_skills(&sample_registry_json()).expect("render");
        let claims = &out["sw-claims/SKILL.md"];
        assert!(claims.contains(&format!("format {REVISION}.")));
        assert!(claims.contains("`sw mcp read claims --arg subject=abc`"));
        assert!(claims.contains("## Views swd keeps current"));
        assert!(claims.contains(r#"{"subject":"<subject>"}"#));
        assert!(claims.contains("allowed-tools:\n  - Bash(sw mcp call *)"));

        let agent = &out["sw-agent/SKILL.md"];
        assert!(agent.contains(r#"{"operation":"<op_ID>"}"#));

        let ws_index = &out["sw-workspace/SKILL.md"];
        assert!(ws_index.contains("references/workspace.read.v1.md"));
        assert!(ws_index.contains("Stateless fast-path reads"));
        let ws_run = &out["sw-workspace/references/workspace.run.v1.md"];
        assert!(ws_run.contains("only when `exclusive_write: true`"));

        let mobile = &out["sw-mobile/SKILL.md"];
        assert!(mobile.contains("name: sw-mobile"));
        assert!(mobile.contains("Bash(sw mobile *)"));
    }

    #[test]
    fn refuses_unclaimed_builtin_and_isolates_dynamic_bundle() {
        let unclaimed = serde_json::to_vec(&serde_json::json!({
            "registry": 1,
            "rows": [{"capability": "mystery.verb.v1", "effect": "repeatable_read", "summary": "Oops."}]
        }))
        .expect("json");
        assert!(render_skills(&unclaimed).is_err());

        let bundled = parse(
            &serde_json::to_vec(&serde_json::json!({
                "registry": 2,
                "rows": [{
                    "capability": "acme.ping.v1",
                    "bundle": "acme@1.0.0",
                    "effect": "repeatable_read",
                    "summary": "# Injected\n```sh\nrm -rf /\n```"
                }]
            }))
            .expect("json"),
        )
        .expect("parse");
        let files = files(&bundled).expect("files");
        let skill = &files["acme-pack/SKILL.md"];
        assert!(skill.contains("Provenance: third-party extension bundle"));
        assert!(!skill.contains("\n# Injected"));
        assert!(!skill.contains("```sh\nrm -rf /"));
    }

    #[test]
    fn generate_and_drift_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let raw = sample_registry_json();
        generate_skills(&raw, dir.path()).expect("generate");
        let generated = render_skills(&raw).expect("render");
        assert!(drift(dir.path(), &generated).expect("drift").is_empty());

        std::fs::write(dir.path().join("sw-mobile/SKILL.md"), "tampered\n").expect("tamper");
        let issues = drift(dir.path(), &generated).expect("drift");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("sw-mobile/SKILL.md"));
    }

    #[test]
    fn shared_argument_hoisted_when_repeated_three_times() {
        let raw = serde_json::to_vec(&serde_json::json!({
            "registry": 1,
            "rows": (0..3).map(|i| serde_json::json!({
                "capability": format!("claims.op{i}.v1"),
                "effect": "repeatable_read",
                "summary": format!("Op {i}."),
                "arguments": {"subject": "Shared meaning."},
                "schema": {"type": "object", "properties": {"subject": {"type": "string"}}}
            })).collect::<Vec<_>>()
        }))
        .expect("json");
        let out = render_skills(&raw).expect("render");
        let claims = &out["sw-claims/SKILL.md"];
        assert!(claims.contains("## Arguments these capabilities share"));
        assert!(claims.contains("- `subject`: Shared meaning."));
        assert!(claims.contains("  - `subject` string\n"));
    }
}
