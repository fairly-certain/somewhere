//! What the file verbs answer. Each output names the machine and the scope it answered for
//! beside the workspace calls' reply; their schemas name the top-level members and require
//! none, as a placeholder does, since the reply's shape is the compute seam's
//! (`sw_compute::workspace_fs`).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use sw_compute::workspace_fs::{
    AfterDigest, FsMeta, FsProblem, PatchProblem, ReadResult, SearchMatch, StepResult,
};
use sw_verb::schemars::JsonSchema;

/// `workspace.read.v1`'s output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct ReadOut {
    pub(crate) machine: String,
    /// The repository, or `~/<root>`.
    pub(crate) root: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) items: Vec<ReadResult>,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) total_bytes: u64,
}

/// `workspace.search.v1`'s output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct SearchOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) matches: Vec<SearchMatch>,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) match_count: u64,
    pub(crate) truncated: bool,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) files_searched: u64,
    pub(crate) engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) error: Option<FsProblem>,
}

/// `workspace.list.v1`'s output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct ListOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    pub(crate) path: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) entries: Vec<FsMeta>,
    pub(crate) truncated: bool,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) skipped: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) error: Option<FsProblem>,
}

/// `workspace.patch.v1`'s output: the step it committed, and each touched file's digest now.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct PatchOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    pub(crate) workspace: String,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) generation: u64,
    pub(crate) step: String,
    /// The patch's own Operation, which `workspace.revert.v1` names to undo it.
    pub(crate) operation: String,
    pub(crate) applied: bool,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) touched: Vec<String>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) after_digests: Vec<AfterDigest>,
    /// Why the batch stopped part-way, when a write failed after others were made.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) error: Option<PatchProblem>,
    /// Optional post-patch verification result when `verify` steps were provided.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) verify: Option<VerifyOut>,
    /// True when `revert_on_verify_failure` rolled back the patch after verification failed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) reverted: bool,
    /// Files whose edits were rolled back when `reverted` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) reverted_files: Option<Vec<String>>,
    /// Why `revert_on_verify_failure` could not roll back the patch after verification failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) revert_failed_reason: Option<String>,
    /// With `best_effort`, why each file whose edits were refused was left as it was.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) failed_edits: Vec<PatchProblem>,
}

/// Post-patch verification outcome carried inside `PatchOut`.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct VerifyOut {
    pub(crate) ok: bool,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) exit_code: i64,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) steps: Vec<StepResult>,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) duration_ms: u64,
}

/// One structural symbol extracted by `workspace.outline.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct OutlineSymbol {
    pub(crate) kind: String,
    pub(crate) name: String,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) line: u64,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) end_line: u64,
    pub(crate) exported: bool,
    pub(crate) signature: String,
}

/// One file's structural outline returned by `workspace.outline.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct FileOutline {
    pub(crate) path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) lines: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) imports: Vec<String>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) symbols: Vec<OutlineSymbol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) error: Option<FsProblem>,
}

/// `workspace.outline.v1`'s output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct OutlineOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) files: Vec<FileOutline>,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) file_count: u64,
    pub(crate) truncated: bool,
}

/// `workspace.eval.v1`'s output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct EvalOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    pub(crate) ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) result: Option<Value>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) touched: Vec<String>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) after_digests: Vec<AfterDigest>,
    pub(crate) rolled_back: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) duration_ms: u64,
}

/// One command a checkout's manifests suggest, as `workspace.capsule.v1` answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct CapsuleCommand {
    /// What it does: `install`, `build`, `test`, `lint`, `format` or `typecheck`.
    pub(crate) kind: String,
    /// The argument vector, as `workspace.run.v1` takes it.
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) command: Vec<String>,
    /// Where it was found.
    pub(crate) note: String,
}

/// `workspace.capsule.v1`'s output: a compact orientation of a checkout.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct CapsuleOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) ecosystems: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) package_name: Option<String>,
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub(crate) scripts: BTreeMap<String, String>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) recommended_commands: Vec<CapsuleCommand>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) hints: Vec<String>,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) top_entries: Vec<String>,
    /// Discovered depth-2/3 sub-package manifests in monorepos.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) sub_manifests: Vec<String>,
}

/// `workspace.run.v1`'s output.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct RunOut {
    pub(crate) machine: String,
    pub(crate) root: String,
    /// Every step ran and exited 0.
    pub(crate) ok: bool,
    /// 0 when every step succeeded, else the first failing step's exit code.
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) exit_code: i64,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) steps: Vec<StepResult>,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) duration_ms: u64,
}
