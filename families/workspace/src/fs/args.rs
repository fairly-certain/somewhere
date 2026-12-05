//! What the file verbs are called with. Each takes the machine, its instance, and either the
//! repository under `~/stack` or a root directory under the home (the home when neither),
//! beside its own members; a writer also takes the workspace's other repositories, so its
//! Lease is the one an edit of the same checkout takes. Every member but the machine and the
//! verb's own batch is optional, and an unknown member is refused.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::Deserialize;
use sw_compute::GuestPath;
use sw_compute::workspace_fs::{EditOp, ExecStep, PatchEdit, ReadItem};
use sw_verb::schemars::JsonSchema;

use super::Scope;
use crate::failure::WorkspaceFailure;

/// The members every file verb takes, written out in each verb's arguments because an
/// unknown member is refused and serde refuses none through a flattened member.
macro_rules! scoped {
    ($(#[$meta:meta])* $name:ident { $($(#[$fmeta:meta])* $field:ident : $ty:ty,)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Deserialize, JsonSchema)]
        #[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
        #[serde(deny_unknown_fields)]
        pub(crate) struct $name {
            pub(crate) machine: String,
            #[serde(default)]
            #[schemars(with = "String")]
            pub(crate) instance: Option<String>,
            #[serde(default)]
            #[schemars(with = "String")]
            pub(crate) repository: Option<String>,
            #[serde(default)]
            #[schemars(with = "String")]
            pub(crate) root: Option<String>,
            $($(#[$fmeta])* pub(crate) $field: $ty,)*
        }

        impl $name {
            /// Where the call's paths are.
            pub(crate) fn scope(&self) -> Scope {
                Scope {
                    machine: self.machine.clone(),
                    instance: self.instance.clone(),
                    repository: self.repository.clone(),
                    repositories: self.repositories(),
                    root: self.root.clone(),
                }
            }
        }
    };
}

scoped! {
    /// `workspace.read.v1`'s arguments.
    ReadArguments {
        items: Vec<ReadItemArgument>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_total_bytes: Option<u64>,
        #[serde(default)]
        include_line_numbers: bool,
    }
}

scoped! {
    /// `workspace.search.v1`'s arguments.
    SearchArguments {
        pattern: String,
        #[serde(default)]
        #[schemars(with = "String")]
        path: Option<String>,
        #[serde(default)]
        literal: bool,
        #[serde(default)]
        #[schemars(with = "bool")]
        case_sensitive: Option<bool>,
        #[serde(default)]
        globs: Vec<String>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_matches: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        context_lines: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_bytes: Option<u64>,
    }
}

scoped! {
    /// `workspace.list.v1`'s arguments.
    ListArguments {
        #[serde(default)]
        path: String,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        depth: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_entries: Option<u64>,
        #[serde(default)]
        #[schemars(with = "bool")]
        include_hidden: Option<bool>,
        #[serde(default)]
        #[schemars(with = "Vec<String>")]
        skip: Option<Vec<String>>,
    }
}

fn default_true() -> bool {
    true
}

scoped! {
    /// `workspace.outline.v1`'s arguments.
    OutlineArguments {
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        #[schemars(with = "String")]
        path: Option<String>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        depth: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_files: Option<u64>,
        #[serde(default)]
        include_imports: bool,
        #[serde(default)]
        exclude_tests: bool,
        #[serde(default)]
        exported_only: bool,
    }
}

scoped! {
    /// `workspace.capsule.v1`'s arguments.
    CapsuleArguments {
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_depth: Option<u64>,
    }
}

/// The runtime language for `workspace.eval.v1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvalLanguage {
    #[default]
    Js,
    Python,
}

scoped! {
    /// `workspace.eval.v1`'s arguments.
    EvalArguments {
        #[serde(default)]
        repositories: Vec<String>,
        code: String,
        #[serde(default)]
        language: EvalLanguage,
        #[serde(default)]
        write: bool,
        #[serde(default = "default_true")]
        strip_ansi: bool,
        #[serde(default)]
        omit_stderr_on_success: bool,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        timeout_seconds: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_output_bytes: Option<u64>,
    }
}

scoped! {
    /// `workspace.patch.v1`'s arguments.
    PatchArguments {
        #[serde(default)]
        repositories: Vec<String>,
        edits: Vec<EditArgument>,
        #[serde(default)]
        fsync: bool,
        #[serde(default)]
        #[schemars(with = "String")]
        step: Option<String>,
        #[serde(default)]
        verify: Vec<RunStepArgument>,
        #[serde(default = "default_true")]
        strip_ansi: bool,
        #[serde(default = "default_true")]
        omit_stderr_on_success: bool,
        #[serde(default)]
        revert_on_verify_failure: bool,
        #[serde(default)]
        best_effort: bool,
        #[serde(default)]
        refresh_digests_after_verify: bool,
    }
}

scoped! {
    /// `workspace.run.v1`'s arguments.
    RunArguments {
        #[serde(default)]
        repositories: Vec<String>,
        #[serde(default)]
        command: Vec<String>,
        #[serde(default)]
        steps: Vec<RunStepArgument>,
        #[serde(default)]
        #[schemars(with = "bool")]
        stop_on_error: Option<bool>,
        #[serde(default)]
        parallel: bool,
        #[serde(default = "default_true")]
        strip_ansi: bool,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        tail_lines: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        stdout_tail_lines: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        stderr_tail_lines: Option<u64>,
        #[serde(default = "default_true")]
        omit_stderr_on_success: bool,
        #[serde(default)]
        #[schemars(with = "String")]
        grep: Option<String>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        context_lines: Option<u64>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        secrets: BTreeMap<String, String>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        timeout_seconds: Option<u64>,
        #[serde(default)]
        #[schemars(schema_with = "sw_verb::schema::integer")]
        max_output_bytes: Option<u64>,
        #[serde(default)]
        exclusive_write: bool,
    }
}

impl ReadArguments {
    fn repositories(&self) -> Vec<String> {
        Vec::new()
    }
}

impl SearchArguments {
    fn repositories(&self) -> Vec<String> {
        Vec::new()
    }
}

impl ListArguments {
    fn repositories(&self) -> Vec<String> {
        Vec::new()
    }
}

impl CapsuleArguments {
    fn repositories(&self) -> Vec<String> {
        Vec::new()
    }
}

impl OutlineArguments {
    fn repositories(&self) -> Vec<String> {
        Vec::new()
    }
}

impl EvalArguments {
    fn repositories(&self) -> Vec<String> {
        self.repositories.clone()
    }
}

impl PatchArguments {
    fn repositories(&self) -> Vec<String> {
        self.repositories.clone()
    }
}

impl RunArguments {
    fn repositories(&self) -> Vec<String> {
        self.repositories.clone()
    }
}

/// One file to read: lines `start_line..=end_line` (the whole file by default), or bytes from
/// `byte_offset`, the `next_byte_offset` a truncated read answered.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadItemArgument {
    pub(crate) path: String,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) start_line: Option<u64>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) end_line: Option<u64>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) byte_offset: Option<u64>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) max_bytes: Option<u64>,
}

impl From<ReadItemArgument> for ReadItem {
    fn from(a: ReadItemArgument) -> Self {
        ReadItem {
            path: a.path,
            start_line: a.start_line,
            end_line: a.end_line,
            byte_offset: a.byte_offset,
            max_bytes: a.max_bytes,
        }
    }
}

/// What one edit does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum EditKind {
    #[default]
    ReplaceExact,
    ReplaceRange,
    WriteFile,
    DeleteFile,
}

/// One structured edit: `op` and the members it takes.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditArgument {
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) op: EditKind,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) expected_sha256: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) target: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) replacement: Option<String>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) expected_matches: Option<u64>,
    #[serde(default)]
    pub(crate) replace_all: bool,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) start_line: Option<u64>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) end_line: Option<u64>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) expected_first_line: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) expected_last_line: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) content: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) content_base64: Option<String>,
    #[serde(default)]
    pub(crate) create_parents: bool,
    #[serde(default)]
    pub(crate) overwrite: bool,
}

impl EditArgument {
    /// The edit as the workspace calls take it, or why its members do not make one.
    pub(crate) fn edit(self, index: usize) -> Result<PatchEdit, WorkspaceFailure> {
        let bad = |what: &str| {
            WorkspaceFailure::Arguments(format!("edit {index} ({}): {what}", self.path))
        };
        let op = match self.op {
            EditKind::ReplaceExact => EditOp::ReplaceExact {
                target: self
                    .target
                    .clone()
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| bad("replace_exact names a non-empty target"))?,
                replacement: self.replacement.clone().unwrap_or_default(),
                expected_matches: self.expected_matches,
                replace_all: self.replace_all,
            },
            EditKind::ReplaceRange => EditOp::ReplaceRange {
                start_line: self
                    .start_line
                    .ok_or_else(|| bad("replace_range names start_line"))?,
                end_line: self
                    .end_line
                    .ok_or_else(|| bad("replace_range names end_line"))?,
                replacement: self.replacement.clone().unwrap_or_default(),
            },
            EditKind::WriteFile => EditOp::WriteFile {
                content: match (&self.content, &self.content_base64) {
                    (Some(text), None) => text.clone().into_bytes(),
                    (None, Some(encoded)) => {
                        use base64::Engine as _;
                        base64::engine::general_purpose::STANDARD
                            .decode(encoded)
                            .map_err(|_| bad("content_base64 is not standard base64"))?
                    }
                    (None, None) => {
                        return Err(bad("write_file names content or content_base64"));
                    }
                    (Some(_), Some(_)) => {
                        return Err(bad("name content or content_base64, not both"));
                    }
                },
                create_parents: self.create_parents,
                overwrite: self.overwrite,
            },
            EditKind::DeleteFile => EditOp::DeleteFile,
        };
        Ok(PatchEdit {
            path: self.path,
            expected_sha256: self.expected_sha256,
            op,
        })
    }
}

/// One command of a run: an argument vector, never a shell string.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunStepArgument {
    pub(crate) command: Vec<String>,
    #[serde(default)]
    pub(crate) env: BTreeMap<String, String>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) timeout_seconds: Option<u64>,
    #[serde(default)]
    #[schemars(with = "String")]
    pub(crate) directory: Option<String>,
    #[serde(default)]
    #[schemars(with = "bool")]
    pub(crate) strip_ansi: Option<bool>,
    #[serde(default)]
    #[schemars(with = "bool")]
    pub(crate) omit_stderr_on_success: Option<bool>,
}

/// A timeout of `seconds`, at least one second and at most `cap`; `default` when unnamed.
pub(crate) fn seconds(
    seconds: Option<u64>,
    default: SignedDuration,
    cap: SignedDuration,
) -> SignedDuration {
    match seconds {
        None => default,
        Some(s) => SignedDuration::from_secs(i64::try_from(s.max(1)).unwrap_or(i64::MAX)).min(cap),
    }
}

impl RunStepArgument {
    /// The step as the workspace calls take it.
    pub(crate) fn step(self, cap: SignedDuration) -> Result<ExecStep, WorkspaceFailure> {
        if self.command.first().is_none_or(|c| c.trim().is_empty()) {
            return Err(WorkspaceFailure::NoCommand);
        }
        let directory = self
            .directory
            .filter(|d| !d.is_empty() && d != ".")
            .map(GuestPath::new)
            .transpose()
            .map_err(|e| WorkspaceFailure::Arguments(e.to_string()))?;
        Ok(ExecStep {
            argv: self.command,
            env: self.env,
            timeout: self.timeout_seconds.map(|s| seconds(Some(s), cap, cap)),
            directory,
        })
    }
}
