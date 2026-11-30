//! Typed file and command calls in a running machine's workspace: batched reads with digests,
//! all-or-nothing structured edits, code search, metadata, bounded listings and warm command
//! steps. [`WorkspaceFs`] is the seam: a kind with a native channel implements it, and
//! [`ExecutorFsFallback`](crate::ExecutorFsFallback) serves it for any kind over
//! [`Executor::run`](crate::Executor::run).
//!
//! Like [`Executor::run`](crate::Executor::run), no call starts a machine. A machine that is not
//! running answers [`WorkspaceFsReply::NotRunning`] with its state, and nothing is read or
//! written. A per-item problem (a missing file, a binary file) is an answer inside the reply; a
//! [`ProviderError`] is a call that could not be made or answered.
//!
//! Every path is relative to the request's `root`, a directory under the guest user's home.
//! A path holds no `..` part and does not start with `/`. Digests travel as
//! `sha256:<64 lowercase hex digits>`. Bytes that are not text travel as standard base64 in
//! the fields named `*_base64`.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;

use crate::error::ProviderError;
use crate::identity::MachineState;
use crate::run::{GuestPath, RunDir};
use crate::traits::OperationContext;

/// Default byte budget for a whole read batch.
pub const READ_TOTAL_BYTES: u64 = 64 << 10;
/// Default byte budget for one read item.
pub const READ_ITEM_BYTES: u64 = 48 << 10;
/// The most either read budget may be raised to.
pub const READ_HARD_CAP_BYTES: u64 = 128 << 10;
/// Default limit on the pre-edit bytes a patch returns for revert.
pub const SNAPSHOT_LIMIT: u64 = 4 << 20;

/// How a machine answered a workspace call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceFsReply<T> {
    /// The call ran; per-item problems are inside the reply.
    Ok(T),
    /// The machine is not running, in the state named. Nothing was read, written or started.
    NotRunning(MachineState),
}

impl<T> WorkspaceFsReply<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> WorkspaceFsReply<U> {
        match self {
            WorkspaceFsReply::Ok(value) => WorkspaceFsReply::Ok(f(value)),
            WorkspaceFsReply::NotRunning(state) => WorkspaceFsReply::NotRunning(state),
        }
    }
}

/// A per-item problem that leaves the rest of a batch intact, with a stable code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsProblem {
    pub code: String,
    pub message: String,
}

impl FsProblem {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

/// One file to read. Without `byte_offset` it reads lines `start_line..=end_line` (1-based,
/// the whole file by default); with it, bytes from that offset. Whole lines are returned while
/// the budget allows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadItem {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadRequest {
    pub machine: String,
    pub root: RunDir,
    pub items: Vec<ReadItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_bytes: Option<u64>,
    /// Prefixes each returned line with its number, right-aligned to six columns, and a tab.
    #[serde(default)]
    pub include_line_numbers: bool,
    pub timeout: SignedDuration,
}

/// One item's outcome. `error` codes: `invalid_path`, `escape_refused`, `not_found`,
/// `is_directory`, `not_regular`, `binary_file`, `too_large`, `permission_denied`,
/// `range_out_of_bounds`, `io`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadResult {
    pub path: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u64>,
    pub truncated: bool,
    /// Where to continue with `byte_offset` when `truncated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_byte_offset: Option<u64>,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<FsProblem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadReply {
    pub items: Vec<ReadResult>,
    pub total_bytes: u64,
}

/// One structured edit, as `op` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EditOp {
    /// Replace `target` with `replacement`. Exactly `expected_matches` occurrences (default 1)
    /// must exist, unless `replace_all` is set without `expected_matches`.
    ReplaceExact {
        target: String,
        replacement: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_matches: Option<u64>,
        #[serde(default)]
        replace_all: bool,
    },
    /// Replace lines `start_line..=end_line` (1-based). `end_line = start_line - 1` inserts
    /// before `start_line`; `start_line = total_lines + 1` appends.
    ReplaceRange {
        start_line: u64,
        end_line: u64,
        replacement: String,
    },
    /// Write the whole file.
    WriteFile {
        #[serde(rename = "content_base64", with = "base64_bytes")]
        content: Vec<u8>,
        #[serde(default)]
        create_parents: bool,
        #[serde(default)]
        overwrite: bool,
    },
    DeleteFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchEdit {
    pub path: String,
    /// The file's digest when the caller read it; another current digest refuses the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(flatten)]
    pub op: EditOp,
}

/// A batch of edits applied all or not at all: every edit is validated before any file is
/// written, and each file is replaced by a rename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchRequest {
    pub machine: String,
    pub root: RunDir,
    pub edits: Vec<PatchEdit>,
    /// Pre-edit bytes returned in `before_snapshots`; [`SNAPSHOT_LIMIT`] by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_before_bytes_limit: Option<u64>,
    /// Sync each written file before its rename.
    #[serde(default)]
    pub fsync: bool,
    pub timeout: SignedDuration,
}

/// A touched file as it was before the batch, for revert. `content` is `None` when the file
/// did not exist or the snapshot limit was reached (`omitted`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeSnapshot {
    pub path: String,
    pub existed: bool,
    pub sha256: Option<String>,
    pub mode: Option<u32>,
    #[serde(rename = "content_base64", with = "base64_bytes::option")]
    pub content: Option<Vec<u8>>,
    pub omitted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfterDigest {
    pub path: String,
    pub exists: bool,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextLine {
    pub line: u64,
    pub text: String,
}

/// Why a batch was refused. Codes: `invalid_path`, `escape_refused`, `not_found`,
/// `not_regular`, `stale_digest`, `target_not_found`, `ambiguous_match`, `range_out_of_bounds`,
/// `exists`, `parent_not_found`, `binary_file`, `invalid_edit`, `concurrent_modification`,
/// `io`. `count` and `lines` give the matches found; `context` the lines near a missed target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchProblem {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<ContextLine>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchReply {
    pub applied: bool,
    pub touched: Vec<String>,
    pub before_snapshots: Vec<BeforeSnapshot>,
    pub after_digests: Vec<AfterDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PatchProblem>,
}

/// Code search under the root. Hidden entries, ignored files and `node_modules` are skipped
/// unless a glob names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub machine: String,
    pub root: RunDir,
    pub pattern: String,
    /// Match `pattern` as a literal string rather than a regular expression.
    #[serde(default)]
    pub literal: bool,
    /// True by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    /// Globs (`*.ts`, `!dist/**`) selecting the files searched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_matches: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    pub timeout: SignedDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: String,
    pub line: u64,
    /// 1-based byte column of the first match on the line.
    pub column: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchReply {
    pub matches: Vec<SearchMatch>,
    pub truncated: bool,
    pub files_searched: u64,
    /// The engine that answered, for the record only.
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<FsProblem>,
}

/// One path's metadata. `kind` is `file`, `directory`, `symlink`, `fifo`, `socket`,
/// `char_device`, `block_device` or `other`; a symbolic link is described, not followed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsMeta {
    pub path: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Permission bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<FsProblem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatRequest {
    pub machine: String,
    pub root: RunDir,
    pub paths: Vec<String>,
    /// Digest each regular file too.
    #[serde(default)]
    pub include_sha256: bool,
    pub timeout: SignedDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatReply {
    pub items: Vec<FsMeta>,
}

/// A bounded directory walk that skips `.git` and `node_modules` unless asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRequest {
    pub machine: String,
    pub root: RunDir,
    /// The directory to list, relative to `root`; empty for the root itself.
    #[serde(default)]
    pub path: String,
    /// One by default: the directory's own entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<u64>,
    /// True by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_hidden: Option<bool>,
    /// Names never descended into or listed; `.git` and `node_modules` by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip: Option<Vec<String>>,
    pub timeout: SignedDuration,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReply {
    pub entries: Vec<FsMeta>,
    pub truncated: bool,
    /// Paths of skipped entries, so a caller knows what it did not see.
    pub skipped: Vec<String>,
    pub error: Option<FsProblem>,
}

/// One command of a warm batch: an argument vector, never a shell string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecStep {
    pub argv: Vec<String>,
    /// Added over the request's environment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Overrides the request's per-step timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<SignedDuration>,
    /// A directory under the request's root to run in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<GuestPath>,
}

/// Ordered command steps in the root, without a login shell, each with its own exit code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmExecRequest {
    pub machine: String,
    pub root: RunDir,
    pub steps: Vec<ExecStep>,
    /// True by default: stop at the first step that fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_on_error: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Each step's timeout unless it names its own; `timeout` by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_timeout: Option<SignedDuration>,
    /// Kept per stream and step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    /// The whole batch's limit.
    pub timeout: SignedDuration,
}

/// One step's outcome. `exit_code` is 128 plus the signal for a killed step and -1 for a step
/// that did not start (`error` says why).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub argv: Vec<String>,
    pub exit_code: i64,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub error: Option<FsProblem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmExecReply {
    pub steps: Vec<StepResult>,
    /// Every step ran and exited 0.
    pub ok: bool,
    pub duration_ms: u64,
}

/// A workspace call's future.
pub type FsFuture<'a, T> = EffectFuture<'a, Result<WorkspaceFsReply<T>, ProviderError>>;

/// Typed file and command calls in a running machine. No call starts a machine. `read`,
/// `search`, `stat` and `list` change nothing and may be sent again; `patch` and `warm_exec`
/// may have had their effect when they fail, and a caller never sends them again on its own.
pub trait WorkspaceFs: Send + Sync {
    fn read<'a>(
        &'a self,
        op: &'a OperationContext,
        request: ReadRequest,
    ) -> FsFuture<'a, ReadReply>;

    fn patch<'a>(
        &'a self,
        op: &'a OperationContext,
        request: PatchRequest,
    ) -> FsFuture<'a, PatchReply>;

    fn search<'a>(
        &'a self,
        op: &'a OperationContext,
        request: SearchRequest,
    ) -> FsFuture<'a, SearchReply>;

    fn stat<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StatRequest,
    ) -> FsFuture<'a, StatReply>;

    fn list<'a>(
        &'a self,
        op: &'a OperationContext,
        request: ListRequest,
    ) -> FsFuture<'a, ListReply>;

    fn warm_exec<'a>(
        &'a self,
        op: &'a OperationContext,
        request: WarmExecRequest,
    ) -> FsFuture<'a, WarmExecReply>;
}

/// Standard base64 for byte fields, with padding.
mod base64_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de};

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn encode(data: &[u8]) -> String {
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [
                chunk.first().copied().unwrap_or(0),
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
        let bytes = text.as_bytes();
        if !bytes.len().is_multiple_of(4) {
            return None;
        }
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
        for (index, quad) in bytes.chunks(4).enumerate() {
            let last = index + 1 == bytes.len() / 4;
            let pad = quad.iter().rev().take_while(|b| **b == b'=').count();
            if pad > 2 || (pad > 0 && !last) {
                return None;
            }
            let mut n = 0u32;
            for (i, b) in quad.iter().enumerate() {
                let value = if i >= 4 - pad {
                    0
                } else {
                    ALPHABET.iter().position(|a| a == b)? as u32
                };
                n = (n << 6) | value;
            }
            let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
            out.extend_from_slice(&decoded[..3 - pad]);
        }
        Some(out)
    }

    pub(super) fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode(data))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        decode(&text).ok_or_else(|| de::Error::custom("invalid standard base64"))
    }

    pub(super) mod option {
        use serde::{Deserialize, Deserializer, Serializer, de};

        pub(in super::super) fn serialize<S: Serializer>(
            data: &Option<Vec<u8>>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match data {
                Some(data) => s.serialize_some(&super::encode(data)),
                None => s.serialize_none(),
            }
        }

        pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?
                .map(|text| {
                    super::decode(&text).ok_or_else(|| de::Error::custom("invalid standard base64"))
                })
                .transpose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_padding() {
        for data in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"abcde",
            b"abcdef",
            b"\0\xff\x80",
        ] {
            let text = base64_bytes::encode(data);
            assert_eq!(base64_bytes::decode(&text).as_deref(), Some(data), "{text}");
        }
        assert_eq!(base64_bytes::encode(b"abcdef"), "YWJjZGVm");
        assert_eq!(base64_bytes::encode(b"ab"), "YWI=");
        for bad in ["YWJ", "YW=j", "Y===", "YWI=YWI=", "YWJ*"] {
            assert!(base64_bytes::decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn requests_and_replies_read_back_as_written() {
        let patch = PatchRequest {
            machine: "m".into(),
            root: RunDir::UnderHome(GuestPath::new("work/app").unwrap()),
            edits: vec![
                PatchEdit {
                    path: "a.txt".into(),
                    expected_sha256: Some("sha256:00".into()),
                    op: EditOp::ReplaceExact {
                        target: "x".into(),
                        replacement: "y".into(),
                        expected_matches: None,
                        replace_all: true,
                    },
                },
                PatchEdit {
                    path: "b.bin".into(),
                    expected_sha256: None,
                    op: EditOp::WriteFile {
                        content: vec![0, 159, 146, 150],
                        create_parents: true,
                        overwrite: false,
                    },
                },
                PatchEdit {
                    path: "c".into(),
                    expected_sha256: None,
                    op: EditOp::DeleteFile,
                },
            ],
            return_before_bytes_limit: None,
            fsync: false,
            timeout: SignedDuration::from_secs(5),
        };
        let text = serde_json::to_string(&patch).unwrap();
        assert!(text.contains(r#""op":"replace_exact""#), "{text}");
        assert!(text.contains(r#""content_base64":"AJ+Slg==""#), "{text}");
        assert_eq!(serde_json::from_str::<PatchRequest>(&text).unwrap(), patch);
        let reply: WorkspaceFsReply<PatchReply> = WorkspaceFsReply::Ok(PatchReply {
            applied: true,
            before_snapshots: vec![BeforeSnapshot {
                path: "a.txt".into(),
                existed: true,
                content: Some(b"x".to_vec()),
                ..BeforeSnapshot::default()
            }],
            ..PatchReply::default()
        });
        let text = serde_json::to_string(&reply).unwrap();
        assert_eq!(
            serde_json::from_str::<WorkspaceFsReply<PatchReply>>(&text).unwrap(),
            reply
        );
        let stopped: WorkspaceFsReply<ReadReply> =
            WorkspaceFsReply::NotRunning(MachineState::Stopped);
        let text = serde_json::to_string(&stopped).unwrap();
        assert_eq!(text, r#"{"not_running":"stopped"}"#);
        assert_eq!(
            stopped.map(|r| r.total_bytes),
            WorkspaceFsReply::NotRunning(MachineState::Stopped)
        );
    }
}
