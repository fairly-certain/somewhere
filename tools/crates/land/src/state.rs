//! Persistent queue state under `<common-git-dir>/somewhere/`.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use sw_lane::Record as LaneRecord;
use sw_tools_core::atomic::{append_line, write_atomic};

use crate::LandError;
use crate::harness_build::HarnessOutcome;

/// Queue state file names inside `<common-git-dir>/somewhere/`.
pub(crate) const LOCK_FILE: &str = "land.lock";
pub(crate) const BRANCH_LOCKS_DIR: &str = "branch-locks";
pub(crate) const IN_PROGRESS_FILE: &str = "land-in-progress.json";
pub(crate) const LANDS_FILE: &str = "lands.jsonl";
pub(crate) const PASSES_FILE: &str = "passes.jsonl";

/// Check values for `Record::checks`.
pub const CHECKS_RAN: &str = "ran";
/// Check value when a cached pass covered the requested tier.
pub const CHECKS_CACHED: &str = "cached";

/// Check tier a land or check runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// Fast smoke checks for every change.
    #[default]
    Smoke,
    /// Targeted checks for a finished feature (covers `Smoke`).
    Targeted,
}

impl Tier {
    /// Parses a tier name (`smoke` or `targeted`).
    pub fn parse(name: &str) -> Result<Self, LandError> {
        match name {
            "smoke" => Ok(Self::Smoke),
            "targeted" => Ok(Self::Targeted),
            _ => Err(LandError::Message(format!(
                "the tier {name:?} is neither smoke nor targeted"
            ))),
        }
    }

    /// Returns the CLI string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Targeted => "targeted",
        }
    }

    /// Returns whether a pass at `self` also covers `want` (`targeted` covers `smoke`).
    pub(crate) fn covers(self, want: Self) -> bool {
        self == want || (self == Self::Targeted && want == Self::Smoke)
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deserializes a JSON string list where Go's `null` maps to an empty `Vec`.
fn deserialize_null_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserializes an optional `Tier` where Go's `""` or `null` maps to `None`.
fn deserialize_optional_tier<'de, D>(deserializer: D) -> Result<Option<Tier>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    match raw.as_deref() {
        None | Some("") => Ok(None),
        Some(name) => Tier::parse(name)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// Optional tier serialization helper matching Go's empty-string representation.
fn is_empty_tier(t: &Option<Tier>) -> bool {
    t.is_none()
}

/// Outcome string recorded in `lands.jsonl`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResultKind {
    /// Land succeeded and moved `main`.
    Landed,
    /// Rebase conflicted or `main` moved twice.
    Conflict,
    /// Check suite or generator failed.
    CheckFailed,
    /// Primary checkout of `main` had conflicting local changes.
    PrimaryDirty,
    /// Cancelled or interrupted before completion.
    Interrupted,
    /// Refused before running checks (bad branch, dirty worktree, unsafe config, etc.).
    Refused,
    /// Stale land recovered during a subsequent land.
    Recovered,
    /// Branch tip or worktree changed during checks; left alone.
    ChangedDuringCheck,
    /// Static-debt ratchet refused the branch.
    RatchetRefused,
    /// Lane ownership or linear-history check refused the branch.
    LaneRefused,
    /// Lane check could not execute or judge the branch.
    LaneError,
    /// Post-land harness record line.
    Harness,
    /// Unexpected internal error.
    #[default]
    #[serde(rename = "error")]
    Failed,
}

impl ResultKind {
    /// Returns the exact JSON/log string for this result.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Landed => "landed",
            Self::Conflict => "conflict",
            Self::CheckFailed => "check-failed",
            Self::PrimaryDirty => "primary-dirty",
            Self::Interrupted => "interrupted",
            Self::Refused => "refused",
            Self::Recovered => "recovered",
            Self::ChangedDuringCheck => "changed-during-check",
            Self::RatchetRefused => "ratchet-refused",
            Self::LaneRefused => "lane-refused",
            Self::LaneError => "lane-error",
            Self::Harness => "harness",
            Self::Failed => "error",
        }
    }
}

impl fmt::Display for ResultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One line of `lands.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// UTC timestamp when the record started.
    pub at: Timestamp,
    /// Branch name.
    pub branch: String,
    /// Lane name (empty if not lane-checked).
    #[serde(default)]
    pub lane: String,
    /// Worktree root path.
    #[serde(default)]
    pub worktree: String,
    /// Original branch tip SHA before rebase.
    #[serde(default)]
    pub orig: String,
    /// Base `main` SHA the branch was rebased onto.
    #[serde(default)]
    pub base: String,
    /// Rebased branch tip SHA.
    #[serde(default)]
    pub head: String,
    /// Commits landed (or attempted) in chronological order.
    #[serde(default, deserialize_with = "deserialize_null_vec")]
    pub commits: Vec<String>,
    /// Requested check tier.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_tier",
        skip_serializing_if = "is_empty_tier"
    )]
    pub tier_asked: Option<Tier>,
    /// Check tier that ran or satisfied the cache.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_tier",
        skip_serializing_if = "is_empty_tier"
    )]
    pub tier_run: Option<Tier>,
    /// `"ran"`, `"cached"`, or empty.
    #[serde(default)]
    pub checks: String,
    /// Milliseconds spent waiting for the queue lock.
    #[serde(default)]
    pub lock_wait_ms: i64,
    /// Milliseconds spent running checks.
    #[serde(default)]
    pub check_ms: i64,
    /// Total duration in milliseconds.
    #[serde(default)]
    pub duration_ms: i64,
    /// Outcome kind.
    pub result: ResultKind,
    /// Human-readable detail or error message.
    #[serde(default)]
    pub detail: String,
    /// True when a recovered branch could not be restored automatically.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unrestored: bool,
    /// Post-land harness build outcome (present on `harness` records).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessOutcome>,
    /// Recorded lane exceptions for the branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lane_exceptions: Vec<LaneRecord>,
    /// Reason the branch was not lane-checked.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub not_lane_checked: String,
    /// Orchestrator grants applied to cover out-of-lane changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<GrantUse>,
}

impl Record {
    /// Creates a new blank record for `branch` at `at`.
    pub fn new(at: Timestamp, branch: impl Into<String>, tier_asked: Option<Tier>) -> Self {
        Self {
            at,
            branch: branch.into(),
            lane: String::new(),
            worktree: String::new(),
            orig: String::new(),
            base: String::new(),
            head: String::new(),
            commits: Vec::new(),
            tier_asked,
            tier_run: None,
            checks: String::new(),
            lock_wait_ms: 0,
            check_ms: 0,
            duration_ms: 0,
            result: ResultKind::Failed,
            detail: String::new(),
            unrestored: false,
            harness: None,
            lane_exceptions: Vec::new(),
            not_lane_checked: String::new(),
            grants: Vec::new(),
        }
    }
}

/// One orchestrator grant used during a land.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantUse {
    /// Timestamp when the grant was recorded.
    pub time: Timestamp,
    /// Granted commit SHA.
    pub head: String,
    /// Paths or need tokens covered by this grant.
    #[serde(default, deserialize_with = "deserialize_null_vec")]
    pub covered: Vec<String>,
}

/// One line of `passes.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Pass {
    pub at: Timestamp,
    pub branch: String,
    pub worktree: String,
    pub head: String,
    pub tier: Tier,
}

/// Content of `land-in-progress.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InProgress {
    pub branch: String,
    pub worktree: String,
    pub orig: String,
    pub head: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub group: u32,
    pub started: Timestamp,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Handle to the queue's state directory (`<common-git-dir>/somewhere/`).
#[derive(Debug, Clone)]
pub(crate) struct State {
    pub dir: PathBuf,
}

impl State {
    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn append_json<T: Serialize>(&self, name: &str, value: &T) -> Result<(), LandError> {
        let mut line = Vec::new();
        let target = self.path(name);
        if needs_leading_newline(&target)? {
            line.push(b'\n');
        }
        serde_json::to_writer(&mut line, value)
            .map_err(|e| LandError::Message(format!("encode {name}: {e}")))?;
        line.push(b'\n');
        append_line(&target, &line, 0o644, 0o755)?;
        Ok(())
    }

    pub(crate) fn write_in_progress(&self, p: &InProgress) -> Result<(), LandError> {
        let mut data = serde_json::to_vec_pretty(p)
            .map_err(|e| LandError::Message(format!("encode {IN_PROGRESS_FILE}: {e}")))?;
        data.push(b'\n');
        write_atomic(&self.path(IN_PROGRESS_FILE), &data, 0o600, 0o700)?;
        Ok(())
    }

    /// Runs `f` with a spawn hook that persists each child's PGID in `land-in-progress.json`.
    pub(crate) fn with_spawn_pgid<R>(
        &self,
        track: bool,
        snap: InProgress,
        out: &mut dyn Write,
        f: impl FnOnce(&mut dyn Write) -> R,
    ) -> R {
        if !track {
            return f(out);
        }
        let state = self.clone();
        let err_slot = std::sync::Arc::new(std::sync::Mutex::new(None::<LandError>));
        let err_w = std::sync::Arc::clone(&err_slot);
        let hook = std::sync::Arc::new(move |pid: u32| {
            let Ok(raw) = i32::try_from(pid) else { return };
            let Ok(pgid) = u32::try_from(raw) else { return };
            if pgid == 0 {
                return;
            }
            let mut cur = snap.clone();
            cur.group = pgid;
            if let Err(e) = state.write_in_progress(&cur)
                && let Ok(mut guard) = err_w.lock()
            {
                *guard = Some(e);
            }
        });
        let res = crate::git::with_group_hook(hook, || f(out));
        if let Ok(mut guard) = err_slot.lock()
            && let Some(e) = guard.take()
        {
            let _ = writeln!(out, "land: record the check's process group: {e}");
        }
        res
    }

    pub(crate) fn read_in_progress(&self) -> Result<Option<InProgress>, LandError> {
        let target = self.path(IN_PROGRESS_FILE);
        let data = match std::fs::read(&target) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LandError::Message(format!("{}: {e}", target.display()))),
        };
        let p = serde_json::from_slice(&data)
            .map_err(|e| LandError::Message(format!("{}: {e}", target.display())))?;
        Ok(Some(p))
    }

    pub(crate) fn clear_in_progress(&self) -> Result<(), LandError> {
        let target = self.path(IN_PROGRESS_FILE);
        match std::fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(LandError::Message(format!("{}: {e}", target.display()))),
        }
    }
}

/// Returns `true` when `path` exists, is non-empty, and does not end with `\n`.
fn needs_leading_newline(path: &Path) -> Result<bool, LandError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(LandError::Message(format!("{}: {e}", path.display()))),
    };
    let len = file
        .metadata()
        .map_err(|e| LandError::Message(format!("{}: {e}", path.display())))?
        .len();
    if len == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))
        .map_err(|e| LandError::Message(format!("{}: {e}", path.display())))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)
        .map_err(|e| LandError::Message(format!("{}: {e}", path.display())))?;
    Ok(last[0] != b'\n')
}

/// Reads a `lands.jsonl` file, skipping malformed lines with warnings written to `warn`.
pub fn read_records(path: &Path, warn: &mut dyn Write) -> Result<Vec<Record>, LandError> {
    read_json_lines(path, warn)
}

/// Reads newline-delimited JSON records, skipping unparseable lines with a warning.
pub(crate) fn read_json_lines<T: for<'de> Deserialize<'de>>(
    path: &Path,
    warn: &mut dyn Write,
) -> Result<Vec<T>, LandError> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(LandError::Message(format!("{}: {e}", path.display()))),
    };
    let mut out = Vec::new();
    for (idx, raw) in data.split(|&b| b == b'\n').enumerate() {
        let trimmed = raw.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_slice::<T>(trimmed) {
            Ok(v) => out.push(v),
            Err(e) => {
                let _ = writeln!(
                    warn,
                    "land: skipping line {} of {}, which does not parse: {e}",
                    idx + 1,
                    path.display()
                );
            }
        }
    }
    Ok(out)
}
