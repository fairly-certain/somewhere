//! Core data types, constants, and formatting helpers for `boundary-drill`.

use std::collections::BTreeMap;
use std::fmt;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, Serialize};

use crate::DrillError;

/// Prefix of the Intent key for the drill's own due wait.
pub const WAIT_KEY: &str = "service-boundary-drill";

/// The drill's due wait capability (`readiness.check.daemon.v1`).
pub const WAIT_CAPABILITY: &str = sw_names::READINESS_CHECK_DAEMON_V1;

/// The daemon's internal log compaction capability (`kernel.log.compact.v1`).
///
/// The kernel's compaction is neither a registry row nor an Operation Intent, so
/// `sw-names` has no generated constant for it.
pub const COMPACT_CAPABILITY: &str = concat!("kernel", ".", "log", ".", "compact", ".", "v1");

/// Maximum time after return before a due read is considered late.
pub const PROMPT: SignedDuration = SignedDuration::from_secs(30);

/// Tolerance between two clocks reading the same sleep.
pub(crate) const SLACK: SignedDuration = SignedDuration::from_secs(30);

/// Margin drawn inside each end of a `daemon.woke` nap window.
pub(crate) const WAKE_SLACK: SignedDuration = SignedDuration::from_secs(1);

/// What the person does between the `before` and `after` halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Case {
    /// Closes the lid: process stays running while the host sleeps.
    Sleep,
    /// Logs out and back in: a launchd user agent stops and restarts.
    Logout,
    /// Restarts the host: the agent starts again at the next login.
    Restart,
}

impl Case {
    /// Parses a case name (`sleep`, `logout`, or `restart`).
    pub fn parse(name: &str) -> Result<Self, DrillError> {
        match name {
            "sleep" => Ok(Self::Sleep),
            "logout" => Ok(Self::Logout),
            "restart" => Ok(Self::Restart),
            other => Err(DrillError::Message(format!(
                "the case is sleep, logout or restart, not {other:?}"
            ))),
        }
    }

    /// Returns the lowercase wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sleep => "sleep",
            Self::Logout => "logout",
            Self::Restart => "restart",
        }
    }

    /// Returns whether the daemon process stops during this case.
    pub fn stops(self) -> bool {
        self != Self::Sleep
    }
}

impl fmt::Display for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns the Intent key for a due wait submitted for `case` at `at`.
pub fn new_wait_key(case: Case, at: Timestamp) -> String {
    let z = at.to_zoned(TimeZone::UTC);
    let ms = z.millisecond();
    format!(
        "{WAIT_KEY}-{}-{:04}{:02}{:02}T{:02}{:02}{:02}.{ms:03}Z",
        case.as_str(),
        z.year(),
        z.month(),
        z.day(),
        z.hour(),
        z.minute(),
        z.second(),
    )
}

/// Daemon identity as its daemon View names it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// Daemon ID.
    pub id: String,
    /// Current daemon epoch.
    pub epoch: i64,
    /// Daemon build string.
    pub build: String,
    /// Daemon log path.
    pub log: String,
}

/// One recurring Operation held by the daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Read {
    /// Operation ID.
    pub id: String,
    /// Capability name.
    pub capability: String,
    /// Intent key.
    pub key: String,
    /// Principal who submitted it.
    pub principal: String,
    /// Current Operation state.
    pub state: String,
    /// Schedule interval in seconds.
    pub interval_seconds: i64,
    /// Schedule jitter in seconds.
    pub jitter_seconds: i64,
    /// Shorter interval when failing, in seconds (0 when unset).
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub while_failing_seconds: i64,
    /// Next scheduled run timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_at: Option<Timestamp>,
    /// Retained run count.
    pub runs: i64,
    /// Restart count.
    pub restarts: i64,
    /// Marks the drill's own due wait.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mine: bool,
}

impl Read {
    /// Shortest interval this read can wait between runs.
    pub fn shortest(&self) -> SignedDuration {
        let secs = if self.while_failing_seconds > 0
            && self.while_failing_seconds < self.interval_seconds
        {
            self.while_failing_seconds
        } else {
            self.interval_seconds
        };
        SignedDuration::from_secs(secs)
    }

    /// Longest interval this read waits after running (interval + jitter).
    pub fn longest(&self) -> SignedDuration {
        SignedDuration::from_secs(self.interval_seconds.saturating_add(self.jitter_seconds))
    }
}

/// A pending lookup of owned work a provider has not answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// Operation ID.
    pub operation: String,
    /// Resource identifier.
    pub resource: String,
    /// When the lookup started.
    pub since: Timestamp,
    /// When the lookup budget expires.
    pub budget_ends: Timestamp,
}

/// One step from the daemon's readiness checklist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Step name.
    pub step: String,
    /// Whether the step currently holds.
    pub holds: bool,
    /// Detail message.
    pub detail: String,
    /// Timestamp when checked.
    pub checked_at: String,
}

/// Daemon client load from the daemon View.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Load {
    /// Open event streams.
    pub streams: i64,
    /// In-flight exchanges.
    pub exchanges: i64,
    /// Detached exchanges.
    pub detached: i64,
}

/// Where launchd says the daemon's agent stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    /// Agent is loaded and its process runs.
    Running,
    /// Agent is loaded and waits for its socket or next start.
    Loaded,
    /// launchd does not know the agent in the user's GUI domain.
    #[default]
    Unloaded,
}

impl fmt::Display for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => f.write_str("running"),
            Self::Loaded => f.write_str("loaded"),
            Self::Unloaded => f.write_str("unloaded"),
        }
    }
}

/// launchd's view of the daemon's agent, read-only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Launchd {
    /// Whether the plist exists under the drill's home.
    #[serde(default)]
    pub installed: bool,
    /// Socket path named by the plist.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socket: String,
    /// Stdout log path reported by launchd.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub log: String,
    /// Agent state summary.
    #[serde(default)]
    pub agent: Agent,
    /// Raw `state = ...` line from `launchctl print`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    /// Total launch count reported by launchd.
    #[serde(default)]
    pub runs: i64,
    /// Running process ID if present.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub pid: i64,
    /// Immediate launch reason.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub immediate_reason: String,
    /// Whether the label is disabled in launchd.
    #[serde(default)]
    pub disabled: bool,
    /// RFC 3339 timestamp when launchd was read.
    #[serde(default)]
    pub read_at: String,
}

/// One half's reading of the daemon and host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Drill case.
    pub case: Case,
    /// Host wall clock when taken.
    pub taken: Timestamp,
    /// Host awake clock in nanoseconds.
    pub awake_ns: i64,
    /// Daemon clock from its newest heartbeat.
    pub daemon_now: Timestamp,
    /// Daemon identity.
    pub daemon: Identity,
    /// Socket path used to reach the daemon.
    #[serde(default)]
    pub socket: String,
    /// Intent key for this run's due wait.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wait_key: String,
    /// Daemon cursor when taken.
    #[serde(default)]
    pub cursor: String,
    /// Client load before taking reads.
    #[serde(default)]
    pub load: Load,
    /// Recurring reads held by the daemon.
    #[serde(default, deserialize_with = "null_as_vec")]
    pub reads: Vec<Read>,
    /// Pending ownership lookups.
    #[serde(default, deserialize_with = "null_as_vec")]
    pub pending: Vec<Pending>,
    /// Readiness checklist steps.
    #[serde(default, deserialize_with = "null_as_vec")]
    pub readiness: Vec<Step>,
    /// Optional launchd snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launchd: Option<Launchd>,
    /// Daemon log size in bytes when taken.
    #[serde(default)]
    pub log_offset: i64,
}

impl Snapshot {
    /// Finds the drill's own due wait in this snapshot, if present.
    pub fn wait(&self) -> Option<&Read> {
        self.reads.iter().find(|r| r.mine)
    }

    /// Returns whether the daemon runs on the host's wall clock (within 10 minutes).
    pub fn own_clock(&self) -> bool {
        let gap = self.taken.duration_since(self.daemon_now);
        let ten_min = SignedDuration::from_secs(600);
        gap > -ten_min && gap < ten_min
    }
}

/// One parsed line from the daemon log naming a `daemon.*` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    /// Line timestamp if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
    /// Trimmed raw line text.
    pub text: String,
    /// Matched `daemon.<event>` token.
    pub event: String,
    /// Parsed `key=value` fields.
    #[serde(
        default,
        deserialize_with = "null_as_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub fields: BTreeMap<String, String>,
}

/// One journal entry from `/v1/events` or `/v1/operations/{id}/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Serving epoch (populated from SSE `id:` when omitted in frame JSON).
    #[serde(default)]
    pub epoch: i64,
    /// Monotonic sequence number across epochs (populated from SSE `id:` when omitted in frame JSON).
    #[serde(default)]
    pub seq: i64,
    /// Entry kind.
    #[serde(default)]
    pub kind: String,
    /// Optional intent classification (`"next-read"`, `"trigger"`, `"event"`, etc.).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub intent: String,
    /// Operation ID.
    #[serde(default)]
    pub operation: String,
    /// Entry timestamp.
    pub at: Timestamp,
    /// Optional Operation state.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
}

impl Entry {
    /// Returns whether `self` comes strictly after `other` in log sequence order.
    pub fn later(&self, other: &Entry) -> bool {
        self.seq > other.seq
    }

    /// Returns whether `self` comes strictly after `pos`.
    pub fn past(&self, pos: &Position) -> bool {
        self.seq > pos.seq
    }

    /// Returns whether this entry schedules a recurring read's next run.
    pub fn next_read(&self) -> bool {
        self.kind == "admitted" && self.intent == "next-read"
    }

    /// Returns whether this entry is a read's result.
    pub fn result(&self) -> bool {
        self.kind == "result"
    }
}

/// Parsed cursor `<daemon>:<epoch>:<seq>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    /// Daemon ID.
    pub daemon: String,
    /// Epoch number.
    pub epoch: i64,
    /// Sequence number.
    pub seq: i64,
}

/// Parses a daemon cursor string `<daemon>:<epoch>:<seq>`.
pub fn parse_cursor(cursor: &str) -> Result<Position, DrillError> {
    let parts: Vec<&str> = cursor.split(':').collect();
    if parts.len() != 3 {
        return Err(DrillError::Message(format!("{cursor:?} is not a cursor")));
    }
    let epoch = parts[1]
        .parse::<i64>()
        .map_err(|e| DrillError::Message(format!("{cursor:?} is not a cursor: {e}")))?;
    let seq = parts[2]
        .parse::<i64>()
        .map_err(|e| DrillError::Message(format!("{cursor:?} is not a cursor: {e}")))?;
    Ok(Position {
        daemon: parts[0].to_owned(),
        epoch,
        seq,
    })
}

/// Outcome of one check in the verdict table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// Check passed.
    #[serde(rename = "pass")]
    Pass,
    /// Check failed.
    #[serde(rename = "FAIL")]
    Fail,
    /// Check could not be judged here.
    #[serde(rename = "not judged")]
    NotJudged,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => f.write_str("pass"),
            Self::Fail => f.write_str("FAIL"),
            Self::NotJudged => f.write_str("not judged"),
        }
    }
}

/// One row of the verdict table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// Check label.
    pub check: String,
    /// Outcome.
    pub verdict: Verdict,
    /// Human-readable detail.
    pub detail: String,
}

/// Complete evidence recorded by the `after` half and judged by [`crate::judge::judge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Snapshot before the boundary event.
    pub before: Snapshot,
    /// Snapshot after the boundary event.
    pub after: Snapshot,
    /// Journal entries between the halves.
    #[serde(default, deserialize_with = "null_as_vec")]
    pub journal: Vec<Entry>,
    /// Daemon log lines emitted after `before.log_offset`.
    #[serde(default, deserialize_with = "null_as_vec")]
    pub log: Vec<LogLine>,
    /// launchd state read before the `after` half connected to the socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconnected: Option<Launchd>,
    /// Error description when the journal could not be read whole.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub journal_gap: String,
}

/// A span during which the daemon could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Away {
    /// Start of the span.
    pub from: Timestamp,
    /// End of the span.
    pub to: Timestamp,
    /// Sleep duration logged or downtime measured.
    pub span: SignedDuration,
    /// Whether the span was located in the journal/log.
    pub found: bool,
    /// Reason when `found` is false.
    pub why: String,
}

impl Default for Away {
    fn default() -> Self {
        Self {
            from: Timestamp::UNIX_EPOCH,
            to: Timestamp::UNIX_EPOCH,
            span: SignedDuration::ZERO,
            found: false,
            why: String::new(),
        }
    }
}

/// Returns whether an Operation state is terminal/settled.
pub(crate) fn settled(state: &str) -> bool {
    !matches!(state, "accepted" | "running" | "waiting" | "completing")
}

/// Formats a timestamp in UTC RFC 3339 without fractional seconds (matching Go's `time.RFC3339`).
pub(crate) fn stamp(ts: Timestamp) -> String {
    let z = ts.to_zoned(TimeZone::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        z.year(),
        z.month(),
        z.day(),
        z.hour(),
        z.minute(),
        z.second(),
    )
}

/// Formats a timestamp as `YYYYMMDDTHHMMSSZ` for evidence filenames.
pub(crate) fn compact_stamp(ts: Timestamp) -> String {
    let z = ts.to_zoned(TimeZone::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        z.year(),
        z.month(),
        z.day(),
        z.hour(),
        z.minute(),
        z.second(),
    )
}

/// Rounds a [`SignedDuration`] to the nearest whole second (half away from zero).
pub(crate) fn round_seconds(d: SignedDuration) -> SignedDuration {
    let total_ns = d.as_nanos();
    let half = 500_000_000i128;
    let rounded_s = if total_ns >= 0 {
        (total_ns + half) / 1_000_000_000
    } else {
        (total_ns - half) / 1_000_000_000
    };
    SignedDuration::from_secs(i64::try_from(rounded_s).unwrap_or(0))
}

/// Rounds a [`SignedDuration`] to the nearest whole minute (half away from zero).
pub(crate) fn round_minutes(d: SignedDuration) -> SignedDuration {
    let total_s = d.as_secs();
    let rounded_m = if total_s >= 0 {
        (total_s + 30) / 60
    } else {
        (total_s - 30) / 60
    };
    SignedDuration::from_secs(rounded_m.saturating_mul(60))
}

/// Formats a [`SignedDuration`] using Go's `time.Duration.String()` style (`2m20s`, `10m0s`, `30s`).
pub(crate) fn format_duration(d: SignedDuration) -> String {
    let total_ns = d.as_nanos();
    if total_ns == 0 {
        return "0s".to_owned();
    }
    let neg = total_ns < 0;
    let abs_ns = total_ns.unsigned_abs();
    let total_secs = abs_ns / 1_000_000_000;
    let rem_ns = (abs_ns % 1_000_000_000) as u32;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if hours > 0 {
        out.push_str(&format!("{hours}h{mins}m"));
    } else if mins > 0 {
        out.push_str(&format!("{mins}m"));
    }
    if rem_ns == 0 {
        out.push_str(&format!("{secs}s"));
    } else {
        let frac = format!("{rem_ns:09}");
        let trimmed = frac.trim_end_matches('0');
        out.push_str(&format!("{secs}.{trimmed}s"));
    }
    out
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn null_as_vec<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(de)?.unwrap_or_default())
}

fn null_as_map<'de, D>(de: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<BTreeMap<String, String>>::deserialize(de)?.unwrap_or_default())
}
