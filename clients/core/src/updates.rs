//! Host and thin-client updates (`updates` View, client presence registration, and reload signals).
//!
//! Decodes `ViewPage` rows (`kind == "release"` and `kind == "client"`) leniently with
//! `#[serde(default)]` and unknown-field/row/enum tolerance for N-1 / N+1 compatibility.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::Core;
use crate::core::{Outcome, ViewPage};
use crate::error::{CoreError, Result};

/// The `updates` View name.
pub const UPDATES_VIEW: &str = "updates";

/// The signal kind emitted by `updates.client.reload.v1` and the `client.reload_requested` rule.
pub const CLIENT_RELOAD_REQUESTED: &str = "client.reload_requested";

fn default_on_null<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

fn deserialize_lenient_clients<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, UpdateClientCatalogEntry>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<BTreeMap<String, Value>> = Option::deserialize(deserializer)?;
    let Some(map) = raw else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (kind, value) in map {
        if let Ok(entry) = serde_json::from_value::<UpdateClientCatalogEntry>(value) {
            out.insert(kind, entry);
        }
    }
    Ok(out)
}

/// A release channel (`UpdateChannel`), preserving unknown future names for N+1 tolerance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Beta,
    Canary,
    Local,
    Unknown(String),
}

impl UpdateChannel {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Canary => "canary",
            Self::Local => "local",
            Self::Unknown(other) => other.as_str(),
        }
    }

    fn parse_str(value: &str) -> Self {
        match value {
            "stable" => Self::Stable,
            "beta" => Self::Beta,
            "canary" => Self::Canary,
            "local" => Self::Local,
            other => Self::Unknown(other.to_owned()),
        }
    }
}

impl Default for UpdateChannel {
    fn default() -> Self {
        Self::Unknown(String::new())
    }
}

impl fmt::Display for UpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for UpdateChannel {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for UpdateChannel {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(match raw {
            Some(s) => Self::parse_str(&s),
            None => Self::default(),
        })
    }
}

/// Where the host's update stands (`UpdateState`), preserving unknown future names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateState {
    UpToDate,
    Available,
    Staging,
    Staged,
    WaitingForDrain,
    Applying,
    RolledBack,
    Error,
    Unknown(String),
}

impl UpdateState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::Available => "available",
            Self::Staging => "staging",
            Self::Staged => "staged",
            Self::WaitingForDrain => "waiting_for_drain",
            Self::Applying => "applying",
            Self::RolledBack => "rolled_back",
            Self::Error => "error",
            Self::Unknown(other) => other.as_str(),
        }
    }

    fn parse_str(value: &str) -> Self {
        match value {
            "up_to_date" => Self::UpToDate,
            "available" => Self::Available,
            "staging" => Self::Staging,
            "staged" => Self::Staged,
            "waiting_for_drain" => Self::WaitingForDrain,
            "applying" => Self::Applying,
            "rolled_back" => Self::RolledBack,
            "error" => Self::Error,
            other => Self::Unknown(other.to_owned()),
        }
    }
}

impl Default for UpdateState {
    fn default() -> Self {
        Self::Unknown(String::new())
    }
}

impl fmt::Display for UpdateState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for UpdateState {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for UpdateState {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(match raw {
            Some(s) => Self::parse_str(&s),
            None => Self::default(),
        })
    }
}

/// One thin client's release in the manifest's `clients` catalog (`UpdateClientCatalogEntry`).
///
/// `archive` / `archive_sha256` name the primary download every daemon understands; a
/// multi-platform client such as `somewhere-desktop` also carries per-platform `targets`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateClientCatalogEntry {
    #[serde(deserialize_with = "default_on_null")]
    pub version: String,
    #[serde(deserialize_with = "default_on_null")]
    pub archive: String,
    #[serde(deserialize_with = "default_on_null")]
    pub archive_sha256: String,
    pub appcast: Option<String>,
    pub min_daemon_api: Option<u64>,
    /// Per-platform downloads by target (`macos-arm64`, `macos-arm64-dmg`, `linux-x64`,
    /// `linux-x64-sig`, `linux-arm64`, `windows-x64`, ...). Unreadable targets are skipped.
    #[serde(
        deserialize_with = "deserialize_lenient_targets",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub targets: BTreeMap<String, UpdateClientTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    /// Whether a client older than `version` must update before it keeps working.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// The share of clients, 0 to 100, offered this release; all when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollout_percent: Option<u64>,
}

/// One platform's download of a thin client release (`UpdateClientTarget`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateClientTarget {
    #[serde(deserialize_with = "default_on_null")]
    pub url: String,
    #[serde(deserialize_with = "default_on_null")]
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A detached signature over the download, such as an Ed25519 `.sig`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_sha256: Option<String>,
}

/// A verified download and its detached signature, when the catalog names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientDownload {
    /// The catalog target key the download came from, such as `linux-x64`.
    pub target: String,
    pub url: String,
    pub sha256: String,
    pub size: Option<u64>,
    pub signature_url: Option<String>,
    pub signature_sha256: Option<String>,
}

impl UpdateClientCatalogEntry {
    /// The download for `target` (such as `linux-x64`): its own `sig_url`, else the
    /// `<target>-sig` entry's URL and digest, names the signature.
    pub fn download(&self, target: &str) -> Option<ClientDownload> {
        let main = self.targets.get(target).filter(|t| !t.url.is_empty())?;
        let sig = self.targets.get(&format!("{target}-sig"));
        Some(ClientDownload {
            target: target.to_owned(),
            url: main.url.clone(),
            sha256: main.sha256.clone(),
            size: main.size,
            signature_url: main
                .sig_url
                .clone()
                .or_else(|| sig.map(|s| s.url.clone()).filter(|u| !u.is_empty())),
            signature_sha256: main
                .sig_sha256
                .clone()
                .or_else(|| sig.map(|s| s.sha256.clone()).filter(|d| !d.is_empty())),
        })
    }

    /// Whether `client_id` falls inside `rollout_percent`: a stable FNV-1a bucket of the ID,
    /// 0 to 99, below the share. Absent means every client; 0 means none.
    pub fn in_rollout(&self, client_id: &str) -> bool {
        let Some(percent) = self.rollout_percent else {
            return true;
        };
        rollout_bucket(client_id) < percent.min(100)
    }
}

/// The 0-99 rollout bucket of `client_id` (64-bit FNV-1a over its UTF-8 bytes, mod 100).
pub fn rollout_bucket(client_id: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in client_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash % 100
}

fn deserialize_lenient_targets<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, UpdateClientTarget>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<BTreeMap<String, Value>> = Option::deserialize(deserializer)?;
    Ok(raw
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, v)| {
            serde_json::from_value::<UpdateClientTarget>(v)
                .ok()
                .map(|t| (k, t))
        })
        .collect())
}

/// An error carried on the host's `UpdateStatusRow`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateStatusError {
    #[serde(deserialize_with = "default_on_null")]
    pub reason: String,
    #[serde(deserialize_with = "default_on_null")]
    pub message: String,
}

/// The host's release row of the `updates` View (`UpdateStatusRow`, `kind == "release"`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HostUpdateStatus {
    #[serde(deserialize_with = "default_on_null")]
    pub key: String,
    #[serde(deserialize_with = "default_on_null")]
    pub kind: String,
    #[serde(deserialize_with = "default_on_null")]
    pub channel: UpdateChannel,
    #[serde(deserialize_with = "default_on_null")]
    pub current_version: String,
    #[serde(deserialize_with = "default_on_null")]
    pub available_version: String,
    #[serde(deserialize_with = "default_on_null")]
    pub update_available: bool,
    #[serde(deserialize_with = "default_on_null")]
    pub state: UpdateState,
    #[serde(deserialize_with = "default_on_null")]
    pub checked_at: String,
    pub manifest_digest: Option<String>,
    pub staged_version: Option<String>,
    pub staged_path: Option<String>,
    #[serde(deserialize_with = "default_on_null")]
    pub pinned_operations: Vec<String>,
    #[serde(deserialize_with = "deserialize_lenient_clients")]
    pub clients: BTreeMap<String, UpdateClientCatalogEntry>,
    pub error: Option<UpdateStatusError>,
}

/// A connected thin client's row of the `updates` View (`ClientPresenceRow`, `kind == "client"`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientPresence {
    #[serde(deserialize_with = "default_on_null")]
    pub key: String,
    #[serde(deserialize_with = "default_on_null")]
    pub kind: String,
    #[serde(deserialize_with = "default_on_null")]
    pub client_id: String,
    #[serde(deserialize_with = "default_on_null")]
    pub client_kind: String,
    #[serde(deserialize_with = "default_on_null")]
    pub version: String,
    #[serde(deserialize_with = "default_on_null")]
    pub platform: String,
    #[serde(deserialize_with = "default_on_null")]
    pub update_driver: String,
    #[serde(deserialize_with = "default_on_null")]
    pub compatible: bool,
    #[serde(deserialize_with = "default_on_null")]
    pub reload_requested: bool,
    #[serde(deserialize_with = "default_on_null")]
    pub last_seen: String,
    pub available_version: Option<String>,
    pub reload_reason: Option<String>,
    pub reload_target_version: Option<String>,
}

/// Arguments sent to `updates.client.register.v1` when registering a thin client's presence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPresenceInput {
    pub client_id: String,
    pub client_kind: String,
    pub version: String,
    pub platform: String,
    pub update_driver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<u32>,
}

/// What `updates.client.reload.v1` signals, and what `client.reload_requested` alerts with.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientReloadSignal {
    #[serde(deserialize_with = "default_on_null")]
    pub kind: String,
    #[serde(deserialize_with = "default_on_null")]
    pub reason: String,
    #[serde(deserialize_with = "default_on_null")]
    pub requested_at: String,
    pub client_id: Option<String>,
    pub client_kind: Option<String>,
    pub target_version: Option<String>,
}

/// A leniently decoded snapshot of the `updates` View.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdatesSnapshot {
    pub cursor: Option<String>,
    pub fold: Option<String>,
    pub continuation: Option<String>,
    pub cached: bool,
    pub age_ms: u64,
    pub host: Option<HostUpdateStatus>,
    pub clients: Vec<ClientPresence>,
    pub ignored_rows: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawUpdatesView {
    #[serde(deserialize_with = "default_on_null")]
    rows: Vec<Value>,
}

impl UpdatesSnapshot {
    /// Decodes a `ViewPage` from the `updates` View leniently, ignoring unknown fields and row kinds.
    pub fn from_view_page(page: &ViewPage) -> Result<Self> {
        let raw: RawUpdatesView =
            serde_json::from_str(&page.body).map_err(|e| CoreError::Protocol {
                detail: format!("an updates View page that is not JSON: {e}"),
            })?;
        let mut host = None;
        let mut clients = Vec::new();
        let mut ignored_rows = 0usize;

        for row in raw.rows {
            let kind = row.get("kind").and_then(Value::as_str);
            match kind {
                Some("release") => match serde_json::from_value::<HostUpdateStatus>(row) {
                    Ok(status) => host = Some(status),
                    Err(e) => {
                        tracing::warn!(error = %e, "ignoring unreadable host row in updates View");
                        ignored_rows += 1;
                    }
                },
                Some("client") => match serde_json::from_value::<ClientPresence>(row) {
                    Ok(client) => clients.push(client),
                    Err(e) => {
                        tracing::warn!(error = %e, "ignoring unreadable client row in updates View");
                        ignored_rows += 1;
                    }
                },
                _ => ignored_rows += 1,
            }
        }

        Ok(Self {
            cursor: page.cursor.clone(),
            fold: page.fold.clone(),
            continuation: page.continuation.clone(),
            cached: page.cached,
            age_ms: page.age_ms,
            host,
            clients,
            ignored_rows,
        })
    }
}

/// Parses a `client.reload_requested` signal from `updates.client.reload.v1` results or
/// `/v1/events` SSE notification payloads. Returns `None` on malformed or unrelated payloads.
pub fn parse_reload_signal(payload: &str) -> Option<ClientReloadSignal> {
    let root: Value = serde_json::from_str(payload).ok()?;
    let candidates = [
        Some(&root),
        root.get("signal"),
        root.get("result").and_then(|v| v.get("signal")),
        root.get("output").and_then(|v| v.get("signal")),
        root.get("result")
            .and_then(|v| v.get("output"))
            .and_then(|v| v.get("signal")),
    ];

    for candidate in candidates.into_iter().flatten() {
        if candidate.get("kind").and_then(Value::as_str) == Some(CLIENT_RELOAD_REQUESTED)
            && let Ok(signal) = serde_json::from_value::<ClientReloadSignal>(candidate.clone())
        {
            return Some(signal);
        }
    }

    if root.get("rule").and_then(Value::as_str) == Some(CLIENT_RELOAD_REQUESTED)
        && root.get("alert").and_then(Value::as_bool) == Some(true)
    {
        return Some(ClientReloadSignal {
            kind: CLIENT_RELOAD_REQUESTED.to_owned(),
            reason: root
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            requested_at: root
                .get("alerted_at")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            client_id: None,
            client_kind: None,
            target_version: None,
        });
    }

    None
}

impl Core {
    /// Reads the `updates` View (optionally scoped by `channel`) and decodes it leniently.
    pub fn updates_snapshot(&self, channel: Option<&str>) -> Result<UpdatesSnapshot> {
        let page = match channel.filter(|c| !c.is_empty()) {
            Some(ch) => self.inner.view_with(
                UPDATES_VIEW,
                &[("channel".to_owned(), ch.to_owned())],
                None,
                None,
                None,
            )?,
            None => self.inner.view(UPDATES_VIEW, None, None, None)?,
        };
        UpdatesSnapshot::from_view_page(&page)
    }

    /// Submits `updates.client.register.v1` and returns the refreshed `updates` View snapshot.
    pub fn register_presence(&self, presence: ClientPresenceInput) -> Result<UpdatesSnapshot> {
        let arguments = serde_json::to_string(&presence).map_err(|e| CoreError::Invalid {
            detail: format!("client presence does not serialize: {e}"),
        })?;
        let submission =
            self.inner
                .submit(sw_names::UPDATES_CLIENT_REGISTER_V1, &arguments, None)?;
        if let Some(refusal) = submission.refusal {
            return Err(CoreError::Refused {
                status: refusal.status,
                code: refusal.code,
                reason: refusal.reason,
                message: refusal.message,
                hint: refusal.hint,
                body: refusal.body,
            });
        }
        match submission.outcome {
            Outcome::Accepted => self.updates_snapshot(None),
            Outcome::NotSubmitted => Err(CoreError::Unreachable {
                socket: self.inner.cfg.socket_path.clone(),
                detail: submission
                    .intent
                    .detail
                    .unwrap_or_else(|| "presence registration was not sent".to_owned()),
            }),
            Outcome::UnknownAcceptance | Outcome::ReconciliationRequired | Outcome::Refused => {
                Err(CoreError::Protocol {
                    detail: submission.intent.detail.unwrap_or_else(|| {
                        format!("presence registration ended with {:?}", submission.outcome)
                    }),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    use serde_json::json;
    use sw_digest::{Schema, digest};

    use super::*;
    use crate::default_config;
    use crate::fake::FakeDaemon;
    use crate::fixture::{FixtureSamples, FixtureSetup};
    use crate::http::{self, API_HEADER};
    use crate::runtime::HostClock;
    use crate::session::CONTRACT_VERSION;

    struct FixedClock(i64);

    impl HostClock for FixedClock {
        fn now_ms(&self) -> i64 {
            self.0
        }

        fn sleep_ms(&self, _ms: u64) {}
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn fake_setup() -> FixtureSetup {
        FixtureSetup {
            clock_ms: 1_764_104_400_000,
            daemon_id: "dmn_00000000000000000000000001".to_owned(),
            epoch: 1,
            build: "0.42.0-test".to_owned(),
            samples: FixtureSamples {
                daemon: "contract/samples/kernel-view-daemon.json".to_owned(),
                registry: "contract/samples/kernel-view-registry.json".to_owned(),
                machines: "contract/samples/kernel-view-machines.json".to_owned(),
                operation: "contract/samples/kernel-operation-start-accepted.json".to_owned(),
                journal: "contract/samples/kernel-journal-start-machine.json".to_owned(),
            },
            client: "mac-app".to_owned(),
            receipt_ttl_ms: 7 * 24 * 3600 * 1000,
        }
    }

    #[test]
    fn updates_snapshot_decodes_from_fake_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("forge.sock");
        let store = dir.path().join("client.db");
        let clock = Arc::new(FixedClock(1_764_104_400_000));
        let fake = FakeDaemon::start(
            socket.display().to_string(),
            repo_root().display().to_string(),
            fake_setup(),
            clock.clone(),
        )
        .unwrap();

        let body = json!({
            "view": "updates",
            "contract_version": CONTRACT_VERSION,
            "budget": {"bytes": 16384, "rows": 100},
            "coverage": [],
            "cursor": "dmn_00000000000000000000000001:1:101",
            "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
            "omissions": {"rows": 0},
            "rows": [
                {
                    "key": "host",
                    "kind": "release",
                    "channel": "beta",
                    "current_version": "0.42.0-beta.1",
                    "available_version": "0.43.0-beta.2",
                    "update_available": true,
                    "state": "staged",
                    "checked_at": "2026-11-25T21:00:00Z",
                    "manifest_digest": format!("sha256:{}", "a".repeat(64)),
                    "staged_version": "0.43.0-beta.2",
                    "staged_path": "/tmp/releases/0.43.0-beta.2",
                    "pinned_operations": ["op_01"],
                    "clients": {
                        "mac-app": {
                            "version": "0.43.0",
                            "archive": "ForgeMac-0.43.0.zip",
                            "archive_sha256": "b".repeat(64),
                            "appcast": "appcast-beta.xml",
                            "min_daemon_api": 8
                        }
                    }
                },
                {
                    "key": "client:mac-7f3a",
                    "kind": "client",
                    "client_id": "mac-7f3a",
                    "client_kind": "mac-app",
                    "version": "0.42.0",
                    "platform": "darwin-arm64",
                    "update_driver": "sparkle",
                    "compatible": true,
                    "reload_requested": true,
                    "last_seen": "2026-11-25T21:00:00Z",
                    "available_version": "0.43.0",
                    "reload_reason": "host activated v0.43.0",
                    "reload_target_version": "v0.43.0"
                }
            ]
        });
        fake.serve_view("updates".into(), None, body.to_string())
            .unwrap();

        let cfg = default_config(
            socket.display().to_string(),
            store.display().to_string(),
            "mac-app".to_owned(),
        );
        let core = Core::with_clock(cfg, clock).unwrap();
        let snap = core.updates_snapshot(Some("beta")).unwrap();

        let host = snap.host.expect("host row present");
        assert_eq!(host.channel, UpdateChannel::Beta);
        assert_eq!(host.state, UpdateState::Staged);
        assert!(host.update_available);
        assert_eq!(host.pinned_operations, vec!["op_01"]);
        assert_eq!(host.clients["mac-app"].min_daemon_api, Some(8));

        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].client_id, "mac-7f3a");
        assert!(snap.clients[0].reload_requested);
        assert_eq!(
            snap.clients[0].reload_target_version.as_deref(),
            Some("v0.43.0")
        );
        assert_eq!(snap.ignored_rows, 0);
    }

    // Failure mode 1: unknown fields, unknown future `kind` rows, and unknown `state`/`channel`
    // enum strings must degrade gracefully without failing `updates_snapshot`.
    #[test]
    fn unknown_fields_row_kinds_and_enum_strings_degrade_gracefully() {
        let page = ViewPage {
            name: "updates".into(),
            cursor: Some("dmn_1:1:10".into()),
            fold: Some("sha256:abcd".into()),
            continuation: None,
            cached: false,
            age_ms: 0,
            body: json!({
                "view": "updates",
                "future_top_level": {"ignored": true},
                "rows": [
                    {
                        "key": "future:1",
                        "kind": "delta_bundle",
                        "payload": [1, 2, 3]
                    },
                    {
                        "key": "host",
                        "kind": "release",
                        "channel": "nightly",
                        "state": "verifying_signature",
                        "current_version": "0.42.0",
                        "available_version": "0.44.0",
                        "update_available": true,
                        "checked_at": "2026-11-25T21:00:00Z",
                        "future_host_field": "kept_out",
                        "clients": {
                            "mac-app": {
                                "version": "0.44.0",
                                "archive": "ForgeMac-0.44.0.zip",
                                "archive_sha256": "c".repeat(64),
                                "future_client_meta": {"nested": 42}
                            }
                        }
                    },
                    {
                        "key": "client:ios-1",
                        "kind": "client",
                        "client_id": "ios-1",
                        "client_kind": "ios-app",
                        "version": "1.0.0",
                        "platform": "ios-arm64",
                        "update_driver": "appstore",
                        "compatible": true,
                        "reload_requested": false,
                        "last_seen": "2026-11-25T21:00:00Z",
                        "future_presence_field": true
                    },
                    "unexpected_non_object_row"
                ]
            })
            .to_string(),
        };

        let snap = UpdatesSnapshot::from_view_page(&page).unwrap();
        let host = snap.host.expect("host row decoded despite future fields");
        assert_eq!(host.channel, UpdateChannel::Unknown("nightly".into()));
        assert_eq!(
            host.state,
            UpdateState::Unknown("verifying_signature".into())
        );
        assert_eq!(host.clients["mac-app"].version, "0.44.0");
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].client_id, "ios-1");
        assert_eq!(snap.ignored_rows, 2);
    }

    // Failure mode 2: `parse_reload_signal` parses `client.reload_requested` cleanly and returns
    // `None` (never panics) on malformed or unrelated event payloads.
    #[test]
    fn parse_reload_signal_handles_valid_malformed_and_unrelated_payloads() {
        let direct = json!({
            "kind": "client.reload_requested",
            "reason": "host activated v0.43.0",
            "requested_at": "2026-11-25T21:00:00Z",
            "client_id": "mac-7f3a",
            "client_kind": "mac-app",
            "target_version": "v0.43.0",
            "extra_future_field": 123
        })
        .to_string();
        let parsed = parse_reload_signal(&direct).expect("direct signal parses");
        assert_eq!(parsed.kind, "client.reload_requested");
        assert_eq!(parsed.reason, "host activated v0.43.0");
        assert_eq!(parsed.client_id.as_deref(), Some("mac-7f3a"));
        assert_eq!(parsed.target_version.as_deref(), Some("v0.43.0"));

        let sse_result_frame = json!({
            "seq": 42,
            "kind": "result",
            "state": "succeeded",
            "summary": "Asked 1 thin client to reload.",
            "rows": [],
            "signal": {
                "kind": "client.reload_requested",
                "reason": "host activated v0.43.0",
                "requested_at": "2026-11-25T21:01:00Z",
                "client_kind": "mac-app"
            }
        })
        .to_string();
        let from_sse = parse_reload_signal(&sse_result_frame).expect("SSE result signal parses");
        assert_eq!(from_sse.client_kind.as_deref(), Some("mac-app"));
        assert_eq!(from_sse.client_id, None);

        let sse_notification_alert = json!({
            "rule": "client.reload_requested",
            "alert": true,
            "alerted_at": "2026-11-25T21:02:00Z",
            "message": "Asked 1 thin client to reload: host activated v0.43.0.",
            "refetch": {"view": "updates"}
        })
        .to_string();
        let from_notif =
            parse_reload_signal(&sse_notification_alert).expect("notification alert parses");
        assert_eq!(from_notif.kind, "client.reload_requested");
        assert_eq!(from_notif.requested_at, "2026-11-25T21:02:00Z");

        // Malformed and unrelated payloads must return None and never panic.
        for bad in [
            "",
            "{not valid json",
            "null",
            "[]",
            r#"{"kind":"machine.start.v1","state":"succeeded"}"#,
            r#"{"signal":{"kind":"other.signal"}}"#,
            r#"{"rule":"pipeline-finished","alert":true,"message":"passed"}"#,
            r#"{"rule":"client.reload_requested","alert":false,"message":"suppressed"}"#,
        ] {
            assert_eq!(parse_reload_signal(bad), None, "expected None for {bad}");
        }
    }

    struct RegisterServer {
        socket: PathBuf,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
        state: Arc<Mutex<ServerState>>,
    }

    struct ServerState {
        submitted: Vec<Value>,
        registered_client: Option<Value>,
    }

    impl RegisterServer {
        fn start(socket: PathBuf) -> Self {
            let schema = json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": format!("sw:{}/in", sw_names::UPDATES_CLIENT_REGISTER_V1),
                "type": "object",
                "additionalProperties": false,
                "required": ["client_id", "client_kind", "version", "platform", "update_driver"],
                "properties": {
                    "client_id": {"type": "string"},
                    "client_kind": {"type": "string"},
                    "version": {"type": "string"},
                    "platform": {"type": "string"},
                    "update_driver": {"type": "string"},
                    "api_version": {"type": "integer"}
                }
            });
            let schema_digest = digest::<Schema>(&schema.to_string()).unwrap().to_string();
            let op_sample: Value = serde_json::from_str(
                &std::fs::read_to_string(
                    repo_root().join("contract/samples/kernel-operation-start-settled.json"),
                )
                .unwrap(),
            )
            .unwrap();
            let daemon_sample: Value = serde_json::from_str(
                &std::fs::read_to_string(
                    repo_root().join("contract/samples/kernel-view-daemon.json"),
                )
                .unwrap(),
            )
            .unwrap();

            let registry_sample: Value = serde_json::from_str(
                &std::fs::read_to_string(
                    repo_root().join("contract/samples/kernel-view-registry.json"),
                )
                .unwrap(),
            )
            .unwrap();
            let mut reg_row = registry_sample["rows"][0].clone();
            reg_row["capability"] = json!(sw_names::UPDATES_CLIENT_REGISTER_V1);
            reg_row["effect"] = json!("idempotent_write");
            reg_row["schema_in"] = json!(schema_digest);

            let listener = UnixListener::bind(&socket).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let state = Arc::new(Mutex::new(ServerState {
                submitted: Vec::new(),
                registered_client: None,
            }));

            let stop_flag = stop.clone();
            let state_ref = state.clone();
            let thread = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = stream else { break };
                    serve_register_request(
                        stream,
                        &state_ref,
                        &schema,
                        &schema_digest,
                        &reg_row,
                        &op_sample,
                        &daemon_sample,
                    );
                }
            });

            Self {
                socket,
                stop,
                thread: Some(thread),
                state,
            }
        }
    }

    impl Drop for RegisterServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.socket);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            let _ = std::fs::remove_file(&self.socket);
        }
    }

    fn serve_register_request(
        mut stream: UnixStream,
        state: &Mutex<ServerState>,
        schema: &Value,
        schema_digest: &str,
        reg_row: &Value,
        op_sample: &Value,
        daemon_sample: &Value,
    ) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.is_empty() {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let target = parts.next().unwrap_or_default().to_owned();
        let headers = http::read_headers(&mut reader).unwrap_or_default();
        assert_eq!(http::header(&headers, API_HEADER), Some("1"));
        let length = http::header(&headers, "Content-Length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0; length];
        if length > 0 && reader.read_exact(&mut body).is_err() {
            return;
        }
        let path = target.split('?').next().unwrap_or(&target);

        let (status, headers_out, reply): (u16, Vec<(&str, &str)>, Value) = match (
            method.as_str(),
            path,
        ) {
            ("GET", "/v1/daemon") => (200, vec![], daemon_sample.clone()),
            ("GET", "/v1/views/registry") => (
                200,
                vec![],
                json!({
                    "view": "registry",
                    "contract_version": CONTRACT_VERSION,
                    "budget": {"bytes": 16384, "rows": 100},
                    "coverage": [],
                    "cursor": "dmn_00000000000000000000000001:1:10",
                    "fold": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "omissions": {"rows": 0},
                    "rows": [reg_row]
                }),
            ),
            ("GET", p)
                if p.starts_with("/v1/schemas/")
                    && (p == format!("/v1/schemas/{schema_digest}")
                        || p.replace("%3A", ":").replace("%3a", ":")
                            == format!("/v1/schemas/{schema_digest}")) =>
            {
                (
                    200,
                    vec![],
                    json!({
                        "contract_version": CONTRACT_VERSION,
                        "digest": schema_digest,
                        "dialect": "https://json-schema.org/draft/2020-12/schema",
                        "schema": schema,
                        "limits": {
                            "max_bytes": 65536,
                            "max_depth": 32,
                            "max_validate_ms": 100,
                            "remote_refs": false
                        }
                    }),
                )
            }
            ("POST", "/v1/intents") => {
                let intent: Value = serde_json::from_slice(&body).unwrap();
                let args = &intent["arguments"];
                let mut guard = state.lock().unwrap();
                guard.submitted.push(intent.clone());
                if args.get("client_id").is_some() {
                    guard.registered_client = Some(json!({
                        "key": format!("client:{}", args["client_id"].as_str().unwrap()),
                        "kind": "client",
                        "client_id": args["client_id"],
                        "client_kind": args["client_kind"],
                        "version": args["version"],
                        "platform": args["platform"],
                        "update_driver": args["update_driver"],
                        "compatible": true,
                        "reload_requested": false,
                        "last_seen": "2026-11-25T21:05:00Z",
                        "available_version": "0.43.0"
                    }));
                }
                let mut op = op_sample.clone();
                op["capability"] = intent["capability"].clone();
                op["arguments"] = args.clone();
                op["intent"]["key"] = intent["key"].clone();
                (202, vec![("Sw-Intent-Outcome", "new")], op)
            }
            ("GET", "/v1/views/updates") => {
                let guard = state.lock().unwrap();
                let mut rows = vec![json!({
                    "key": "host",
                    "kind": "release",
                    "channel": "stable",
                    "current_version": "0.42.0",
                    "available_version": "0.43.0",
                    "update_available": true,
                    "state": "available",
                    "checked_at": "2026-11-25T21:05:00Z"
                })];
                if let Some(client_row) = &guard.registered_client {
                    rows.push(client_row.clone());
                }
                (
                    200,
                    vec![],
                    json!({
                        "view": "updates",
                        "contract_version": CONTRACT_VERSION,
                        "budget": {"bytes": 16384, "rows": 100},
                        "coverage": [],
                        "cursor": "dmn_00000000000000000000000001:1:12",
                        "fold": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                        "omissions": {"rows": 0},
                        "rows": rows
                    }),
                )
            }
            _ => (
                404,
                vec![],
                json!({"error": {"code": "failed", "message": "not found"}}),
            ),
        };

        let text = reply.to_string();
        let reason = if status == 202 {
            "Accepted"
        } else if status == 200 {
            "OK"
        } else {
            "Not Found"
        };
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            text.len()
        );
        for (k, v) in headers_out {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(text.as_bytes());
        let _ = stream.flush();
    }

    #[test]
    fn register_presence_submits_intent_and_returns_refreshed_updates_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("register.sock");
        let store = dir.path().join("client.db");
        let server = RegisterServer::start(socket.clone());

        let cfg = default_config(
            socket.display().to_string(),
            store.display().to_string(),
            "mac-app".to_owned(),
        );
        let core = Core::with_clock(cfg, Arc::new(FixedClock(1_764_104_400_000))).unwrap();

        let snap = core
            .register_presence(ClientPresenceInput {
                client_id: "mac-9a1b".to_owned(),
                client_kind: "mac-app".to_owned(),
                version: "0.42.0".to_owned(),
                platform: "darwin-arm64".to_owned(),
                update_driver: "sparkle".to_owned(),
                api_version: Some(CONTRACT_VERSION),
            })
            .unwrap();

        assert_eq!(snap.host.as_ref().unwrap().state, UpdateState::Available);
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].client_id, "mac-9a1b");
        assert_eq!(snap.clients[0].available_version.as_deref(), Some("0.43.0"));
        assert!(snap.clients[0].compatible);

        let guard = server.state.lock().unwrap();
        assert_eq!(guard.submitted.len(), 1);
        assert_eq!(
            guard.submitted[0]["capability"],
            sw_names::UPDATES_CLIENT_REGISTER_V1
        );
        assert_eq!(
            guard.submitted[0]["arguments"]["api_version"],
            CONTRACT_VERSION
        );
        drop(guard);

        // A typed request missing its required member is refused before anything is sent.
        assert!(matches!(
            core.submit_host_upgrade(&crate::HostUpgradeRequest::new(" "), None),
            Err(CoreError::Invalid { .. })
        ));
        assert!(matches!(
            core.quarantine_release(&crate::ReleaseQuarantineRequest::new("v1", ""), None),
            Err(CoreError::Invalid { .. })
        ));
        assert_eq!(server.state.lock().unwrap().submitted.len(), 1);
    }

    #[test]
    fn a_desktop_catalog_entry_reads_targets_downloads_and_rollout() {
        let entry: UpdateClientCatalogEntry = serde_json::from_value(json!({
            "version": "0.9.0",
            "archive": "d-linux-x64.tar.zst",
            "archive_sha256": "b".repeat(64),
            "rollout_percent": 50,
            "required": true,
            "notes_url": "https://example.invalid/notes",
            "targets": {
                "linux-x64": {"url": "https://example.invalid/d-linux-x64.tar.zst", "sha256": "b".repeat(64), "size": 39},
                "linux-x64-sig": {"url": "https://example.invalid/d-linux-x64.tar.zst.sig", "sha256": "e".repeat(64)},
                "macos-arm64": {"url": "https://example.invalid/d.zip", "sha256": "f".repeat(64), "sig_url": "https://example.invalid/d.zip.sig", "future": 1},
                "broken": "not an object"
            },
            "future_member": {"x": 1}
        }))
        .unwrap();
        assert_eq!(entry.targets.len(), 3, "an unreadable target is skipped");
        assert_eq!(entry.required, Some(true));

        let linux = entry.download("linux-x64").unwrap();
        assert_eq!(linux.size, Some(39));
        assert_eq!(
            linux.signature_url.as_deref(),
            Some("https://example.invalid/d-linux-x64.tar.zst.sig"),
            "the <target>-sig entry names the signature"
        );
        assert_eq!(linux.signature_sha256, Some("e".repeat(64)));
        let mac = entry.download("macos-arm64").unwrap();
        assert_eq!(
            mac.signature_url.as_deref(),
            Some("https://example.invalid/d.zip.sig")
        );
        assert!(entry.download("windows-x64").is_none());

        // Rollout buckets are stable and split the population.
        assert_eq!(rollout_bucket("desktop-1"), rollout_bucket("desktop-1"));
        let inside = (0..1000)
            .filter(|i| entry.in_rollout(&format!("client-{i}")))
            .count();
        assert!(
            (400..600).contains(&inside),
            "{inside} of 1000 in a 50% rollout"
        );
        let everyone = UpdateClientCatalogEntry::default();
        assert!(everyone.in_rollout("anyone"));
        let nobody = UpdateClientCatalogEntry {
            rollout_percent: Some(0),
            ..UpdateClientCatalogEntry::default()
        };
        assert!(!nobody.in_rollout("anyone"));

        // N-1: an entry without the newer members writes none of them back.
        let old = UpdateClientCatalogEntry {
            version: "0.43.0".into(),
            archive: "ForgeMac.zip".into(),
            archive_sha256: "a".repeat(64),
            ..UpdateClientCatalogEntry::default()
        };
        let written = serde_json::to_value(&old).unwrap();
        for absent in ["targets", "notes_url", "required", "rollout_percent"] {
            assert!(written.get(absent).is_none(), "{absent} written: {written}");
        }
    }
}
