//! `updates.check.v1`: reads what the host updater left and the channel's manifest through an
//! [`UpdateSource`], and folds the host's row and each registered client's row into the
//! `updates` View. The read never changes the host; a source it cannot read is a row in
//! state `error` naming why, so the View says so rather than going stale.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::{EffectCall, EffectError, EffectFuture, Execute, Receipt};

use super::presence::ClientPresenceStore;
use super::reason;
use super::version::{self, Channel};

/// How often the daemon checks when the configuration says nothing.
pub(super) const DEFAULT_INTERVAL: SignedDuration = sw_config::updates::DEFAULT_CHECK_INTERVAL;

pub(super) const INPUT: &str = r#"{"type":"object","additionalProperties":false,"properties":{"channel":{"type":"string","enum":["stable","beta","canary","local"]}}}"#;

/// How long a manifest fetch may take.
const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The largest manifest read.
const MAX_MANIFEST_BYTES: usize = 1 << 20;

/// What a source read: each file's text, none when absent, or why it could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The channel's `release-manifest.json`.
    pub manifest: Result<Option<String>, String>,
    /// The host updater's `staged.json`.
    pub staged: Result<Option<String>, String>,
    /// The host updater's `update-state.json`.
    pub state: Result<Option<String>, String>,
}

/// Where the check reads the host updater's state and the channel's manifest.
pub trait UpdateSource: Send + Sync + 'static {
    fn read(&self, channel: Channel) -> EffectFuture<'_, Observed>;
}

/// Fetches a manifest over HTTPS.
pub trait Fetch: Send + Sync + 'static {
    fn get<'a>(&'a self, url: &'a str) -> EffectFuture<'a, Result<String, String>>;
}

/// [`Fetch`] through `reqwest`, bounded in time and size.
#[derive(Debug, Default)]
pub struct HttpFetch;

impl Fetch for HttpFetch {
    fn get<'a>(&'a self, url: &'a str) -> EffectFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let client = reqwest::Client::builder()
                .timeout(FETCH_TIMEOUT)
                .build()
                .map_err(|e| e.to_string())?;
            let response = client.get(url).send().await.map_err(|e| e.to_string())?;
            let status = response.status();
            if !status.is_success() {
                return Err(format!("{url} answered {status}"));
            }
            let bytes = response.bytes().await.map_err(|e| e.to_string())?;
            if bytes.len() > MAX_MANIFEST_BYTES {
                return Err(format!("{url} is over {MAX_MANIFEST_BYTES} bytes"));
            }
            String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string())
        })
    }
}

/// The host updater's directory, `~/.local/share/somewhere`, and the manifest URL:
/// `https://` through [`Fetch`], `file:///` from disk, and the cached
/// `release-manifest.json` beside the state when none is configured.
pub struct LocalSource {
    dir: PathBuf,
    manifest_url: Option<String>,
    fetch: Arc<dyn Fetch>,
}

impl std::fmt::Debug for LocalSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSource")
            .field("dir", &self.dir)
            .field("manifest_url", &self.manifest_url)
            .finish_non_exhaustive()
    }
}

impl LocalSource {
    pub fn under(home: &Path, manifest_url: Option<String>, fetch: Arc<dyn Fetch>) -> Self {
        Self {
            dir: home.join(".local/share/somewhere"),
            manifest_url,
            fetch,
        }
    }

    fn file(path: &Path) -> Result<Option<String>, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }
}

impl UpdateSource for LocalSource {
    fn read(&self, _channel: Channel) -> EffectFuture<'_, Observed> {
        Box::pin(async move {
            let manifest = match self.manifest_url.as_deref() {
                Some(url) => match url.strip_prefix("file://") {
                    Some(path) => Self::file(Path::new(path))
                        .and_then(|t| t.ok_or_else(|| format!("{path} does not exist"))),
                    None => self.fetch.get(url).await,
                }
                .map(Some),
                None => Self::file(&self.dir.join("release-manifest.json")),
            };
            Observed {
                manifest,
                staged: Self::file(&self.dir.join("staged.json")),
                state: Self::file(&self.dir.join("update-state.json")),
            }
        })
    }
}

/// One thin client's release in the manifest's `clients` catalog.
///
/// `archive` and `archive_sha256` stay required: an N-1 daemon reads every entry strictly, so a
/// multi-platform client such as `somewhere-desktop` still names one primary archive beside its
/// per-platform `targets`. Every newer member is optional and omitted when absent, so an N-1
/// client reading the View sees the entry it always did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRelease {
    pub version: String,
    pub archive: String,
    pub archive_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appcast: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_daemon_api: Option<u32>,
    /// Per-platform downloads by target, such as `macos-arm64`, `macos-arm64-dmg`,
    /// `linux-x64`, `linux-x64-sig`, `linux-arm64` or `windows-x64`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub targets: BTreeMap<String, ClientReleaseTarget>,
    /// The release notes a client shows before it updates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    /// Whether a client older than `version` must update before it keeps working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// The share of clients, 0 to 100, offered this release; all of them when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout_percent: Option<u8>,
}

/// One platform's download of a thin client release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientReleaseTarget {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A detached signature over the download, such as an Ed25519 `.sig`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_sha256: Option<String>,
}

/// The members of `release-manifest.json` the check reads; any other is ignored, so a newer
/// manifest still reads.
#[derive(Debug, Deserialize)]
struct Manifest {
    schema_version: u32,
    version: String,
    channel: String,
    #[serde(default, deserialize_with = "readable_clients")]
    clients: BTreeMap<String, ClientRelease>,
}

/// The catalog's entries this build reads: an entry a newer manifest writes in a shape it
/// does not know (or a `rollout_percent` over 100) is left out rather than failing the host's
/// whole row.
fn readable_clients<'de, D>(deserializer: D) -> Result<BTreeMap<String, ClientRelease>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<BTreeMap<String, Value>>::deserialize(deserializer)?.unwrap_or_default();
    Ok(raw
        .into_iter()
        .filter_map(|(kind, value)| {
            serde_json::from_value::<ClientRelease>(value)
                .ok()
                .filter(|r| r.rollout_percent.is_none_or(|p| p <= 100))
                .map(|r| (kind, r))
        })
        .collect())
}

/// `staged.json`: the release the host updater unpacked beside the current one.
#[derive(Debug, Deserialize)]
struct Staged {
    version: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    manifest_digest: Option<String>,
}

/// `update-state.json`: where the host updater's last run stands.
#[derive(Debug, Default, Deserialize)]
struct HostState {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    available_version: Option<String>,
    #[serde(default)]
    manifest_digest: Option<String>,
    #[serde(default)]
    pinned_operations: Vec<String>,
    #[serde(default)]
    error: Option<RowError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RowError {
    reason: String,
    message: String,
}

/// The states the host updater reports while it is busy, or after it was, which the check
/// shows over its own reading.
const UPDATER_STATES: &[&str] = &[
    "staging",
    "waiting_for_drain",
    "applying",
    "rolled_back",
    "error",
];

/// The host's row and the catalog it read, from what a source observed.
pub(super) fn host_row(
    channel: Channel,
    current: &str,
    observed: Observed,
    now: Timestamp,
) -> (Map<String, Value>, BTreeMap<String, ClientRelease>) {
    let mut errors: Vec<RowError> = Vec::new();
    let mut err = |reason: sw_kernel::Reason, message: String| {
        errors.push(RowError {
            reason: reason.as_str().to_owned(),
            message,
        });
    };
    let mut manifest: Option<(Manifest, String)> = None;
    match observed.manifest {
        Ok(None) => {}
        Err(why) => err(reason::SW_UPDATES_MANIFEST_UNREADABLE, why),
        Ok(Some(text)) => match serde_json::from_str::<Manifest>(&text) {
            Err(e) => err(
                reason::SW_UPDATES_MANIFEST_UNREADABLE,
                format!("the release manifest does not read: {e}"),
            ),
            Ok(m) if m.schema_version < 2 || version::Version::parse(&m.version).is_none() => {
                err(
                    reason::SW_UPDATES_MANIFEST_UNREADABLE,
                    format!(
                        "the release manifest's schema_version {} or version {:?} is not a release this build reads",
                        m.schema_version, m.version
                    ),
                );
            }
            Ok(m) if m.channel != channel.as_str() => err(
                reason::SW_UPDATES_CHANNEL_MISMATCH,
                format!(
                    "the release manifest is for the {} channel, not {channel}",
                    m.channel
                ),
            ),
            Ok(m) => {
                let digest = sw_digest::digest::<sw_digest::Payload>(&text)
                    .map(|d| d.to_string())
                    .unwrap_or_default();
                manifest = Some((m, digest));
            }
        },
    }
    let staged = match observed.staged {
        Ok(None) => None,
        Err(why) => {
            err(reason::SW_UPDATES_STATE_UNREADABLE, why);
            None
        }
        Ok(Some(text)) => match serde_json::from_str::<Staged>(&text) {
            Ok(s) => Some(s),
            Err(e) => {
                err(
                    reason::SW_UPDATES_STATE_UNREADABLE,
                    format!("staged.json does not read: {e}"),
                );
                None
            }
        },
    };
    let host = match observed.state {
        Ok(None) => HostState::default(),
        Err(why) => {
            err(reason::SW_UPDATES_STATE_UNREADABLE, why);
            HostState::default()
        }
        Ok(Some(text)) => serde_json::from_str::<HostState>(&text).unwrap_or_else(|e| {
            err(
                reason::SW_UPDATES_STATE_UNREADABLE,
                format!("update-state.json does not read: {e}"),
            );
            HostState::default()
        }),
    };

    // The newest release known: the manifest's, or what the updater last saw.
    let mut available = current.to_owned();
    for candidate in [
        manifest.as_ref().map(|(m, _)| m.version.as_str()),
        host.available_version.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if version::newer(candidate, &available) {
            available = candidate.to_owned();
        }
    }
    let update_available = version::newer(&available, current);
    let staged = staged.filter(|s| version::newer(&s.version, current));
    let reported = host.state.as_deref().filter(|s| UPDATER_STATES.contains(s));
    let state = match (reported, errors.is_empty()) {
        (Some(s), _) => s,
        (None, false) => "error",
        (None, true) if staged.is_some() => "staged",
        (None, true) if update_available => "available",
        (None, true) => "up_to_date",
    };

    let mut row = Map::new();
    row.insert("key".into(), json!("host"));
    row.insert("kind".into(), json!("release"));
    row.insert("channel".into(), json!(channel.as_str()));
    row.insert("current_version".into(), json!(current));
    row.insert("available_version".into(), json!(available));
    row.insert("update_available".into(), json!(update_available));
    row.insert("state".into(), json!(state));
    row.insert("checked_at".into(), json!(now));
    let digest = manifest
        .as_ref()
        .map(|(_, d)| d.clone())
        .filter(|d| !d.is_empty())
        .or_else(|| staged.as_ref().and_then(|s| s.manifest_digest.clone()))
        .or(host.manifest_digest);
    if let Some(digest) = digest {
        row.insert("manifest_digest".into(), json!(digest));
    }
    if let Some(staged) = &staged {
        row.insert("staged_version".into(), json!(staged.version));
        if let Some(path) = &staged.path {
            row.insert("staged_path".into(), json!(path));
        }
    }
    if !host.pinned_operations.is_empty() {
        row.insert("pinned_operations".into(), json!(host.pinned_operations));
    }
    let catalog = manifest.map(|(m, _)| m.clients).unwrap_or_default();
    if !catalog.is_empty() {
        row.insert("clients".into(), json!(catalog));
    }
    if let Some(error) = errors.into_iter().next().or(host.error) {
        row.insert("error".into(), json!(error));
    }
    (row, catalog)
}

/// The recurring check.
pub(super) struct Check {
    pub(super) source: Arc<dyn UpdateSource>,
    pub(super) store: Arc<ClientPresenceStore>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) channel: Channel,
    pub(super) current_version: String,
}

impl Check {
    pub(super) async fn run(&self, arguments: &Value) -> Result<Receipt, EffectError> {
        let channel = arguments
            .get("channel")
            .and_then(Value::as_str)
            .and_then(Channel::parse)
            .unwrap_or(self.channel);
        let observed = self.source.read(channel).await;
        let now = self.clock.now();
        let (host, catalog) = host_row(channel, &self.current_version, observed, now);
        self.store.set_catalog(catalog);
        let summary = match host.get("state").and_then(Value::as_str) {
            Some("error") => format!(
                "Checked the {channel} channel: {}.",
                host.get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("the source did not read")
            ),
            Some(state) => format!(
                "Checked the {channel} channel: {} runs, {} is the newest, {state}.",
                self.current_version,
                host.get("available_version")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
            ),
            None => format!("Checked the {channel} channel."),
        };
        let mut rows = vec![Value::Object(host)];
        rows.extend(self.store.rows().into_iter().map(Value::Object));
        let mut output = Map::new();
        output.insert("rows".into(), Value::Array(rows));
        Ok(Receipt {
            provider: sw_core::DAEMON_PROVIDER.into(),
            native: json!({"channel": channel.as_str()}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Execute for Check {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move { self.run(call.arguments).await })
    }
}

#[cfg(test)]
mod tests {
    use sw_compute::ManualClock;

    use super::*;

    const MANIFEST: &str = r#"{"schema_version":2,"version":"v0.43.0","channel":"stable","commit":"8d1ce5452","future_member":{"ignored":true},"clients":{"mac-app":{"version":"0.43.0","archive":"ForgeMac-0.43.0.zip","archive_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","appcast":"appcast.xml","min_daemon_api":8}}}"#;

    struct Fixed(Observed);

    impl UpdateSource for Fixed {
        fn read(&self, _channel: Channel) -> EffectFuture<'_, Observed> {
            let observed = self.0.clone();
            Box::pin(async move { observed })
        }
    }

    /// A fetch that must never be reached: the tests make no outbound request.
    struct NoNetwork;

    impl Fetch for NoNetwork {
        fn get<'a>(&'a self, url: &'a str) -> EffectFuture<'a, Result<String, String>> {
            Box::pin(async move { Err(format!("no network in tests: {url}")) })
        }
    }

    fn now() -> Timestamp {
        "2026-11-25T21:00:00Z".parse().unwrap()
    }

    fn observed(manifest: Option<&str>) -> Observed {
        Observed {
            manifest: Ok(manifest.map(str::to_owned)),
            staged: Ok(None),
            state: Ok(None),
        }
    }

    #[test]
    fn a_newer_release_on_the_channel_is_available_with_its_catalog_and_digest() {
        let (row, catalog) = host_row(Channel::Stable, "v0.42.0", observed(Some(MANIFEST)), now());
        assert_eq!(row["state"], "available");
        assert_eq!(row["available_version"], "v0.43.0");
        assert_eq!(row["update_available"], true);
        assert!(
            row["manifest_digest"]
                .as_str()
                .is_some_and(|d| d.starts_with("sha256:") && d.len() == 71)
        );
        assert_eq!(catalog["mac-app"].version, "0.43.0");
        assert_eq!(row["clients"]["mac-app"]["min_daemon_api"], 8);
        assert!(row.get("error").is_none());

        let (same, _) = host_row(Channel::Stable, "v0.43.0", observed(Some(MANIFEST)), now());
        assert_eq!(same["state"], "up_to_date");
        assert_eq!(same["update_available"], false);
    }

    // Failure mode: a manifest that does not read, or names another channel, is a row in
    // state error naming the reason, and offers no update; the read itself succeeds so the
    // View shows why.
    #[test]
    fn an_unreadable_or_foreign_manifest_is_an_error_row_offering_nothing() {
        for (text, expected) in [
            ("{not json", reason::SW_UPDATES_MANIFEST_UNREADABLE),
            (
                r#"{"schema_version":2,"version":"v0.43","channel":"stable"}"#,
                reason::SW_UPDATES_MANIFEST_UNREADABLE,
            ),
            (
                r#"{"schema_version":2,"version":"v0.43.0-beta.1","channel":"beta"}"#,
                reason::SW_UPDATES_CHANNEL_MISMATCH,
            ),
        ] {
            let (row, catalog) = host_row(Channel::Stable, "v0.42.0", observed(Some(text)), now());
            assert_eq!(row["state"], "error", "{text}");
            assert_eq!(row["error"]["reason"], expected.as_str(), "{text}");
            assert_eq!(row["update_available"], false);
            assert_eq!(row["available_version"], "v0.42.0");
            assert!(catalog.is_empty());
        }
        let fetch_failed = Observed {
            manifest: Err("https://releases.invalid answered 503".into()),
            ..observed(None)
        };
        let (row, _) = host_row(Channel::Stable, "v0.42.0", fetch_failed, now());
        assert_eq!(
            row["error"]["reason"],
            reason::SW_UPDATES_MANIFEST_UNREADABLE.as_str()
        );
    }

    #[test]
    fn the_updaters_staged_release_and_busy_state_show_over_the_checks_reading() {
        let staged = Observed {
            staged: Ok(Some(
                r#"{"version":"v0.43.0","path":"/h/releases/v0.43.0-0123456789ab","manifest_digest":"sha256:00"}"#.into(),
            )),
            ..observed(Some(MANIFEST))
        };
        let (row, _) = host_row(Channel::Stable, "v0.42.0", staged.clone(), now());
        assert_eq!(row["state"], "staged");
        assert_eq!(row["staged_version"], "v0.43.0");
        assert_eq!(row["staged_path"], "/h/releases/v0.43.0-0123456789ab");

        let waiting = Observed {
            state: Ok(Some(
                r#"{"state":"waiting_for_drain","pinned_operations":["op-1"]}"#.into(),
            )),
            ..staged
        };
        let (row, _) = host_row(Channel::Stable, "v0.42.0", waiting, now());
        assert_eq!(row["state"], "waiting_for_drain");
        assert_eq!(row["pinned_operations"], json!(["op-1"]));

        // A release staged and since applied is current, not staged.
        let applied = Observed {
            staged: Ok(Some(r#"{"version":"v0.43.0"}"#.into())),
            ..observed(None)
        };
        let (row, _) = host_row(Channel::Stable, "v0.43.0", applied, now());
        assert_eq!(row["state"], "up_to_date");
        assert!(row.get("staged_version").is_none());
    }

    #[tokio::test]
    async fn the_local_source_reads_file_urls_and_the_cache_without_a_request() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".local/share/somewhere");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("release-manifest.json"), MANIFEST).unwrap();
        std::fs::write(dir.join("staged.json"), "{broken").unwrap();

        let cached = LocalSource::under(home.path(), None, Arc::new(NoNetwork));
        let read = cached.read(Channel::Stable).await;
        assert_eq!(read.manifest, Ok(Some(MANIFEST.to_owned())));
        assert_eq!(read.state, Ok(None));
        let (row, _) = host_row(Channel::Stable, "v0.42.0", read, now());
        assert_eq!(row["state"], "error");
        assert_eq!(
            row["error"]["reason"],
            reason::SW_UPDATES_STATE_UNREADABLE.as_str()
        );

        let url = format!("file://{}", dir.join("missing.json").display());
        let missing = LocalSource::under(home.path(), Some(url), Arc::new(NoNetwork));
        assert!(missing.read(Channel::Stable).await.manifest.is_err());

        let https = LocalSource::under(
            home.path(),
            Some("https://releases.invalid/stable/release-manifest.json".into()),
            Arc::new(NoNetwork),
        );
        let refused = https.read(Channel::Stable).await.manifest;
        assert!(refused.is_err_and(|e| e.contains("no network in tests")));
    }

    #[tokio::test]
    async fn the_check_emits_the_host_row_then_each_registered_client() {
        let store = Arc::new(ClientPresenceStore::new(8));
        let clock = Arc::new(ManualClock::new(now()));
        store.register(
            super::super::presence::Registration {
                client_id: "mac-1".into(),
                client_kind: "mac-app".into(),
                version: "0.42.0".into(),
                platform: "darwin-arm64".into(),
                update_driver: "sparkle".into(),
                api_version: Some(8),
            },
            now(),
        );
        let check = Check {
            source: Arc::new(Fixed(observed(Some(MANIFEST)))),
            store: store.clone(),
            clock,
            channel: Channel::Stable,
            current_version: "v0.42.0".into(),
        };
        let receipt = check.run(&json!({})).await.expect("the check");
        let rows = receipt.output["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["key"], "host");
        assert_eq!(rows[1]["key"], "client:mac-1");
        assert_eq!(rows[1]["available_version"], "0.43.0");
        assert!(
            receipt.summary.contains("v0.43.0 is the newest"),
            "{}",
            receipt.summary
        );
    }

    const DESKTOP_MANIFEST: &str = r#"{"schema_version":2,"version":"v0.47.0","channel":"stable","clients":{
        "mac-app":{"version":"0.47.0","archive":"ForgeMac-0.47.0.zip","archive_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "somewhere-desktop":{"version":"0.9.0","archive":"somewhere-desktop-0.9.0-linux-x64.tar.zst","archive_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "min_daemon_api":9,"notes_url":"https://example.invalid/notes/0.9.0","required":false,"rollout_percent":25,
            "targets":{
                "macos-arm64":{"url":"https://example.invalid/d-0.9.0-macos-arm64.zip","size":41000000,"sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
                "macos-arm64-dmg":{"url":"https://example.invalid/d-0.9.0.dmg","sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
                "linux-x64":{"url":"https://example.invalid/d-0.9.0-linux-x64.tar.zst","size":39000000,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","sig_url":"https://example.invalid/d-0.9.0-linux-x64.tar.zst.sig","sig_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","future_delta_url":"ignored"},
                "windows-x64":{"url":"https://example.invalid/d-0.9.0-windows-x64.msi","sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}
            }},
        "future-client":{"version":"1.0.0","targets":{}},
        "over-rolled":{"version":"1.0.0","archive":"x.zip","archive_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","required":true,"rollout_percent":101}
    }}"#;

    // A multi-platform desktop client carries its per-platform targets, notes, required flag
    // and rollout share into the host row; an entry this build cannot read is left out without
    // costing the rest of the catalog.
    #[test]
    fn a_multi_platform_desktop_entry_reads_with_its_targets_and_unreadable_entries_drop() {
        let (row, catalog) = host_row(
            Channel::Stable,
            "v0.46.0",
            observed(Some(DESKTOP_MANIFEST)),
            now(),
        );
        assert_eq!(row["state"], "available");
        assert!(row.get("error").is_none(), "{row:?}");
        assert_eq!(
            catalog.keys().map(String::as_str).collect::<Vec<_>>(),
            ["mac-app", "somewhere-desktop"]
        );
        let desktop = &catalog["somewhere-desktop"];
        assert_eq!(desktop.rollout_percent, Some(25));
        assert_eq!(desktop.required, Some(false));
        assert_eq!(desktop.targets.len(), 4);
        let linux = &desktop.targets["linux-x64"];
        assert_eq!(linux.size, Some(39_000_000));
        assert!(
            linux
                .sig_url
                .as_deref()
                .is_some_and(|u| u.ends_with(".sig"))
        );
        let shown = &row["clients"]["somewhere-desktop"];
        assert_eq!(
            shown["targets"]["macos-arm64-dmg"]["url"],
            "https://example.invalid/d-0.9.0.dmg"
        );
        assert_eq!(shown["notes_url"], "https://example.invalid/notes/0.9.0");
        assert!(
            shown["targets"]["linux-x64"]
                .get("future_delta_url")
                .is_none(),
            "unknown target members are not echoed"
        );
    }

    // N-1: a catalog entry with none of the newer members is written exactly as before, with
    // no empty targets or null members an older client would trip on.
    #[test]
    fn a_single_archive_entry_serialises_as_it_did_before_targets() {
        let (row, _) = host_row(Channel::Stable, "v0.42.0", observed(Some(MANIFEST)), now());
        let entry = row["clients"]["mac-app"].as_object().expect("entry");
        let mut keys: Vec<&str> = entry.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "appcast",
                "archive",
                "archive_sha256",
                "min_daemon_api",
                "version"
            ]
        );
    }
}
