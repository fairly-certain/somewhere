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

use super::components::{self, ComponentRow, DevOverride};
use super::presence::ClientPresenceStore;
use super::quarantine::QuarantineStore;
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
    /// The host updater's `dev-override.json` (`Ok(None)` when absent).
    pub dev_override: Result<Option<String>, String>,
    /// Component rows scanned from `~/.local/state/somewhere/components/*.json`,
    /// enriched with `PATH` shadow and stale running binary checks.
    pub components: Vec<ComponentRow>,
    /// Local upgrade receipt rows read from `~/.local/state/somewhere/upgrade-receipts.jsonl`.
    pub upgrade_receipts: Vec<Value>,
    /// Count of sleeping VMs whose persisted guest version lags the host's target release.
    pub sleeping_guests_pending: u64,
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
    home: PathBuf,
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
            home: home.to_path_buf(),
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

fn rewrite_manifest_filename(filename: &str, effective: Channel) -> Option<String> {
    for prefix in ["release-manifest-", "channel-"] {
        if let Some(rest) = filename.strip_prefix(prefix)
            && let Some(ch) = rest.strip_suffix(".json")
            && Channel::parse(ch).is_some()
        {
            return Some(format!("{prefix}{}.json", effective.as_str()));
        }
    }
    None
}

/// Resolves a configured manifest URL for the effective channel.
///
/// Substitutes `{channel}` placeholders unconditionally. When `effective != configured` and no
/// placeholder is present, rewrites known channel patterns in the path/filename while preserving
/// scheme, authority, query string, and fragment:
/// - `release-manifest-<known_channel>.json` -> `release-manifest-<effective>.json`
/// - `channel-<known_channel>.json` -> `channel-<effective>.json`
/// - `/<known_channel>/` -> `/<effective>/`
fn resolve_manifest_url(url: &str, configured: Channel, effective: Channel) -> String {
    if url.contains("{channel}") {
        return url.replace("{channel}", effective.as_str());
    }
    if effective == configured {
        return url.to_owned();
    }
    let (base, suffix) = match url.find(['?', '#']) {
        Some(idx) => url.split_at(idx),
        None => (url, ""),
    };
    let (authority, path) = match base.find("://") {
        Some(scheme_end) => {
            let after_scheme = &base[scheme_end + 3..];
            match after_scheme.find('/') {
                Some(slash) => base.split_at(scheme_end + 3 + slash),
                None => return url.to_owned(),
            }
        }
        None => ("", base),
    };
    let mut segments: Vec<String> = path.split('/').map(str::to_owned).collect();
    let mut changed = false;
    if let Some(filename) = segments.last_mut()
        && let Some(rewritten) = rewrite_manifest_filename(filename, effective)
    {
        *filename = rewritten;
        changed = true;
    }
    if segments.len() >= 2 {
        let dir_end = segments.len() - 1;
        if changed {
            if let Some(parent) = segments.get_mut(dir_end - 1)
                && Channel::parse(parent).is_some()
            {
                *parent = effective.as_str().to_owned();
            }
        } else if let Some(seg) = segments[..dir_end]
            .iter_mut()
            .rev()
            .find(|s| Channel::parse(s).is_some())
        {
            *seg = effective.as_str().to_owned();
            changed = true;
        }
    }
    if !changed {
        return url.to_owned();
    }
    format!("{authority}{}{suffix}", segments.join("/"))
}

impl UpdateSource for LocalSource {
    fn read(&self, channel: Channel) -> EffectFuture<'_, Observed> {
        Box::pin(async move {
            let dev_override = components::read_regular_file_under(
                &self.home,
                &self.dir.join("dev-override.json"),
                components::MAX_RECEIPT_BYTES,
            );
            let target_return_channel = dev_override
                .as_ref()
                .ok()
                .and_then(Option::as_deref)
                .and_then(|text| components::parse_dev_override(text).ok())
                .filter(|d| d.active)
                .and_then(|d| d.return_channel_parsed());
            let effective_channel = target_return_channel.unwrap_or(channel);
            let manifest = match self.manifest_url.as_deref() {
                Some(url) => {
                    let effective_url = resolve_manifest_url(url, channel, effective_channel);
                    match effective_url.strip_prefix("file://") {
                        Some(path) => Self::file(Path::new(path))
                            .and_then(|t| t.ok_or_else(|| format!("{path} does not exist"))),
                        None => self.fetch.get(&effective_url).await,
                    }
                    .map(Some)
                }
                None => {
                    let channel_file = self.dir.join(format!(
                        "release-manifest-{}.json",
                        effective_channel.as_str()
                    ));
                    match components::read_regular_file_under(
                        &self.home,
                        &channel_file,
                        MAX_MANIFEST_BYTES,
                    ) {
                        Ok(None) => Self::file(&self.dir.join("release-manifest.json")),
                        other => other,
                    }
                }
            };
            let home = self.home.clone();
            let dev_override_for_scan = dev_override.clone();
            let mut scan_tasks = tokio::task::JoinSet::new();
            scan_tasks.spawn_blocking(move || {
                let components = components::scan_components(&home, &dev_override_for_scan);
                let receipts = super::receipts::read_upgrade_receipts(&home);
                (components, receipts)
            });
            let (scanned, upgrade_receipts) = scan_tasks
                .join_next()
                .await
                .and_then(Result::ok)
                .unwrap_or_default();
            Observed {
                manifest,
                staged: Self::file(&self.dir.join("staged.json")),
                state: Self::file(&self.dir.join("update-state.json")),
                dev_override,
                components: scanned,
                upgrade_receipts,
                sleeping_guests_pending: 0,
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
    let active_dev = match observed.dev_override {
        Ok(None) => None,
        Err(why) => {
            err(reason::SW_UPDATES_STATE_UNREADABLE, why);
            None
        }
        Ok(Some(text)) => match components::parse_dev_override(&text) {
            Ok(d) if d.active => Some(d),
            Ok(_) => None,
            Err(why) => {
                err(reason::SW_UPDATES_STATE_UNREADABLE, why);
                None
            }
        },
    };
    let return_channel = active_dev
        .as_ref()
        .and_then(DevOverride::return_channel_parsed);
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
            Ok(m)
                if m.channel != channel.as_str()
                    && return_channel.is_none_or(|rc| rc.as_str() != m.channel) =>
            {
                err(
                    reason::SW_UPDATES_CHANNEL_MISMATCH,
                    format!(
                        "the release manifest is for the {} channel, not {channel}",
                        m.channel
                    ),
                )
            }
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
    let return_manifest = return_channel.and_then(|rc| {
        manifest
            .as_ref()
            .filter(|(m, d)| m.channel == rc.as_str() && !d.is_empty())
    });
    if let Some(dev) = &active_dev {
        row.insert("dev_override".into(), dev.to_row_value());
        if let Some((m, digest)) = return_manifest {
            row.insert("return_to_channel_available".into(), json!(true));
            row.insert("return_to_channel_version".into(), json!(m.version));
            row.insert("return_to_channel_manifest_digest".into(), json!(digest));
        } else {
            row.insert("return_to_channel_available".into(), json!(false));
        }
    }
    let catalog = manifest.map(|(m, _)| m.clients).unwrap_or_default();
    if !catalog.is_empty() {
        row.insert("clients".into(), json!(catalog));
    }
    if observed.sleeping_guests_pending > 0 {
        let count = observed.sleeping_guests_pending;
        let summary = if count == 1 {
            "1 sleeping VM will upgrade on next start".to_owned()
        } else {
            format!("{count} sleeping VMs will upgrade on next start")
        };
        row.insert("sleeping_guests_pending".into(), json!(count));
        row.insert("sleeping_guests_summary".into(), json!(summary));
    }
    if let Some(error) = errors.first().cloned().or(host.error) {
        row.insert("error".into(), json!(error));
    }
    if !errors.is_empty() {
        row.insert("errors".into(), json!(errors));
    }
    (row, catalog)
}

/// The recurring check.
pub(super) struct Check {
    pub(super) source: Arc<dyn UpdateSource>,
    pub(super) store: Arc<ClientPresenceStore>,
    pub(super) quarantines: Arc<QuarantineStore>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) channel: Channel,
    pub(super) current_version: String,
    pub(super) daemon: Option<sw_core::DaemonSlot>,
}

#[path = "sleeping.rs"]
mod sleeping;

use sleeping::count_sleeping_pending_from_view;

impl Check {
    pub(super) async fn run(&self, arguments: &Value) -> Result<Receipt, EffectError> {
        let channel = arguments
            .get("channel")
            .and_then(Value::as_str)
            .and_then(Channel::parse)
            .unwrap_or(self.channel);
        let mut observed = self.source.read(channel).await;
        if observed.sleeping_guests_pending == 0 {
            observed.sleeping_guests_pending =
                count_sleeping_pending_from_view(self.daemon.as_ref()).await;
        }
        let components = std::mem::take(&mut observed.components);
        let upgrade_receipts = std::mem::take(&mut observed.upgrade_receipts);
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
        rows.extend(
            components
                .into_iter()
                .map(|row| Value::Object(row.into_view_row(now))),
        );
        rows.extend(upgrade_receipts);
        if let Err(err) = self.quarantines.reload() {
            rows.push(json!({
                "key": "quarantine:error",
                "kind": "quarantine_error",
                "error": err,
            }));
        }
        rows.extend(self.quarantines.list().into_iter().map(|e| e.view_row()));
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
            dev_override: Ok(None),
            components: Vec::new(),
            upgrade_receipts: Vec::new(),
            sleeping_guests_pending: 0,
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
            quarantines: Arc::new(QuarantineStore::new()),
            clock,
            channel: Channel::Stable,
            current_version: "v0.42.0".into(),
            daemon: None,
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

    #[test]
    fn dev_override_adds_lease_and_return_availability_keeping_contract_state() {
        let canary =
            r#"{"schema_version":2,"version":"v0.2.0-canary.42.abcdef1","channel":"canary"}"#;
        let lease = r#"{"schema_version":1,"active":true,"version":"dev-20261227T120000Z-fdf718e","commit":"fdf718e7","dirty":false,"manifest_digest":"sha256:00","installed_at":"2026-12-27T12:00:00Z","return_channel":"canary"}"#;
        let active = Observed {
            dev_override: Ok(Some(lease.into())),
            ..observed(Some(canary))
        };
        let (row, _) = host_row(Channel::Local, "v0.1.0", active, now());
        assert_eq!(row["state"], "available");
        assert_eq!(row["dev_override"]["active"], true);
        assert_eq!(row["dev_override"]["commit"], "fdf718e7");
        assert_eq!(row["dev_override"]["return_channel"], "canary");
        assert_eq!(row["return_to_channel_available"], true);
        assert_eq!(row["return_to_channel_version"], "v0.2.0-canary.42.abcdef1");
        assert!(
            row["return_to_channel_manifest_digest"]
                .as_str()
                .is_some_and(|d| d.starts_with("sha256:") && d.len() == 71)
        );
        assert!(row.get("error").is_none());

        // Active dev_override (return_channel: canary) + stable manifest must NOT offer return.
        let wrong_channel_stable = Observed {
            dev_override: Ok(Some(lease.into())),
            ..observed(Some(MANIFEST))
        };
        let (row, _) = host_row(Channel::Stable, "v0.42.0", wrong_channel_stable, now());
        assert_eq!(row["return_to_channel_available"], false);
        assert!(row.get("return_to_channel_version").is_none());
        assert!(row.get("return_to_channel_manifest_digest").is_none());

        let wrong_channel_local = Observed {
            dev_override: Ok(Some(lease.into())),
            ..observed(Some(MANIFEST))
        };
        let (row, _) = host_row(Channel::Local, "v0.42.0", wrong_channel_local, now());
        assert_eq!(row["state"], "error");
        assert_eq!(row["return_to_channel_available"], false);
        assert!(row.get("return_to_channel_version").is_none());
        assert!(row.get("return_to_channel_manifest_digest").is_none());

        // Active dev_override with no manifest sets return_to_channel_available to false.
        let no_manifest = Observed {
            dev_override: Ok(Some(lease.into())),
            ..observed(None)
        };
        let (row, _) = host_row(Channel::Local, "v0.42.0", no_manifest, now());
        assert_eq!(row["state"], "up_to_date");
        assert_eq!(row["return_to_channel_available"], false);
        assert!(row.get("return_to_channel_version").is_none());
        assert!(row.get("return_to_channel_manifest_digest").is_none());

        // Inactive dev_override omits additive fields.
        let inactive = Observed {
            dev_override: Ok(Some(r#"{"schema_version":1,"active":false}"#.into())),
            ..observed(Some(MANIFEST))
        };
        let (row, _) = host_row(Channel::Stable, "v0.42.0", inactive, now());
        assert!(row.get("dev_override").is_none());
        assert!(row.get("return_to_channel_available").is_none());
        assert!(row.get("return_to_channel_version").is_none());
        assert!(row.get("return_to_channel_manifest_digest").is_none());

        // Corrupt or incomplete dev-override.json fails closed with SW_UPDATES_STATE_UNREADABLE.
        for bad in [
            "{corrupt",
            "{}",
            r#"{"schema_version":1,"active":true,"version":"dev-1","return_channel":"canary"}"#,
            r#"{"schema_version":1,"active":true,"version":"dev-1","commit":"abc1234"}"#,
            r#"{"schema_version":1,"active":true,"version":"dev-1","commit":"abc1234","return_channel":"local"}"#,
        ] {
            let corrupt = Observed {
                dev_override: Ok(Some(bad.into())),
                ..observed(Some(MANIFEST))
            };
            let (row, _) = host_row(Channel::Stable, "v0.42.0", corrupt, now());
            assert_eq!(row["state"], "error", "{bad}");
            assert_eq!(
                row["error"]["reason"],
                reason::SW_UPDATES_STATE_UNREADABLE.as_str(),
                "{bad}"
            );
            assert!(row["errors"].as_array().is_some_and(|e| !e.is_empty()));
        }

        // Corrupt dev-override.json alongside applying state MUST keep the error surfaced.
        let corrupt_applying = Observed {
            dev_override: Ok(Some("{}".into())),
            state: Ok(Some(r#"{"state":"applying"}"#.into())),
            ..observed(Some(MANIFEST))
        };
        let (row, _) = host_row(Channel::Stable, "v0.42.0", corrupt_applying, now());
        assert_eq!(row["state"], "applying");
        assert_eq!(
            row["error"]["reason"],
            reason::SW_UPDATES_STATE_UNREADABLE.as_str()
        );
        assert_eq!(
            row["errors"][0]["reason"],
            reason::SW_UPDATES_STATE_UNREADABLE.as_str()
        );
    }

    #[tokio::test]
    async fn check_emits_component_rows_after_clients() {
        let store = Arc::new(ClientPresenceStore::new(8));
        let clock = Arc::new(ManualClock::new(now()));
        let mut obs = observed(Some(MANIFEST));
        obs.components.push(ComponentRow {
            component: "sw-artifact-cache".into(),
            version: "0.2.0".into(),
            commit: Some("abc1234".into()),
            channel: Some("canary".into()),
            dev_override: false,
            state: components::ComponentState::RestartPending,
            installed_path: Some("/opt/sw/sw-artifact-cache".into()),
            shadow_path: None,
            service_unit: Some("sw-artifact-cache.service".into()),
            detail: Some("running binary is stale".into()),
        });
        let check = Check {
            source: Arc::new(Fixed(obs)),
            store,
            quarantines: Arc::new(QuarantineStore::new()),
            clock,
            channel: Channel::Stable,
            current_version: "v0.42.0".into(),
            daemon: None,
        };
        let receipt = check.run(&json!({})).await.expect("check");
        let rows = receipt.output["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["key"], "host");
        assert_eq!(rows[1]["key"], "component:sw-artifact-cache");
        assert_eq!(rows[1]["kind"], "component");
        assert_eq!(rows[1]["state"], "restart_pending");
    }

    struct RecordingFetch {
        seen: std::sync::Mutex<Vec<String>>,
        body: String,
    }

    impl Fetch for RecordingFetch {
        fn get<'a>(&'a self, url: &'a str) -> EffectFuture<'a, Result<String, String>> {
            self.seen.lock().unwrap().push(url.to_owned());
            let body = self.body.clone();
            Box::pin(async move { Ok(body) })
        }
    }

    #[test]
    fn resolve_manifest_url_rewrites_placeholders_and_channel_patterns_safely() {
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/{channel}/release-manifest.json",
                Channel::Stable,
                Channel::Stable
            ),
            "https://releases.invalid/stable/release-manifest.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/{channel}/release-manifest.json",
                Channel::Local,
                Channel::Canary
            ),
            "https://releases.invalid/canary/release-manifest.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/stable/release-manifest.json?channel=stable#stable",
                Channel::Stable,
                Channel::Canary
            ),
            "https://releases.invalid/canary/release-manifest.json?channel=stable#stable"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/local/release-manifest.json",
                Channel::Local,
                Channel::Canary
            ),
            "https://releases.invalid/canary/release-manifest.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/release-manifest-stable.json",
                Channel::Stable,
                Channel::Canary
            ),
            "https://releases.invalid/release-manifest-canary.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/channel-beta.json",
                Channel::Beta,
                Channel::Canary
            ),
            "https://releases.invalid/channel-canary.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/stable/release-manifest-stable.json",
                Channel::Stable,
                Channel::Canary
            ),
            "https://releases.invalid/canary/release-manifest-canary.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "file:///Users/local/cache/release-manifest-stable.json",
                Channel::Stable,
                Channel::Canary
            ),
            "file:///Users/local/cache/release-manifest-canary.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://stable.invalid/custom/manifest.json",
                Channel::Stable,
                Channel::Canary
            ),
            "https://stable.invalid/custom/manifest.json"
        );
        assert_eq!(
            resolve_manifest_url(
                "https://releases.invalid/stable/release-manifest.json",
                Channel::Stable,
                Channel::Stable
            ),
            "https://releases.invalid/stable/release-manifest.json"
        );
    }

    #[tokio::test]
    async fn local_source_polls_return_channel_and_emits_dev_override_error_row() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".local/share/somewhere");
        std::fs::create_dir_all(&dir).unwrap();
        let canary =
            r#"{"schema_version":2,"version":"v0.2.0-canary.42.abcdef1","channel":"canary"}"#;
        let lease = r#"{"schema_version":1,"active":true,"version":"dev-20261227T120000Z-fdf718e","commit":"fdf718e7","dirty":false,"return_channel":"canary"}"#;

        // Without active dev_override, manifest_url is not rewritten and no dev-override row appears.
        let fetch = Arc::new(RecordingFetch {
            seen: std::sync::Mutex::new(Vec::new()),
            body: MANIFEST.into(),
        });
        let src = LocalSource::under(
            home.path(),
            Some("https://releases.invalid/stable/release-manifest.json".into()),
            fetch.clone(),
        );
        let obs = src.read(Channel::Stable).await;
        assert_eq!(
            *fetch.seen.lock().unwrap(),
            vec!["https://releases.invalid/stable/release-manifest.json"]
        );
        assert!(obs.components.is_empty());

        // Active dev_override rewrites HTTPS manifest_url to return_channel.
        std::fs::write(dir.join("dev-override.json"), lease).unwrap();
        let fetch = Arc::new(RecordingFetch {
            seen: std::sync::Mutex::new(Vec::new()),
            body: canary.into(),
        });
        let src = LocalSource::under(
            home.path(),
            Some("https://releases.invalid/stable/release-manifest.json".into()),
            fetch.clone(),
        );
        let obs = src.read(Channel::Stable).await;
        assert_eq!(
            *fetch.seen.lock().unwrap(),
            vec!["https://releases.invalid/canary/release-manifest.json"]
        );
        assert_eq!(obs.manifest, Ok(Some(canary.to_owned())));
        assert!(obs.components.is_empty());

        // Active dev_override rewrites file:// URL to return_channel directory.
        let stable_dir = home.path().join("mirror/stable");
        let canary_dir = home.path().join("mirror/canary");
        std::fs::create_dir_all(&stable_dir).unwrap();
        std::fs::create_dir_all(&canary_dir).unwrap();
        std::fs::write(stable_dir.join("release-manifest.json"), MANIFEST).unwrap();
        std::fs::write(canary_dir.join("release-manifest.json"), canary).unwrap();
        let file_url = format!(
            "file://{}",
            stable_dir.join("release-manifest.json").display()
        );
        let src = LocalSource::under(home.path(), Some(file_url), Arc::new(NoNetwork));
        let obs = src.read(Channel::Stable).await;
        assert_eq!(obs.manifest, Ok(Some(canary.to_owned())));

        // Active dev_override with manifest_url = None prefers release-manifest-canary.json over stale release-manifest.json.
        std::fs::write(dir.join("release-manifest.json"), MANIFEST).unwrap();
        std::fs::write(dir.join("release-manifest-canary.json"), canary).unwrap();
        let src = LocalSource::under(home.path(), None, Arc::new(NoNetwork));
        let obs = src.read(Channel::Local).await;
        assert_eq!(obs.manifest, Ok(Some(canary.to_owned())));
        assert!(obs.components.is_empty());

        // Malformed dev-override.json emits BOTH host error AND component:dev-override error row.
        std::fs::write(dir.join("dev-override.json"), "{corrupt").unwrap();
        let check = Check {
            source: Arc::new(LocalSource::under(home.path(), None, Arc::new(NoNetwork))),
            store: Arc::new(ClientPresenceStore::new(8)),
            quarantines: Arc::new(QuarantineStore::new()),
            clock: Arc::new(ManualClock::new(now())),
            channel: Channel::Stable,
            current_version: "v0.42.0".into(),
            daemon: None,
        };
        let receipt = check.run(&json!({})).await.expect("check");
        let rows = receipt.output["rows"].as_array().expect("rows");
        assert_eq!(rows[0]["key"], "host");
        assert_eq!(rows[0]["state"], "error");
        assert_eq!(
            rows[0]["error"]["reason"],
            reason::SW_UPDATES_STATE_UNREADABLE.as_str()
        );
        let dev_row = rows
            .iter()
            .find(|r| r["key"] == "component:dev-override")
            .expect("component:dev-override row");
        assert_eq!(dev_row["kind"], "component");
        assert_eq!(dev_row["component"], "dev-override");
        assert_eq!(dev_row["state"], "error");
        assert_eq!(
            dev_row["installed_path"],
            dir.join("dev-override.json").display().to_string()
        );
        assert!(
            dev_row["detail"]
                .as_str()
                .is_some_and(|d| d.contains("dev-override.json"))
        );
    }

    #[tokio::test]
    async fn sleeping_guests_pending_emits_calm_summary_and_zero_issues() {
        let mut obs = observed(Some(MANIFEST));
        obs.sleeping_guests_pending = 6;
        let (row, _) = host_row(Channel::Stable, "v0.43.0", obs.clone(), now());
        assert_eq!(row["sleeping_guests_pending"], 6);
        assert_eq!(
            row["sleeping_guests_summary"],
            "6 sleeping VMs will upgrade on next start"
        );

        let mut single_obs = observed(Some(MANIFEST));
        single_obs.sleeping_guests_pending = 1;
        let (single_row, _) = host_row(Channel::Stable, "v0.43.0", single_obs, now());
        assert_eq!(
            single_row["sleeping_guests_summary"],
            "1 sleeping VM will upgrade on next start"
        );

        let (zero_row, _) = host_row(Channel::Stable, "v0.43.0", observed(Some(MANIFEST)), now());
        assert!(zero_row.get("sleeping_guests_pending").is_none());
        assert!(zero_row.get("sleeping_guests_summary").is_none());

        let check = Check {
            source: Arc::new(Fixed(obs)),
            store: Arc::new(ClientPresenceStore::new(8)),
            quarantines: Arc::new(QuarantineStore::new()),
            clock: Arc::new(ManualClock::new(now())),
            channel: Channel::Stable,
            current_version: "v0.43.0".into(),
            daemon: None,
        };
        let receipt = check.run(&json!({})).await.expect("check");
        let updates_rows = receipt.output["rows"].as_array().expect("rows").clone();
        assert_eq!(updates_rows[0]["sleeping_guests_pending"], 6);
        assert_eq!(
            updates_rows[0]["sleeping_guests_summary"],
            "6 sleeping VMs will upgrade on next start"
        );

        // Sleeping machines with guest_update_pending: true + calm updates row MUST produce 0 issues.
        let machine_rows = (0..6)
            .map(|i| {
                json!({
                    "key": format!("res_fc_sleep_{i}"),
                    "current": {
                        "machine": format!("firecracker/sleep-{i}"),
                        "resource": {"id": format!("res_fc_sleep_{i}"), "generation": 1},
                        "observed": "stopped",
                        "guestd_version": "0.1.0",
                        "guest_update_pending": true,
                        "fleet": {"name": format!("sleep-{i}"), "provider": "firecracker", "state": "stopped"}
                    }
                })
            })
            .collect();
        let issues = sw_transport::issues::derive_issues(&sw_transport::issues::IssuesInput {
            local_daemon_id: "dmn_local".into(),
            updates_rows,
            machines_rows: machine_rows,
            ..Default::default()
        });
        assert!(issues.is_empty(), "expected 0 issues, got {issues:?}");
    }

    #[tokio::test]
    async fn updates_check_preserves_quarantine_rows_across_replacing_fold() {
        use sw_core::Composer;
        use sw_kernel::{
            Budget, CapabilityName, ContextId, Intent, IntentKey, Principal, ViewRequest,
        };

        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join(".local/share/somewhere");
        std::fs::create_dir_all(&share).unwrap();
        std::fs::write(
            share.join("release-manifest.json"),
            r#"{"schema_version":2,"version":"v0.47.0","channel":"beta"}"#,
        )
        .unwrap();
        let digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let clock = Arc::new(ManualClock::new(now()));
        let q_path = dir.path().join("quarantine.json");
        let quarantines = Arc::new(QuarantineStore::durable(q_path).unwrap());

        let mut composer = Composer::new();
        crate::updates::register_with_convergence(
            &mut composer,
            crate::updates::Settings {
                channel: Channel::Beta,
                current_version: "v0.46.0".into(),
                daemon_api: sw_contract::CONTRACT_VERSION,
                interval: None,
                follow: false,
            },
            Arc::new(LocalSource::under(dir.path(), None, Arc::new(NoNetwork))),
            dir.path(),
            clock.clone(),
            quarantines,
            Arc::new(crate::convergence::DefaultConvergenceExecutor::default()),
            Arc::new(crate::convergence::ConvergenceState::new()),
        )
        .expect("register");
        let composition = composer.compose(1).expect("compose");
        let yaml = "version: 1\nlayer: user\nstatements:\n  - id: allow-test\n    when:\n      principal: [\"*@*\", \"dmn_*\"]\n      action: \"*\"\n    effect: allow\n    reason: \"allow test\"\n";
        let policy = sw_kernel::policy::Policy {
            layers: vec![
                sw_kernel::policy::Layer::shipped("test").unwrap(),
                sw_kernel::policy::Layer::parse("user", yaml).unwrap(),
            ],
            ceilings: std::collections::BTreeMap::new(),
            saved: sw_kernel::policy::Saved::new(
                "approvals",
                vec![sw_kernel::policy::SavedPattern {
                    scope: sw_kernel::policy::LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                }],
            )
            .unwrap(),
            evaluator: sw_kernel::FoldSpec {
                view: "evaluator".into(),
                key: "/k".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .unwrap(),
        };
        let started = sw_core::driver::open(
            &composition,
            sw_core::Open {
                path: &dir.path().join("swd.db"),
                policy,
                kernel: sw_kernel::KernelConfig::default(),
                ids: Box::new(sw_kernel::RngIds::seeded(17)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: sw_core::DriverConfig::default(),
            },
        )
        .expect("open daemon");
        let daemon = started.daemon.clone();
        let principal = Principal::Person("tester@example.test".into());

        // Step 1: quarantine v0.47.0 with manifest_digest.
        let q_op = daemon
            .submit(Intent {
                principal: principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("q-preserve").unwrap(),
                capability: CapabilityName::new(sw_names::RELEASE_QUARANTINE_V1).unwrap(),
                arguments: json!({
                    "version": "v0.47.0",
                    "manifest_digest": digest,
                    "reason": "canary soak failed",
                }),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect("quarantine submit")
            .operation();
        let mut changes = daemon.feed().changes();
        let mut q_term = None;
        for _ in 0..100 {
            changes.borrow_and_update();
            if let Ok(Some(read)) = daemon.operation(q_op).await
                && let sw_kernel::OperationState::Settled(term) = read.record.state
            {
                q_term = Some((term, read.journal));
                break;
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
        let (q_term, q_journal) = q_term.expect("release.quarantine.v1 did not settle");
        assert_eq!(
            q_term,
            sw_kernel::Terminal::Succeeded,
            "q_journal={q_journal:?}"
        );

        // Step 2: run updates.check.v1 (a recurring capability with a replacing fold).
        // Because it is recurring, it moves to Live(Waiting) after emitting its Result.
        let check_op = daemon
            .submit(Intent {
                principal: principal.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new("check-after-q").unwrap(),
                capability: CapabilityName::new(crate::updates::CHECK).unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect("check submit")
            .operation();
        let mut check_ran = false;
        for _ in 0..100 {
            changes.borrow_and_update();
            if let Ok(Some(read)) = daemon.operation(check_op).await
                && read
                    .journal
                    .iter()
                    .any(|e| matches!(e.body, sw_kernel::Body::Result(_)))
            {
                check_ran = true;
                break;
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
        assert!(check_ran, "updates.check.v1 did not emit a Result");

        // Step 3: verify BOTH host and quarantine:v0.47.0 (with manifest_digest) remain in updates View.
        let page = daemon
            .view(ViewRequest {
                view: crate::updates::VIEW.into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: Some(principal),
                delegation: None,
                arguments: Default::default(),
                context: ContextId::default(),
            })
            .await
            .expect("updates view");
        assert!(
            page.rows
                .iter()
                .any(|r| r.get("key").and_then(Value::as_str) == Some("host")),
            "host row missing"
        );
        let q_row = page
            .rows
            .iter()
            .find(|r| r.get("key").and_then(Value::as_str) == Some("quarantine:v0.47.0"))
            .expect("quarantine:v0.47.0 must survive replacing updates.check.v1 fold");
        assert_eq!(q_row["current"]["kind"], "quarantine");
        assert_eq!(q_row["current"]["quarantined"], true);
        assert_eq!(q_row["current"]["manifest_digest"], digest);
        assert_eq!(q_row["current"]["reason"], "canary soak failed");
    }
}
