//! The machines View's row: one machine of one provider instance, as `sw fleet`, `forge
//! machine list` and the apps read it (fixtures decision 12; the contract's
//! `kernel-view-machines` sample), and the name a write's arguments give it.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use sw_compute::{CloneSource, InstanceId, LifecycleAction, MachineState, Provenance, Resource};

/// A machine's qualified name, `<instance>/<name>`, as the View's `machine` member and a wake's
/// arguments write it. A bare name means a machine of the host's own instance. A qualifier is
/// the instance's ID or its kind: an instance ID names exactly that instance, while a kind
/// names the one instance of that kind that has the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineName {
    /// The instance ID or kind the name was qualified with, when it was.
    pub kind: Option<String>,
    pub name: String,
}

/// Why a text is not a machine name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a machine name: a name, or <provider>/<name>")]
pub struct InvalidMachine(pub String);

impl MachineName {
    pub fn parse(text: &str) -> Result<Self, InvalidMachine> {
        let bad = || InvalidMachine(text.to_owned());
        let (kind, name) = match text.split_once('/') {
            Some((kind, name)) => (Some(kind.to_owned()), name.to_owned()),
            None => (None, text.to_owned()),
        };
        let plain = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !plain(&name) || kind.as_deref().is_some_and(|k| !plain(k)) {
            return Err(bad());
        }
        Ok(Self { kind, name })
    }
}

impl fmt::Display for MachineName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Some(kind) => write!(f, "{kind}/{}", self.name),
            None => f.write_str(&self.name),
        }
    }
}

/// Validated wire machine reference (`<name>` or `<provider>/<name>`), preserving the exact
/// `{"type": "string"}` JSON schema representation via `#[schemars(with = "String")]`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Deserialize, Serialize, sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars", with = "String")]
#[serde(try_from = "String", into = "String")]
pub struct MachineRef(String);

impl MachineRef {
    /// Parses and validates a machine reference string.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidMachine> {
        let raw = value.into();
        let _ = MachineName::parse(&raw)?;
        Ok(Self(raw))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parses the validated reference into its structured [`MachineName`].
    pub fn parsed(&self) -> MachineName {
        MachineName::parse(&self.0).expect("MachineRef is validated at construction")
    }
}

impl std::ops::Deref for MachineRef {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for MachineRef {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for MachineRef {
    type Error = InvalidMachine;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<MachineRef> for String {
    fn from(value: MachineRef) -> Self {
        value.0
    }
}

impl std::str::FromStr for MachineRef {
    type Err = InvalidMachine;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for MachineRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated wire wrapper for [`sw_compute::InstanceId`], preserving the exact
/// `{"type": "string"}` JSON schema representation via `#[schemars(with = "String")]`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Deserialize,
    Serialize,
    sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars", with = "String")]
#[serde(try_from = "String", into = "String")]
pub struct WireInstanceId(InstanceId);

impl WireInstanceId {
    pub fn new(value: impl Into<String>) -> Result<Self, sw_compute::InvalidIdentity> {
        InstanceId::new(value).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn inner(&self) -> &InstanceId {
        &self.0
    }
}

impl std::ops::Deref for WireInstanceId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl AsRef<str> for WireInstanceId {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for WireInstanceId {
    type Error = sw_compute::InvalidIdentity;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<WireInstanceId> for String {
    fn from(value: WireInstanceId) -> Self {
        value.0.into()
    }
}

impl From<InstanceId> for WireInstanceId {
    fn from(value: InstanceId) -> Self {
        Self(value)
    }
}

impl From<WireInstanceId> for InstanceId {
    fn from(value: WireInstanceId) -> Self {
        value.0
    }
}

impl std::str::FromStr for WireInstanceId {
    type Err = sw_compute::InvalidIdentity;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for WireInstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The ticket a machine name refers to: `int-9313` is `INT-9313`.
pub fn ticket(name: &str) -> Option<String> {
    let (project, number) = name.split_once('-')?;
    let fits = !project.is_empty()
        && project.bytes().all(|b| b.is_ascii_alphabetic())
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit());
    fits.then(|| format!("{}-{number}", project.to_ascii_uppercase()))
}

/// The one canonical ref a machine has for its whole life: `<instance>/<name>`. The instance is
/// part of the machine's identity, never its kind, so `boat/dup` and `boat-android-emu/dup` are
/// two machines with two owners, two Leases and two rows.
pub(crate) fn canonical_ref(instance: &str, name: &str) -> String {
    format!("{instance}/{name}")
}

/// The resource's identity and Generation in a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RowResource {
    pub id: String,
    pub generation: u64,
}

/// The fleet's view of the machine, as the CLI's `fleet.Machine` reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetMachine {
    pub name: String,
    pub provider: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// When the instance measured the machine idle from; absent when it measures no
    /// idleness or the machine is in use. The idle sweep reads it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_since: Option<jiff::Timestamp>,
    /// The publication a machine cloned from a published base came from: the CLI's
    /// `fleet.Machine` shows it as `clone_source`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clone_source: Option<CloneSource>,
    /// Host-side display title override set via `machine.title.set.v1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// One browser-facing HTTP(S) endpoint advertised on a running machine's `machines` View row.
///
/// Never carries secret query tokens or auth headers: tokenized URLs are stripped before
/// serialization and resolved on demand through `machine.url.v1` / `POST /v1/preview/url`
/// (or proxied through `machine.forward.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachineEndpoint {
    pub label: String,
    pub port: u16,
    pub url: String,
    /// Access hint for thin clients: `"direct"` (open `url` directly) or `"resolve"` (call
    /// `POST /v1/preview/url` / `machine.url.v1` before opening to mint a token or check if
    /// loopback forwarding via `machine.forward.v1` is required).
    pub access: String,
}

/// Strips any `_token` query parameter and trailing `/` from an HTTP(S) URL so secrets never
/// enter Views, receipts, or the Operation journal. Returns `(clean_url, stripped_token)`.
pub fn strip_url_token(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    let Some((base, query)) = trimmed.split_once('?') else {
        return (trimmed.trim_end_matches('/').to_owned(), false);
    };
    let (query_part, fragment) = match query.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query, None),
    };
    let mut kept = Vec::new();
    let mut stripped = false;
    for pair in query_part.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if key == "_token" {
            stripped = true;
        } else {
            kept.push(pair);
        }
    }
    let mut out = base.trim_end_matches('/').to_owned();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    (out, stripped)
}

/// Infers a guest port number from an HTTP(S) preview URL (`:port`, `<port>-<id>.`, `-<port>.`,
/// or scheme default 443/80).
pub fn infer_endpoint_port(url: &str) -> u16 {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return 80;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = if let Some((h, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return port;
        }
        h
    } else {
        authority
    };
    let first_label = host_only.split('.').next().unwrap_or("");
    // Port-prefixed edge previews (e.g. `3000-sbx123.e2b.app`, `8080-abc.daytona.works`).
    if let Some((prefix, _)) = first_label.split_once('-')
        && !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port) = prefix.parse::<u16>()
        && port > 0
    {
        return port;
    }
    // Port-suffixed edge previews (e.g. `sbx123-3000.boat.dev`).
    if let Some((_, suffix)) = first_label.rsplit_once('-')
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && let Ok(port) = suffix.parse::<u16>()
        && port > 0
    {
        return port;
    }
    if scheme == "https" { 443 } else { 80 }
}

/// One row of the machines View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachineRow {
    pub host: String,
    pub machine: String,
    pub resource: RowResource,
    pub provider_instance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub platform: String,
    pub observed: String,
    /// The memory the machine is given, when its instance states it: what it holds on its
    /// instance while an owner holds it, which placement reads (F43).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    /// Why the instance manages the machine, when its kind says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    pub fleet: FleetMachine,
    /// The instance takes a start of the machine and it is stopped.
    pub can_wake: bool,
    /// The instance takes a stop of the machine and it is running.
    pub can_sleep: bool,
    /// The host directory the machine is given as its broker channel, which names its
    /// incarnation too (track D's D2); absent for a machine given none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The machine's observed guest IP address, when running and host-reachable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Provider-opaque key-value metadata tags (such as `forge.*` labels), omitted when empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    /// Live, validated guest or host simulator observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emulators: Vec<serde_json::Value>,
    /// Observed `sw-guestd` version running inside the guest, when tracked or observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guestd_version: Option<String>,
    /// Observed `sw-guestd` commit running inside the guest, when tracked or observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guestd_commit: Option<String>,
    /// Observed `sw-guestd` control protocol version, when tracked or observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_control_protocol: Option<u64>,
    /// Observed guest `sw` commit running inside the guest, when tracked or observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_sw_commit: Option<String>,
    /// Observed guest architecture (`amd64` / `arm64`), when tracked or observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_arch: Option<String>,
    /// Whether `guestd_version` differs from the host's configured target `sw-guestd` version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_update_available: Option<bool>,
    /// True when the guest's observed version/commit lags the host's target release (both running
    /// and sleeping VMs, loaded from `guest-versions.json` when sleeping).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest_update_pending: bool,
    /// Clean non-secret HTTP(S) endpoints advertised for this running machine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<MachineEndpoint>,
    /// True when the machine's provider supports server-side preview URL resolution (`machine.url.v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_capable: Option<bool>,
    /// Context that created or owns this machine when non-default (`Brokered` reads this).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl MachineRow {
    /// The row of `resource` on the instance `instance` of `kind`, on `host`. A wake or a
    /// sleep is offered only when the resource names the action among those its instance
    /// takes and its state is the one the action begins from. The row shows the state's word,
    /// as it did before states were named.
    pub fn of(host: &str, kind: &str, instance: &InstanceId, resource: &Resource) -> Self {
        let state = resource.state.word().to_owned();
        Self {
            host: host.to_owned(),
            machine: canonical_ref(instance.as_str(), &resource.name),
            resource: RowResource {
                id: resource.id.to_string(),
                generation: resource.generation.0,
            },
            provider_instance: instance.to_string(),
            external_id: resource.external_id.clone(),
            platform: format!("{}-{}", resource.platform.os, resource.platform.arch),
            observed: state.clone(),
            memory_mib: resource.memory_mib.map(u64::from),
            provenance: resource.provenance.clone(),
            fleet: FleetMachine {
                name: resource.name.clone(),
                provider: kind.to_owned(),
                state: state.clone(),
                ticket: ticket(&resource.name),
                idle_since: resource.idle_since,
                clone_source: match &resource.provenance {
                    Some(Provenance::PublishedClone(source)) => Some(source.clone()),
                    Some(Provenance::ConfiguredImport) | None => None,
                },
                title: None,
            },
            can_wake: resource.actions.contains(&LifecycleAction::Start)
                && resource.state == MachineState::Stopped,
            can_sleep: resource.actions.contains(&LifecycleAction::Stop)
                && resource.state == MachineState::Running,
            channel: resource.channel.clone(),
            address: resource.address.clone(),
            metadata: resource.metadata.clone(),
            emulators: Vec::new(),
            guestd_version: resource
                .metadata
                .get("sw.guest_version")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            guestd_commit: None,
            guest_control_protocol: None,
            guest_sw_commit: None,
            guest_arch: None,
            guest_update_available: None,
            guest_update_pending: false,
            endpoints: derive_endpoints(resource, false),
            preview_capable: None,
            context: resource
                .metadata
                .get("sw.context")
                .or_else(|| resource.metadata.get("context"))
                .filter(|s| !s.is_empty() && s.as_str() != "default")
                .cloned(),
        }
    }

    /// Marks whether this machine's provider implements server-side preview resolution
    /// (`Preview`), upgrading any advertised HTTP(S) endpoint to `access = "resolve"` so
    /// thin clients know to mint tokens or check loopback forwarding via `POST /v1/preview/url`.
    #[must_use]
    pub fn with_preview_capable(mut self, preview_capable: bool) -> Self {
        if preview_capable {
            self.preview_capable = Some(true);
            for ep in &mut self.endpoints {
                ep.access = "resolve".into();
            }
        }
        self
    }

    /// Synthesizes a placeholder row for a machine with an in-flight local `creating`
    /// transition before its provider first lists it.
    pub fn creating(host: &str, kind: &str, instance: &str, name: &str) -> Self {
        Self {
            host: host.to_owned(),
            machine: canonical_ref(instance, name),
            resource: RowResource {
                id: format!("res_{kind}_{name}"),
                generation: 0,
            },
            provider_instance: instance.to_owned(),
            external_id: None,
            platform: "unknown".into(),
            observed: "creating".into(),
            memory_mib: None,
            provenance: None,
            fleet: FleetMachine {
                name: name.to_owned(),
                provider: kind.to_owned(),
                state: "creating".into(),
                ticket: ticket(name),
                idle_since: None,
                clone_source: None,
                title: None,
            },
            can_wake: false,
            can_sleep: false,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
            emulators: Vec::new(),
            guestd_version: None,
            guestd_commit: None,
            guest_control_protocol: None,
            guest_sw_commit: None,
            guest_arch: None,
            guest_update_available: None,
            guest_update_pending: false,
            endpoints: Vec::new(),
            preview_capable: None,
            context: None,
        }
    }
}

fn derive_endpoints(resource: &Resource, preview_capable: bool) -> Vec<MachineEndpoint> {
    if resource.state != MachineState::Running {
        return Vec::new();
    }
    let Some(addr) = resource
        .address
        .as_deref()
        .map(str::trim)
        .filter(|a| a.starts_with("http://") || a.starts_with("https://"))
    else {
        return Vec::new();
    };
    let (clean_url, stripped_token) = strip_url_token(addr);
    let port = infer_endpoint_port(&clean_url);
    let access = if stripped_token || preview_capable {
        "resolve"
    } else {
        "direct"
    };
    vec![MachineEndpoint {
        label: "preview".into(),
        port,
        url: clean_url,
        access: access.into(),
    }]
}

#[cfg(test)]
mod tests {
    use sw_compute::{Platform, ResourceGeneration, ResourceId};

    use super::*;

    #[test]
    fn a_machine_name_is_qualified_or_bare() {
        let qualified = MachineName::parse("firecracker/int-7961").unwrap();
        assert_eq!(qualified.kind.as_deref(), Some("firecracker"));
        assert_eq!(qualified.name, "int-7961");
        assert_eq!(qualified.to_string(), "firecracker/int-7961");
        assert_eq!(MachineName::parse("int-7961").unwrap().kind, None);
        for bad in ["", "a/", "/b", "a/b/c", "has space", "a/../b"] {
            assert!(MachineName::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_row_carries_what_the_fleet_reads() {
        let resource = Resource {
            id: ResourceId("res_firecracker_int-7961".into()),
            name: "int-7961".into(),
            external_id: Some("face0000000000000000000000000078".into()),
            generation: ResourceGeneration(1_762_532_647_462),
            state: MachineState::Stopped,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(10240),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        };
        let row = MachineRow::of(
            "maybe",
            "firecracker",
            &InstanceId::new("local").unwrap(),
            &resource,
        );
        let value = serde_json::to_value(&row).unwrap();
        assert_eq!(value["machine"], "local/int-7961");
        assert_eq!(value["resource"]["id"], "res_firecracker_int-7961");
        assert_eq!(value["provider_instance"], "local");
        assert_eq!(value["platform"], "linux-amd64");
        assert_eq!(value["memory_mib"], 10240);
        assert_eq!(value["fleet"]["ticket"], "INT-7961");
        assert_eq!(value["can_wake"], true);
        assert_eq!(value["can_sleep"], false);
        assert_eq!(ticket("base"), None);
        assert_eq!(ticket("fc-app-fixture-1"), None);
        assert!(
            value.get("provenance").is_none(),
            "a kind that does not say"
        );
        assert!(value.get("metadata").is_none(), "empty metadata is omitted");
        assert!(value.get("guestd_version").is_none());
        assert!(value.get("guest_update_available").is_none());
        assert!(value["fleet"].get("clone_source").is_none());

        let mut with_guestd = row.clone();
        with_guestd.guestd_version = Some("0.1.0".into());
        with_guestd.guest_update_available = Some(true);
        let guestd_val = serde_json::to_value(&with_guestd).unwrap();
        assert_eq!(guestd_val["guestd_version"], "0.1.0");
        assert_eq!(guestd_val["guest_update_available"], true);

        let mut tagged = resource;
        tagged.metadata.insert("sw.managed".into(), "true".into());
        tagged
            .metadata
            .insert("forge.ttl_seconds".into(), "3600".into());
        let tagged_val = serde_json::to_value(MachineRow::of(
            "maybe",
            "firecracker",
            &InstanceId::new("local").unwrap(),
            &tagged,
        ))
        .unwrap();
        assert_eq!(tagged_val["metadata"]["sw.managed"], "true");
        assert_eq!(tagged_val["metadata"]["forge.ttl_seconds"], "3600");
    }

    #[test]
    fn a_row_names_its_instance_even_when_its_kind_differs() {
        let resource = Resource {
            id: ResourceId("res_boat_dup".into()),
            name: "dup".into(),
            external_id: None,
            generation: ResourceGeneration(1),
            state: MachineState::Stopped,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        };
        let emulator = InstanceId::new("boat-android-emu").unwrap();
        let row = MachineRow::of("mac", "boat", &emulator, &resource);
        assert_eq!(row.machine, "boat-android-emu/dup");
        assert_eq!(row.provider_instance, "boat-android-emu");
        assert_eq!(row.fleet.provider, "boat", "the kind is still the kind");
        assert_eq!(row.fleet.name, "dup");
        let creating = MachineRow::creating("mac", "boat", "boat-android-emu", "dup");
        assert_eq!(creating.machine, row.machine);
        assert_eq!(creating.provider_instance, row.provider_instance);
    }

    #[test]
    fn a_row_says_why_its_instance_manages_the_machine() {
        let source = CloneSource {
            publication_id: "face000000000000000000000000004b".into(),
            candidate_id: "face0000000000000000000000000075".into(),
            generation_id: "face0000000000000000000000000066".into(),
            seal_id: "face0000000000000000000000000030".into(),
            bootstrap_image_sha256: "d454485f".into(),
        };
        let row = |name: &str, provenance: Provenance| {
            let resource = Resource {
                id: ResourceId(format!("res_firecracker_{name}")),
                name: name.into(),
                external_id: None,
                generation: ResourceGeneration(1),
                state: MachineState::Running,
                platform: Platform {
                    os: "linux".into(),
                    arch: "amd64".into(),
                },
                memory_mib: None,
                actions: LifecycleAction::both(),
                idle_since: None,
                provenance: Some(provenance),
                channel: None,
                address: None,
                metadata: Default::default(),
            };
            serde_json::to_value(MachineRow::of(
                "maybe",
                "firecracker",
                &InstanceId::new("local").unwrap(),
                &resource,
            ))
            .unwrap()
        };
        let published = row("int-9443", Provenance::PublishedClone(source.clone()));
        assert_eq!(published["provenance"]["kind"], "published_clone");
        assert_eq!(
            published["provenance"]["publication_id"],
            "face000000000000000000000000004b"
        );
        assert_eq!(
            published["fleet"]["clone_source"],
            serde_json::to_value(&source).unwrap(),
            "the contract's CloneSource, every member present"
        );
        let imported = row("int-7961", Provenance::ConfiguredImport);
        assert_eq!(
            imported["provenance"],
            serde_json::json!({"kind": "configured_import"})
        );
        assert!(imported["fleet"].get("clone_source").is_none());
    }

    #[test]
    fn a_row_offers_only_the_actions_its_resource_takes() {
        let resource = |state: MachineState, actions: &[LifecycleAction]| Resource {
            id: ResourceId("res_apple_base".into()),
            name: "base".into(),
            external_id: Some("base".into()),
            generation: ResourceGeneration(1),
            state,
            platform: Platform {
                os: "linux".into(),
                arch: "arm64".into(),
            },
            memory_mib: None,
            actions: actions.iter().copied().collect(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        };
        let local = InstanceId::new("local").unwrap();
        let row =
            |state, actions| MachineRow::of("mac", "apple", &local, &resource(state, actions));
        let (stopped, running) = (MachineState::Stopped, MachineState::Running);
        let base = row(stopped.clone(), &[]);
        assert!(!base.can_wake && !base.can_sleep, "{base:?}");
        assert!(!row(running.clone(), &[]).can_sleep);
        assert!(!row(stopped.clone(), &[LifecycleAction::Stop]).can_wake);
        assert!(!row(running.clone(), &[LifecycleAction::Start]).can_sleep);
        assert!(row(stopped, &LifecycleAction::ALL).can_wake);
        assert!(row(running, &LifecycleAction::ALL).can_sleep);
        let suspended = row(
            MachineState::Paused {
                native: "suspended".into(),
            },
            &LifecycleAction::ALL,
        );
        assert!(!suspended.can_wake && !suspended.can_sleep);
        assert_eq!(
            (suspended.observed.as_str(), suspended.fleet.state.as_str()),
            ("suspended", "suspended"),
            "the row keeps the provider's word"
        );
    }

    #[test]
    fn strip_url_token_and_endpoints_never_expose_secrets() {
        assert_eq!(
            strip_url_token("https://sbx-3000.boat.dev/?_token=secret123&foo=1"),
            ("https://sbx-3000.boat.dev?foo=1".into(), true)
        );
        assert_eq!(
            strip_url_token("https://sbx-3000.boat.dev/?_token=secret123"),
            ("https://sbx-3000.boat.dev".into(), true)
        );
        assert_eq!(
            strip_url_token("https://3000-sbx.e2b.app/"),
            ("https://3000-sbx.e2b.app".into(), false)
        );
        assert_eq!(infer_endpoint_port("https://3000-sbx.e2b.app"), 3000);
        assert_eq!(infer_endpoint_port("https://sbx-8080.boat.dev"), 8080);
        assert_eq!(infer_endpoint_port("http://127.0.0.1:5173/"), 5173);
        assert_eq!(infer_endpoint_port("https://example.exe.xyz"), 443);

        let local = InstanceId::new("boat-dev").unwrap();
        let resource = Resource {
            id: ResourceId("res_boat_sbx".into()),
            name: "sbx".into(),
            external_id: Some("sbx_123".into()),
            generation: ResourceGeneration(1),
            state: MachineState::Running,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: Some("https://sbx-3000.boat.dev/?_token=secret123".into()),
            metadata: Default::default(),
        };
        let row = MachineRow::of("mac", "boat", &local, &resource).with_preview_capable(true);
        assert_eq!(row.preview_capable, Some(true));
        assert_eq!(row.endpoints.len(), 1);
        assert_eq!(row.endpoints[0].port, 3000);
        assert_eq!(row.endpoints[0].url, "https://sbx-3000.boat.dev");
        assert_eq!(row.endpoints[0].access, "resolve");
        let serialized = serde_json::to_string(&row.endpoints).unwrap();
        assert!(!serialized.contains("secret123"));
    }

    #[test]
    fn machine_ref_and_wire_instance_id_validate_and_emit_string_schema() {
        let valid_ref: MachineRef = serde_json::from_str("\"firecracker/dev-1\"").unwrap();
        assert_eq!(valid_ref.as_str(), "firecracker/dev-1");
        assert_eq!(valid_ref.parsed().kind.as_deref(), Some("firecracker"));
        assert_eq!(valid_ref.parsed().name, "dev-1");
        assert_eq!(
            serde_json::to_string(&valid_ref).unwrap(),
            "\"firecracker/dev-1\""
        );
        for bad in ["\"\"", "\"a/b/c\"", "\"has space\""] {
            assert!(
                serde_json::from_str::<MachineRef>(bad).is_err(),
                "expected MachineRef to reject {bad}"
            );
        }

        let valid_inst: WireInstanceId = serde_json::from_str("\"boat-dev_1.a\"").unwrap();
        assert_eq!(valid_inst.as_str(), "boat-dev_1.a");
        assert_eq!(
            serde_json::to_string(&valid_inst).unwrap(),
            "\"boat-dev_1.a\""
        );
        for bad in ["\"\"", "\"Bad ID\"", "\"with/slash\""] {
            assert!(
                serde_json::from_str::<WireInstanceId>(bad).is_err(),
                "expected WireInstanceId to reject {bad}"
            );
        }

        use sw_verb::schemars::JsonSchema as _;
        #[derive(sw_verb::schemars::JsonSchema)]
        #[schemars(crate = "sw_verb::schemars")]
        struct Wrapper {
            #[schemars(with = "String")]
            #[expect(dead_code, reason = "schema-only test wrapper")]
            machine: MachineRef,
            #[schemars(with = "String")]
            #[expect(dead_code, reason = "schema-only test wrapper")]
            instance: Option<WireInstanceId>,
        }
        let mut generator = sw_verb::schemars::SchemaGenerator::default();
        let ref_schema = serde_json::to_value(MachineRef::json_schema(&mut generator)).unwrap();
        let inst_schema =
            serde_json::to_value(WireInstanceId::json_schema(&mut generator)).unwrap();
        assert_eq!(ref_schema["type"], "string");
        assert_eq!(inst_schema["type"], "string");
        let wrapper = serde_json::to_value(Wrapper::json_schema(&mut generator)).unwrap();
        assert_eq!(
            wrapper["properties"]["machine"],
            serde_json::json!({"type": "string"})
        );
        assert_eq!(
            wrapper["properties"]["instance"],
            serde_json::json!({"type": "string"})
        );
    }
}
