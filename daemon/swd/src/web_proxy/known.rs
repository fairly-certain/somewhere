//! Known-machine state, listing indexing, and status projection for [`super::proxy::WebProxy`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;

use jiff::Timestamp;
use serde::Serialize;

use super::ingress_runtime::ActivePin;
use super::machines::{Listed, Listing};
use super::proxy::Refusal;
use super::routes::Route;

/// Qualified machine key preserving `(provider_instance, name)` so distinct providers sharing a
/// bare machine name never collapse into one another.
pub(super) type KnownKey = (String, String);

/// What the proxy last read of one machine.
#[derive(Debug, Clone)]
pub(super) struct Known {
    pub(super) provider_instance: String,
    pub(super) generation: Option<String>,
    pub(super) realm: Option<String>,
    pub(super) allow_loopback: bool,
    pub(super) routes_file: Option<PathBuf>,
    pub(super) running: bool,
    pub(super) state: String,
    pub(super) address: Option<IpAddr>,
    /// None until a read of its routes file succeeds for the current identity.
    pub(super) routes: Option<Vec<Route>>,
    pub(super) problems: Vec<String>,
    pub(super) error: Option<String>,
    pub(super) read_at: Option<Timestamp>,
    pub(super) read_address: Option<IpAddr>,
    pub(super) read_provider: String,
    pub(super) read_generation: Option<String>,
    pub(super) read_routes_file: Option<PathBuf>,
    /// The last request that could not reach the guest, until one does.
    pub(super) upstream: Option<UpstreamError>,
}

impl Known {
    pub(super) fn from_listed(machine: &Listed) -> Self {
        Self {
            provider_instance: machine.provider_instance.clone(),
            generation: machine.generation.clone(),
            realm: machine.realm.clone(),
            allow_loopback: machine.allow_loopback,
            routes_file: machine.routes_file.clone(),
            running: machine.running,
            state: machine.state.clone(),
            address: machine.address,
            routes: None,
            problems: Vec::new(),
            error: None,
            read_at: None,
            read_address: None,
            read_provider: machine.provider_instance.clone(),
            read_generation: machine.generation.clone(),
            read_routes_file: machine.routes_file.clone(),
            upstream: None,
        }
    }

    /// True when the machine's provider, generation, routes file, or address changed since the
    /// last routes read.
    pub(super) fn identity_changed(&self, machine: &Listed) -> bool {
        self.read_provider != machine.provider_instance
            || self.read_generation != machine.generation
            || self.read_routes_file != machine.routes_file
            || self.read_address != machine.address
    }

    pub(super) fn record_read_identity(&mut self, machine: &Listed) {
        self.read_address = machine.address;
        self.read_provider = machine.provider_instance.clone();
        self.read_generation = machine.generation.clone();
        self.read_routes_file = machine.routes_file.clone();
    }

    pub(super) fn sync_from_listed(&mut self, machine: &Listed) {
        self.provider_instance = machine.provider_instance.clone();
        self.generation = machine.generation.clone();
        self.realm = machine.realm.clone();
        self.allow_loopback = machine.allow_loopback;
        self.routes_file = machine.routes_file.clone();
        self.running = machine.running;
        self.state = machine.state.clone();
        self.address = machine.address;
    }
}

/// Why the last request to a machine could not reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UpstreamError {
    pub(crate) port: u16,
    pub(crate) error: String,
    /// The guest's network was unreachable or it never answered: on macOS, what a Local
    /// Network privacy denial looks like.
    pub(crate) unreachable: bool,
    pub(crate) at: Timestamp,
}

/// One port's standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Slot {
    Bound,
    Conflict(String),
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) known: BTreeMap<KnownKey, Known>,
    pub(super) slots: BTreeMap<u16, Slot>,
    pub(super) mux_slot: Option<Slot>,
    pub(super) pins: BTreeMap<u16, ActivePin>,
    pub(super) duplicates: BTreeSet<String>,
    pub(super) unlisted: Vec<String>,
}

impl State {
    /// Looks up a machine by qualified `<provider>/<name>` or unambiguous bare `<name>`.
    pub(super) fn find_known(&self, name: &str) -> Result<Option<&Known>, Refusal> {
        if let Some((provider, bare)) = name.split_once('/') {
            return Ok(self.known.get(&(provider.to_owned(), bare.to_owned())));
        }
        if self.duplicates.contains(name) {
            return Err(ambiguous_refusal(name, self.providers_for_bare(name)));
        }
        Ok(self
            .known
            .iter()
            .find(|((_, bare), _)| bare == name)
            .map(|(_, known)| known))
    }

    pub(super) fn find_known_mut(&mut self, name: &str) -> Option<&mut Known> {
        if let Some((provider, bare)) = name.split_once('/') {
            return self.known.get_mut(&(provider.to_owned(), bare.to_owned()));
        }
        if self.duplicates.contains(name) {
            return None;
        }
        self.known
            .iter_mut()
            .find(|((_, bare), _)| bare == name)
            .map(|(_, known)| known)
    }

    fn providers_for_bare(&self, name: &str) -> Vec<String> {
        self.known
            .keys()
            .filter(|(_, bare)| bare == name)
            .map(|(provider, _)| provider.clone())
            .collect()
    }
}

/// A machine as the status names it.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct MachineStatus {
    pub(crate) name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) provider_instance: String,
    pub(crate) state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) address: Option<String>,
    pub(crate) routes: Vec<Route>,
    pub(crate) read: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) problems: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) upstream_error: Option<UpstreamError>,
}

/// A port the proxy could not bind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Conflict {
    pub(crate) port: u16,
    pub(crate) error: String,
}

/// What `machine.proxy.status.v1` reports.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Status {
    pub(crate) serving: bool,
    pub(crate) ports: Vec<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mux_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mux_conflict: Option<String>,
    pub(crate) conflicts: Vec<Conflict>,
    pub(crate) machines: Vec<MachineStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) duplicates: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) unlisted: Vec<String>,
}

/// Cached listing plus bounded retry cooldown when a listing call timed out.
#[derive(Debug, Default)]
pub(super) struct ListingCache {
    /// The last successful listing and the timestamp it was fetched (`orig_at`).
    pub(super) cached: Option<(Timestamp, Listing)>,
    /// Cooldown deadline after a listing timeout to prevent retry convoys.
    pub(super) cooldown_until: Option<Timestamp>,
    pub(super) cooldown_error: Option<String>,
}

/// Indexes every `(provider_instance, name)` pair in `listing` and records bare names that
/// appear under more than one provider instance.
pub(super) fn index_listing(listing: &Listing) -> (BTreeMap<KnownKey, Listed>, BTreeSet<String>) {
    let mut indexed = BTreeMap::new();
    let mut seen_names = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for machine in &listing.machines {
        if !seen_names.insert(machine.name.clone()) {
            duplicates.insert(machine.name.clone());
        }
        indexed
            .entry((machine.provider_instance.clone(), machine.name.clone()))
            .or_insert_with(|| machine.clone());
    }
    (indexed, duplicates)
}

/// Resolves a qualified `<provider>/<name>` or unambiguous bare `<name>` against `machines`.
pub(super) fn find_listed(machines: &[Listed], name: &str) -> Result<Option<Listed>, Refusal> {
    if let Some((provider, bare)) = name.split_once('/') {
        return Ok(machines
            .iter()
            .find(|m| m.provider_instance == provider && m.name == bare)
            .cloned());
    }
    let matches: Vec<&Listed> = machines.iter().filter(|m| m.name == name).collect();
    match matches.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some((*one).clone())),
        many => {
            let providers: Vec<String> = many.iter().map(|m| m.provider_instance.clone()).collect();
            Err(ambiguous_refusal(name, providers))
        }
    }
}

pub(super) fn ambiguous_refusal(name: &str, providers: Vec<String>) -> Refusal {
    let list = if providers.is_empty() {
        "multiple providers".to_owned()
    } else {
        providers.join(", ")
    };
    Refusal::Undeclared(format!(
        "machine name {name} is ambiguous across providers ({list}); qualify it as <provider>/{name}"
    ))
}

pub(super) fn build_status(
    serving: bool,
    configured_mux_port: Option<u16>,
    state: &State,
) -> Status {
    let (mux_port, mux_conflict) = match (configured_mux_port, &state.mux_slot) {
        (Some(port), Some(Slot::Bound)) => (Some(port), None),
        (Some(_), Some(Slot::Conflict(error))) => (None, Some(error.clone())),
        _ => (None, None),
    };
    Status {
        serving,
        ports: state
            .slots
            .iter()
            .filter(|(_, s)| **s == Slot::Bound)
            .map(|(p, _)| *p)
            .collect(),
        mux_port,
        mux_conflict,
        conflicts: state
            .slots
            .iter()
            .filter_map(|(port, slot)| match slot {
                Slot::Conflict(error) => Some(Conflict {
                    port: *port,
                    error: error.clone(),
                }),
                Slot::Bound => None,
            })
            .collect(),
        machines: state
            .known
            .iter()
            .map(|((_, bare), k)| MachineStatus {
                name: bare.clone(),
                provider_instance: k.provider_instance.clone(),
                state: k.state.clone(),
                address: k.address.map(|a| a.to_string()),
                routes: k.routes.clone().unwrap_or_default(),
                read: k.routes.is_some(),
                problems: k.problems.clone(),
                error: k.error.clone(),
                upstream_error: k.upstream.clone(),
            })
            .collect(),
        duplicates: state.duplicates.iter().cloned().collect(),
        unlisted: state.unlisted.clone(),
    }
}
