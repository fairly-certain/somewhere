//! The proxy's state (machine-web-proxy-plan.md, contract items 4 to 9): the machines it has
//! read routes from, the loopback ports it holds, and the ports it could not bind.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use sw_compute::Clock;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::ingress_runtime::ActivePin;
use super::machines::{Listed, Listing, Machines, ReadRoutes};
pub(crate) use super::net::{DEFAULT_MUX_PORT, bind, guest_address};
use super::routes::{self, HostRewrite, Route};
use super::upstream::{CloudResolver, PeerDialer, WakeController, new_wake_secret};

/// How long a per-request listing of the machines stands.
const LISTING_TTL: SignedDuration = SignedDuration::from_secs(2);

/// How long a failed/timed-out listing suppresses retries so concurrent requests do not form
/// an `N x 5s` timeout convoy.
const LISTING_COOLDOWN: SignedDuration = SignedDuration::from_secs(2);

/// Maximum age of a stale listing before timeout fallback refuses the request instead of
/// serving unboundedly stale routes forever.
const MAX_STALE_AGE: SignedDuration = SignedDuration::from_secs(60);

/// How long a machine's routes stand before a read reads them again.
const ROUTES_TTL: SignedDuration = SignedDuration::from_mins(10);

/// How long a listing of the machines may take before the last one stands in for it.
const LIST_TIMEOUT: Duration = Duration::from_secs(5);

/// Which guest port a mux request targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MuxTarget {
    /// Named service declared in `~/.config/somewhere/routes`.
    Service(String),
    /// Explicit guest port declared in `~/.config/somewhere/routes`.
    Port(u16),
}

/// A change to the listeners the serving loop holds.
#[derive(Debug)]
pub(crate) enum Change {
    /// Serve this port on these bound listeners: 127.0.0.1, and ::1 where the host has it.
    Open(u16, Vec<TcpListener>),
    /// Stop accepting on this port.
    Close(u16),
    /// Serve the loopback mux listener on this port.
    OpenMux(u16, Vec<TcpListener>),
    /// Stop accepting on the loopback mux listener.
    #[allow(dead_code)]
    CloseMux,
}

/// What the proxy last read of one machine.
#[derive(Debug, Clone)]
pub(super) struct Known {
    pub(super) provider_instance: String,
    pub(super) generation: Option<String>,
    pub(super) running: bool,
    pub(super) state: String,
    pub(super) address: Option<IpAddr>,
    /// None until a read of its routes file succeeds.
    pub(super) routes: Option<Vec<Route>>,
    pub(super) problems: Vec<String>,
    pub(super) error: Option<String>,
    pub(super) read_at: Option<Timestamp>,
    pub(super) read_address: Option<IpAddr>,
    /// The last request that could not reach the guest, until one does.
    pub(super) upstream: Option<UpstreamError>,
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
    pub(super) known: BTreeMap<String, Known>,
    pub(super) slots: BTreeMap<u16, Slot>,
    pub(super) mux_slot: Option<Slot>,
    pub(super) pins: BTreeMap<u16, ActivePin>,
    pub(super) duplicates: BTreeSet<String>,
    pub(super) unlisted: Vec<String>,
}

/// A machine as the status names it.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct MachineStatus {
    pub(crate) name: String,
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

/// Why a request is not forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    NotFound(String),
    Unavailable(String),
    Undeclared(String),
    Unreadable(String),
    /// The machine's address is not one a guest has: loopback, unspecified, multicast or
    /// link-local.
    Unroutable(String),
}

/// Cached listing plus bounded retry cooldown when a listing call timed out.
#[derive(Debug, Default)]
struct ListingCache {
    /// The last successful listing and the timestamp it was fetched (`orig_at`).
    cached: Option<(Timestamp, Listing)>,
    /// Cooldown deadline after a listing timeout to prevent retry convoys.
    cooldown_until: Option<Timestamp>,
    cooldown_error: Option<String>,
}

/// The proxy every local machine's web links go through.
pub struct WebProxy {
    machines: Arc<dyn Machines>,
    clock: Arc<dyn Clock>,
    serving: bool,
    /// Optional conflict-free loopback mux port (`<service>--<machine>[.<realm>].sw.localhost`).
    mux_port: Option<u16>,
    /// Optional durable state file storing active bare `localhost:<port>` pins across restarts.
    pub(super) pins_path: Option<PathBuf>,
    /// Ports `forged` or its services use, never bound for a machine, with what uses them.
    pub(super) reserved: BTreeMap<u16, &'static str>,
    /// A test's guests listen on loopback; a machine's never do.
    loopback_guests: bool,
    state: Mutex<State>,
    listing: Mutex<ListingCache>,
    /// Coalesces concurrent per-request inventory refreshes so a burst of browser module
    /// requests never stampedes the local providers.
    listing_flight: tokio::sync::Mutex<()>,
    /// One refresh at a time, so a slower one never overwrites a newer one's results.
    refreshing: tokio::sync::Mutex<()>,
    pub(super) changes: mpsc::UnboundedSender<Change>,
    pub(crate) inbox: Mutex<Option<mpsc::UnboundedReceiver<Change>>>,
    pub(super) peer_dialer: OnceLock<Arc<dyn PeerDialer>>,
    pub(super) cloud_resolver: OnceLock<Arc<dyn CloudResolver>>,
    pub(super) wake_controller: OnceLock<Arc<dyn WakeController>>,
    pub(super) shares: OnceLock<Arc<super::share::ShareManager>>,
    pub(super) grants: OnceLock<Arc<super::grant::GrantManager>>,
    pub(super) personas: OnceLock<Arc<super::persona::PersonaManager>>,
    pub(super) wake_secret: [u8; 32],
}

impl std::fmt::Debug for WebProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebProxy")
            .field("serving", &self.serving)
            .finish_non_exhaustive()
    }
}

/// The first of each name, in instance order, and the names listed twice.
fn first_of_each(listing: &Listing) -> (BTreeMap<String, Listed>, BTreeSet<String>) {
    let mut first = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    for machine in &listing.machines {
        if first.contains_key(&machine.name) {
            duplicates.insert(machine.name.clone());
        } else {
            first.insert(machine.name.clone(), machine.clone());
        }
    }
    (first, duplicates)
}

impl WebProxy {
    /// A proxy over `machines`. One that is not `serving` reads routes but binds nothing, as
    /// the harness's daemon does.
    pub(crate) fn new(
        machines: Arc<dyn Machines>,
        clock: Arc<dyn Clock>,
        serving: bool,
        reserved: BTreeMap<u16, &'static str>,
    ) -> Self {
        let (changes, inbox) = mpsc::unbounded_channel();
        let wake_secret = new_wake_secret(clock.as_ref());
        Self {
            machines,
            clock,
            serving,
            mux_port: None,
            pins_path: None,
            reserved,
            loopback_guests: false,
            state: Mutex::new(State::default()),
            listing: Mutex::new(ListingCache::default()),
            listing_flight: tokio::sync::Mutex::new(()),
            refreshing: tokio::sync::Mutex::new(()),
            changes,
            inbox: Mutex::new(Some(inbox)),
            peer_dialer: OnceLock::new(),
            cloud_resolver: OnceLock::new(),
            wake_controller: OnceLock::new(),
            shares: OnceLock::new(),
            grants: OnceLock::new(),
            personas: OnceLock::new(),
            wake_secret,
        }
    }

    pub(crate) fn set_shares(&self, shares: Arc<super::share::ShareManager>) {
        let _ = self.shares.set(shares);
    }

    pub(crate) fn set_grants(&self, grants: Arc<super::grant::GrantManager>) {
        let _ = self.grants.set(grants);
    }

    pub(crate) fn set_personas(&self, personas: Arc<super::persona::PersonaManager>) {
        let _ = self.personas.set(personas);
    }

    /// Configures a dedicated conflict-free loopback mux port and reserves it from direct-port
    /// bindings so a machine route never collides with the mux listener.
    pub(crate) fn with_mux_port(mut self, port: Option<u16>) -> Self {
        self.mux_port = port;
        if let Some(p) = port {
            self.reserved
                .entry(p)
                .or_insert("the web proxy's mux listener");
        }
        self
    }

    pub(super) fn pins_path(&self) -> Option<&Path> {
        self.pins_path.as_deref()
    }

    /// The same proxy forwarding to guests on loopback, as a test's are.
    #[cfg(test)]
    pub(crate) fn with_loopback_guests(mut self) -> Self {
        self.loopback_guests = true;
        self
    }

    pub(crate) fn serving(&self) -> bool {
        self.serving
    }

    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub(super) fn mux_port_configured(&self) -> Option<u16> {
        self.mux_port
    }

    /// Reads the machines and the routes files that are due, then binds the ports they
    /// declare and closes the ports none declares. `reread` reads every running machine's
    /// file again. A port that will not bind is recorded, never fatal.
    pub(crate) async fn refresh(&self, read: &dyn ReadRoutes, reread: bool) -> Status {
        let _turn = self.refreshing.lock().await;
        let listed = tokio::time::timeout(LIST_TIMEOUT, self.machines.list()).await;
        let fetched_at = self.clock.now();
        let timed_out = listed.is_err();
        let listing = listed.unwrap_or_else(|_| Listing {
            machines: Vec::new(),
            failed: vec![format!(
                "listing the machines took longer than {}s",
                LIST_TIMEOUT.as_secs()
            )],
        });
        let now = fetched_at;
        let (listed, _) = first_of_each(&listing);
        let due: Vec<Listed> = {
            let state = self.state();
            listed
                .values()
                .filter(|m| m.running && m.address.is_some())
                .filter(|m| {
                    let Some(known) = state.known.get(&m.name) else {
                        return true;
                    };
                    reread
                        || known.routes.is_none()
                        || known.read_address != m.address
                        || known
                            .read_at
                            .is_none_or(|at| now.duration_since(at) >= ROUTES_TTL)
                })
                .cloned()
                .collect()
        };
        let reads = futures_util::future::join_all(due.iter().map(|m| read.read(m))).await;
        self.settle(now, &listing, &due, reads);
        // Only store this listing if a concurrent `listed()` call has not already written a
        // newer snapshot while route reads were in flight.
        if !timed_out {
            let mut cache = self.listing();
            let newer_exists = cache
                .cached
                .as_ref()
                .is_some_and(|(existing_at, _)| *existing_at > fetched_at);
            if !newer_exists {
                cache.cached = Some((fetched_at, listing));
                cache.cooldown_until = None;
                cache.cooldown_error = None;
            }
        }
        self.status()
    }

    /// Records what a read found and binds or closes ports to match.
    fn settle(
        &self,
        now: Timestamp,
        listing: &Listing,
        due: &[Listed],
        reads: Vec<Result<Vec<u8>, String>>,
    ) {
        let (listed, duplicates) = first_of_each(listing);
        let mut state = self.state();
        for (machine, answer) in due.iter().zip(reads) {
            let known = state
                .known
                .entry(machine.name.clone())
                .or_insert_with(|| Known {
                    provider_instance: machine.provider_instance.clone(),
                    generation: machine.generation.clone(),
                    running: machine.running,
                    state: machine.state.clone(),
                    address: machine.address,
                    routes: None,
                    problems: Vec::new(),
                    error: None,
                    read_at: None,
                    read_address: None,
                    upstream: None,
                });
            match answer {
                Ok(bytes) => {
                    let (routes, problems) = routes::parse(&bytes);
                    known.routes = Some(routes);
                    known.problems = problems;
                    known.error = None;
                    known.read_at = Some(now);
                    known.read_address = machine.address;
                }
                // A failed read keeps the routes read before.
                Err(error) => known.error = Some(error),
            }
        }
        for machine in listed.values() {
            if let Some(known) = state.known.get_mut(&machine.name) {
                known.provider_instance = machine.provider_instance.clone();
                known.generation = machine.generation.clone();
                known.running = machine.running;
                known.state = machine.state.clone();
                known.address = machine.address;
            }
        }
        // Only a listing every instance answered proves a machine gone.
        if listing.failed.is_empty() {
            state.known.retain(|name, _| listed.contains_key(name));
        }
        state.duplicates = duplicates;
        state.unlisted = listing.failed.clone();
        let wanted: BTreeSet<u16> = state
            .known
            .values()
            .flat_map(|k| k.routes.iter().flatten().map(|r| r.port))
            .collect();
        if self.serving {
            self.reconcile(&mut state, &wanted);
        }
    }

    /// Binds the wanted ports not yet bound, tries a conflicting one again, and closes the
    /// ones no machine wants.
    fn reconcile(&self, state: &mut State, wanted: &BTreeSet<u16>) {
        for port in wanted {
            if state.slots.get(port) == Some(&Slot::Bound) {
                continue;
            }
            if let Some(user) = self.reserved.get(port) {
                state
                    .slots
                    .insert(*port, Slot::Conflict(format!("reserved for {user}")));
                continue;
            }
            let slot = match bind(*port) {
                Ok(listeners) => match self.changes.send(Change::Open(*port, listeners)) {
                    Ok(()) => Slot::Bound,
                    Err(_) => Slot::Conflict("the proxy's serving loop has ended".into()),
                },
                Err(error) => Slot::Conflict(error),
            };
            if let Slot::Conflict(error) = &slot {
                tracing::warn!(port, %error, "web-proxy.conflict");
            }
            state.slots.insert(*port, slot);
        }
        let unwanted: Vec<u16> = state
            .slots
            .keys()
            .filter(|p| !wanted.contains(p))
            .copied()
            .collect();
        for port in unwanted {
            if state.slots.remove(&port) == Some(Slot::Bound) {
                let _ = self.changes.send(Change::Close(port));
            }
        }
        if let Some(mux_port) = self.mux_port
            && state.mux_slot != Some(Slot::Bound)
        {
            let slot = match bind(mux_port) {
                Ok(listeners) => match self.changes.send(Change::OpenMux(mux_port, listeners)) {
                    Ok(()) => Slot::Bound,
                    Err(_) => Slot::Conflict("the proxy's serving loop has ended".into()),
                },
                Err(error) => Slot::Conflict(error),
            };
            if let Slot::Conflict(error) = &slot {
                tracing::warn!(port = mux_port, %error, "web-proxy.mux-conflict");
            }
            state.mux_slot = Some(slot);
        }
    }

    /// Records how the last request to `name` on `port` went: an error until a request
    /// reaches the guest again.
    pub(crate) fn record_upstream(&self, name: &str, port: u16, failure: Option<(String, bool)>) {
        let at = self.clock.now();
        if let Some(known) = self.state().known.get_mut(name) {
            known.upstream = failure.map(|(error, unreachable)| UpstreamError {
                port,
                error,
                unreachable,
                at,
            });
        }
    }

    /// The proxy as it stands, changing nothing.
    pub(crate) fn status(&self) -> Status {
        let state = self.state();
        let (mux_port, mux_conflict) = match (&self.mux_port, &state.mux_slot) {
            (Some(port), Some(Slot::Bound)) => (Some(*port), None),
            (Some(_), Some(Slot::Conflict(error))) => (None, Some(error.clone())),
            _ => (None, None),
        };
        Status {
            serving: self.serving,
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
                .map(|(name, k)| MachineStatus {
                    name: name.clone(),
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

    fn listing(&self) -> std::sync::MutexGuard<'_, ListingCache> {
        self.listing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cached_or_cooldown(&self, now: Timestamp) -> Option<Result<Listing, Refusal>> {
        let cache = self.listing();
        if let Some((at, listing)) = cache.cached.as_ref()
            && now.duration_since(*at) < LISTING_TTL
        {
            return Some(Ok(listing.clone()));
        }
        if let Some(until) = cache.cooldown_until
            && now < until
        {
            if let Some((orig_at, listing)) = cache.cached.as_ref()
                && now.duration_since(*orig_at) <= MAX_STALE_AGE
            {
                return Some(Ok(listing.clone()));
            }
            return Some(Err(Refusal::Unreadable(
                cache.cooldown_error.clone().unwrap_or_else(|| {
                    format!(
                        "listing the machines took longer than {}s",
                        LIST_TIMEOUT.as_secs()
                    )
                }),
            )));
        }
        None
    }

    /// The machines as a request sees them: listed afresh at most every two seconds, with
    /// concurrent misses coalesced into one listing call. A listing that takes longer than five
    /// seconds enters a 2-second retry cooldown and falls back to the last listing only while
    /// its original timestamp is within `MAX_STALE_AGE` (60s).
    pub(super) async fn listed(&self, name: &str) -> Result<Option<Listed>, Refusal> {
        let listing = match self.cached_or_cooldown(self.clock.now()) {
            Some(result) => result?,
            None => {
                let _flight = self.listing_flight.lock().await;
                if let Some(result) = self.cached_or_cooldown(self.clock.now()) {
                    result?
                } else {
                    match tokio::time::timeout(LIST_TIMEOUT, self.machines.list()).await {
                        Ok(listing) => {
                            let fetched_at = self.clock.now();
                            let mut cache = self.listing();
                            cache.cached = Some((fetched_at, listing.clone()));
                            cache.cooldown_until = None;
                            cache.cooldown_error = None;
                            listing
                        }
                        Err(_) => {
                            let failed_at = self.clock.now();
                            let msg = format!(
                                "listing the machines took longer than {}s",
                                LIST_TIMEOUT.as_secs()
                            );
                            let mut cache = self.listing();
                            cache.cooldown_until = Some(failed_at + LISTING_COOLDOWN);
                            cache.cooldown_error = Some(msg.clone());
                            let stale = cache
                                .cached
                                .as_ref()
                                .filter(|(orig_at, _)| {
                                    failed_at.duration_since(*orig_at) <= MAX_STALE_AGE
                                })
                                .map(|(_, listing)| listing.clone());
                            match stale {
                                Some(listing) => {
                                    tracing::warn!(
                                        "web-proxy.listing: timed out; the last listing stands in"
                                    );
                                    listing
                                }
                                None => return Err(Refusal::Unreadable(msg)),
                            }
                        }
                    }
                }
            }
        };
        let found = listing.machines.iter().find(|m| m.name == name).cloned();
        if found.is_none() && !listing.failed.is_empty() {
            return Err(Refusal::Unreadable(format!(
                "cannot list the machines: {}",
                listing.failed.join("; ")
            )));
        }
        Ok(found)
    }

    /// Verifies that `name` is running in `realm` (when specified) with a routable guest address,
    /// failing closed when a requested 2-label `<machine>.<realm>.sw.localhost` does not match
    /// the local machine's configured realm.
    pub(super) async fn resolve_running_in_realm(
        &self,
        name: &str,
        realm: Option<&str>,
    ) -> Result<IpAddr, Refusal> {
        let Some(machine) = self.listed(name).await? else {
            return Err(Refusal::NotFound(format!(
                "no machine named {name} on this host"
            )));
        };
        if let Some(requested_realm) = realm
            && machine.realm.as_deref() != Some(requested_realm)
        {
            return Err(Refusal::NotFound(format!(
                "no enrolled Tailnet peer named {requested_realm} and local machine {name} is not in realm {requested_realm}"
            )));
        }
        if !machine.running {
            return Err(Refusal::Unavailable(format!(
                "{name} is {}; start it with sw machine wake {name}",
                machine.state
            )));
        }
        let Some(address) = machine.address else {
            return Err(Refusal::Unavailable(format!("{name} has no address yet")));
        };
        if !guest_address(address, self.loopback_guests) {
            return Err(Refusal::Unroutable(format!(
                "{name}'s provider reports the address {address}, which is not a machine's"
            )));
        }
        Ok(address)
    }

    /// Where a request for `name` on `port` goes: the running machine's address, when the
    /// machine declares the port. It never starts a machine.
    #[cfg(test)]
    pub(crate) async fn resolve(&self, name: &str, port: u16) -> Result<SocketAddr, Refusal> {
        self.resolve_route(name, port).await.map(|(addr, _)| addr)
    }

    /// Where a request for `name` on `port` goes: the running machine's address and route host
    /// rewrite policy, when the machine declares the port. It never starts a machine.
    pub(crate) async fn resolve_route(
        &self,
        name: &str,
        port: u16,
    ) -> Result<(SocketAddr, HostRewrite), Refusal> {
        self.resolve_route_in_realm(name, port, None).await
    }

    /// Realm-checked variant of [`Self::resolve_route`].
    pub(crate) async fn resolve_route_in_realm(
        &self,
        name: &str,
        port: u16,
        realm: Option<&str>,
    ) -> Result<(SocketAddr, HostRewrite), Refusal> {
        let address = self.resolve_running_in_realm(name, realm).await?;
        let state = self.state();
        let routes = state.known.get(name).and_then(|k| k.routes.as_ref());
        let Some(routes) = routes else {
            return Err(Refusal::Unavailable(format!(
                "the routes {name} declares are not read yet; reload in 30 seconds"
            )));
        };
        let Some(route) = routes.iter().find(|r| r.port == port) else {
            return Err(Refusal::Undeclared(format!(
                "{name} declares no service on port {port}; add \"<service> {port}\" to ~/{} inside the machine",
                routes::GUEST_PATH
            )));
        };
        Ok((SocketAddr::new(address, port), route.host_rewrite))
    }
}
