//! The proxy's state (machine-web-proxy-plan.md, contract items 4 to 9): the machines it has
//! read routes from, the loopback ports it holds, and the ports it could not bind.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use sw_compute::Clock;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::mpsc;

use super::machines::{Listed, Listing, Machines, ReadRoutes};
use super::routes::{self, HostRewrite, Route};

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

/// The only address the proxy binds.
pub(crate) const BIND: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The IPv6 loopback address the proxy also binds where the host has it.
pub(crate) const BIND_V6: Ipv6Addr = Ipv6Addr::LOCALHOST;

/// Default conflict-free loopback mux port for `<service>--<machine>[.<realm>].sw.localhost`.
/// Kept distinct from `sw_federation::DEFAULT_PORT` (`7443`), `mirror::serve::PORT` (`9418`),
/// and `artifacts::PORT` (`9419`).
pub(crate) const DEFAULT_MUX_PORT: u16 = 7480;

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
struct Known {
    running: bool,
    state: String,
    address: Option<IpAddr>,
    /// None until a read of its routes file succeeds.
    routes: Option<Vec<Route>>,
    problems: Vec<String>,
    error: Option<String>,
    read_at: Option<Timestamp>,
    read_address: Option<IpAddr>,
    /// The last request that could not reach the guest, until one does.
    upstream: Option<UpstreamError>,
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
enum Slot {
    Bound,
    Conflict(String),
}

#[derive(Debug, Default)]
struct State {
    known: BTreeMap<String, Known>,
    slots: BTreeMap<u16, Slot>,
    mux_slot: Option<Slot>,
    duplicates: BTreeSet<String>,
    unlisted: Vec<String>,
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
    /// Ports `forged` or its services use, never bound for a machine, with what uses them.
    reserved: BTreeMap<u16, &'static str>,
    /// A test's guests listen on loopback; a machine's never do.
    loopback_guests: bool,
    state: Mutex<State>,
    listing: Mutex<ListingCache>,
    /// Coalesces concurrent per-request inventory refreshes so a burst of browser module
    /// requests never stampedes the local providers.
    listing_flight: tokio::sync::Mutex<()>,
    /// One refresh at a time, so a slower one never overwrites a newer one's results.
    refreshing: tokio::sync::Mutex<()>,
    changes: mpsc::UnboundedSender<Change>,
    pub(crate) inbox: Mutex<Option<mpsc::UnboundedReceiver<Change>>>,
}

impl std::fmt::Debug for WebProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebProxy")
            .field("serving", &self.serving)
            .finish_non_exhaustive()
    }
}

/// Binds one loopback address and port. Only Linux sets `SO_REUSEADDR`: there it lets a port
/// bind again past `TIME_WAIT` and still refuses a port another socket listens on, while on
/// macOS it would let `forged` take 127.0.0.1:P beside another process's *:P. `IPV6_V6ONLY` is
/// not set: it matters only to a wildcard bind, and a socket bound to ::1 takes no IPv4
/// traffic.
fn bind_one(address: IpAddr, port: u16) -> std::io::Result<TcpListener> {
    let socket = match address {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(cfg!(target_os = "linux"))?;
    socket.bind(SocketAddr::new(address, port))?;
    socket.listen(1024)
}

/// Whether a bind failed because the host has no such address, as a host with IPv6 off has no
/// ::1, rather than because something holds the port.
fn absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

/// Binds one port on 127.0.0.1 and, where the host has it, on ::1, since a resolver may answer
/// `<machine>.localhost` with ::1 first. A conflict on either address is the port's conflict,
/// and neither is kept; a host without ::1 is no conflict.
pub(crate) fn bind(port: u16) -> Result<Vec<TcpListener>, String> {
    let v4 = bind_one(IpAddr::V4(BIND), port).map_err(|e| format!("127.0.0.1:{port}: {e}"))?;
    match bind_one(IpAddr::V6(BIND_V6), port) {
        Ok(v6) => Ok(vec![v4, v6]),
        Err(e) if absent(&e) => Ok(vec![v4]),
        Err(e) => Err(format!("[::1]:{port}: {e}")),
    }
}

/// Whether `ip` can be a machine's own address: not loopback (unless a test's guests listen
/// there), unspecified, multicast, broadcast or link-local. A provider that reported such an
/// address would make the proxy forward to the host itself or off the machines' networks.
pub(crate) fn guest_address(ip: IpAddr, loopback: bool) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.is_loopback() {
        return loopback;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 != 0xfe80,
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
        Self {
            machines,
            clock,
            serving,
            mux_port: None,
            reserved,
            loopback_guests: false,
            state: Mutex::new(State::default()),
            listing: Mutex::new(ListingCache::default()),
            listing_flight: tokio::sync::Mutex::new(()),
            refreshing: tokio::sync::Mutex::new(()),
            changes,
            inbox: Mutex::new(Some(inbox)),
        }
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

    /// The same proxy forwarding to guests on loopback, as a test's are.
    #[cfg(test)]
    pub(crate) fn with_loopback_guests(mut self) -> Self {
        self.loopback_guests = true;
        self
    }

    pub(crate) fn serving(&self) -> bool {
        self.serving
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
    async fn listed(&self, name: &str) -> Result<Option<Listed>, Refusal> {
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

    /// Verifies that `name` is running with a routable guest address, without waking it.
    async fn resolve_running(&self, name: &str) -> Result<IpAddr, Refusal> {
        let Some(machine) = self.listed(name).await? else {
            return Err(Refusal::NotFound(format!(
                "no machine named {name} on this host"
            )));
        };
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
        let address = self.resolve_running(name).await?;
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

    /// Where a mux request for `name` and `target` (service name or guest port) goes. It never
    /// starts a machine and returns `(target_addr, guest_port, host_rewrite)`.
    pub(crate) async fn resolve_mux(
        &self,
        name: &str,
        target: &MuxTarget,
    ) -> Result<(SocketAddr, u16, HostRewrite), Refusal> {
        let address = self.resolve_running(name).await?;
        let state = self.state();
        let routes = state.known.get(name).and_then(|k| k.routes.as_ref());
        let Some(routes) = routes else {
            return Err(Refusal::Unavailable(format!(
                "the routes {name} declares are not read yet; reload in 30 seconds"
            )));
        };
        let route = match target {
            MuxTarget::Port(port) => {
                let Some(route) = routes.iter().find(|r| r.port == *port) else {
                    return Err(Refusal::Undeclared(format!(
                        "{name} declares no service on port {port}; add \"<service> {port}\" to ~/{} inside the machine",
                        routes::GUEST_PATH
                    )));
                };
                route
            }
            MuxTarget::Service(service) => {
                let Some(route) = routes.iter().find(|r| r.name == *service) else {
                    return Err(Refusal::Undeclared(format!(
                        "{name} declares no service named {service}; add \"{service} <port>\" to ~/{} inside the machine",
                        routes::GUEST_PATH
                    )));
                };
                route
            }
        };
        Ok((
            SocketAddr::new(address, route.port),
            route.port,
            route.host_rewrite,
        ))
    }
}
