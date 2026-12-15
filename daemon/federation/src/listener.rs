//! The tailnet listener (rust-r2.md, "forge-federation"): HTTPS on the host node's tailnet
//! addresses at `fleet.port`, with the node's MagicDNS certificate from the LocalAPI. The
//! listener's lifecycle is explicit, [`ListenerState`], and one task drives it from the
//! LocalAPI's status, so the listener follows `tailscaled` rather than the addresses it had
//! when the daemon started:
//!
//! - `Waiting` while the LocalAPI does not answer, the node does not run, has no tailnet
//!   address, or its tailnet issues no certificate.
//! - `Serving` once it bound every address and holds the certificate; it reads the
//!   certificate pair again every 12 hours so a renewal is served.
//! - Back to `Waiting` when the node stops running, and through a rebind when its addresses
//!   or name change.
//! - `Failed` when a bind or the certificate fails; it tries again after 30 s.
//! - `Stopped` once the daemon exits.
//!
//! The task reads the full status once at start, then follows `tailscaled`'s notification
//! bus, `watch-ipn-bus`: a notification of a state, network map, preferences or health
//! change reads the status again at once. When the bus ends or does not open, the task
//! waits a backoff, from 500 ms doubling to 30 s, then reads the full status again and
//! reopens the bus, so a `tailscaled` restart costs nothing missed.
//!
//! A connection's TLS handshake runs on a task of its own under a 10 s timeout, so a node
//! that opens a connection and never speaks holds nothing else up, and the handshaken
//! streams reach `axum` through a channel: [`Incoming`] is the `axum` listener.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use tokio::time::Instant;

use crate::localapi::{BackendState, IpnBusEvent, IpnBusStream, LocalApi, LocalApiError, Status};
use crate::tls::{Certificates, certified};

/// How long the task waits before reopening the bus, at first and at most, how long it
/// waits after a failure, and how often it reads the certificate pair again while serving.
const BACKOFF_INITIAL: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const FAILED_RETRY: Duration = Duration::from_secs(30);
const CERTIFICATE_REFRESH: Duration = Duration::from_secs(12 * 3600);
/// A TLS handshake's limit.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Why the listener does not serve yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waiting {
    /// The task has not read the status yet.
    Starting,
    /// The LocalAPI does not answer.
    LocalApi(String),
    /// The node is not running: logged out, stopped or starting.
    Backend(BackendState),
    /// The node runs with no tailnet address.
    NoAddress,
    /// The tailnet issues no certificate for the node's name: HTTPS is off in the admin
    /// console.
    NoCertificate(String),
}

impl std::fmt::Display for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Waiting::Starting => f.write_str("the listener has not read the host's tailscaled yet"),
            Waiting::LocalApi(e) => write!(f, "the host's tailscaled does not answer: {e}"),
            Waiting::Backend(state) => write!(f, "the host's tailscaled is {state}, not Running"),
            Waiting::NoAddress => f.write_str("the host's node has no tailnet address"),
            Waiting::NoCertificate(name) => write!(
                f,
                "the tailnet issues no certificate for {name}: turn HTTPS certificates on in the Tailscale admin console"
            ),
        }
    }
}

/// Where the listener stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerState {
    /// The daemon runs without `--tailnet`.
    Off,
    Waiting(Waiting),
    /// Serving the peer routes at `url` on `addresses`, as the node `name`.
    Serving {
        url: String,
        name: String,
        addresses: Vec<SocketAddr>,
        health_warnings: Vec<String>,
    },
    /// A bind or the certificate failed; tried again after a while.
    Failed(String),
    /// The daemon exits.
    Stopped,
}

impl ListenerState {
    /// The URL the peer routes are served at, while serving.
    pub fn url(&self) -> Option<&str> {
        match self {
            ListenerState::Serving { url, .. } => Some(url),
            _ => None,
        }
    }
}

/// What one read of the status asks the listener to do.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Next {
    /// Nothing changes.
    Keep,
    /// Keep the existing listeners, updating active Tailscale health warnings.
    UpdateHealth(Vec<String>),
    /// Stop serving, if it serves, and wait.
    Wait(Waiting),
    /// Serve `name` on `addresses`, binding again if it serves elsewhere.
    Bind {
        name: String,
        addresses: Vec<SocketAddr>,
        health_warnings: Vec<String>,
    },
}

/// The transition one read of the status makes from `state`.
fn next(state: &ListenerState, observed: &Result<Status, LocalApiError>, port: u16) -> Next {
    let status = match observed {
        Err(e) => return Next::Wait(Waiting::LocalApi(e.to_string())),
        Ok(status) => status,
    };
    if status.backend_state != BackendState::Running {
        return Next::Wait(Waiting::Backend(status.backend_state.clone()));
    }
    let Some(identity) = status.identity() else {
        return Next::Wait(Waiting::Backend(status.backend_state.clone()));
    };
    let addresses: Vec<SocketAddr> = status
        .addresses()
        .into_iter()
        .filter(usable)
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if addresses.is_empty() {
        return Next::Wait(Waiting::NoAddress);
    }
    if !status.issues_certificates() {
        return Next::Wait(Waiting::NoCertificate(identity.host));
    }
    let health_warnings = status.health_warnings();
    match state {
        ListenerState::Serving {
            name,
            addresses: bound,
            health_warnings: bound_health,
            ..
        } if *name == identity.host && *bound == addresses => {
            if *bound_health == health_warnings {
                Next::Keep
            } else {
                Next::UpdateHealth(health_warnings)
            }
        }
        _ => Next::Bind {
            name: identity.host,
            addresses,
            health_warnings,
        },
    }
}

/// A tailnet address the listener binds: a link-local IPv6 address needs a scope the
/// status does not give.
fn usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

/// The lifecycle task's timers; tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListenerTimers {
    /// The first wait before reopening the bus; it doubles with each failure.
    pub(crate) backoff_initial: Duration,
    pub(crate) backoff_max: Duration,
    /// The wait before trying again after a bind or the certificate failed.
    pub(crate) failed_retry: Duration,
    /// How often the certificate pair is read again while serving.
    pub(crate) certificate_refresh: Duration,
}

impl Default for ListenerTimers {
    fn default() -> Self {
        Self {
            backoff_initial: BACKOFF_INITIAL,
            backoff_max: BACKOFF_MAX,
            failed_retry: FAILED_RETRY,
            certificate_refresh: CERTIFICATE_REFRESH,
        }
    }
}

/// The handshaken connections, as `axum` accepts them.
#[derive(Debug)]
pub struct Incoming {
    receiver: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    _lifecycle: Arc<Mutex<JoinSet<()>>>,
}

impl axum::serve::Listener for Incoming {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.receiver.recv().await {
            Some(accepted) => accepted,
            // The lifecycle task ended: the daemon exits, and the server stops by its
            // shutdown signal.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }
}

/// The listener: its state for everyone who asks, and the task that drives it.
#[derive(Debug, Clone)]
pub struct Listener {
    state: watch::Receiver<ListenerState>,
    net_revision: watch::Receiver<u64>,
    certificates: Option<Arc<Certificates>>,
    _lifecycle: Option<Arc<Mutex<JoinSet<()>>>>,
}

impl Listener {
    /// A listener that never serves: the daemon runs without `--tailnet`.
    pub fn off() -> Self {
        let (_, state) = watch::channel(ListenerState::Off);
        let (_, net_revision) = watch::channel(0u64);
        Self {
            state,
            net_revision,
            certificates: None,
            _lifecycle: None,
        }
    }

    /// Starts the lifecycle task over `api` at `port` until `stop` turns true, and answers
    /// the listener and the connections it accepts.
    pub fn start(api: LocalApi, port: u16, stop: watch::Receiver<bool>) -> (Self, Incoming) {
        Self::start_with_timers(api, port, stop, ListenerTimers::default())
    }

    /// [`Listener::start`] with its timers given.
    pub(crate) fn start_with_timers(
        api: LocalApi,
        port: u16,
        stop: watch::Receiver<bool>,
        timers: ListenerTimers,
    ) -> (Self, Incoming) {
        let (state_tx, state) = watch::channel(ListenerState::Waiting(Waiting::Starting));
        let (net_tx, net_revision) = watch::channel(0u64);
        let (sender, receiver) = mpsc::channel(64);
        let certificates = Arc::new(Certificates::default());
        let mut tasks = JoinSet::new();
        tasks.spawn(lifecycle(
            Driver {
                api,
                port,
                state: state_tx,
                net_revision: net_tx,
                sender,
                certificates: certificates.clone(),
                bound: None,
                retry_at: None,
                timers,
            },
            stop,
        ));
        let lifecycle = Arc::new(Mutex::new(tasks));
        (
            Self {
                state,
                net_revision,
                certificates: Some(certificates),
                _lifecycle: Some(lifecycle.clone()),
            },
            Incoming {
                receiver,
                _lifecycle: lifecycle,
            },
        )
    }

    /// Subscribes to Tailscale network / listener recovery events so peer links can wake
    /// immediately out of backoff when Tailscale reconnects or changes network map.
    pub(crate) fn subscribe_network_changes(&self) -> watch::Receiver<u64> {
        self.net_revision.clone()
    }

    /// The SHA-256 of the served certificate's public key, once the listener holds one.
    pub fn tls_spki_sha256(&self) -> Option<String> {
        self.certificates.as_ref()?.spki_sha256()
    }

    /// Where the listener stands now.
    pub fn state(&self) -> ListenerState {
        self.state.borrow().clone()
    }

    /// Waits until the listener serves or `limit` passes, and answers where it stands.
    pub async fn serving(&self, limit: Duration) -> ListenerState {
        let mut state = self.state.clone();
        let _ = tokio::time::timeout(
            limit,
            state.wait_for(|s| matches!(s, ListenerState::Serving { .. })),
        )
        .await;
        self.state()
    }
}

/// What the task holds while it serves.
struct Bound {
    accepts: JoinSet<()>,
    name: String,
    /// When the certificate pair is read again.
    refresh_at: Instant,
}

impl Bound {
    fn close(mut self) {
        self.accepts.abort_all();
    }
}

/// The lifecycle task's state outside the bus.
struct Driver {
    api: LocalApi,
    port: u16,
    state: watch::Sender<ListenerState>,
    net_revision: watch::Sender<u64>,
    sender: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
    certificates: Arc<Certificates>,
    bound: Option<Bound>,
    /// When a failed bind or certificate is tried again.
    retry_at: Option<Instant>,
    timers: ListenerTimers,
}

impl Driver {
    fn notify_network_change(&self) {
        self.net_revision
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }
    /// Reads the full status and moves the listener as it says.
    async fn reconcile(&mut self) {
        let observed = self.api.status(false).await;
        let current = self.state.borrow().clone();
        self.retry_at = None;
        match next(&current, &observed, self.port) {
            Next::Keep => {}
            Next::UpdateHealth(health_warnings) => {
                if let ListenerState::Serving {
                    url,
                    name,
                    addresses,
                    ..
                } = current
                {
                    self.state.send_replace(ListenerState::Serving {
                        url,
                        name,
                        addresses,
                        health_warnings,
                    });
                }
            }
            Next::Wait(reason) => {
                self.close();
                if current != ListenerState::Waiting(reason.clone()) {
                    tracing::info!(reason = %reason, "tailnet.listener: waiting");
                    self.state.send_replace(ListenerState::Waiting(reason));
                }
            }
            Next::Bind {
                name,
                addresses,
                health_warnings,
            } => self.bind(name, addresses, health_warnings).await,
        }
    }

    async fn bind(&mut self, name: String, addresses: Vec<SocketAddr>, health: Vec<String>) {
        self.close();
        match bind(
            &self.api,
            &name,
            &addresses,
            &self.certificates,
            &self.sender,
        )
        .await
        {
            Ok(accepts) => {
                let url = format!("https://{name}:{}/", self.port);
                tracing::info!(%url, addresses = ?addresses, "tailnet.listener: serving");
                self.bound = Some(Bound {
                    accepts,
                    name: name.clone(),
                    refresh_at: after(self.timers.certificate_refresh),
                });
                self.state.send_replace(ListenerState::Serving {
                    url,
                    name,
                    addresses,
                    health_warnings: health,
                });
                self.notify_network_change();
            }
            Err(reason) => {
                tracing::warn!(%reason, "tailnet.listener: failed");
                self.retry_at = Some(after(self.timers.failed_retry));
                self.state.send_replace(ListenerState::Failed(reason));
            }
        }
    }

    /// Reads the certificate pair again, so a renewal is served; a failure keeps the one
    /// held and tries again after the failure wait.
    async fn refresh(&mut self) {
        let Some(b) = self.bound.as_mut() else {
            return;
        };
        b.refresh_at = match fetch(&self.api, &b.name, &self.certificates).await {
            Ok(()) => after(self.timers.certificate_refresh),
            Err(error) => {
                tracing::warn!(%error, "the tailnet certificate was not read again; the listener serves the one it holds");
                after(self.timers.failed_retry)
            }
        };
    }

    fn close(&mut self) {
        if let Some(b) = self.bound.take() {
            b.close();
        }
    }
}

/// The instant `wait` from now, on tokio's clock.
fn after(wait: Duration) -> Instant {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(time): the tailnet listener's deadlines are on tokio's clock"
    )]
    let now = Instant::now();
    now + wait
}

/// Waits until `deadline`, or forever without one.
async fn until(deadline: Option<Instant>) {
    match deadline {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the tailnet listener waits for its deadlines on tokio's timer"
        )]
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// The bus's next notification, or never without a bus.
async fn notified(bus: &mut Option<IpnBusStream>) -> Result<Option<IpnBusEvent>, LocalApiError> {
    match bus {
        Some(bus) => bus.next_event().await,
        None => std::future::pending().await,
    }
}

/// What woke the lifecycle task.
enum Wake {
    Notified(Result<Option<IpnBusEvent>, LocalApiError>),
    Reopen,
    Refresh,
    Retry,
}

/// Drives the listener from the full status at start, then from the bus, until `stop`.
async fn lifecycle(mut driver: Driver, mut stop: watch::Receiver<bool>) {
    let timers = driver.timers;
    tokio::select! {
        () = driver.reconcile() => {}
        _ = stop.wait_for(|s| *s) => {
            driver.close();
            driver.state.send_replace(ListenerState::Stopped);
            return;
        }
    }
    let mut bus: Option<IpnBusStream> = None;
    let mut backoff = timers.backoff_initial;
    // The bus opens at once; each later opening follows a lost bus and reads the status.
    let mut reopen_at = Some(after(Duration::ZERO));
    let mut opened_before = false;
    loop {
        let refresh_at = driver.bound.as_ref().map(|b| b.refresh_at);
        let wake = tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            event = notified(&mut bus) => Wake::Notified(event),
            () = until(reopen_at) => Wake::Reopen,
            () = until(refresh_at) => Wake::Refresh,
            () = until(driver.retry_at) => Wake::Retry,
        };
        match wake {
            Wake::Notified(Ok(Some(event))) => {
                backoff = timers.backoff_initial;
                if event.is_relevant() {
                    driver.reconcile().await;
                    if (event.state.is_some() || event.net_map.is_some())
                        && matches!(*driver.state.borrow(), ListenerState::Serving { .. })
                    {
                        driver.notify_network_change();
                    }
                }
            }
            Wake::Notified(lost) => {
                match lost {
                    Err(error) => {
                        tracing::warn!(%error, ?backoff, "tailnet.listener: the IPN bus failed")
                    }
                    Ok(_) => tracing::info!(?backoff, "tailnet.listener: the IPN bus ended"),
                }
                bus = None;
                reopen_at = Some(after(backoff));
                backoff = (backoff * 2).min(timers.backoff_max);
            }
            Wake::Reopen => {
                reopen_at = None;
                let opened = tokio::select! {
                    opened = driver.api.watch_ipn_bus() => opened,
                    _ = stop.wait_for(|s| *s) => break,
                };
                match opened {
                    Ok(opened) => bus = Some(opened),
                    Err(error) => {
                        tracing::warn!(%error, ?backoff, "tailnet.listener: the IPN bus does not open");
                        reopen_at = Some(after(backoff));
                        backoff = (backoff * 2).min(timers.backoff_max);
                    }
                }
                if opened_before {
                    driver.reconcile().await;
                }
                opened_before = true;
            }
            Wake::Refresh => driver.refresh().await,
            Wake::Retry => driver.reconcile().await,
        }
    }
    driver.close();
    driver.state.send_replace(ListenerState::Stopped);
}

/// Reads the certificate pair of `name` into `certificates`.
async fn fetch(api: &LocalApi, name: &str, certificates: &Certificates) -> Result<(), String> {
    let pair = api
        .cert_pair(name)
        .await
        .map_err(|e| format!("the certificate of {name}: {e}"))?;
    let key = certified(&pair).map_err(|e| format!("the certificate of {name}: {e}"))?;
    certificates.set(key);
    Ok(())
}

/// Reads the certificate and binds every address, answering the accept tasks; nothing is
/// left bound when any part fails.
async fn bind(
    api: &LocalApi,
    name: &str,
    addresses: &[SocketAddr],
    certificates: &Arc<Certificates>,
    sender: &mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
) -> Result<JoinSet<()>, String> {
    fetch(api, name, certificates).await?;
    let config = certificates.server_config().map_err(|e| e.to_string())?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let mut listeners = Vec::with_capacity(addresses.len());
    for address in addresses {
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| format!("listen on the host node's {address}: {e}"))?;
        listeners.push(listener);
    }
    let mut accepts = JoinSet::new();
    for listener in listeners {
        accepts.spawn(accept(listener, acceptor.clone(), sender.clone()));
    }
    Ok(accepts)
}

/// Accepts on one address until aborted, handshaking each connection on a task of its own.
async fn accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    sender: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
) {
    let mut handshakes = JoinSet::new();
    loop {
        let (stream, remote) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Out of descriptors, or a connection reset before it was accepted: wait a
                    // moment rather than spin.
                    tracing::warn!(%error, "tailnet.listener: accept failed");
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt(time): the tailnet listener waits 100 ms after a failed accept"
                    )]
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            Some(_) = handshakes.join_next(), if !handshakes.is_empty() => continue,
        };
        while handshakes.try_join_next().is_some() {}
        // A response is written in more than one segment; without TCP_NODELAY the later
        // ones wait for the peer's delayed acknowledgement, 40 ms on Linux, which P7's
        // relayed path measured as its p95.
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(%remote, %error, "tailnet.listener: TCP_NODELAY was not set");
        }
        let acceptor = acceptor.clone();
        let sender = sender.clone();
        handshakes.spawn(async move {
            match tokio::time::timeout(HANDSHAKE, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    let _ = sender.send((tls, remote)).await;
                }
                Ok(Err(error)) => {
                    tracing::debug!(%remote, %error, "tailnet.listener: handshake failed")
                }
                Err(_) => tracing::debug!(%remote, "tailnet.listener: handshake timed out"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(fixture: &str) -> Status {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/localapi")
            .join(fixture);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn the_status_moves_the_listener() {
        let running = status("linux-status.json");
        let bind = next(
            &ListenerState::Waiting(Waiting::Starting),
            &Ok(running.clone()),
            7443,
        );
        let Next::Bind {
            name,
            addresses,
            health_warnings,
        } = bind.clone()
        else {
            panic!("{bind:?}");
        };
        assert_eq!(name, "host-linux.example.ts.net");
        assert_eq!(addresses[0].to_string(), "100.64.0.2:7443");
        assert_eq!(addresses.len(), 2);
        assert_eq!(health_warnings.len(), 1);
        let serving = ListenerState::Serving {
            url: format!("https://{name}:7443/"),
            name,
            addresses,
            health_warnings,
        };
        assert_eq!(next(&serving, &Ok(running.clone()), 7443), Next::Keep);
        // Changing Tailscale health warnings updates them without rebinding.
        let mut with_dns_warning = running.clone();
        with_dns_warning.health = vec!["DNS unreachable".into()];
        assert_eq!(
            next(&serving, &Ok(with_dns_warning), 7443),
            Next::UpdateHealth(vec!["DNS unreachable".into()])
        );
        // Another port is another binding.
        assert!(matches!(
            next(&serving, &Ok(running.clone()), 7444),
            Next::Bind { .. }
        ));
        let mut stopped = running.clone();
        stopped.backend_state = BackendState::Stopped;
        assert_eq!(
            next(&serving, &Ok(stopped), 7443),
            Next::Wait(Waiting::Backend(BackendState::Stopped))
        );
        let mut bare = running.clone();
        bare.tailscale_ips = None;
        assert_eq!(
            next(&serving, &Ok(bare), 7443),
            Next::Wait(Waiting::NoAddress)
        );
        let mut no_https = running;
        no_https.cert_domains = None;
        assert!(matches!(
            next(&serving, &Ok(no_https), 7443),
            Next::Wait(Waiting::NoCertificate(_))
        ));
        let gone = Err(LocalApiError::Timeout(Duration::from_secs(1)));
        assert!(matches!(
            next(&serving, &gone, 7443),
            Next::Wait(Waiting::LocalApi(_))
        ));
    }

    /// A key and self-signed certificate for `node.example.ts.net` and
    /// `renamed.example.ts.net`, made once for these tests with openssl.
    const PAIR: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgiGtRgnvOpnkDHts4
AsaRY8ZKu4GqmjKbPi07ctdpHXehRANCAAS74AG9Rvz+zLK/01rP/cuxv0b7Mhq1
kSsI8g5L9HHEs+ltNhvQQtde32VCnOzjauhWDGE/XINsp3wz4Z+3j9B+
-----END PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIIBqzCCAVCgAwIBAgIUIQ2CJYUJcjFzktheow1LBsLYoH8wCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTbm9kZS5leGFtcGxlLnRzLm5ldDAgFw0yNjEyMDcyMTQ4MDla
GA8yMTI2MTExMzIxNDgwOVowHjEcMBoGA1UEAwwTbm9kZS5leGFtcGxlLnRzLm5l
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLvgAb1G/P7Msr/TWs/9y7G/Rvsy
GrWRKwjyDkv0ccSz6W02G9BC117fZUKc7ONq6FYMYT9cg2ynfDPhn7eP0H6jajBo
MB0GA1UdDgQWBBRtY3lnLodX8gQXmQiBtalEqol91DAPBgNVHRMBAf8EBTADAQH/
MDYGA1UdEQQvMC2CE25vZGUuZXhhbXBsZS50cy5uZXSCFnJlbmFtZWQuZXhhbXBs
ZS50cy5uZXQwCgYIKoZIzj0EAwIDSQAwRgIhAP+GnOOpyiHQHeZaftsHqv0EOW4g
9YoRfFysDOPVR2CzAiEA5nOTL2IeBYg3GWKZmRh/j8tdpxcaBBRoRotxQNiUNck=
-----END CERTIFICATE-----
";

    /// What the mock LocalAPI answers and what it has seen.
    struct Mock {
        status: serde_json::Value,
        cert_fails: bool,
        /// The certificate requests, by name.
        certs: Vec<String>,
        /// One sender per open bus: a line to write, or `None` to drop the connection.
        buses: Vec<mpsc::UnboundedSender<Option<String>>>,
    }

    /// A LocalAPI on a Unix socket, each connection on a task of its own, with counters
    /// the tests wait on.
    #[derive(Clone)]
    struct LocalApiMock {
        mock: Arc<Mutex<Mock>>,
        /// The buses opened and the certificates read so far.
        opened: watch::Sender<usize>,
        certs: watch::Sender<usize>,
    }

    fn running(name: &str) -> serde_json::Value {
        serde_json::json!({
            "BackendState": "Running",
            "TailscaleIPs": ["127.0.0.1"],
            "Self": {"ID": "nNode01CNTRL", "DNSName": format!("{name}."), "UserID": 1},
            "User": {"1": {"LoginName": "person@example.com"}},
            "CertDomains": [name],
        })
    }

    fn stopped() -> serde_json::Value {
        serde_json::json!({"BackendState": "Stopped"})
    }

    impl LocalApiMock {
        fn start(dir: &std::path::Path, status: serde_json::Value) -> (Self, LocalApi) {
            let socket = dir.join("tailscaled.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let mock = Self {
                mock: Arc::new(Mutex::new(Mock {
                    status,
                    cert_fails: false,
                    certs: Vec::new(),
                    buses: Vec::new(),
                })),
                opened: watch::channel(0).0,
                certs: watch::channel(0).0,
            };
            let serving = mock.clone();
            tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    tokio::spawn(serving.clone().answer(stream));
                }
            });
            (
                mock,
                LocalApi::new(crate::localapi::Endpoint::Socket(socket)),
            )
        }

        async fn answer(self, mut stream: tokio::net::UnixStream) {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut seen = Vec::new();
            let mut buffer = [0u8; 4096];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => seen.extend_from_slice(&buffer[..n]),
                }
            }
            let request = String::from_utf8_lossy(&seen).into_owned();
            let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
            let (status, body) = if path.starts_with("/localapi/v0/status") {
                let status = self.mock.lock().unwrap().status.clone();
                (200, status.to_string().into_bytes())
            } else if let Some(name) = path.strip_prefix("/localapi/v0/cert/") {
                let name = name.split('?').next().unwrap_or_default().to_owned();
                let fails = {
                    let mut mock = self.mock.lock().unwrap();
                    mock.certs.push(name);
                    mock.cert_fails
                };
                self.certs.send_modify(|n| *n += 1);
                if fails {
                    (500, b"acme: rate limited".to_vec())
                } else {
                    (200, PAIR.as_bytes().to_vec())
                }
            } else if path.starts_with("/localapi/v0/watch-ipn-bus?mask=") {
                let (bus, mut lines) = mpsc::unbounded_channel();
                self.mock.lock().unwrap().buses.push(bus);
                let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                stream.write_all(head.as_bytes()).await.unwrap();
                self.opened.send_modify(|n| *n += 1);
                // A dropped sender ends the answer cleanly; `None` drops the connection
                // mid-answer, as a restarting tailscaled does.
                while let Some(line) = lines.recv().await {
                    let Some(line) = line else { return };
                    let line = format!("{line}\n");
                    let chunk = format!("{:x}\r\n{line}\r\n", line.len());
                    if stream.write_all(chunk.as_bytes()).await.is_err() {
                        return;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                return;
            } else {
                (404, b"not found".to_vec())
            };
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }

        fn set_status(&self, status: serde_json::Value) {
            self.mock.lock().unwrap().status = status;
        }

        /// Writes `line` to every open bus.
        fn notify(&self, line: &str) {
            for bus in &self.mock.lock().unwrap().buses {
                let _ = bus.send(Some(line.to_owned()));
            }
        }

        /// Drops every open bus's connection mid-answer.
        fn drop_buses(&self) {
            for bus in self.mock.lock().unwrap().buses.drain(..) {
                let _ = bus.send(None);
            }
        }

        async fn opened(&self, at_least: usize) {
            let mut opened = self.opened.subscribe();
            within(opened.wait_for(|n| *n >= at_least)).await.unwrap();
        }

        async fn certs_read(&self, at_least: usize) {
            let mut certs = self.certs.subscribe();
            within(certs.wait_for(|n| *n >= at_least)).await.unwrap();
        }
    }

    /// A generous limit for what must happen: these tests never wait on it when they pass.
    async fn within<F: std::future::Future>(f: F) -> F::Output {
        crate::test_support::loopback(Duration::from_secs(5), f).await
    }

    /// Timers that never fire within a test unless the test shortens one.
    fn slow() -> ListenerTimers {
        ListenerTimers {
            backoff_initial: Duration::from_secs(3600),
            backoff_max: Duration::from_secs(3600),
            failed_retry: Duration::from_secs(3600),
            certificate_refresh: Duration::from_secs(3600),
        }
    }

    /// Starts a listener over `api` on an ephemeral port of 127.0.0.1.
    fn listen(api: LocalApi, timers: ListenerTimers) -> (Listener, Incoming, watch::Sender<bool>) {
        let (stop, stopped) = watch::channel(false);
        let (listener, incoming) = Listener::start_with_timers(api, 0, stopped, timers);
        (listener, incoming, stop)
    }

    async fn serving_as(listener: &Listener, name: &str) -> ListenerState {
        let mut state = listener.state.clone();
        within(state.wait_for(|s| matches!(s, ListenerState::Serving { name: n, .. } if n == name)))
            .await
            .unwrap()
            .clone()
    }

    /// A node that starts while the listener waits: one notification moves it to serving at
    /// once, with no poll in between. Every timer is an hour, so only the bus can wake it,
    /// and it does within 500 ms.
    #[tokio::test]
    async fn listener_serves_as_soon_as_the_bus_says_the_node_runs() {
        let dir = tempfile::tempdir().unwrap();
        let (mock, api) = LocalApiMock::start(dir.path(), stopped());
        let (listener, _incoming, stop) = listen(api, slow());
        mock.opened(1).await;
        assert_eq!(
            listener.state(),
            ListenerState::Waiting(Waiting::Backend(BackendState::Stopped))
        );
        mock.set_status(running("node.example.ts.net"));
        mock.notify(r#"{"State":6}"#);
        let mut state = listener.state.clone();
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): IPN bus notification wakes listener within 500 ms
        tokio::time::timeout(
            Duration::from_millis(500),
            state.wait_for(|s| matches!(s, ListenerState::Serving { .. })),
        )
        .await
        .expect("serving within 500 ms of the notification")
        .unwrap();
        let ListenerState::Serving { url, addresses, .. } = listener.state() else {
            unreachable!()
        };
        assert_eq!(url, "https://node.example.ts.net:0/");
        assert_eq!(addresses[0].ip().to_string(), "127.0.0.1");
        // A notification that changes nothing the listener serves reads nothing again.
        mock.notify(r#"{"Version":"1.90.0"}"#);
        stop.send_replace(true);
        let mut state = listener.state.clone();
        within(state.wait_for(|s| *s == ListenerState::Stopped))
            .await
            .unwrap();
        assert_eq!(*mock.certs.borrow(), 1);
    }

    /// The node's name changes while serving: a network map notification rebinds at once,
    /// under the new name with its certificate.
    #[tokio::test]
    async fn listener_rebinds_at_once_when_the_network_map_renames_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let (mock, api) = LocalApiMock::start(dir.path(), running("node.example.ts.net"));
        let (listener, _incoming, _stop) = listen(api, slow());
        serving_as(&listener, "node.example.ts.net").await;
        mock.opened(1).await;
        mock.set_status(running("renamed.example.ts.net"));
        mock.notify(r#"{"NetMap":{"SelfNode":{}}}"#);
        let mut state = listener.state.clone();
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): IPN bus NetMap rename rebinds within 500 ms
        tokio::time::timeout(
            Duration::from_millis(500),
            state.wait_for(|s| s.url() == Some("https://renamed.example.ts.net:0/")),
        )
        .await
        .expect("rebound within 500 ms of the notification")
        .unwrap();
        assert_eq!(
            mock.mock.lock().unwrap().certs,
            ["node.example.ts.net", "renamed.example.ts.net"]
        );
    }

    /// The bus drops mid-answer, as when tailscaled restarts, and the node changes with no
    /// notification: the listener backs off, reopens the bus and reads the full status.
    #[tokio::test]
    async fn listener_reopens_the_bus_and_reads_the_status_after_a_drop() {
        let dir = tempfile::tempdir().unwrap();
        let (mock, api) = LocalApiMock::start(dir.path(), running("node.example.ts.net"));
        let timers = ListenerTimers {
            backoff_initial: Duration::from_millis(20),
            backoff_max: Duration::from_millis(40),
            ..slow()
        };
        let (listener, _incoming, _stop) = listen(api, timers);
        serving_as(&listener, "node.example.ts.net").await;
        mock.opened(1).await;
        mock.set_status(running("renamed.example.ts.net"));
        mock.drop_buses();
        mock.opened(2).await;
        serving_as(&listener, "renamed.example.ts.net").await;
        // A clean end of the bus is reopened in the same way, and the new bus is followed.
        mock.mock.lock().unwrap().buses.clear();
        mock.opened(3).await;
        mock.set_status(stopped());
        mock.notify(r#"{"State":2}"#);
        let mut state = listener.state.clone();
        within(
            state.wait_for(|s| {
                *s == ListenerState::Waiting(Waiting::Backend(BackendState::Stopped))
            }),
        )
        .await
        .unwrap();
    }

    /// A silent bus still reads the certificate pair again on its schedule.
    #[tokio::test]
    async fn listener_reads_the_certificate_again_without_a_notification() {
        let dir = tempfile::tempdir().unwrap();
        let (mock, api) = LocalApiMock::start(dir.path(), running("node.example.ts.net"));
        let timers = ListenerTimers {
            certificate_refresh: Duration::from_millis(50),
            ..slow()
        };
        let (listener, _incoming, _stop) = listen(api, timers);
        serving_as(&listener, "node.example.ts.net").await;
        mock.certs_read(3).await;
        assert_eq!(*mock.opened.borrow(), 1);
        assert!(matches!(listener.state(), ListenerState::Serving { .. }));
    }

    /// A certificate that fails leaves the listener failed, and it tries again on its own
    /// timer with no notification.
    #[tokio::test]
    async fn listener_tries_a_failed_certificate_again_without_a_notification() {
        let dir = tempfile::tempdir().unwrap();
        let (mock, api) = LocalApiMock::start(dir.path(), running("node.example.ts.net"));
        mock.mock.lock().unwrap().cert_fails = true;
        let timers = ListenerTimers {
            failed_retry: Duration::from_millis(50),
            ..slow()
        };
        let (listener, _incoming, _stop) = listen(api, timers);
        let mut state = listener.state.clone();
        within(state.wait_for(|s| matches!(s, ListenerState::Failed(_))))
            .await
            .unwrap();
        mock.certs_read(2).await;
        mock.mock.lock().unwrap().cert_fails = false;
        serving_as(&listener, "node.example.ts.net").await;
    }
}
