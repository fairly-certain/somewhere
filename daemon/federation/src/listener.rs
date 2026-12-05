//! The tailnet listener (rust-r2.md, "forge-federation"): HTTPS on the host node's tailnet
//! addresses at `fleet.port`, with the node's MagicDNS certificate from the LocalAPI. The
//! listener's lifecycle is explicit, [`ListenerState`], and one task drives it from the
//! LocalAPI's status, so the listener follows `tailscaled` rather than the addresses it had
//! when the daemon started:
//!
//! - `Waiting` while the LocalAPI does not answer, the node does not run, has no tailnet
//!   address, or its tailnet issues no certificate; the task asks again every 2 s.
//! - `Serving` once it bound every address and holds the certificate; it reads the status
//!   every 30 s, and the certificate pair every 12 hours so a renewal is served.
//! - Back to `Waiting` when the node stops running, and through a rebind when its addresses
//!   or name change.
//! - `Failed` when a bind or the certificate fails; it tries again after 30 s.
//! - `Stopped` once the daemon exits.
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

use crate::localapi::{BackendState, LocalApi, LocalApiError, Status};
use crate::tls::{Certificates, certified};

/// How often the task reads the status while waiting and while serving, how long it waits
/// after a failure, and how often it reads the certificate pair again while serving.
const WAITING_POLL: Duration = Duration::from_secs(2);
const SERVING_POLL: Duration = Duration::from_secs(30);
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
    _lifecycle: Option<Arc<Mutex<JoinSet<()>>>>,
}

impl Listener {
    /// A listener that never serves: the daemon runs without `--tailnet`.
    pub fn off() -> Self {
        let (_, state) = watch::channel(ListenerState::Off);
        Self {
            state,
            _lifecycle: None,
        }
    }

    /// Starts the lifecycle task over `api` at `port` until `stop` turns true, and answers
    /// the listener and the connections it accepts.
    pub fn start(api: LocalApi, port: u16, stop: watch::Receiver<bool>) -> (Self, Incoming) {
        let (state_tx, state) = watch::channel(ListenerState::Waiting(Waiting::Starting));
        let (sender, receiver) = mpsc::channel(64);
        let mut tasks = JoinSet::new();
        tasks.spawn(lifecycle(api, port, state_tx, sender, stop));
        let lifecycle = Arc::new(Mutex::new(tasks));
        (
            Self {
                state,
                _lifecycle: Some(lifecycle.clone()),
            },
            Incoming {
                receiver,
                _lifecycle: lifecycle,
            },
        )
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
    since_refresh: Duration,
}

impl Bound {
    fn close(mut self) {
        self.accepts.abort_all();
    }
}

async fn lifecycle(
    api: LocalApi,
    port: u16,
    state: watch::Sender<ListenerState>,
    sender: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
    mut stop: watch::Receiver<bool>,
) {
    let certificates = Arc::new(Certificates::default());
    let mut bound: Option<Bound> = None;
    let mut last_pause = Duration::ZERO;
    loop {
        let observed = api.status(false).await;
        let current = state.borrow().clone();
        match next(&current, &observed, port) {
            Next::Keep => {
                if let Some(b) = bound.as_mut() {
                    b.since_refresh = b.since_refresh.saturating_add(last_pause);
                    if b.since_refresh >= CERTIFICATE_REFRESH {
                        match fetch(&api, &b.name, &certificates).await {
                            Ok(()) => b.since_refresh = Duration::ZERO,
                            Err(error) => {
                                tracing::warn!(%error, "the tailnet certificate was not read again; the listener serves the one it holds");
                            }
                        }
                    }
                }
            }
            Next::UpdateHealth(health_warnings) => {
                if let ListenerState::Serving {
                    url,
                    name,
                    addresses,
                    ..
                } = current
                {
                    state.send_replace(ListenerState::Serving {
                        url,
                        name,
                        addresses,
                        health_warnings,
                    });
                }
                if let Some(b) = bound.as_mut() {
                    b.since_refresh = b.since_refresh.saturating_add(last_pause);
                    if b.since_refresh >= CERTIFICATE_REFRESH {
                        match fetch(&api, &b.name, &certificates).await {
                            Ok(()) => b.since_refresh = Duration::ZERO,
                            Err(error) => {
                                tracing::warn!(%error, "the tailnet certificate was not read again; the listener serves the one it holds");
                            }
                        }
                    }
                }
            }
            Next::Wait(reason) => {
                if let Some(b) = bound.take() {
                    b.close();
                }
                if current != ListenerState::Waiting(reason.clone()) {
                    tracing::info!(reason = %reason, "tailnet.listener: waiting");
                    state.send_replace(ListenerState::Waiting(reason));
                }
            }
            Next::Bind {
                name,
                addresses,
                health_warnings,
            } => {
                if let Some(b) = bound.take() {
                    b.close();
                }
                match bind(&api, &name, &addresses, &certificates, &sender).await {
                    Ok(accepts) => {
                        let url = format!("https://{name}:{port}/");
                        tracing::info!(%url, addresses = ?addresses, "tailnet.listener: serving");
                        bound = Some(Bound {
                            accepts,
                            name: name.clone(),
                            since_refresh: Duration::ZERO,
                        });
                        state.send_replace(ListenerState::Serving {
                            url,
                            name,
                            addresses,
                            health_warnings,
                        });
                    }
                    Err(reason) => {
                        tracing::warn!(%reason, "tailnet.listener: failed");
                        state.send_replace(ListenerState::Failed(reason));
                    }
                }
            }
        }
        let pause = match &*state.borrow() {
            ListenerState::Serving { .. } => SERVING_POLL,
            ListenerState::Failed(_) => FAILED_RETRY,
            _ => WAITING_POLL,
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the tailnet listener polls Tailscale's status on tokio's timer"
        )]
        let sleep = tokio::time::sleep(pause);
        tokio::select! {
            _ = sleep => last_pause = pause,
            _ = stop.wait_for(|s| *s) => break,
        }
    }
    if let Some(b) = bound.take() {
        b.close();
    }
    state.send_replace(ListenerState::Stopped);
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
}
