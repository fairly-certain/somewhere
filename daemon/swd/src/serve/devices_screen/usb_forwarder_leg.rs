//! Shared monotonic idle deadline, atomic forwarding metrics, and per-leg forwarding loop
//! for [`super::usb_forwarder`].

use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::usb_forwarder::{ExpiryHook, accept_or_rebind_client};

/// Maximum IPv4/IPv6 UDP payload size; allocated once per leg outside the hot loop.
const MAX_UDP_DATAGRAM_BYTES: usize = 65_535;

/// Shared monotonic idle deadline driven by authorised packet activity across both UDP legs.
///
/// Only authorised packets whose send succeeded call [`Self::refresh`]. A single pinned
/// [`Self::wait_until_expired`] future per leg keeps its exact deadline untouched across
/// unauthorised packets and failed sends, and re-arms the full `idle_timeout` on both legs
/// whenever either leg records a successful refresh.
#[derive(Debug)]
pub(super) struct SharedDeadline {
    idle_timeout: Duration,
    activity_tx: watch::Sender<u64>,
}

impl SharedDeadline {
    pub(super) fn new(idle_timeout: Duration) -> Self {
        let idle_timeout = idle_timeout.max(Duration::from_millis(1));
        let (activity_tx, _rx) = watch::channel(0u64);
        Self {
            idle_timeout,
            activity_tx,
        }
    }

    #[cfg(test)]
    pub(super) fn refresh_count(&self) -> u64 {
        *self.activity_tx.borrow()
    }

    pub(super) fn refresh(&self) {
        self.activity_tx
            .send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    async fn wait_until_expired(&self) {
        let mut rx = self.activity_tx.subscribe();
        loop {
            let _ = *rx.borrow_and_update();
            match tokio::time::timeout(self.idle_timeout, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) | Err(_) => return,
            }
        }
    }
}

/// Atomic forwarding-error and drop counters exposed on [`super::usb_forwarder::UsbScreenBridge`].
#[derive(Debug, Default)]
pub(super) struct BridgeMetrics {
    pub(super) upstream_send_errors: AtomicU64,
    pub(super) downstream_send_errors: AtomicU64,
    pub(super) upstream_recv_errors: AtomicU64,
    pub(super) downstream_recv_errors: AtomicU64,
    pub(super) dropped_unauthorised: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct BridgeMetricsSnapshot {
    pub(super) upstream_send_errors: u64,
    pub(super) downstream_send_errors: u64,
    pub(super) upstream_recv_errors: u64,
    pub(super) downstream_recv_errors: u64,
    pub(super) dropped_unauthorised: u64,
}

impl BridgeMetrics {
    pub(super) fn snapshot(&self) -> BridgeMetricsSnapshot {
        BridgeMetricsSnapshot {
            upstream_send_errors: self.upstream_send_errors.load(Ordering::Acquire),
            downstream_send_errors: self.downstream_send_errors.load(Ordering::Acquire),
            upstream_recv_errors: self.upstream_recv_errors.load(Ordering::Acquire),
            downstream_recv_errors: self.downstream_recv_errors.load(Ordering::Acquire),
            dropped_unauthorised: self.dropped_unauthorised.load(Ordering::Acquire),
        }
    }

    pub(super) fn has_errors(&self) -> bool {
        let s = self.snapshot();
        s.upstream_send_errors > 0
            || s.downstream_send_errors > 0
            || s.upstream_recv_errors > 0
            || s.downstream_recv_errors > 0
            || s.dropped_unauthorised > 0
    }
}

pub(super) trait LegIo: Send + 'static {
    fn recv_downstream<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a;
    fn send_upstream<'a>(
        &'a self,
        data: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
    fn recv_upstream<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
    fn send_downstream<'a>(
        &'a self,
        data: &'a [u8],
        target: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

pub(super) struct UdpLegIo {
    pub(super) downstream: UdpSocket,
    pub(super) upstream: UdpSocket,
}

impl LegIo for UdpLegIo {
    fn recv_downstream<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a {
        self.downstream.recv_from(buf)
    }

    fn send_upstream<'a>(
        &'a self,
        data: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.upstream.send(data)
    }

    fn recv_upstream<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.upstream.recv(buf)
    }

    fn send_downstream<'a>(
        &'a self,
        data: &'a [u8],
        target: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.downstream.send_to(data, target)
    }
}

pub(super) struct LegParams<I> {
    pub(super) leg: &'static str,
    pub(super) io: I,
    pub(super) expected_client_ip: std::net::IpAddr,
    pub(super) deadline: Arc<SharedDeadline>,
    pub(super) metrics: Arc<BridgeMetrics>,
    pub(super) shutdown_tx: watch::Sender<bool>,
    pub(super) shutdown_rx: watch::Receiver<bool>,
    pub(super) expiry_hook: Option<ExpiryHook>,
}

enum LegEvent {
    Shutdown,
    DeadlineElapsed,
    Downstream(io::Result<(usize, SocketAddr)>),
    Upstream(io::Result<usize>),
}

struct LegGuard {
    shutdown_tx: watch::Sender<bool>,
    expiry_hook: Option<ExpiryHook>,
}

impl Drop for LegGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(hook) = self.expiry_hook.take() {
            hook.remove_if_current();
        }
    }
}

fn is_transient_udp_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
    )
}

enum SendOutcome {
    Completed(io::Result<usize>),
    Shutdown,
    Expired,
}

async fn await_cancellable_send<F, D>(
    mut send_fut: F,
    shutdown_rx: &mut watch::Receiver<bool>,
    idle_expired: &mut D,
) -> SendOutcome
where
    F: Future<Output = io::Result<usize>> + Unpin,
    D: Future<Output = ()> + Unpin,
{
    tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|&stop| stop) => SendOutcome::Shutdown,
        () = idle_expired => SendOutcome::Expired,
        res = &mut send_fut => SendOutcome::Completed(res),
    }
}

pub(super) async fn run_leg<I: LegIo>(mut params: LegParams<I>) {
    let _guard = LegGuard {
        shutdown_tx: params.shutdown_tx.clone(),
        expiry_hook: params.expiry_hook.take(),
    };
    let mut down_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut up_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut pinned: Option<SocketAddr> = None;
    let mut prefer_up = false;
    let mut idle_expired = std::pin::pin!(params.deadline.wait_until_expired());

    loop {
        let event = if prefer_up {
            tokio::select! {
                biased;
                _ = params.shutdown_rx.wait_for(|&stop| stop) => LegEvent::Shutdown,
                () = &mut idle_expired => LegEvent::DeadlineElapsed,
                res = params.io.recv_upstream(&mut up_buf) => LegEvent::Upstream(res),
                res = params.io.recv_downstream(&mut down_buf) => LegEvent::Downstream(res),
            }
        } else {
            tokio::select! {
                biased;
                _ = params.shutdown_rx.wait_for(|&stop| stop) => LegEvent::Shutdown,
                () = &mut idle_expired => LegEvent::DeadlineElapsed,
                res = params.io.recv_downstream(&mut down_buf) => LegEvent::Downstream(res),
                res = params.io.recv_upstream(&mut up_buf) => LegEvent::Upstream(res),
            }
        };

        match event {
            LegEvent::Shutdown => break,
            LegEvent::DeadlineElapsed => {
                let _ = params.shutdown_tx.send(true);
                break;
            }
            LegEvent::Downstream(Ok((n, src))) => {
                prefer_up = true;
                if !accept_or_rebind_client(params.expected_client_ip, &mut pinned, src) {
                    params
                        .metrics
                        .dropped_unauthorised
                        .fetch_add(1, Ordering::AcqRel);
                    tracing::trace!(leg = params.leg, %src, "usb_forwarder: dropped disallowed downstream packet");
                    continue;
                }
                match await_cancellable_send(
                    std::pin::pin!(params.io.send_upstream(&down_buf[..n])),
                    &mut params.shutdown_rx,
                    &mut idle_expired,
                )
                .await
                {
                    SendOutcome::Shutdown => break,
                    SendOutcome::Expired => {
                        let _ = params.shutdown_tx.send(true);
                        break;
                    }
                    SendOutcome::Completed(Ok(_)) => params.deadline.refresh(),
                    SendOutcome::Completed(Err(error)) => {
                        params
                            .metrics
                            .upstream_send_errors
                            .fetch_add(1, Ordering::AcqRel);
                        tracing::debug!(leg = params.leg, %error, "usb_forwarder: upstream send failed");
                    }
                }
            }
            LegEvent::Downstream(Err(error)) => {
                prefer_up = true;
                params
                    .metrics
                    .downstream_recv_errors
                    .fetch_add(1, Ordering::AcqRel);
                if is_transient_udp_error(error.kind()) {
                    continue;
                }
                tracing::debug!(leg = params.leg, %error, "usb_forwarder: downstream recv failed");
                let _ = params.shutdown_tx.send(true);
                break;
            }
            LegEvent::Upstream(Ok(n)) => {
                prefer_up = false;
                let Some(client) = pinned else {
                    continue;
                };
                match await_cancellable_send(
                    std::pin::pin!(params.io.send_downstream(&up_buf[..n], client)),
                    &mut params.shutdown_rx,
                    &mut idle_expired,
                )
                .await
                {
                    SendOutcome::Shutdown => break,
                    SendOutcome::Expired => {
                        let _ = params.shutdown_tx.send(true);
                        break;
                    }
                    SendOutcome::Completed(Ok(_)) => params.deadline.refresh(),
                    SendOutcome::Completed(Err(error)) => {
                        params
                            .metrics
                            .downstream_send_errors
                            .fetch_add(1, Ordering::AcqRel);
                        tracing::debug!(leg = params.leg, %error, "usb_forwarder: downstream send failed");
                    }
                }
            }
            LegEvent::Upstream(Err(error)) => {
                prefer_up = false;
                params
                    .metrics
                    .upstream_recv_errors
                    .fetch_add(1, Ordering::AcqRel);
                if is_transient_udp_error(error.kind()) {
                    continue;
                }
                tracing::debug!(leg = params.leg, %error, "usb_forwarder: upstream recv failed");
                let _ = params.shutdown_tx.send(true);
                break;
            }
        }
    }
}
