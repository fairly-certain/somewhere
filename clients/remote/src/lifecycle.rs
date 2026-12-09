//! Native mobile network lifecycle handling (iOS `NWPathMonitor` and Android
//! `ConnectivityManager.NetworkCallback`) without relying on `netwatch` on Android.
//!
//! Callers invoke [`MobileLifecycleHandle::on_network_change`] synchronously from platform
//! network callbacks. Events are debounced over a configurable trailing window using
//! [`tokio::time::timeout`] and drive `endpoint.network_change().await` plus stale-connection
//! invalidation on interface switches or connectivity loss.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::endpoint::BridgeInner;

/// Default trailing-edge debounce window for bursts of mobile OS network callbacks.
pub const DEFAULT_NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_millis(150);

/// Maximum coalesced events before forcing a flush during continuous flapping.
const MAX_COALESCE_BATCH: usize = 32;

/// Native mobile network path transitions reported by iOS `NWPathMonitor` or Android
/// `ConnectivityManager.NetworkCallback`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobileNetworkEvent {
    /// iOS `NWPathMonitor`: satisfied path over Wi-Fi.
    SatisfiedWifi,
    /// iOS `NWPathMonitor`: satisfied path over Cellular.
    SatisfiedCellular,
    /// iOS `NWPathMonitor`: path unsatisfied / offline.
    Unsatisfied,
    /// Android `ConnectivityManager.NetworkCallback::onAvailable`.
    AndroidOnAvailable,
    /// Android `ConnectivityManager.NetworkCallback::onLost`.
    AndroidOnLost,
    /// Android `ConnectivityManager.NetworkCallback::onCapabilitiesChanged`.
    AndroidOnCapabilitiesChanged,
}

impl MobileNetworkEvent {
    /// Returns `true` when the event indicates an online / usable network path.
    #[must_use]
    pub const fn is_online(self) -> bool {
        match self {
            Self::SatisfiedWifi
            | Self::SatisfiedCellular
            | Self::AndroidOnAvailable
            | Self::AndroidOnCapabilitiesChanged => true,
            Self::Unsatisfied | Self::AndroidOnLost => false,
        }
    }

    /// Coarse transport family used to detect interface handoffs (e.g. Wi-Fi <-> Cellular).
    #[must_use]
    const fn transport_family(self) -> TransportFamily {
        match self {
            Self::SatisfiedWifi => TransportFamily::Wifi,
            Self::SatisfiedCellular => TransportFamily::Cellular,
            Self::Unsatisfied | Self::AndroidOnLost => TransportFamily::Offline,
            Self::AndroidOnAvailable | Self::AndroidOnCapabilitiesChanged => {
                TransportFamily::AndroidOnline
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportFamily {
    Unknown,
    Offline,
    Wifi,
    Cellular,
    AndroidOnline,
}

/// Non-blocking handle for feeding native mobile network events into the bridge's debounced
/// network-change coordinator.
#[derive(Debug, Clone)]
pub struct MobileLifecycleHandle {
    tx: mpsc::UnboundedSender<MobileNetworkEvent>,
    received: Arc<AtomicU64>,
    applied_tx: Arc<watch::Sender<u64>>,
}

impl MobileLifecycleHandle {
    pub(crate) fn channel() -> (
        Self,
        mpsc::UnboundedReceiver<MobileNetworkEvent>,
        Arc<watch::Sender<u64>>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (applied_tx, _) = watch::channel(0u64);
        let applied_tx = Arc::new(applied_tx);
        let handle = Self {
            tx,
            received: Arc::new(AtomicU64::new(0)),
            applied_tx: Arc::clone(&applied_tx),
        };
        (handle, rx, applied_tx)
    }

    /// Synchronously enqueues a native mobile network callback event (safe to call from
    /// Swift `NWPathMonitor` or Kotlin `ConnectivityManager.NetworkCallback` threads).
    pub fn on_network_change(&self, event: MobileNetworkEvent) {
        self.received.fetch_add(1, Ordering::SeqCst);
        let _ = self.tx.send(event);
    }

    /// Total number of raw network events submitted so far.
    #[must_use]
    pub fn events_received(&self) -> u64 {
        self.received.load(Ordering::SeqCst)
    }

    /// Monotonic count of debounced network transitions fully applied to the endpoint.
    #[must_use]
    pub fn applied_generation(&self) -> u64 {
        *self.applied_tx.borrow()
    }

    /// Waits until at least `target_generation` debounced network transitions have been applied.
    pub async fn wait_applied(&self, target_generation: u64) {
        let mut rx = self.applied_tx.subscribe();
        let _ = rx.wait_for(|count| *count >= target_generation).await;
    }

    pub(crate) fn bump_applied(&self) -> u64 {
        let next = self.applied_generation().saturating_add(1);
        let _ = self.applied_tx.send(next);
        next
    }
}

/// Applies a single coalesced [`MobileNetworkEvent`] to `inner`.
async fn apply_network_event(
    inner: &BridgeInner,
    event: MobileNetworkEvent,
    previous_family: &mut TransportFamily,
) {
    let next_family = event.transport_family();
    if !event.is_online() {
        tracing::info!(
            ?event,
            "mobile network lost; invalidating cached connection"
        );
        inner.invalidate_connection(b"mobile network lost").await;
        *previous_family = next_family;
        return;
    }

    let interface_changed = *previous_family != TransportFamily::Unknown
        && (*previous_family != next_family || next_family == TransportFamily::AndroidOnline);
    tracing::info!(
        ?event,
        interface_changed,
        "mobile network path changed; triggering iroh endpoint rebind"
    );

    inner.endpoint().network_change().await;

    if interface_changed {
        // On Wi-Fi <-> Cellular handoff, offline recovery, or Android network callbacks,
        // proactively drop the cached connection handle so the next stream dials cleanly
        // over the newly rebound path (preserving revocation latch state).
        inner
            .invalidate_connection(b"mobile network interface switched")
            .await;
    } else {
        // Even on same-family callbacks, evict any connection that already closed.
        inner.evict_if_closed().await;
    }

    *previous_family = next_family;
}

/// Runs the debounced mobile network lifecycle loop until `stop` becomes `true` or `rx` closes.
pub(crate) async fn run_lifecycle_loop(
    inner: Arc<BridgeInner>,
    mut rx: mpsc::UnboundedReceiver<MobileNetworkEvent>,
    applied_tx: Arc<watch::Sender<u64>>,
    debounce: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut previous_family = TransportFamily::Unknown;
    loop {
        let first = tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            ev = rx.recv() => match ev {
                Some(ev) => ev,
                None => break,
            },
        };

        let mut latest = first;
        if !debounce.is_zero() {
            for _ in 0..MAX_COALESCE_BATCH {
                tokio::select! {
                    _ = stop.wait_for(|s| *s) => return,
                    res = tokio::time::timeout(debounce, rx.recv()) => match res {
                        Ok(Some(newer)) => latest = newer,
                        Ok(None) => break,
                        Err(_) => break,
                    },
                }
            }
        }

        apply_network_event(&inner, latest, &mut previous_family).await;
        let next = (*applied_tx.borrow()).saturating_add(1);
        let _ = applied_tx.send(next);
    }
}

/// Immediately applies `event` without waiting for the debounce window (used by explicit
/// `trigger_network_change_now` calls and deterministic tests).
pub(crate) async fn apply_immediate_network_event(inner: &BridgeInner, event: MobileNetworkEvent) {
    let mut previous = if event.is_online() {
        // Force a fresh connection on explicit immediate network-change triggers.
        TransportFamily::Offline
    } else {
        TransportFamily::Unknown
    };
    apply_network_event(inner, event, &mut previous).await;
}
