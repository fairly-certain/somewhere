//! Live `sw-client/1` `iroh 1.6.0` connection manager and revocation latch for mobile clients.

#[cfg(unix)]
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use iroh::endpoint::{
    ConnectError, Connection, ConnectionError, Endpoint, RecvStream, SendStream, VarInt,
};
use iroh::{EndpointAddr, EndpointId};
use sw_client_core::seat_auth::{ControllerKey, RelayDescriptor};
use sw_client_core::{Core, CoreConfig, ForeignStreamConnector, HostClock};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinSet;

use crate::APP_ERR_REVOKED;
pub use crate::config::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_KEEP_ALIVE_INTERVAL, DEFAULT_MAX_CONCURRENT_BIDI_STREAMS,
    RemoteClientConfig, RemoteError, RemoteRelayPolicy, build_mobile_endpoint, is_public_n0_domain,
    pq_crypto_provider,
};
use crate::connector::{IrohStreamConnector, block_on_handle};
use crate::lifecycle::{
    MobileLifecycleHandle, MobileNetworkEvent, apply_immediate_network_event, run_lifecycle_loop,
};
use crate::tailnet_bind::TailnetBinding;
#[cfg(unix)]
use crate::unix_bridge::UnixSocketRemoteBridge;

/// Shared latch set when `swd` closes or rejects a connection with `APP_ERR_REVOKED`.
#[derive(Debug, Default)]
pub(crate) struct RevocationLatch {
    reason: Mutex<Option<String>>,
}

impl RevocationLatch {
    pub(crate) fn is_revoked(&self) -> bool {
        self.reason
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn reason(&self) -> Option<String> {
        self.reason
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn latch(&self, detail: impl Into<String>) {
        let mut guard = self.reason.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(detail.into());
        }
    }

    pub(crate) fn clear(&self) {
        *self.reason.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// Returns `Some(reason)` if `err` is an application close carrying [`APP_ERR_REVOKED`].
pub(crate) fn revoked_reason_from_conn_error(err: &ConnectionError) -> Option<String> {
    if let ConnectionError::ApplicationClosed(app) = err
        && app.error_code == APP_ERR_REVOKED
    {
        let text = String::from_utf8_lossy(&app.reason).trim().to_owned();
        return Some(if text.is_empty() {
            format!("application error {}", APP_ERR_REVOKED)
        } else {
            text
        });
    }
    None
}

fn revoked_reason_from_connect_error(err: &ConnectError) -> Option<String> {
    match err {
        ConnectError::Connection { source, .. } => revoked_reason_from_conn_error(source),
        _ => None,
    }
}

/// Shared state behind [`IrohClientBridge`] and every [`IrohStreamConnector`] minted from it.
pub(crate) struct BridgeInner {
    endpoint: Endpoint,
    target: RwLock<EndpointAddr>,
    alpn: Vec<u8>,
    conn_slot: AsyncMutex<Option<Connection>>,
    revocation: Arc<RevocationLatch>,
    connect_timeout: Duration,
    lifecycle: MobileLifecycleHandle,
}

impl std::fmt::Debug for BridgeInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeInner")
            .field("endpoint_id", &self.endpoint.id().to_string())
            .field("target", &self.target_addr())
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .field("revoked", &self.revocation.is_revoked())
            .finish_non_exhaustive()
    }
}

impl BridgeInner {
    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub(crate) fn target_addr(&self) -> EndpointAddr {
        self.target
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_target_addr(&self, target: EndpointAddr) {
        *self.target.write().unwrap_or_else(PoisonError::into_inner) = target;
    }

    pub(crate) fn endpoint_label(&self) -> String {
        format!("iroh:{}", self.target_addr().id)
    }

    pub(crate) fn revocation(&self) -> &Arc<RevocationLatch> {
        &self.revocation
    }

    pub(crate) fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Returns the cached live `sw-client/1` QUIC [`Connection`] or dials a fresh 1-RTT
    /// connection, refusing immediately without redialing if revoked.
    pub(crate) async fn connection(&self, timeout: Duration) -> Result<Connection, RemoteError> {
        if let Some(reason) = self.revocation.reason() {
            return Err(RemoteError::Revoked(reason));
        }

        let mut slot = self.conn_slot.lock().await;
        if let Some(existing) = slot.as_ref() {
            match existing.close_reason() {
                None => return Ok(existing.clone()),
                Some(err) => {
                    if let Some(reason) = revoked_reason_from_conn_error(&err) {
                        self.revocation.latch(reason.clone());
                        *slot = None;
                        return Err(RemoteError::Revoked(reason));
                    }
                    *slot = None;
                }
            }
        }

        let target = self.target_addr();
        let dialed = tokio::time::timeout(timeout, self.endpoint.connect(target, &self.alpn))
            .await
            .map_err(|_| RemoteError::TimedOut(timeout))?;

        match dialed {
            Ok(conn) => {
                if let Some(err) = conn.close_reason()
                    && let Some(reason) = revoked_reason_from_conn_error(&err)
                {
                    self.revocation.latch(reason.clone());
                    return Err(RemoteError::Revoked(reason));
                }
                *slot = Some(conn.clone());
                Ok(conn)
            }
            Err(err) => {
                if let Some(reason) = revoked_reason_from_connect_error(&err) {
                    self.revocation.latch(reason.clone());
                    return Err(RemoteError::Revoked(reason));
                }
                Err(RemoteError::Connect(err.to_string()))
            }
        }
    }

    /// Opens a fresh bidirectional QUIC stream on the cached `sw-client/1` connection.
    ///
    /// If the cached connection proved stale before any request bytes were sent, evicts it and
    /// redials once (never redialing on `APP_ERR_REVOKED`).
    pub(crate) async fn open_bi(
        &self,
        timeout: Duration,
    ) -> Result<(Connection, SendStream, RecvStream), RemoteError> {
        let mut attempt = 0u8;
        loop {
            let conn = self.connection(timeout).await?;
            let open_res = tokio::time::timeout(timeout, conn.open_bi())
                .await
                .map_err(|_| RemoteError::TimedOut(timeout))?;
            match open_res {
                Ok((send, recv)) => return Ok((conn, send, recv)),
                Err(err) => {
                    if let Some(reason) = revoked_reason_from_conn_error(&err) {
                        self.revocation.latch(reason.clone());
                        self.evict_matching(conn.stable_id()).await;
                        return Err(RemoteError::Revoked(reason));
                    }
                    self.evict_matching(conn.stable_id()).await;
                    if attempt >= 1 {
                        return Err(RemoteError::StreamOpen(err.to_string()));
                    }
                    attempt += 1;
                }
            }
        }
    }

    async fn evict_matching(&self, stable_id: usize) {
        let mut slot = self.conn_slot.lock().await;
        if slot.as_ref().is_some_and(|c| c.stable_id() == stable_id) {
            *slot = None;
        }
    }

    pub(crate) async fn evict_if_closed(&self) {
        let mut slot = self.conn_slot.lock().await;
        if let Some(conn) = slot.as_ref()
            && let Some(err) = conn.close_reason()
        {
            if let Some(reason) = revoked_reason_from_conn_error(&err) {
                self.revocation.latch(reason);
            }
            *slot = None;
        }
    }

    /// Closes and evicts any currently cached connection (without setting the revocation latch).
    pub(crate) async fn invalidate_connection(&self, reason: &[u8]) {
        let prev = {
            let mut slot = self.conn_slot.lock().await;
            slot.take()
        };
        if let Some(conn) = prev {
            if let Some(err) = conn.close_reason()
                && let Some(revoked) = revoked_reason_from_conn_error(&err)
            {
                self.revocation.latch(revoked);
                return;
            }
            conn.close(VarInt::from_u32(0), reason);
        }
    }
}

/// Async sovereign `iroh 1.6.0` WAN bridge for mobile and non-Tailscale clients.
pub struct IrohClientBridge {
    inner: Arc<BridgeInner>,
    handle: tokio::runtime::Handle,
    stop_tx: watch::Sender<bool>,
    tasks: Mutex<JoinSet<()>>,
    owned_runtime: Option<tokio::runtime::Runtime>,
    binding: Option<TailnetBinding>,
}

impl std::fmt::Debug for IrohClientBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohClientBridge")
            .field("inner", &self.inner)
            .field("owns_runtime", &self.owned_runtime.is_some())
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl IrohClientBridge {
    /// Starts the mobile bridge on the caller's active Tokio runtime.
    pub async fn start_on_current(config: RemoteClientConfig) -> Result<Self, RemoteError> {
        let handle = tokio::runtime::Handle::current();
        Self::start_with_runtime(config, handle, None).await
    }

    /// Starts the mobile bridge with its own dedicated multi-threaded Tokio runtime (for
    /// synchronous Swift/Kotlin/Rust callers that do not run a Tokio runtime themselves).
    pub fn start_owned(config: RemoteClientConfig) -> Result<Self, RemoteError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("sw-client-remote")
            .build()
            .map_err(|e| RemoteError::Runtime(e.to_string()))?;
        let handle = rt.handle().clone();
        let mut bridge = handle.block_on(Self::start_with_runtime(config, handle.clone(), None))?;
        bridge.owned_runtime = Some(rt);
        Ok(bridge)
    }

    /// Starts an owned-runtime bridge to `target` over a sovereign [`RelayDescriptor`]: the
    /// descriptor's URLs become the relay policy (public n0 domains refused) and are added to
    /// the dial address, so a relay-only path works with address lookup cleared, and its
    /// admission token rides every relay handshake.
    pub fn start_owned_with_relay(
        target: EndpointAddr,
        relay: &RelayDescriptor,
    ) -> Result<Self, RemoteError> {
        let config = RemoteClientConfig::new(target).with_relay_descriptor(relay)?;
        let mut config = config;
        if let RemoteRelayPolicy::Custom(urls) = &config.relay_policy {
            for url in urls {
                config.target = config.target.clone().with_relay_url(url.clone());
            }
        }
        Self::start_owned(config)
    }

    async fn start_with_runtime(
        config: RemoteClientConfig,
        handle: tokio::runtime::Handle,
        owned_runtime: Option<tokio::runtime::Runtime>,
    ) -> Result<Self, RemoteError> {
        let endpoint = build_mobile_endpoint(&config).await?;
        let (lifecycle, rx, applied_tx) = MobileLifecycleHandle::channel();
        let inner = Arc::new(BridgeInner {
            endpoint,
            target: RwLock::new(config.target),
            alpn: config.alpn,
            conn_slot: AsyncMutex::new(None),
            revocation: Arc::new(RevocationLatch::default()),
            connect_timeout: config.connect_timeout,
            lifecycle,
        });

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn_on(
            run_lifecycle_loop(
                Arc::clone(&inner),
                rx,
                applied_tx,
                config.network_change_debounce,
                stop_rx,
            ),
            &handle,
        );

        Ok(Self {
            inner,
            handle,
            stop_tx,
            tasks: Mutex::new(tasks),
            owned_runtime,
            binding: None,
        })
    }

    /// Binds every request on every `sw-client/1` stream this bridge's connectors open to a
    /// P-256 controller `key` (`X-Sw-Client-Key-Id`, `X-Sw-Client-Spki`,
    /// `X-Sw-Client-Timestamp`, `X-Sw-Client-Bind-Sig` over the QUIC connection's
    /// `EXPORTER-sw-tailnet-client-v1` keying material, empty context), timestamped by
    /// `clock`. `swd` serves a controller enrolled by its P-256 key, not by this endpoint's
    /// key, only on such bound requests.
    #[must_use]
    pub fn with_tailnet_binding(mut self, key: ControllerKey, clock: Arc<dyn HostClock>) -> Self {
        self.binding = Some(TailnetBinding { key, clock });
        self
    }

    /// The controller key requests are bound to, if any.
    #[must_use]
    pub fn controller_key(&self) -> Option<&ControllerKey> {
        self.binding.as_ref().map(|b| &b.key)
    }

    /// The bound sovereign `iroh` endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        self.inner.endpoint()
    }

    /// This mobile client device's Ed25519 [`EndpointId`].
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.inner.endpoint().id()
    }

    /// Canonical `iroh:<endpoint_id>` device key used when enrolling this device on `swd`.
    #[must_use]
    pub fn device_key(&self) -> String {
        format!("iroh:{}", self.endpoint_id())
    }

    /// Current target daemon [`EndpointAddr`].
    #[must_use]
    pub fn target(&self) -> EndpointAddr {
        self.inner.target_addr()
    }

    /// Updates the target daemon's [`EndpointAddr`] (e.g. after refreshed relay/IP discovery)
    /// and invalidates any stale cached connection.
    pub async fn update_target(&self, target: EndpointAddr) {
        self.inner.set_target_addr(target);
        self.inner.invalidate_connection(b"target updated").await;
    }

    /// Returns `true` once `swd` has closed or refused this device with `APP_ERR_REVOKED`.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.inner.revocation().is_revoked()
    }

    /// Returns the revocation detail recorded from `swd`, if revoked.
    #[must_use]
    pub fn revocation_reason(&self) -> Option<String> {
        self.inner.revocation().reason()
    }

    /// Clears a latched revocation flag (for example after explicit device re-enrolment).
    pub fn clear_revocation(&self) {
        self.inner.revocation().clear();
    }

    /// Returns the Tokio runtime handle driving this bridge.
    #[must_use]
    pub fn runtime_handle(&self) -> &tokio::runtime::Handle {
        &self.handle
    }

    /// Returns the cached live `sw-client/1` QUIC [`Connection`], dialing if needed.
    pub async fn connection(&self, timeout: Duration) -> Result<Connection, RemoteError> {
        self.inner.connection(timeout).await
    }

    /// Opens a fresh `sw-client/1` QUIC bidirectional stream over the cached connection.
    pub async fn open_bi(
        &self,
        timeout: Duration,
    ) -> Result<(Connection, SendStream, RecvStream), RemoteError> {
        self.inner.open_bi(timeout).await
    }

    /// Evicts and closes the cached connection without latching revocation.
    pub async fn invalidate_connection(&self, reason: &[u8]) {
        self.inner.invalidate_connection(reason).await;
    }

    /// Non-blocking native mobile network callback (iOS `NWPathMonitor` / Android
    /// `ConnectivityManager.NetworkCallback`).
    pub fn on_network_change(&self, event: MobileNetworkEvent) {
        self.inner.lifecycle.on_network_change(event);
    }

    /// Immediately applies a mobile network transition and awaits completion of
    /// `endpoint.network_change()` + stale connection invalidation.
    pub async fn trigger_network_change_now(&self, event: MobileNetworkEvent) {
        apply_immediate_network_event(&self.inner, event).await;
        let _ = self.inner.lifecycle.bump_applied();
    }

    /// Returns the non-blocking [`MobileLifecycleHandle`] for wiring into Swift/Kotlin callbacks.
    #[must_use]
    pub fn lifecycle_handle(&self) -> MobileLifecycleHandle {
        self.inner.lifecycle.clone()
    }

    /// Mints a synchronous [`IrohStreamConnector`] implementing both
    /// [`sw_client_core::transport::StreamConnector`] and
    /// [`sw_client_core::transport::ForeignStreamConnector`].
    #[must_use]
    pub fn connector(&self) -> Arc<IrohStreamConnector> {
        Arc::new(IrohStreamConnector::new(
            Arc::clone(&self.inner),
            self.handle.clone(),
            self.binding.clone(),
        ))
    }

    /// Mints a UniFFI [`ForeignStreamConnector`] backed by this bridge, ready for
    /// [`sw_client_core::Core::with_connector`] from Swift or Kotlin hosts.
    #[must_use]
    pub fn foreign_connector(&self) -> Arc<dyn ForeignStreamConnector> {
        self.connector()
    }

    /// Instantiates a runtime-free [`sw_client_core::Core`] wired directly to this bridge's
    /// `sw-client/1` QUIC connector.
    pub fn open_core(&self, config: CoreConfig) -> Result<Arc<Core>, RemoteError> {
        Core::with_transport(config, None, self.connector())
            .map_err(|e| RemoteError::Core(Box::new(e)))
    }

    /// Binds a `0600` app-sandbox Unix domain socket inside a `0700` directory forwarding
    /// local connections onto `sw-client/1` QUIC bi-streams so unmodified `sw-client-core`
    /// socket callers can talk to remote `swd`.
    #[cfg(unix)]
    pub async fn bind_unix_bridge(
        &self,
        socket_path: impl AsRef<Path>,
    ) -> Result<UnixSocketRemoteBridge, RemoteError> {
        UnixSocketRemoteBridge::bind(
            socket_path.as_ref(),
            Arc::clone(&self.inner),
            self.handle.clone(),
        )
        .await
    }

    /// Synchronous wrapper around [`Self::bind_unix_bridge`] for Swift/Kotlin/FFI callers
    /// that started this bridge with [`Self::start_owned`].
    #[cfg(unix)]
    pub fn bind_unix_bridge_blocking(
        &self,
        socket_path: impl AsRef<Path>,
    ) -> Result<UnixSocketRemoteBridge, RemoteError> {
        block_on_handle(&self.handle, self.bind_unix_bridge(socket_path))
    }

    /// Gracefully stops background lifecycle tasks, closes cached connections, and shuts down
    /// the sovereign `iroh` endpoint.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        self.inner
            .invalidate_connection(b"mobile bridge shutdown")
            .await;
        let mut tasks = {
            let mut guard = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        self.inner.endpoint().close().await;
        if let Some(rt) = self.owned_runtime.take() {
            rt.shutdown_background();
        }
    }
}

impl Drop for IrohClientBridge {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Ok(mut guard) = self.tasks.lock() {
            guard.abort_all();
        }
        if let Some(rt) = self.owned_runtime.take() {
            rt.shutdown_background();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_latch_latches_and_clears() {
        let latch = RevocationLatch::default();
        assert!(!latch.is_revoked());
        latch.latch("client device revoked: dev_1");
        assert!(latch.is_revoked());
        assert_eq!(
            latch.reason().as_deref(),
            Some("client device revoked: dev_1")
        );
        latch.clear();
        assert!(!latch.is_revoked());
    }
}
