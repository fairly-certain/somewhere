//! Phase 3A session-scoped local UDP forwarder on IPv4 link-local (`169.254.0.0/16`)
//! USB-C NCM interfaces (for example macOS `en7`).
//!
//! When an enrolled client device (such as an iPad over USB-C) views a remote host through
//! this daemon under `viewer_dials_host`, the host's `ScreenShareAnswer` typically carries
//! RFC 1918 LAN candidates (for example `192.168.0.65`) that the client cannot route over its
//! link-local USB-C interface. [`UsbScreenBridge`] binds two distinct ephemeral UDP ports on
//! the verified client-facing `169.254.x.x` interface (`vo` control and `vi` media) and
//! forwards datagrams to the validated same-host private LAN `SocketAddr` pair on the remote
//! host without inspecting or modifying QUIC payloads, preserving end-to-end TLS 1.3 mutual
//! pinning and `MAGIC_BIND` (which `plugged-in` carries inside encrypted QUIC streams).
//!
//! Security invariants (zero open UDP relay):
//! - Bridges attach only for an authenticated enrolled client device
//!   (`owner_client_device_id.is_some()`) whose control-plane connection arrived from a usable
//!   RFC 3927 §2.1 IPv4 link-local address (`expected_client_ip`).
//! - Downstream accepts only packets from `expected_client_ip` with a non-zero port (same-IP
//!   port rebinding allowed; packets from any other IP are dropped and counted without
//!   extending the idle deadline).
//! - Upstream endpoints must both be eligible private LAN addresses (RFC 1918 IPv4 matching
//!   an active local LAN subnet, or IPv6 ULA `fc00::/7`; never global IPv6 unicast), sharing
//!   the exact same host IP on distinct ports; each upstream socket calls `.connect(target)`.
//! - A shared monotonic absolute deadline extends only after an authorised packet is sent
//!   successfully. Natural expiry removes the registry entry conditionally by generation.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::super::devices::Coordinator;
use super::super::devices_agent::{ViewedScreenLink, locked};
#[cfg(test)]
use super::usb_forwarder_leg::BridgeMetricsSnapshot;
use super::usb_forwarder_leg::{BridgeMetrics, LegParams, SharedDeadline, UdpLegIo, run_leg};
use super::usb_forwarder_net::{
    DiscoveredInterfaces, VerifiedClientNet, build_upstream_lan_policy,
    inject_usb_bridge_candidates, is_eligible_upstream_lan_ip, is_usable_link_local_v4,
    resolve_client_link_local, select_direct_lan_pair, select_link_local_candidates_with_policy,
};
use super::usb_forwarder_sys::{
    BridgeBufferStats, LegRole, discover_local_interfaces, tune_udp_socket,
};

/// Default inactivity timeout before an idle USB link-local UDP bridge closes itself.
pub(super) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

fn is_allowed_downstream_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_usable_link_local_v4(v4) || (cfg!(test) && v4.is_loopback()),
        IpAddr::V6(_) => false,
    }
}

fn is_allowed_remote_target(ip: IpAddr) -> bool {
    is_eligible_upstream_lan_ip(ip) || (cfg!(test) && ip.is_loopback())
}

/// Enforces strict authenticated downstream pinning: accepts only `expected_client_ip` with a
/// usable downstream address and non-zero port, permitting port rebinding solely for that
/// exact verified IP.
pub(super) fn accept_or_rebind_client(
    expected_client_ip: IpAddr,
    pinned: &mut Option<SocketAddr>,
    src: SocketAddr,
) -> bool {
    if src.port() == 0 || !is_allowed_downstream_peer(src.ip()) || src.ip() != expected_client_ip {
        return false;
    }
    match *pinned {
        None => {
            *pinned = Some(src);
            true
        }
        Some(current) if current.ip() == expected_client_ip => {
            *pinned = Some(src);
            true
        }
        Some(_) => false,
    }
}

/// Weak back-reference allowing natural leg exit/expiry to evict only its own generation.
#[derive(Debug, Clone)]
pub(super) struct ExpiryHook {
    bridges: Weak<Mutex<BTreeMap<String, RegistryEntry>>>,
    session_id: String,
    generation: u64,
}

impl ExpiryHook {
    pub(super) fn remove_if_current(&self) {
        let Some(map_arc) = self.bridges.upgrade() else {
            return;
        };
        let removed = {
            let mut map = locked(&map_arc);
            match map.get(&self.session_id) {
                Some(entry) if entry.generation == self.generation => map.remove(&self.session_id),
                _ => None,
            }
        };
        if let Some(entry) = removed {
            entry.bridge.signal_shutdown();
        }
    }
}

/// A live session-scoped dual-leg (`vo` control + `vi` media) UDP forwarder.
#[derive(Debug)]
pub(super) struct UsbScreenBridge {
    generation: u64,
    local_ctrl_addr: SocketAddr,
    local_media_addr: SocketAddr,
    buffer_stats: BridgeBufferStats,
    metrics: Arc<BridgeMetrics>,
    shutdown: watch::Sender<bool>,
    cancelled: AtomicBool,
    tasks: Mutex<JoinSet<()>>,
}

impl UsbScreenBridge {
    /// Binds two distinct ephemeral UDP sockets on `local_ll_ip` and two upstream sockets
    /// connected to `remote_ctrl` and `remote_media`, pinning downstream strictly to
    /// `expected_client_ip`.
    #[cfg(test)]
    pub(super) async fn spawn(
        local_ll_ip: Ipv4Addr,
        expected_client_ip: Ipv4Addr,
        remote_ctrl: SocketAddr,
        remote_media: SocketAddr,
        idle_timeout: Duration,
    ) -> io::Result<Self> {
        Self::spawn_inner(
            local_ll_ip,
            expected_client_ip,
            remote_ctrl,
            remote_media,
            idle_timeout,
            0,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_inner(
        local_ll_ip: Ipv4Addr,
        expected_client_ip: Ipv4Addr,
        remote_ctrl: SocketAddr,
        remote_media: SocketAddr,
        idle_timeout: Duration,
        generation: u64,
        expiry_hook: Option<ExpiryHook>,
        allow_same_loopback_for_test: bool,
    ) -> io::Result<Self> {
        let local_ok = if allow_same_loopback_for_test {
            is_allowed_downstream_peer(IpAddr::V4(local_ll_ip))
                && is_allowed_downstream_peer(IpAddr::V4(expected_client_ip))
        } else {
            is_usable_link_local_v4(local_ll_ip)
                && is_usable_link_local_v4(expected_client_ip)
                && local_ll_ip != expected_client_ip
        };
        if !local_ok {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "USB bridge requires usable, distinct link-local local and expected client IPs",
            ));
        }
        if remote_ctrl.port() == 0
            || remote_media.port() == 0
            || remote_ctrl.port() == remote_media.port()
            || remote_ctrl.ip() != remote_media.ip()
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "USB bridge requires distinct non-zero remote ports sharing one LAN host IP",
            ));
        }
        if !is_allowed_remote_target(remote_ctrl.ip())
            || !is_allowed_remote_target(remote_media.ip())
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "USB bridge remote endpoint must be an eligible private LAN address",
            ));
        }
        if idle_timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "USB bridge idle_timeout must be non-zero",
            ));
        }

        let bind_down = SocketAddr::new(IpAddr::V4(local_ll_ip), 0);
        let down_ctrl = UdpSocket::bind(bind_down).await?;
        let down_media = UdpSocket::bind(bind_down).await?;
        let local_ctrl_addr = down_ctrl.local_addr()?;
        let local_media_addr = down_media.local_addr()?;
        if local_ctrl_addr == local_media_addr {
            return Err(io::Error::new(
                ErrorKind::AddrInUse,
                "USB bridge control and media listeners collided on the same address",
            ));
        }

        let up_ctrl = bind_connected_upstream(remote_ctrl).await?;
        let up_media = bind_connected_upstream(remote_media).await?;
        let buffer_stats = BridgeBufferStats {
            down_ctrl: tune_udp_socket(&down_ctrl, LegRole::Control),
            up_ctrl: tune_udp_socket(&up_ctrl, LegRole::Control),
            down_media: tune_udp_socket(&down_media, LegRole::Media),
            up_media: tune_udp_socket(&up_media, LegRole::Media),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let deadline = Arc::new(SharedDeadline::new(idle_timeout));
        let metrics = Arc::new(BridgeMetrics::default());
        let expected_ip = IpAddr::V4(expected_client_ip);
        let mut tasks = JoinSet::new();

        tasks.spawn(run_leg(LegParams {
            leg: "vo",
            io: UdpLegIo {
                downstream: down_ctrl,
                upstream: up_ctrl,
            },
            expected_client_ip: expected_ip,
            deadline: deadline.clone(),
            metrics: metrics.clone(),
            shutdown_tx: shutdown_tx.clone(),
            shutdown_rx: shutdown_rx.clone(),
            expiry_hook: expiry_hook.clone(),
        }));
        tasks.spawn(run_leg(LegParams {
            leg: "vi",
            io: UdpLegIo {
                downstream: down_media,
                upstream: up_media,
            },
            expected_client_ip: expected_ip,
            deadline,
            metrics: metrics.clone(),
            shutdown_tx: shutdown_tx.clone(),
            shutdown_rx,
            expiry_hook,
        }));

        Ok(Self {
            generation,
            local_ctrl_addr,
            local_media_addr,
            buffer_stats,
            metrics,
            shutdown: shutdown_tx,
            cancelled: AtomicBool::new(false),
            tasks: Mutex::new(tasks),
        })
    }

    pub(super) fn local_ctrl_addr(&self) -> SocketAddr {
        self.local_ctrl_addr
    }

    pub(super) fn local_media_addr(&self) -> SocketAddr {
        self.local_media_addr
    }

    pub(super) fn buffer_stats(&self) -> BridgeBufferStats {
        self.buffer_stats
    }

    #[cfg(test)]
    pub(super) fn metrics(&self) -> BridgeMetricsSnapshot {
        self.metrics.snapshot()
    }

    fn signal_shutdown(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.shutdown.send(true);
    }

    /// Cancels both forwarding legs and aborts their tasks immediately without awaiting.
    pub(super) fn cancel(&self) {
        self.signal_shutdown();
        locked(&self.tasks).abort_all();
    }

    /// Signals shutdown, aborts both legs, and awaits full task teardown.
    pub(super) async fn stop(&self) {
        self.signal_shutdown();
        let mut tasks = std::mem::take(&mut *locked(&self.tasks));
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        if self.metrics.has_errors() {
            tracing::debug!(
                generation = self.generation,
                metrics = ?self.metrics.snapshot(),
                "usb_forwarder: bridge stopped with forwarding errors/drops"
            );
        }
    }

    #[cfg(test)]
    fn is_active(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && !*self.shutdown.borrow()
    }
}

impl Drop for UsbScreenBridge {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn bind_connected_upstream(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;
    Ok(sock)
}

#[derive(Debug)]
struct RegistryEntry {
    peer_daemon: String,
    view_generation: u64,
    generation: u64,
    bridge: UsbScreenBridge,
}

/// Registry of active [`UsbScreenBridge`] instances keyed by `session_id`, tagged with
/// `(peer_daemon, view_generation)` for owner-matched stops and a monotonic bridge generation
/// so natural expiry never clobbers a replacement bridge.
#[derive(Debug, Default)]
pub(crate) struct UsbBridgeRegistry {
    next_gen: AtomicU64,
    bridges: Arc<Mutex<BTreeMap<String, RegistryEntry>>>,
}

impl UsbBridgeRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn allocate_generation(&self) -> u64 {
        self.next_gen.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn expiry_hook(&self, session_id: &str, generation: u64) -> ExpiryHook {
        ExpiryHook {
            bridges: Arc::downgrade(&self.bridges),
            session_id: session_id.to_owned(),
            generation,
        }
    }

    fn insert_entry(
        &self,
        session_id: String,
        peer_daemon: String,
        view_generation: u64,
        generation: u64,
        bridge: UsbScreenBridge,
    ) -> Option<RegistryEntry> {
        locked(&self.bridges).insert(
            session_id,
            RegistryEntry {
                peer_daemon,
                view_generation,
                generation,
                bridge,
            },
        )
    }

    #[cfg(test)]
    pub(super) fn insert_matching(
        &self,
        session_id: String,
        peer_daemon: String,
        view_generation: u64,
        bridge: UsbScreenBridge,
    ) {
        let generation = if bridge.generation == 0 {
            self.allocate_generation()
        } else {
            bridge.generation
        };
        if let Some(prev) =
            self.insert_entry(session_id, peer_daemon, view_generation, generation, bridge)
        {
            prev.bridge.cancel();
        }
    }

    fn take_matching(
        &self,
        session_id: &str,
        peer_daemon: &str,
        view_generation: u64,
    ) -> Option<RegistryEntry> {
        if view_generation == 0 {
            return None;
        }
        let mut map = locked(&self.bridges);
        match map.get(session_id) {
            Some(entry)
                if entry.peer_daemon == peer_daemon && entry.view_generation == view_generation =>
            {
                map.remove(session_id)
            }
            _ => None,
        }
    }

    /// Removes and synchronously cancels the bridge only if `peer_daemon` and `view_generation`
    /// match (`view_generation == 0` never matches).
    pub(super) fn remove_matching(
        &self,
        session_id: &str,
        peer_daemon: &str,
        view_generation: u64,
    ) -> bool {
        if let Some(entry) = self.take_matching(session_id, peer_daemon, view_generation) {
            entry.bridge.cancel();
            true
        } else {
            false
        }
    }

    /// Removes the bridge only if `peer_daemon` and `view_generation` match
    /// (`view_generation == 0` never matches), awaiting full teardown of both leg tasks.
    pub(super) async fn remove_matching_and_wait(
        &self,
        session_id: &str,
        peer_daemon: &str,
        view_generation: u64,
    ) -> bool {
        if let Some(entry) = self.take_matching(session_id, peer_daemon, view_generation) {
            entry.bridge.stop().await;
            true
        } else {
            false
        }
    }

    /// Removes the bridge for `session_id` only if its generation matches `generation`, and
    /// awaits full task teardown.
    pub(super) async fn remove_if_generation_and_wait(
        &self,
        session_id: &str,
        generation: u64,
    ) -> bool {
        let removed = {
            let mut map = locked(&self.bridges);
            match map.get(session_id) {
                Some(entry) if entry.generation == generation => map.remove(session_id),
                _ => None,
            }
        };
        if let Some(entry) = removed {
            entry.bridge.stop().await;
            true
        } else {
            false
        }
    }

    /// Removes and synchronously cancels every active bridge (safe fallback for `Drop`).
    pub(super) fn clear_all(&self) -> usize {
        let drained = std::mem::take(&mut *locked(&self.bridges));
        let count = drained.len();
        for (_, entry) in drained {
            entry.bridge.cancel();
        }
        count
    }

    /// Removes every active bridge and awaits full teardown of all leg tasks.
    pub(super) async fn clear_all_and_wait(&self) -> usize {
        let drained = std::mem::take(&mut *locked(&self.bridges));
        let count = drained.len();
        for (_, entry) in drained {
            entry.bridge.stop().await;
        }
        count
    }

    #[cfg(test)]
    fn contains(&self, session_id: &str) -> bool {
        locked(&self.bridges).contains_key(session_id)
    }

    #[cfg(test)]
    fn generation_of(&self, session_id: &str) -> Option<u64> {
        locked(&self.bridges)
            .get(session_id)
            .map(|entry| entry.generation)
    }

    #[cfg(test)]
    fn dropped_unauthorised(&self, session_id: &str) -> Option<u64> {
        locked(&self.bridges)
            .get(session_id)
            .map(|entry| entry.bridge.metrics().dropped_unauthorised)
    }
}

impl Drop for UsbBridgeRegistry {
    fn drop(&mut self) {
        let _ = self.clear_all();
    }
}

impl Coordinator {
    /// Fail-closed attach of a session-scoped USB link-local UDP bridge for an enrolled
    /// remote client's `viewer_dials_host` session.
    pub(super) async fn attach_usb_bridge(
        &self,
        link: &ViewedScreenLink,
        client_net: VerifiedClientNet,
        answer: &mut Value,
        viewer_grant: &mut Value,
    ) -> bool {
        let discovered = discover_local_interfaces();
        self.attach_usb_bridge_with_discovered(
            link,
            client_net,
            &discovered,
            answer,
            viewer_grant,
            false,
        )
        .await
    }

    pub(super) async fn attach_usb_bridge_with_discovered(
        &self,
        link: &ViewedScreenLink,
        client_net: VerifiedClientNet,
        discovered: &DiscoveredInterfaces,
        answer: &mut Value,
        viewer_grant: &mut Value,
        bind_loopback_for_test: bool,
    ) -> bool {
        if link.owner_client_device_id.is_none() || link.generation == 0 {
            return false;
        }
        let Some((expected_client_ip, expected_local_ip, require_non_deprioritised)) =
            resolve_client_link_local(client_net)
        else {
            return false;
        };
        let policy = build_upstream_lan_policy(discovered);
        let Some((remote_ctrl, remote_media)) = select_direct_lan_pair(answer, &policy) else {
            return false;
        };
        let local_addrs = select_link_local_candidates_with_policy(
            &discovered.v4_ifaces,
            expected_client_ip,
            expected_local_ip,
            require_non_deprioritised,
        );
        if local_addrs.is_empty() {
            return false;
        }
        let session_id = link.session_id.as_str();
        for local_ll_ip in local_addrs {
            let bind_ip = if cfg!(test) && bind_loopback_for_test {
                Ipv4Addr::LOCALHOST
            } else {
                local_ll_ip
            };
            let generation = self.usb_bridges.allocate_generation();
            let hook = self.usb_bridges.expiry_hook(session_id, generation);
            match UsbScreenBridge::spawn_inner(
                bind_ip,
                expected_client_ip,
                remote_ctrl,
                remote_media,
                DEFAULT_IDLE_TIMEOUT,
                generation,
                Some(hook),
                cfg!(test) && bind_loopback_for_test,
            )
            .await
            {
                Ok(bridge) => {
                    let ctrl = bridge.local_ctrl_addr();
                    let media = bridge.local_media_addr();
                    let buffers = bridge.buffer_stats();
                    if let Some(prev) = self.usb_bridges.insert_entry(
                        session_id.to_owned(),
                        link.daemon.clone(),
                        link.generation,
                        generation,
                        bridge,
                    ) {
                        prev.bridge.stop().await;
                    }
                    if self.seat.store.is_locked_down() {
                        let _ = self
                            .usb_bridges
                            .remove_if_generation_and_wait(session_id, generation)
                            .await;
                        return false;
                    }
                    inject_usb_bridge_candidates(answer, viewer_grant, ctrl, media);
                    tracing::info!(
                        session_id = %session_id,
                        peer_daemon = %link.daemon,
                        view_generation = link.generation,
                        generation,
                        %local_ll_ip,
                        %expected_client_ip,
                        %ctrl,
                        %media,
                        %remote_ctrl,
                        %remote_media,
                        ?buffers,
                        "seat.screen: USB link-local UDP bridge started"
                    );
                    return true;
                }
                Err(error) => {
                    tracing::warn!(
                        session_id = %session_id,
                        %local_ll_ip,
                        %error,
                        "seat.screen: failed to bind USB link-local UDP bridge; trying next address"
                    );
                }
            }
        }
        false
    }
}

#[cfg(test)]
#[path = "tests_usb_fakes.rs"]
mod tests_fakes;
#[cfg(test)]
#[path = "tests_usb_policy.rs"]
mod tests_policy;
#[cfg(test)]
#[path = "tests_usb_round2.rs"]
mod tests_round2;
#[cfg(test)]
#[path = "tests_usb_round3.rs"]
mod tests_round3;
#[cfg(test)]
#[path = "tests_usb_runtime.rs"]
mod tests_runtime;
