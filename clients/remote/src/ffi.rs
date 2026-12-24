//! UniFFI mobile control-plane surface: Swift (iOS, iPadOS, macOS) and Kotlin/Java
//! (Android) drive a host's `swd` through [`RemoteSomewhereController`] without raw socket
//! plumbing, over either:
//! - direct LAN / Tailnet HTTPS ([`crate::DirectHttpsConnector`]) with a pinned TLS key and
//!   Tailnet dual evidence (every request signed over the TLS exporter), or
//! - the sovereign off-Tailscale iroh WAN path ([`crate::IrohClientBridge`]) through
//!   operator-owned relays.
//!
//! The controller key is a software `P-256` key (PKCS#8, kept in the host's keychain) or a
//! hardware key behind [`HardwareP256SignerFfi`] (Secure Enclave, Android Keystore).

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};

use sw_client_core::seat_auth::{
    ControllerKey, IrohMediaEndpoints, P256Signer, RelayDescriptor, SeatCapabilities,
    SeatLockdownRequest, SeatPairRedeemRequest, SeatPairUri, SeatSessionParams, SeatSessionRequest,
    SoftwareP256Identity,
};
use sw_client_core::{Core, HostClock, SeatScreenStart, SystemClock};

use crate::config::RemoteError;
pub(crate) use crate::dial::ManagedCore;
use crate::dial::{host_of, open_ephemeral_core, parse_pin};
use crate::direct::{DirectHttpsConfig, DirectHttpsConnector};
use crate::endpoint::IrohClientBridge;
use crate::ffi_types::HardwareSigner;
pub use crate::ffi_types::{HardwareP256SignerFfi, RelayDescriptorFfi, RemoteFfiError};
use crate::{EndpointAddr, EndpointId};

/// The lifetime of each signed seat session request this controller sends.
const SEAT_REQUEST_TTL_S: i64 = 60;

/// Snapshot of the currently active link metadata.
pub(crate) struct ActiveLink {
    pub(crate) core: Arc<ManagedCore>,
    pub(crate) daemon: Option<String>,
    pub(crate) is_failover: bool,
    pub(crate) route_label: Option<String>,
}

/// One live connection to a host's `swd`.
pub(crate) struct Link {
    pub(crate) core: Arc<ManagedCore>,
    pub(crate) endpoint: String,
    pub(crate) daemon: Option<String>,
    pub(crate) route_label: Option<String>,
    pub(crate) is_failover: bool,
    // Held so the iroh endpoint and its runtime live as long as the Core dialing through it.
    pub(crate) _bridge: Option<IrohClientBridge>,
}

/// A controller device's handle on one host `swd`: its `P-256` identity, and the Core it
/// talks through once connected.
#[derive(uniffi::Object)]
pub struct RemoteSomewhereController {
    key: ControllerKey,
    software: Option<SoftwareP256Identity>,
    clock: Arc<dyn HostClock>,
    store_dir: Mutex<PathBuf>,
    pub(crate) generation: AtomicU64,
    pub(crate) connect_lock: Mutex<()>,
    pub(crate) hosts_lock: Mutex<()>,
    link: Mutex<Option<Link>>,
}

impl std::fmt::Debug for RemoteSomewhereController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let endpoint = self
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|l| l.endpoint.clone());
        f.debug_struct("RemoteSomewhereController")
            .field("key_id", &self.key.key_id())
            .field(
                "custody",
                &if self.software.is_some() {
                    "software"
                } else {
                    "hardware"
                },
            )
            .field("endpoint", &endpoint)
            .finish_non_exhaustive()
    }
}

impl RemoteSomewhereController {
    /// A controller over any Rust [`P256Signer`] on `clock` (tests and Rust hosts).
    pub fn with_signer(
        signer: Arc<dyn P256Signer>,
        clock: Arc<dyn HostClock>,
    ) -> Result<Arc<Self>, RemoteFfiError> {
        Self::build(signer, None, clock)
    }

    fn build(
        signer: Arc<dyn P256Signer>,
        software: Option<SoftwareP256Identity>,
        clock: Arc<dyn HostClock>,
    ) -> Result<Arc<Self>, RemoteFfiError> {
        let store_dir = std::env::temp_dir().join("sw-remote-controller");
        crate::dial::sweep_stale_stores(&store_dir);
        Ok(Arc::new(Self {
            key: ControllerKey::new(signer)?,
            software,
            clock,
            store_dir: Mutex::new(store_dir),
            generation: AtomicU64::new(0),
            connect_lock: Mutex::new(()),
            hosts_lock: Mutex::new(()),
            link: Mutex::new(None),
        }))
    }

    /// The controller key that signs this controller's requests.
    #[must_use]
    pub fn controller_key(&self) -> &ControllerKey {
        &self.key
    }

    pub(crate) fn clock_arc(&self) -> Arc<dyn HostClock> {
        Arc::clone(&self.clock)
    }

    pub(crate) fn now_s(&self) -> i64 {
        self.clock.now_ms().div_euclid(1000)
    }

    pub(crate) fn host_store(&self) -> crate::hosts::HostStore {
        let dir = self
            .store_dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        crate::failover::host_store_for(&dir)
    }

    pub(crate) fn core(&self) -> Result<Arc<ManagedCore>, RemoteFfiError> {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|l| Arc::clone(&l.core))
            .ok_or(RemoteFfiError::NotConnected)
    }

    pub(crate) fn cached_core_for_daemon(&self, daemon: &str) -> Option<Arc<ManagedCore>> {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|l| l.daemon.as_deref() == Some(daemon))
            .map(|l| Arc::clone(&l.core))
    }

    pub(crate) fn active_link_meta(&self) -> (Option<String>, bool, Option<String>) {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or((None, false, None), |l| {
                (l.daemon.clone(), l.is_failover, l.route_label.clone())
            })
    }

    pub(crate) fn active_core_and_meta(&self) -> Option<ActiveLink> {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|l| ActiveLink {
                core: Arc::clone(&l.core),
                daemon: l.daemon.clone(),
                is_failover: l.is_failover,
                route_label: l.route_label.clone(),
            })
    }

    pub(crate) fn open_core(
        &self,
        endpoint: &str,
        open: impl FnOnce(sw_client_core::CoreConfig) -> Result<Arc<Core>, RemoteError>,
    ) -> Result<Arc<ManagedCore>, RemoteFfiError> {
        self.open_core_with_timeout(endpoint, None, open)
    }

    pub(crate) fn open_core_with_timeout(
        &self,
        endpoint: &str,
        request_timeout_ms: Option<u64>,
        open: impl FnOnce(sw_client_core::CoreConfig) -> Result<Arc<Core>, RemoteError>,
    ) -> Result<Arc<ManagedCore>, RemoteFfiError> {
        let dir = self
            .store_dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        open_ephemeral_core(&dir, endpoint, request_timeout_ms, open)
    }

    pub(crate) fn install_link(&self, link: Link) {
        *self.link.lock().unwrap_or_else(PoisonError::into_inner) = Some(link);
    }

    pub(crate) fn clear_link(&self) {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    fn set_link(&self, core: Arc<ManagedCore>, endpoint: String, bridge: Option<IrohClientBridge>) {
        let _hosts_guard = self
            .hosts_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.install_link(Link {
            core,
            route_label: Some(endpoint.clone()),
            endpoint,
            daemon: None,
            is_failover: false,
            _bridge: bridge,
        });
    }

    fn redeem_on_link(&self, uri: &SeatPairUri, label: &str) -> Result<String, RemoteFfiError> {
        let signed = SeatPairRedeemRequest::sign(&self.key, &uri.token, label, self.now_s())?;
        let body = serde_json::to_string(&signed).map_err(|e| RemoteFfiError::Invalid {
            detail: e.to_string(),
        })?;
        let answer = self.core()?.devices_seat_redeem_json(body)?;
        self.persist_paired_host(uri)?;
        Ok(answer)
    }

    pub(crate) fn persist_paired_host(&self, uri: &SeatPairUri) -> Result<(), RemoteFfiError> {
        let _hosts_guard = self
            .hosts_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = self
            .host_store()
            .upsert_paired_host(crate::hosts::SavedHost {
                daemon: uri.daemon.clone(),
                display_name: None,
                tls_pin: uri.tls_pin.clone(),
                addrs: uri.addrs.clone(),
                iroh: uri.iroh.clone(),
                relays: uri.relays.clone(),
            })?;
        if let Some(link) = self
            .link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            link.daemon = Some(uri.daemon.clone());
        }
        Ok(())
    }
}

#[uniffi::export]
impl RemoteSomewhereController {
    /// A controller over a software key: the given PKCS#8 DER, or a fresh key when `None`
    /// (export it with `export_pkcs8_der` and keep it in the keychain).
    #[uniffi::constructor]
    pub fn new_with_software_key(pkcs8_der: Option<Vec<u8>>) -> Result<Arc<Self>, RemoteFfiError> {
        let identity = match pkcs8_der {
            Some(der) => SoftwareP256Identity::from_pkcs8_der(&der)?,
            None => SoftwareP256Identity::generate()?,
        };
        Self::build(
            Arc::new(identity.clone()),
            Some(identity),
            Arc::new(SystemClock),
        )
    }

    /// A controller over a hardware-held key.
    #[uniffi::constructor]
    pub fn new_with_hardware_signer(
        signer: Box<dyn HardwareP256SignerFfi>,
    ) -> Result<Arc<Self>, RemoteFfiError> {
        Self::build(
            Arc::new(HardwareSigner(signer)),
            None,
            Arc::new(SystemClock),
        )
    }

    /// `p256:<64-hex sha256(spki_der)>`.
    pub fn controller_key_id(&self) -> String {
        self.key.key_id().to_owned()
    }

    /// The controller's SPKI DER, base64.
    pub fn controller_spki_b64(&self) -> String {
        self.key.spki_b64()
    }

    /// The software key as PKCS#8 DER; `None` for a hardware key.
    pub fn export_pkcs8_der(&self) -> Option<Vec<u8>> {
        self.software.as_ref().and_then(|s| s.to_pkcs8_der().ok())
    }

    /// Where the controller keeps its client store (default: the OS temp directory). Takes
    /// effect at the next connect.
    pub fn set_store_dir(&self, dir: String) {
        let path = PathBuf::from(dir);
        crate::dial::sweep_stale_stores(&path);
        *self
            .store_dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = path;
    }

    /// Whether a connection is set.
    pub fn is_connected(&self) -> bool {
        self.link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Drops the connection (and the iroh endpoint, if any).
    pub fn disconnect(&self) {
        let _hosts_guard = self
            .hosts_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.clear_link();
    }

    /// Connects over direct LAN / Tailnet HTTPS to `addr` (`host:port`), pinning the TLS
    /// leaf by `expected_tls_spki_sha256` (64 hex digits) and binding every request to this
    /// controller over the TLS 1.3 exporter. `sni_host` defaults to `addr`'s host.
    pub fn connect_direct_https(
        &self,
        addr: String,
        expected_tls_spki_sha256: Option<String>,
        sni_host: Option<String>,
    ) -> Result<(), RemoteFfiError> {
        let pin = expected_tls_spki_sha256
            .as_deref()
            .map(parse_pin)
            .transpose()?
            .ok_or_else(|| RemoteFfiError::Invalid {
                detail: "direct HTTPS needs the daemon's TLS pin (from the pairing URI)".into(),
            })?;
        let server_name = sni_host
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| host_of(&addr));
        let connector = DirectHttpsConnector::new(DirectHttpsConfig {
            addr: addr.clone(),
            server_name,
            root_certs_der: Vec::new(),
            pinned_cert_der_sha256: Some(pin),
            require_pq_only: false,
        })?
        .with_tailnet_binding(self.key.clone(), Arc::clone(&self.clock));
        let connector = Arc::new(connector);
        let endpoint = format!("https://{addr}");
        let core = self.open_core(&endpoint, |cfg| connector.open_core(cfg))?;
        self.set_link(core, endpoint, None);
        Ok(())
    }

    /// Connects over the sovereign iroh WAN path to `daemon_endpoint_id` through `relay`'s
    /// operator-owned relays (public n0 relays refused).
    pub fn connect_iroh(
        &self,
        daemon_endpoint_id: String,
        relay: RelayDescriptorFfi,
    ) -> Result<(), RemoteFfiError> {
        self.connect_iroh_with_addrs(daemon_endpoint_id, Vec::new(), relay)
    }

    /// As [`Self::connect_iroh`], also dialing the daemon's known direct UDP addresses
    /// (`ip:port`, e.g. on the same LAN) before any relay.
    pub fn connect_iroh_with_addrs(
        &self,
        daemon_endpoint_id: String,
        direct_addrs: Vec<String>,
        relay: RelayDescriptorFfi,
    ) -> Result<(), RemoteFfiError> {
        let id = EndpointId::from_str(daemon_endpoint_id.trim()).map_err(|e| {
            RemoteFfiError::Invalid {
                detail: format!("bad daemon endpoint ID: {e}"),
            }
        })?;
        let mut target = EndpointAddr::new(id);
        for raw in &direct_addrs {
            let addr = std::net::SocketAddr::from_str(raw.trim()).map_err(|e| {
                RemoteFfiError::Invalid {
                    detail: format!("bad direct address {raw:?}: {e}"),
                }
            })?;
            target = target.with_ip_addr(addr);
        }
        let relay = RelayDescriptor::from(relay);
        let bridge = IrohClientBridge::start_owned_with_relay(target, &relay)?
            .with_tailnet_binding(self.key.clone(), Arc::clone(&self.clock));
        let endpoint = format!("iroh://{id}");
        let core = self.open_core(&endpoint, |cfg| bridge.open_core(cfg))?;
        self.set_link(core, endpoint, Some(bridge));
        Ok(())
    }

    /// Redeems a `sw://pair?...` URI under `label` with a signed body. Connects first when
    /// needed (or when the current link belongs to another saved host): each direct address
    /// with the URI's TLS pin in turn, then iroh. Replaces saved pin/iroh/routes on success.
    pub fn redeem_pair_uri(
        &self,
        pair_uri: String,
        label: String,
    ) -> Result<String, RemoteFfiError> {
        let uri = SeatPairUri::parse(&pair_uri)?;
        if self.is_connected() && self.active_link_meta().0.is_none() {
            return self.redeem_on_link(&uri, &label);
        }
        let mut last = None;
        if let Some(pin) = &uri.tls_pin {
            for addr in &uri.addrs {
                match self
                    .connect_direct_https(addr.clone(), Some(pin.clone()), None)
                    .and_then(|()| self.redeem_on_link(&uri, &label))
                {
                    Ok(answer) => return Ok(answer),
                    Err(
                        e @ (RemoteFfiError::Connect { .. } | RemoteFfiError::Transport { .. }),
                    ) => {
                        self.disconnect();
                        last = Some(e);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if let Some(iroh) = &uri.iroh {
            let relay = RelayDescriptorFfi {
                urls: uri.relays.clone(),
                admission_token: None,
                region: None,
            };
            self.connect_iroh(iroh.clone(), relay)?;
            return self.redeem_on_link(&uri, &label);
        }
        Err(last.unwrap_or(RemoteFfiError::Connect {
            detail: "the pairing URI names no reachable route (addrs with tls_pin, or iroh)".into(),
        }))
    }

    /// The host's seats and its federated peers' (`GET /v1/devices/seats`: `{ local,
    /// peers }`). The grant list (`/v1/devices/seat/list`) is the host's local socket's alone.
    pub fn list_seats_json(&self) -> Result<String, RemoteFfiError> {
        Ok(self.core()?.devices_seats_json()?)
    }

    /// Like [`Self::list_seats_json`], passing `?refresh=1` so the host bypasses its peer
    /// discovery cache (`GET /v1/devices/seats?refresh=1`).
    pub fn list_seats_refresh_json(&self) -> Result<String, RemoteFfiError> {
        Ok(self.core()?.devices_seats_refresh_json()?)
    }

    /// The `machines` View (`GET /v1/views/machines`) as its contract JSON.
    pub fn list_machines_json(&self) -> Result<String, RemoteFfiError> {
        Ok(self.core()?.view("machines".into(), None, None, None)?.body)
    }

    /// Signs a 60-second seat session request and starts screen sharing on
    /// `target_daemon`/`target_seat` (`source_mode` `auto`, `display` or `virtual`).
    #[expect(
        clippy::too_many_arguments,
        reason = "the UniFFI surface passes the frozen start parameters flat"
    )]
    pub fn start_screen_signed_json(
        &self,
        target_daemon: String,
        target_seat: String,
        source_mode: String,
        interactive: bool,
        viewer_vo_pin: String,
        viewer_vi_pin: String,
        viewer_iroh_json: Option<String>,
    ) -> Result<String, RemoteFfiError> {
        self.start_screen_signed_with_link_local_json(
            target_daemon,
            target_seat,
            source_mode,
            interactive,
            viewer_vo_pin,
            viewer_vi_pin,
            viewer_iroh_json,
            None,
        )
    }

    /// As [`Self::start_screen_signed_json`], also passing an optional RFC 3927 §2.1 IPv4
    /// link-local address for off-link USB bridge activation (omitted when `None`).
    #[expect(
        clippy::too_many_arguments,
        reason = "the UniFFI surface passes the frozen start parameters flat"
    )]
    pub fn start_screen_signed_with_link_local_json(
        &self,
        target_daemon: String,
        target_seat: String,
        source_mode: String,
        interactive: bool,
        viewer_vo_pin: String,
        viewer_vi_pin: String,
        viewer_iroh_json: Option<String>,
        viewer_link_local_ipv4: Option<String>,
    ) -> Result<String, RemoteFfiError> {
        self.start_screen_signed_with_options_json(
            target_daemon,
            target_seat,
            source_mode,
            interactive,
            viewer_vo_pin,
            viewer_vi_pin,
            viewer_iroh_json,
            viewer_link_local_ipv4,
            None,
        )
    }

    /// As [`Self::start_screen_signed_with_link_local_json`], also passing optional viewer
    /// `video_chroma` capabilities (`{"hevc_444_8": bool, "hevc_p010_10": bool}`, omitted
    /// when `None` or whitespace-empty).
    #[expect(
        clippy::too_many_arguments,
        reason = "the UniFFI surface passes the frozen start parameters flat"
    )]
    pub fn start_screen_signed_with_options_json(
        &self,
        target_daemon: String,
        target_seat: String,
        source_mode: String,
        interactive: bool,
        viewer_vo_pin: String,
        viewer_vi_pin: String,
        viewer_iroh_json: Option<String>,
        viewer_link_local_ipv4: Option<String>,
        video_chroma_json: Option<String>,
    ) -> Result<String, RemoteFfiError> {
        let viewer_iroh = viewer_iroh_json
            .filter(|s| !s.trim().is_empty())
            .map(|raw| serde_json::from_str::<IrohMediaEndpoints>(&raw))
            .transpose()
            .map_err(|e| RemoteFfiError::Invalid {
                detail: format!("viewer_iroh_json is not IrohMediaEndpoints: {e}"),
            })?;
        // Omit mic/camera on the wire for upgrade-order compatibility with older swd
        // (which rejects unknown fields). Newer swd enforces the grant's mic/camera flags
        // gated by effective.input.
        let requested_caps = SeatCapabilities {
            view: true,
            input: interactive,
            mic: false,
            camera: false,
            ..SeatCapabilities::default()
        };
        let seat_request = SeatSessionRequest::sign(
            &self.key,
            SeatSessionParams {
                target_daemon: target_daemon.clone(),
                target_seat: target_seat.clone(),
                requested_caps,
                viewer_vo_pin,
                viewer_vi_pin,
                issued_at_unix_s: self.now_s(),
                ttl_s: SEAT_REQUEST_TTL_S,
            },
        )?;
        let start = SeatScreenStart {
            target_daemon,
            target_seat,
            source_mode,
            interactive,
            seat_request,
            viewer_iroh,
        };
        Ok(self.core()?.devices_screen_start_seat_with_options(
            start,
            viewer_link_local_ipv4,
            video_chroma_json,
        )?)
    }

    /// Stops a screen session (`POST /v1/devices/screen/stop`).
    pub fn stop_screen_json(&self, session_id: String) -> Result<String, RemoteFfiError> {
        Ok(self.core()?.devices_screen_stop(None, Some(session_id))?)
    }

    /// Locks every seat on the host: tears down sessions and revokes unattended leases
    /// (`POST /v1/devices/seat/lockdown`), signed `sw-seat-lockdown-v1` by this controller.
    /// Only the host's local socket clears it.
    pub fn lockdown_seat_json(&self) -> Result<String, RemoteFfiError> {
        let signed = SeatLockdownRequest::sign(&self.key, self.now_s())?;
        Ok(self.core()?.devices_seat_lockdown_signed_json(signed)?)
    }

    /// Requests seat access for this controller on a federated peer
    /// (`POST /v1/devices/seat/access-request`), signed `sw-seat-access-request-v1`.
    pub fn request_peer_access_json(&self, peer_daemon: String) -> Result<String, RemoteFfiError> {
        self.request_peer_access_signed_json(peer_daemon, "controller".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_pin_parsing() {
        assert_eq!(host_of("100.64.1.10:7443"), "100.64.1.10");
        assert_eq!(host_of("[fd7a::1]:7443"), "fd7a::1");
        assert_eq!(host_of("mac.tailnet.ts.net"), "mac.tailnet.ts.net");
        assert_eq!(parse_pin(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        assert!(parse_pin("abc").is_err());
        assert!(parse_pin(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn software_controller_round_trips_its_key() {
        let a = RemoteSomewhereController::new_with_software_key(None).unwrap();
        let der = a.export_pkcs8_der().unwrap();
        let b = RemoteSomewhereController::new_with_software_key(Some(der)).unwrap();
        assert_eq!(a.controller_key_id(), b.controller_key_id());
        assert!(a.controller_key_id().starts_with("p256:"));
        assert!(!a.is_connected());
        assert_eq!(a.list_seats_json(), Err(RemoteFfiError::NotConnected));
        assert_eq!(
            a.list_seats_refresh_json(),
            Err(RemoteFfiError::NotConnected)
        );
        assert_eq!(
            a.request_peer_access_json("dmn_peer".into()),
            Err(RemoteFfiError::NotConnected)
        );
        assert!(matches!(
            a.request_peer_access_json("   ".into()),
            Err(RemoteFfiError::Invalid { .. })
        ));
        assert!(matches!(
            a.connect_direct_https("127.0.0.1:1".into(), None, None),
            Err(RemoteFfiError::Invalid { .. })
        ));
        assert!(matches!(
            a.connect_iroh("not-an-id".into(), RelayDescriptorFfi::default()),
            Err(RemoteFfiError::Invalid { .. })
        ));
    }

    struct FakeHardware(SoftwareP256Identity);
    impl HardwareP256SignerFfi for FakeHardware {
        fn spki_der(&self) -> Result<Vec<u8>, RemoteFfiError> {
            Ok(P256Signer::spki_der(&self.0)?)
        }
        fn sign_message(&self, message: Vec<u8>) -> Result<Vec<u8>, RemoteFfiError> {
            Ok(self.0.sign_prehash_or_msg(&message)?)
        }
    }

    #[test]
    fn hardware_controller_has_no_exportable_key() {
        let soft = SoftwareP256Identity::generate().unwrap();
        let expected =
            sw_client_core::seat_auth::key_id_from_spki(&P256Signer::spki_der(&soft).unwrap());
        let c = RemoteSomewhereController::new_with_hardware_signer(Box::new(FakeHardware(soft)))
            .unwrap();
        assert_eq!(c.controller_key_id(), expected);
        assert!(c.export_pkcs8_der().is_none());
        assert!(format!("{c:?}").contains("hardware"));
    }

    #[test]
    fn start_screen_signed_with_options_json_threads_chroma_and_retries_link_local() {
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sw.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                assert!(request_line.starts_with("POST /v1/devices/screen/start "));
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap();
                    }
                }
                let mut raw_body = vec![0u8; content_len];
                reader.read_exact(&mut raw_body).unwrap();
                let parsed: serde_json::Value = serde_json::from_slice(&raw_body).unwrap();
                captured.push(parsed);

                let (status, reason, resp_body) = if attempt == 0 {
                    (
                        400,
                        "Bad Request",
                        serde_json::json!({
                            "contract_version": sw_client_core::session::CONTRACT_VERSION,
                            "error": {
                                "code": "failed",
                                "reason": "SW_INTENT_ARGUMENTS",
                                "message": "invalid device screen start request: unknown field `viewer_link_local_ipv4`, expected one of `peer`, `video_chroma`",
                            }
                        })
                        .to_string(),
                    )
                } else {
                    (
                        200,
                        "OK",
                        serde_json::json!({
                            "contract_version": sw_client_core::session::CONTRACT_VERSION,
                            "session_id": "scr_ffi_opts",
                        })
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
            captured
        });

        let c = RemoteSomewhereController::new_with_software_key(None).unwrap();
        let store_path = dir.path().join("ctl-tmp-ffi-opts.db");
        let cfg = sw_client_core::default_config(
            sock.to_string_lossy().into_owned(),
            store_path.display().to_string(),
            "ffi-options-test".into(),
        );
        let core = ManagedCore::new(Core::new(cfg).unwrap(), store_path);
        c.install_link(Link {
            core,
            endpoint: sock.display().to_string(),
            daemon: Some("dmn_host".into()),
            route_label: Some("unix".into()),
            is_failover: false,
            _bridge: None,
        });

        // Invalid video_chroma_json rejects before touching the socket.
        let invalid = c
            .start_screen_signed_with_options_json(
                "dmn_host".into(),
                "host".into(),
                "auto".into(),
                false,
                "vo-pin".into(),
                "vi-pin".into(),
                None,
                None,
                Some(r#"{"hevc_444_8": true, "bogus": false}"#.into()),
            )
            .unwrap_err();
        assert!(matches!(invalid, RemoteFfiError::Invalid { .. }));

        // Valid options send both fields on attempt 1, then retry without link-local while
        // preserving video_chroma on attempt 2.
        let raw = c
            .start_screen_signed_with_options_json(
                "dmn_host".into(),
                "host".into(),
                "auto".into(),
                true,
                "vo-pin".into(),
                "vi-pin".into(),
                None,
                Some("169.254.121.132".into()),
                Some(r#"{"hevc_444_8": true, "hevc_p010_10": true}"#.into()),
            )
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["session_id"], serde_json::json!("scr_ffi_opts"));

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 2);
        assert_eq!(
            captured[0]["viewer_link_local_ipv4"],
            serde_json::json!("169.254.121.132")
        );
        assert_eq!(
            captured[0]["video_chroma"],
            serde_json::json!({"hevc_444_8": true, "hevc_p010_10": true})
        );
        assert!(captured[1].get("viewer_link_local_ipv4").is_none());
        assert_eq!(
            captured[1]["video_chroma"],
            serde_json::json!({"hevc_444_8": true, "hevc_p010_10": true})
        );
    }
}
