//! Direct HTTPS and sovereign `iroh` dialing helpers shared by [`crate::ffi`] and
//! [`crate::failover`].

use std::io;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sw_client_core::Core;
use sw_client_core::seat_auth::RelayDescriptor;
use sw_client_core::transport::{ClientStream, StreamConnector};

use crate::direct::{DirectHttpsConfig, DirectHttpsConnector};
use crate::endpoint::IrohClientBridge;
use crate::ffi::{RelayDescriptorFfi, RemoteFfiError, RemoteSomewhereController};
use crate::hosts::SavedHost;
use crate::{EndpointAddr, EndpointId};

/// The host part of a `host:port` address, without IPv6 brackets.
pub(crate) fn host_of(addr: &str) -> String {
    let addr = addr.trim();
    if let Some(bracketed) = addr.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or_default().to_owned();
    }
    match addr.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => host.to_owned(),
        _ => addr.to_owned(),
    }
}

pub(crate) fn parse_pin(pin: &str) -> Result<[u8; 32], RemoteFfiError> {
    let pin = pin.trim();
    let invalid = || RemoteFfiError::Invalid {
        detail: "a TLS pin is 64 hex digits (SHA-256 of the leaf SPKI or certificate DER)".into(),
    };
    if pin.len() != 64 {
        return Err(invalid());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte = pin.get(i * 2..i * 2 + 2).ok_or_else(invalid)?;
        *slot = u8::from_str_radix(byte, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

/// Single-use connector handing out an already-dialed stream so callers race ONLY the
/// TCP+TLS dial across multiple addresses and send a non-idempotent POST exactly once.
struct OnceStreamConnector {
    endpoint: String,
    stream: Mutex<Option<Box<dyn ClientStream>>>,
    io_timeout: Duration,
}

impl std::fmt::Debug for OnceStreamConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnceStreamConnector")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl StreamConnector for OnceStreamConnector {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
        let stream = self
            .stream
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "single-use dialed stream already consumed",
                )
            })?;
        let effective = timeout.min(self.io_timeout);
        let _ = stream.set_read_timeout(Some(effective));
        let _ = stream.set_write_timeout(Some(effective));
        Ok(stream)
    }

    fn endpoint(&self) -> String {
        self.endpoint.clone()
    }
}

pub(crate) fn open_direct_core(
    controller: &RemoteSomewhereController,
    addr: &str,
    pin_hex: &str,
    timeout: Duration,
) -> Result<(Arc<Core>, String), RemoteFfiError> {
    let pin = parse_pin(pin_hex)?;
    let connector = Arc::new(
        DirectHttpsConnector::new(DirectHttpsConfig {
            addr: addr.to_owned(),
            server_name: host_of(addr),
            root_certs_der: Vec::new(),
            pinned_cert_der_sha256: Some(pin),
            require_pq_only: false,
        })?
        .with_connect_timeout(timeout)
        .with_tailnet_binding(controller.controller_key().clone(), controller.clock_arc()),
    );
    let endpoint = format!("https://{addr}");
    let core = controller.open_core(&endpoint, |cfg| connector.open_core(cfg))?;
    Ok((core, endpoint))
}

pub(crate) fn open_iroh_core(
    controller: &RemoteSomewhereController,
    iroh_id: &str,
    relays: &[String],
) -> Result<(Arc<Core>, String, IrohClientBridge), RemoteFfiError> {
    let id = EndpointId::from_str(iroh_id.trim()).map_err(|e| RemoteFfiError::Invalid {
        detail: format!("bad daemon endpoint ID: {e}"),
    })?;
    let target = EndpointAddr::new(id);
    let relay = RelayDescriptor::from(RelayDescriptorFfi {
        urls: relays.to_vec(),
        admission_token: None,
        region: None,
    });
    let bridge = IrohClientBridge::start_owned_with_relay(target, &relay)?
        .with_tailnet_binding(controller.controller_key().clone(), controller.clock_arc());
    let endpoint = format!("iroh://{id}");
    let core = controller.open_core(&endpoint, |cfg| bridge.open_core(cfg))?;
    Ok((core, endpoint, bridge))
}

/// Races ONLY the TCP+TLS+exporter dial across all direct HTTPS addresses of `host` in
/// parallel, returning a single `Core` bound to the FIRST connected stream so callers
/// never duplicate non-idempotent POST requests (e.g. emergency lockdown).
pub(crate) fn dial_host_first_connected(
    controller: &Arc<RemoteSomewhereController>,
    host: &SavedHost,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<(Arc<Core>, String, String), RemoteFfiError> {
    let Some(pin_hex) = host.tls_pin.clone() else {
        return Err(RemoteFfiError::Connect {
            detail: format!("host {} has no TLS pin for direct HTTPS", host.daemon),
        });
    };
    if host.addrs.is_empty() {
        return Err(RemoteFfiError::Connect {
            detail: format!("host {} has no direct HTTPS addresses", host.daemon),
        });
    }
    let pin = parse_pin(&pin_hex)?;
    let key = controller.controller_key().clone();
    let clock = controller.clock_arc();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| RemoteFfiError::Connect {
            detail: format!("failed to build dial runtime: {e}"),
        })?;
    let outcome = rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for addr in host.addrs.clone() {
            let key = key.clone();
            let clock = Arc::clone(&clock);
            tasks.spawn_blocking(move || {
                let connector = DirectHttpsConnector::new(DirectHttpsConfig {
                    addr: addr.clone(),
                    server_name: host_of(&addr),
                    root_certs_der: Vec::new(),
                    pinned_cert_der_sha256: Some(pin),
                    require_pq_only: false,
                })?
                .with_connect_timeout(connect_timeout)
                .with_tailnet_binding(key, clock);
                let stream =
                    StreamConnector::connect(&connector, connect_timeout).map_err(|e| {
                        RemoteFfiError::Transport {
                            detail: format!("direct dial to {addr} failed: {e}"),
                        }
                    })?;
                Ok::<_, RemoteFfiError>((addr, stream))
            });
        }
        let mut last_err = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(win)) => {
                    tasks.abort_all();
                    return Ok(win);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(err) => {
                    last_err = Some(RemoteFfiError::Transport {
                        detail: format!("direct dial task failed: {err}"),
                    });
                }
            }
        }
        Err(last_err.unwrap_or_else(|| RemoteFfiError::Transport {
            detail: format!("no direct address accepted connection for {}", host.daemon),
        }))
    });
    rt.shutdown_background();
    let (addr, stream) = outcome?;
    let endpoint = format!("https://{addr}");
    let connector = Arc::new(OnceStreamConnector {
        endpoint: endpoint.clone(),
        stream: Mutex::new(Some(stream)),
        io_timeout,
    });
    let core = controller.open_core(&endpoint, |cfg| {
        Core::with_transport(cfg, None, connector)
            .map_err(|e| crate::config::RemoteError::Core(Box::new(e)))
    })?;
    Ok((core, endpoint, format!("direct:{addr}")))
}

/// Races all direct HTTPS addresses for `host` in parallel with a bounded timeout.
pub(crate) fn race_direct_host(
    controller: &Arc<RemoteSomewhereController>,
    host: &SavedHost,
    timeout: Duration,
    action: impl Fn(&Core) -> Result<String, RemoteFfiError> + Send + Sync + 'static,
) -> Result<(Arc<Core>, String, String, String), RemoteFfiError> {
    let Some(pin_hex) = host.tls_pin.clone() else {
        return Err(RemoteFfiError::Connect {
            detail: format!("host {} has no TLS pin for direct HTTPS", host.daemon),
        });
    };
    if host.addrs.is_empty() {
        return Err(RemoteFfiError::Connect {
            detail: format!("host {} has no direct HTTPS addresses", host.daemon),
        });
    }
    let action = Arc::new(action);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| RemoteFfiError::Connect {
            detail: format!("failed to build failover runtime: {e}"),
        })?;
    let outcome = rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for addr in host.addrs.clone() {
            let ctrl = Arc::clone(controller);
            let pin = pin_hex.clone();
            let action = Arc::clone(&action);
            tasks.spawn_blocking(move || {
                open_direct_core(&ctrl, &addr, &pin, timeout).and_then(|(core, ep)| {
                    let body = action(&core)?;
                    Ok((core, ep, format!("direct:{addr}"), body))
                })
            });
        }
        let mut last_err = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(win)) => {
                    tasks.abort_all();
                    return Ok(win);
                }
                Ok(Err(err @ RemoteFfiError::AuthRefused { .. })) => {
                    tasks.abort_all();
                    return Err(err);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(err) => {
                    last_err = Some(RemoteFfiError::Transport {
                        detail: format!("direct dial task failed: {err}"),
                    });
                }
            }
        }
        Err(last_err.unwrap_or_else(|| RemoteFfiError::Transport {
            detail: format!("no direct address answered for {}", host.daemon),
        }))
    });
    // Don't block returning the winning route on a slow/dead peer's TCP connect timeout.
    rt.shutdown_background();
    outcome
}
