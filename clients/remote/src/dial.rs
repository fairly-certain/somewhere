//! Direct HTTPS and sovereign `iroh` dialing helpers shared by [`crate::ffi`] and
//! [`crate::failover`].

use std::collections::{BTreeSet, HashSet};
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use sw_client_core::seat_auth::RelayDescriptor;
use sw_client_core::transport::{ClientStream, StreamConnector};
use sw_client_core::{Core, CoreConfig, default_config};

use crate::config::RemoteError;
use crate::direct::{DirectHttpsConfig, DirectHttpsConnector};
use crate::endpoint::IrohClientBridge;
use crate::ffi::{RelayDescriptorFfi, RemoteFfiError, RemoteSomewhereController};
use crate::hosts::SavedHost;
use crate::{EndpointAddr, EndpointId};

static CORE_STORE_SEQ: AtomicU64 = AtomicU64::new(1);
static ACTIVE_STORES: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

const STORE_SUFFIXES: [&str; 5] = ["", "-wal", "-shm", "-journal", ".lock"];

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn store_key(path: &Path) -> PathBuf {
    match (
        path.parent().and_then(|p| std::fs::canonicalize(p).ok()),
        path.file_name(),
    ) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

fn ctl_db_base_name(file_name: &str) -> Option<&str> {
    STORE_SUFFIXES.iter().find_map(|suffix| {
        file_name
            .strip_suffix(suffix)
            .filter(|base| base.starts_with("ctl-") && base.ends_with(".db") && base.len() > 7)
    })
}

fn remove_store_files(db_path: &Path, include_lock: bool) {
    for suffix in STORE_SUFFIXES {
        if !include_lock && suffix == ".lock" {
            continue;
        }
        let _ = std::fs::remove_file(sibling_path(db_path, suffix));
    }
}

fn is_active_store(key: &Path) -> bool {
    ACTIVE_STORES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(key)
}

/// Removes stale unlocked `ctl-*.db` stores and their sidecars from `dir`.
///
/// Active in-process stores (tracked in `ACTIVE_STORES`) and externally locked stores
/// (where `<db>.lock` cannot be acquired via `try_lock`) are left untouched. Non-`ctl-`
/// files such as `hosts.json` are never touched.
pub(crate) fn sweep_stale_stores(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut bases = BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(base) = name.to_str().and_then(ctl_db_base_name) {
            bases.insert(base.to_owned());
        }
    }
    if bases.is_empty() {
        return;
    }
    let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    for base in bases {
        let db_path = dir.join(&base);
        let key = canon_dir.join(&base);
        if is_active_store(&key) {
            continue;
        }
        let lock_path = sibling_path(&db_path, ".lock");
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): probe a controller store's advisory lock file before sweeping stale ctl-*.db files"
        )]
        let lock_open = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path);
        match lock_open {
            Ok(file) => {
                if file.try_lock().is_err() {
                    continue;
                }
                if is_active_store(&key) {
                    continue;
                }
                remove_store_files(&db_path, true);
                drop(file);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if is_active_store(&key) {
                    continue;
                }
                remove_store_files(&db_path, false);
            }
            Err(_) => continue,
        }
    }
}

/// Removes an ephemeral controller SQLite store and its sidecars on drop.
struct TempStoreGuard {
    path: PathBuf,
    key: PathBuf,
}

impl TempStoreGuard {
    fn register(path: PathBuf) -> Self {
        let key = store_key(&path);
        ACTIVE_STORES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone());
        Self { path, key }
    }
}

impl Drop for TempStoreGuard {
    fn drop(&mut self) {
        remove_store_files(&self.path, true);
        ACTIVE_STORES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Owns a [`Core`] together with its ephemeral SQLite store files.
///
/// Field order is load-bearing: Rust drops fields in declaration order, so `core` closes
/// SQLite and releases `<path>.lock` before `_store` removes the files.
pub(crate) struct ManagedCore {
    core: Arc<Core>,
    _store: TempStoreGuard,
}

impl Deref for ManagedCore {
    type Target = Core;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl ManagedCore {
    #[cfg(test)]
    pub(crate) fn new(core: Arc<Core>, store_path: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            core,
            _store: TempStoreGuard::register(store_path),
        })
    }
}

pub(crate) fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
}

/// Opens a [`ManagedCore`] backed by a unique ephemeral SQLite store in `dir`.
/// If `open` returns `Err`, the store guard drops immediately and deletes any files created.
pub(crate) fn open_ephemeral_core(
    dir: &std::path::Path,
    endpoint: &str,
    request_timeout_ms: Option<u64>,
    open: impl FnOnce(CoreConfig) -> Result<Arc<Core>, RemoteError>,
) -> Result<Arc<ManagedCore>, RemoteFfiError> {
    std::fs::create_dir_all(dir).map_err(|e| RemoteFfiError::Connect {
        detail: format!(
            "creating the controller store directory {}: {e}",
            dir.display()
        ),
    })?;
    let seq = CORE_STORE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!("ctl-tmp-{}-{seq}.db", std::process::id()));
    let mut config = default_config(
        endpoint.to_owned(),
        path.display().to_string(),
        "somewhere-remote-controller".into(),
    );
    if let Some(ms) = request_timeout_ms {
        config.request_timeout_ms = ms.max(1);
    }
    let guard = TempStoreGuard::register(path);
    let core = open(config)?;
    Ok(Arc::new(ManagedCore {
        core,
        _store: guard,
    }))
}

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
) -> Result<(Arc<ManagedCore>, String), RemoteFfiError> {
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
) -> Result<(Arc<ManagedCore>, String, IrohClientBridge), RemoteFfiError> {
    open_iroh_core_with_timeout(controller, iroh_id, relays, None)
}

pub(crate) fn open_iroh_core_with_timeout(
    controller: &RemoteSomewhereController,
    iroh_id: &str,
    relays: &[String],
    request_timeout_ms: Option<u64>,
) -> Result<(Arc<ManagedCore>, String, IrohClientBridge), RemoteFfiError> {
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
    let core = controller
        .open_core_with_timeout(&endpoint, request_timeout_ms, |cfg| bridge.open_core(cfg))?;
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
) -> Result<(Arc<ManagedCore>, String, String), RemoteFfiError> {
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
    let core =
        controller.open_core_with_timeout(&endpoint, Some(duration_ms(io_timeout)), |cfg| {
            Core::with_transport(cfg, None, connector).map_err(|e| RemoteError::Core(Box::new(e)))
        })?;
    Ok((core, endpoint, format!("direct:{addr}")))
}

/// Races all direct HTTPS addresses for `host` in parallel with a bounded timeout.
pub(crate) fn race_direct_host(
    controller: &Arc<RemoteSomewhereController>,
    host: &SavedHost,
    timeout: Duration,
    action: impl Fn(&Core) -> Result<String, RemoteFfiError> + Send + Sync + 'static,
) -> Result<(Arc<ManagedCore>, String, String, String), RemoteFfiError> {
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
