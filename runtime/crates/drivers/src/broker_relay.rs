//! `O_PATH|O_NOFOLLOW` + `SO_PEERCRED` broker relay manager for running Firecracker VMs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use sw_machined_core::error::{CoreError, CoreResult};
#[cfg(unix)]
use sw_machined_core::fs::{ensure_dir, rename_atomic};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tracing::info;

#[cfg(target_os = "linux")]
use crate::traits::BROKER_SOCKET_NAME;
use crate::traits::BrokerRelaySpec;
#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;

/// Validates that `directory` is a real (non-symlink) directory owned by `actor_uid`
/// and not writable by group or world (`mode & 0o022 == 0`).
pub fn check_channel_directory(directory: &Path, actor_uid: u32) -> CoreResult<()> {
    let meta = fs::symlink_metadata(directory).map_err(|err| {
        CoreError::fs(
            "SW_BROKER_DIR",
            format!("lstat {}: {err}", directory.display()),
        )
    })?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(CoreError::invalid(
            "SW_BROKER_DIR",
            format!("{} is not a real directory", directory.display()),
        ));
    }
    #[cfg(unix)]
    {
        if meta.uid() != actor_uid || (meta.permissions().mode() & 0o022) != 0 {
            return Err(CoreError::invalid(
                "SW_BROKER_DIR",
                format!(
                    "{} is not a directory owned by uid {actor_uid} writable only by its owner",
                    directory.display()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = actor_uid;
    Ok(())
}

/// Opens `directory` with `O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, re-checks owner/mode
/// via `fstat`, dials `/proc/self/fd/<fd>/broker.sock`, and verifies `SO_PEERCRED` UID.
#[cfg(target_os = "linux")]
pub async fn dial_broker_channel(directory: &Path, actor_uid: u32) -> CoreResult<UnixStream> {
    use std::os::fd::AsRawFd as _;

    use rustix::fs::{Mode, OFlags, fstat, openat};
    use rustix::net::sockopt::socket_peercred;

    let dir_fd = openat(
        rustix::fs::CWD,
        directory,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        CoreError::fs(
            "SW_BROKER_OPEN",
            format!(
                "open channel dir {}: {}",
                directory.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    let stat = fstat(&dir_fd).map_err(|err| {
        CoreError::fs(
            "SW_BROKER_STAT",
            format!(
                "fstat channel dir {}: {}",
                directory.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    if stat.st_uid != actor_uid || (stat.st_mode & 0o022) != 0 {
        return Err(CoreError::invalid(
            "SW_BROKER_DIR_CHANGED",
            "broker channel directory changed owner or mode",
        ));
    }

    let proc_path = format!("/proc/self/fd/{}/{BROKER_SOCKET_NAME}", dir_fd.as_raw_fd());
    let stream = UnixStream::connect(&proc_path)
        .await
        .map_err(|err| CoreError::io(format!("connect broker socket {proc_path}"), err))?;
    drop(dir_fd);

    let cred = socket_peercred(&stream).map_err(|err| {
        CoreError::Security(format!(
            "SO_PEERCRED failed on broker socket: {}",
            std::io::Error::from_raw_os_error(err.raw_os_error())
        ))
    })?;
    if cred.uid.as_raw() != actor_uid {
        return Err(CoreError::Security(format!(
            "broker socket peer uid {} does not match channel owner uid {actor_uid}",
            cred.uid.as_raw()
        )));
    }
    Ok(stream)
}

#[cfg(not(target_os = "linux"))]
pub async fn dial_broker_channel(_directory: &Path, _actor_uid: u32) -> CoreResult<UnixStream> {
    unsupported_linux()
}

/// Binds a relay Unix socket in the private `0700` `staging` directory, restricts it to
/// `0600` owned by `(vm_uid, vm_gid)` via `lchown`, and atomically renames it into
/// `<jail>/v.sock_<port>`.
#[cfg(unix)]
pub fn open_relay(
    jail: &Path,
    staging: &Path,
    attempt_id: &str,
    vm_uid: u32,
    vm_gid: u32,
    port: u32,
) -> CoreResult<(UnixListener, PathBuf)> {
    use rustix::fs::{AtFlags, Gid, Mode, Uid, chmod, chownat};

    ensure_dir(staging, 0o700)?;
    let meta = fs::symlink_metadata(staging).map_err(|err| {
        CoreError::fs(
            "SW_RELAY_STAGING",
            format!("lstat {}: {err}", staging.display()),
        )
    })?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || (meta.permissions().mode() & 0o777) != 0o700
    {
        return Err(CoreError::invalid(
            "SW_RELAY_STAGING",
            "relay staging directory is not a private 0700 directory",
        ));
    }

    let staged = staging.join(format!("{attempt_id}.sock"));
    if staged.exists() {
        let _ = fs::remove_file(&staged);
    }
    let listener = UnixListener::bind(&staged)
        .map_err(|err| CoreError::io(format!("bind relay socket {}", staged.display()), err))?;

    let target = jail.join(format!("v.sock_{port}"));
    let setup = (|| -> CoreResult<()> {
        chmod(&staged, Mode::from_raw_mode(0o600)).map_err(|err| {
            CoreError::fs(
                "SW_RELAY_CHMOD",
                format!(
                    "chmod {}: {}",
                    staged.display(),
                    std::io::Error::from_raw_os_error(err.raw_os_error())
                ),
            )
        })?;
        chownat(
            rustix::fs::CWD,
            &staged,
            Some(Uid::from_raw(vm_uid)),
            Some(Gid::from_raw(vm_gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|err| {
            CoreError::fs(
                "SW_RELAY_CHOWN",
                format!(
                    "lchown {}: {}",
                    staged.display(),
                    std::io::Error::from_raw_os_error(err.raw_os_error())
                ),
            )
        })?;
        rename_atomic(&staged, &target)
    })();

    if let Err(err) = setup {
        drop(listener);
        let _ = fs::remove_file(&staged);
        return Err(err);
    }
    Ok((listener, target))
}

#[cfg(not(unix))]
pub fn open_relay(
    _jail: &Path,
    _staging: &Path,
    _attempt_id: &str,
    _vm_uid: u32,
    _vm_gid: u32,
    _port: u32,
) -> CoreResult<(UnixListener, PathBuf)> {
    unsupported_linux()
}

struct ActiveRelay {
    generation: u64,
    channel_dir: PathBuf,
    actor_uid: u32,
    socket_path: PathBuf,
    shutdown: Option<oneshot::Sender<()>>,
    done_rx: oneshot::Receiver<()>,
}

struct RelayState {
    next_gen: u64,
    relays: BTreeMap<String, ActiveRelay>,
    tasks: JoinSet<()>,
}

impl RelayState {
    fn prune_exited(&mut self) {
        let exited: Vec<String> = self
            .relays
            .iter_mut()
            .filter_map(|(id, relay)| {
                let done = !matches!(
                    relay.done_rx.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                );
                done.then(|| id.clone())
            })
            .collect();
        for id in exited {
            if let Some(relay) = self.relays.remove(&id) {
                let _ = fs::remove_file(&relay.socket_path);
            }
        }
    }
}

/// Owns all active VM broker relay listeners and their splice tasks via [`JoinSet`].
pub struct BrokerRelayManager {
    state: Arc<Mutex<RelayState>>,
}

impl std::fmt::Debug for BrokerRelayManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.state.lock().map(|s| s.relays.len()).unwrap_or(0);
        f.debug_struct("BrokerRelayManager")
            .field("active_relays", &count)
            .finish()
    }
}

impl Default for BrokerRelayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BrokerRelayManager {
    /// Creates an empty relay manager with no running listeners.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(RelayState {
                next_gen: 0,
                relays: BTreeMap::new(),
                tasks: JoinSet::new(),
            })),
        }
    }

    /// Returns the number of currently active relay listeners.
    pub fn active_count(&self) -> usize {
        self.state
            .lock()
            .map(|mut s| {
                s.prune_exited();
                s.relays.len()
            })
            .unwrap_or(0)
    }

    /// Reconciles active relay listeners to match `wanted`, closing stale ones,
    /// evicting any accept loops that exited, and reopening missing relays.
    pub fn sync_relays(&self, wanted: &[BrokerRelaySpec]) -> CoreResult<()> {
        let mut wanted_map: BTreeMap<&str, &BrokerRelaySpec> = BTreeMap::new();
        for spec in wanted {
            wanted_map.insert(spec.attempt_id.as_str(), spec);
        }

        let mut guard = self.state.lock().map_err(|_| {
            CoreError::invalid("SW_RELAY_LOCK", "broker relay manager mutex poisoned")
        })?;

        // Reap completed relay tasks and evict any exited entries before reconciling.
        while guard.tasks.try_join_next().is_some() {}
        guard.prune_exited();

        let stale: Vec<String> = guard
            .relays
            .iter()
            .filter_map(|(id, relay)| {
                let keep = wanted_map.get(id.as_str()).is_some_and(|spec| {
                    spec.channel_dir == relay.channel_dir && spec.actor_uid == relay.actor_uid
                });
                (!keep).then(|| id.clone())
            })
            .collect();

        for id in stale {
            if let Some(mut relay) = guard.relays.remove(&id) {
                if let Some(tx) = relay.shutdown.take() {
                    let _ = tx.send(());
                }
                let _ = fs::remove_file(&relay.socket_path);
            }
        }

        let mut first_err: Option<CoreError> = None;
        for spec in wanted {
            if guard.relays.contains_key(&spec.attempt_id) {
                continue;
            }
            match open_relay(
                &spec.jail_root,
                &spec.staging_dir,
                &spec.attempt_id,
                spec.vm_uid,
                spec.vm_gid,
                spec.port,
            ) {
                Ok((listener, socket_path)) => {
                    guard.next_gen += 1;
                    let generation = guard.next_gen;
                    let (tx, rx) = oneshot::channel();
                    let (done_tx, done_rx) = oneshot::channel();
                    let channel_dir = spec.channel_dir.clone();
                    let actor_uid = spec.actor_uid;
                    let weak = Arc::downgrade(&self.state);
                    guard.tasks.spawn(serve_relay(
                        listener,
                        channel_dir.clone(),
                        actor_uid,
                        rx,
                        RelayExitGuard {
                            state: weak,
                            attempt_id: spec.attempt_id.clone(),
                            generation,
                            socket_path: socket_path.clone(),
                            done_tx: Some(done_tx),
                        },
                    ));
                    info!(
                        machine = %spec.machine_id,
                        attempt = %spec.attempt_id,
                        port = spec.port,
                        "broker relay open"
                    );
                    guard.relays.insert(
                        spec.attempt_id.clone(),
                        ActiveRelay {
                            generation,
                            channel_dir,
                            actor_uid,
                            socket_path,
                            shutdown: Some(tx),
                            done_rx,
                        },
                    );
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Stops every relay listener, aborts all splice tasks, and unlinks relay sockets.
    pub fn close_all(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let relays = std::mem::take(&mut guard.relays);
            for (_, mut relay) in relays {
                if let Some(tx) = relay.shutdown.take() {
                    let _ = tx.send(());
                }
                let _ = fs::remove_file(&relay.socket_path);
            }
            guard.tasks.abort_all();
        }
    }
}

impl Drop for BrokerRelayManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

struct RelayExitGuard {
    state: Weak<Mutex<RelayState>>,
    attempt_id: String,
    generation: u64,
    socket_path: PathBuf,
    done_tx: Option<oneshot::Sender<()>>,
}

impl Drop for RelayExitGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(());
        }
        if let Some(state) = self.state.upgrade()
            && let Ok(mut guard) = state.try_lock()
            && guard
                .relays
                .get(&self.attempt_id)
                .is_some_and(|r| r.generation == self.generation)
        {
            guard.relays.remove(&self.attempt_id);
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

async fn serve_relay(
    listener: UnixListener,
    directory: PathBuf,
    actor_uid: u32,
    mut shutdown: oneshot::Receiver<()>,
    _exit_guard: RelayExitGuard,
) {
    let mut conns = JoinSet::new();
    loop {
        let next = std::future::poll_fn(|cx| {
            if std::pin::Pin::new(&mut shutdown).poll(cx).is_ready() {
                return std::task::Poll::Ready(None);
            }
            match listener.poll_accept(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await;
        match next {
            Some(Ok((guest, _))) => {
                let dir = directory.clone();
                conns.spawn(async move {
                    match dial_broker_channel(&dir, actor_uid).await {
                        Ok(mut broker) => {
                            let mut guest = guest;
                            let _ = tokio::io::copy_bidirectional(&mut guest, &mut broker).await;
                        }
                        Err(_) => {
                            drop(guest);
                        }
                    }
                });
            }
            Some(Err(_)) | None => break,
        }
        while conns.try_join_next().is_some() {}
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn exited_relay_is_evicted_and_reopened_on_next_sync() {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let tmp = tempfile::tempdir().unwrap();
        let channel = tmp.path().join("channel");
        let jail = tmp.path().join("jail");
        let staging = tmp.path().join("staging");
        fs::create_dir(&channel).unwrap();
        fs::set_permissions(&channel, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&jail).unwrap();
        fs::set_permissions(&jail, fs::Permissions::from_mode(0o700)).unwrap();

        let broker_sock = channel.join(BROKER_SOCKET_NAME);
        let broker_listener = UnixListener::bind(&broker_sock).unwrap();
        let mut echo_tasks = JoinSet::new();
        echo_tasks.spawn(async move {
            while let Ok((mut s, _)) = broker_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let mgr = BrokerRelayManager::new();
        let spec = BrokerRelaySpec {
            attempt_id: "1".repeat(32),
            machine_id: "2".repeat(32),
            jail_root: jail.clone(),
            staging_dir: staging,
            channel_dir: channel,
            actor_uid: uid,
            vm_uid: uid,
            vm_gid: gid,
            port: 7700,
        };
        mgr.sync_relays(std::slice::from_ref(&spec)).unwrap();
        assert_eq!(mgr.active_count(), 1);
        let first_gen = mgr.state.lock().unwrap().relays[&spec.attempt_id].generation;

        // Simulate the accept loop exiting without sync_relays removing the entry.
        let tx = mgr
            .state
            .lock()
            .unwrap()
            .relays
            .get_mut(&spec.attempt_id)
            .unwrap()
            .shutdown
            .take()
            .unwrap();
        let _ = tx.send(());
        for _ in 0..500 {
            if mgr.active_count() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(mgr.active_count(), 0);

        // Next sync reopens a brand-new working listener with a higher generation.
        mgr.sync_relays(std::slice::from_ref(&spec)).unwrap();
        assert_eq!(mgr.active_count(), 1);
        let second_gen = mgr.state.lock().unwrap().relays[&spec.attempt_id].generation;
        assert!(second_gen > first_gen);

        let relay_path = jail.join("v.sock_7700");
        let mut client = UnixStream::connect(&relay_path).await.unwrap();
        client.write_all(b"reopened").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reopened");

        mgr.close_all();
        echo_tasks.abort_all();
    }
}
