//! Brokered access as the composition root runs it (track D's D2): `access.yaml` beside
//! `forge.yaml`, where each destination's secret is read, the directory each machine is given
//! as its broker channel, and `forge-broker`, which `forged` starts, supervises and answers
//! from the access family's memory, off the step loop.
//!
//! A machine's socket opens at `<channel>/broker.sock` while it runs, and each start opens a
//! new one with a new epoch: the manager reads the machines View whenever a step publishes to
//! it, and opens or closes the sockets of the machines whose state or Generation moved. A
//! container sees the directory at `/run/forge`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use sw_broker::protocol::{FromBroker, ToBroker, Verdict};
use sw_compute::{Clock, ProcessRunner};
use sw_config::ContextConfig;
use sw_core::Daemon;
use sw_family_access::{Access, Answer, Ask, Destination, Destinations};
use sw_kernel::{ContextId, EffectFuture, Seq};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::SwdError;

/// The file beside `forge.yaml` that configures brokered access.
pub const FILE: &str = "access.yaml";

/// The socket's name in a machine's channel directory.
pub const SOCKET: &str = "broker.sock";

/// `access.yaml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessFile {
    /// PEM certificates the broker trusts beside the system's, such as a local stand-in's;
    /// a relative path is read from the directory access.yaml is in.
    #[serde(default)]
    pub roots: Option<PathBuf>,
    /// The `forge-broker` executable; beside `forged`'s own when unset.
    #[serde(default)]
    pub broker: Option<PathBuf>,
    #[serde(default)]
    pub destinations: Vec<Destination>,
}

fn config_error(message: String) -> SwdError {
    SwdError::Config {
        reason: "SW_CONFIG_VALIDATION_FAILED",
        message,
    }
}

/// Reads `access.yaml` beside the configuration; a missing file configures nothing.
pub fn load(config: &Path) -> Result<(AccessFile, Destinations), SwdError> {
    let path = config.parent().unwrap_or(Path::new(".")).join(FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((AccessFile::default(), Destinations::default()));
        }
        Err(e) => return Err(config_error(format!("{}: {e}", path.display()))),
    };
    let mut file: AccessFile = if text.trim().is_empty() {
        AccessFile::default()
    } else {
        serde_saphyr::from_str(&text)
            .map_err(|e| config_error(format!("{}: {e}", path.display())))?
    };
    // A relative path is read from the directory access.yaml is in.
    let dir = path.parent().unwrap_or(Path::new("."));
    for named in [&mut file.roots, &mut file.broker].into_iter().flatten() {
        if named.is_relative() {
            *named = dir.join(&*named);
        }
    }
    let destinations = Destinations::new(file.destinations.clone())
        .map_err(|e| config_error(format!("{}: {e}", path.display())))?;
    Ok((file, destinations))
}

pub use crate::contexts::ContextScopedSecrets;
pub use crate::gcp_token::HostSecrets;

/// The channel directories under `<state>/access`: one for each Operation that makes a
/// machine, named by a digest of the instance, the machine and the Operation.
#[derive(Debug, Clone)]
pub struct ChannelDirs {
    pub root: PathBuf,
}

impl sw_family_machines::Channels for ChannelDirs {
    fn directory(
        &self,
        instance: &sw_compute::InstanceId,
        machine: &str,
        operation: sw_kernel::OperationId,
    ) -> Result<String, String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let digest = sw_digest::digest::<sw_digest::Payload>(
            &serde_json::json!({"instance": instance.as_str(), "machine": machine, "operation": operation.to_string()})
                .to_string(),
        )
        .map_err(|e| e.to_string())?
        .to_string();
        let hex = digest.trim_start_matches("sha256:");
        let dir = self.root.join(&hex[..hex.len().min(16)]);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        // The root may have been made by a umask that hides it from the engine.
        std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", self.root.display()))?;
        Ok(dir.display().to_string())
    }
}

/// Whether `forge-broker` runs and answers, as the daemon's readiness step reads it.
#[derive(Debug, Clone, Default)]
pub struct Health {
    up: Arc<AtomicBool>,
    detail: Arc<Mutex<String>>,
}

impl Health {
    pub fn up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }

    pub fn detail(&self) -> String {
        self.detail
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, up: bool, detail: String) {
        self.up.store(up, Ordering::Release);
        *self.detail.lock().unwrap_or_else(PoisonError::into_inner) = detail;
    }
}

/// One machine's open socket.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Socket {
    channel: String,
    generation: u64,
    epoch: String,
}

/// Where a start waiting for its socket hears whether it opened.
type Opened = tokio::sync::oneshot::Sender<Result<(), String>>;

/// Brokered access as `forged` runs it.
#[derive(Debug)]
pub struct Brokered {
    pub access: Arc<Access>,
    pub dirs: ChannelDirs,
    pub health: Health,
    executable: PathBuf,
    roots: Option<PathBuf>,
    contexts: crate::contexts::BrokerContextGate,
    sockets: Mutex<BTreeMap<String, Socket>>,
    /// Each bundle process's socket and live reference count, by principal (K3): opened at
    /// module start in its private directory, closed only when the last process referencing
    /// that principal ends.
    bundles: Mutex<BTreeMap<String, (PathBuf, usize)>>,
    /// The starts waiting for their socket to open, by listener.
    waiting: Mutex<BTreeMap<String, Vec<Opened>>>,
    /// Active `(principal, destination)` grants last observed in the `access` View, used to
    /// push immediate `ToBroker::Revoke` signals when a grant is revoked mid-stream.
    active_grants: Mutex<BTreeSet<(String, String)>>,
    sender: Mutex<Option<mpsc::UnboundedSender<ToBroker>>>,
    opened: AtomicU64,
    /// The daemon's epoch, which every socket's epoch begins with, once `run` knows it.
    epoch: AtomicU64,
    clock: Arc<dyn Clock>,
}

impl Brokered {
    pub fn new(
        access: Arc<Access>,
        file: &AccessFile,
        state: &Path,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let executable = file
            .broker
            .clone()
            .unwrap_or_else(|| crate::sibling_binary("sw-broker"));
        Self {
            access,
            dirs: ChannelDirs {
                root: state.join("access"),
            },
            health: Health::default(),
            executable,
            roots: file.roots.clone(),
            contexts: crate::contexts::BrokerContextGate::default(),
            sockets: Mutex::new(BTreeMap::new()),
            bundles: Mutex::new(BTreeMap::new()),
            waiting: Mutex::new(BTreeMap::new()),
            active_grants: Mutex::new(BTreeSet::new()),
            sender: Mutex::new(None),
            opened: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            clock,
        }
    }

    /// Attaches the configured workspace contexts for per-`(ContextId, destination)` isolation.
    #[must_use]
    pub fn with_contexts(mut self, contexts: BTreeMap<String, ContextConfig>) -> Self {
        crate::contexts::bind_context_policies(&self.access, &contexts);
        self.contexts.config_contexts = contexts;
        self
    }

    /// Binds `principal` (machine or bundle) to `context` for broker access and secret scoping.
    pub fn bind_principal_context(&self, principal: &str, context: &ContextId) {
        self.contexts
            .bind_principal(&self.access, principal, context);
    }

    /// Records the [`ContextId`] that authorized `(principal, destination)`.
    pub fn bind_grant_context(&self, principal: &str, destination: &str, context: &ContextId) {
        self.contexts.bind_grant(principal, destination, context);
    }

    /// Resolves the [`ContextId`] currently bound to `principal`, defaulting to `ContextId::default()`.
    pub fn context_of(&self, principal: &str) -> ContextId {
        self.contexts.context_of(&self.access, principal)
    }

    /// Evaluates one broker [`Ask`] under `(context, ask.destination)` isolation.
    pub async fn decide_in_context(&self, context: &ContextId, ask: &Ask) -> Answer {
        self.contexts.decide(&self.access, context, ask).await
    }

    /// Synchronizes `machines` View principal/context bindings and `access` View grants from
    /// `daemon` using the same production reconciliation path as [`Brokered::run`].
    pub async fn sync_views(&self, daemon: &Daemon, load_into_access: bool) {
        let epoch = daemon.info().epoch.get();
        self.epoch.store(epoch, Ordering::Relaxed);
        self.reconcile(
            epoch,
            &crate::contexts::read_broker_view(daemon, "machines").await,
        );
        let snap =
            crate::access_sync::sync_grants(&self.contexts, &self.access, daemon, load_into_access)
                .await;
        self.apply_grant_sync(snap, !load_into_access);
    }

    /// Immediately interrupts any in-flight broker streams for `principal` (optionally scoped
    /// to one `destination`).
    pub fn revoke_active(&self, principal: &str, destination: Option<&str>) {
        self.send(ToBroker::Revoke {
            principal: principal.to_owned(),
            destination: destination.map(str::to_owned),
            epoch: None,
        });
    }

    fn apply_grant_sync(
        &self,
        snap: crate::access_sync::GrantSyncSnapshot,
        emit_revocations: bool,
    ) {
        let revoked = {
            let mut active = self
                .active_grants
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            crate::access_sync::diff_revoked_grants(&mut active, snap, emit_revocations)
        };
        for (principal, destination) in revoked {
            self.revoke_active(&principal, Some(&destination));
        }
    }

    /// Returns the broker socket epoch currently open for `principal`, if any.
    pub fn socket_epoch(&self, principal: &str) -> Option<String> {
        self.sockets().get(principal).map(|s| s.epoch.clone())
    }

    fn bundles(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, (PathBuf, usize)>> {
        self.bundles.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a bundle process's socket with a new epoch (K3), as a machine's opens.
    fn open_bundle(&self, principal: &str, path: &Path) {
        let epoch = format!(
            "e{}-{}",
            self.epoch.load(Ordering::Relaxed),
            self.opened.fetch_add(1, Ordering::Relaxed) + 1
        );
        self.access.opened(principal, &epoch);
        self.send(ToBroker::Open {
            listener: principal.to_owned(),
            principal: principal.to_owned(),
            epoch,
            path: path.to_path_buf(),
        });
    }

    /// Answers every start waiting for `listener`'s socket.
    fn heard(&self, listener: &str, answer: Result<(), String>) {
        let waiting = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(listener)
            .unwrap_or_default();
        for waiter in waiting {
            let _ = waiter.send(answer.clone());
        }
    }

    fn sockets(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Socket>> {
        self.sockets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn send(&self, message: ToBroker) {
        if let Some(sender) = &*self.sender.lock().unwrap_or_else(PoisonError::into_inner) {
            let _ = sender.send(message);
        }
    }

    /// Opens `principal`'s socket in `channel` with a new epoch: the access family hears the
    /// epoch before the broker can accept a request on it.
    fn open(&self, epoch_prefix: u64, principal: &str, channel: &str, generation: u64) {
        let epoch = format!(
            "e{epoch_prefix}-{}",
            self.opened.fetch_add(1, Ordering::Relaxed) + 1
        );
        self.access.opened(principal, &epoch);
        self.send(ToBroker::Open {
            listener: principal.to_owned(),
            principal: principal.to_owned(),
            epoch: epoch.clone(),
            path: Path::new(channel).join(SOCKET),
        });
        self.sockets().insert(
            principal.to_owned(),
            Socket {
                channel: channel.to_owned(),
                generation,
                epoch,
            },
        );
    }

    fn close(&self, principal: &str) {
        self.access.closed(principal);
        self.send(ToBroker::Close {
            listener: principal.to_owned(),
        });
        self.sockets().remove(principal);
    }

    /// Brings the sockets to the machines View: every running machine with a channel under
    /// this daemon's root has one, opened again when its Generation moved, as a start moves
    /// it; every other socket closes.
    fn reconcile(&self, epoch_prefix: u64, rows: &[Value]) {
        let mut channels = BTreeMap::new();
        let mut running = BTreeMap::new();
        for row in rows {
            let current = row.get("current").unwrap_or(row);
            let (Some(machine), Some(channel)) = (
                current.get("machine").and_then(Value::as_str),
                current.get("channel").and_then(Value::as_str),
            ) else {
                continue;
            };
            if !Path::new(channel).starts_with(&self.dirs.root) {
                continue;
            }
            let principal = format!("machine:{machine}");
            let row_ctx = current
                .get("context")
                .and_then(Value::as_str)
                .or_else(|| row.get("context").and_then(Value::as_str))
                .or_else(|| current.pointer("/metadata/context").and_then(Value::as_str))
                .and_then(|s| s.parse::<ContextId>().ok())
                .or_else(|| {
                    machine.split_once('/').and_then(|(inst, _)| {
                        crate::contexts::context_for_provider(&self.contexts.config_contexts, inst)
                    })
                });
            if let Some(ctx) = row_ctx {
                self.bind_principal_context(&principal, &ctx);
            }
            channels.insert(principal.clone(), channel.to_owned());
            if current.get("observed").and_then(Value::as_str) == Some("running") {
                let generation = current
                    .pointer("/resource/generation")
                    .and_then(Value::as_u64)
                    .unwrap_or_default();
                running.insert(principal, (channel.to_owned(), generation));
            }
        }
        self.access.machines(channels);
        let open: Vec<(String, Socket)> = self
            .sockets()
            .iter()
            .map(|(p, s)| (p.clone(), s.clone()))
            .collect();
        for (principal, socket) in open {
            match running.get(&principal) {
                Some((channel, generation))
                    if *channel == socket.channel && *generation == socket.generation => {}
                _ => self.close(&principal),
            }
        }
        for (principal, (channel, generation)) in running {
            if !self.sockets().contains_key(&principal) {
                self.open(epoch_prefix, &principal, &channel, generation);
            }
        }
    }

    /// Runs brokered access for `daemon` until it stops: loads the grants the log holds,
    /// starts `forge-broker` and keeps it running, and follows the machines and access Views.
    pub async fn run(self: Arc<Self>, daemon: Daemon) {
        let initial =
            crate::access_sync::sync_grants(&self.contexts, &self.access, &daemon, true).await;
        self.apply_grant_sync(initial, false);
        let epoch = daemon.info().epoch.get();
        self.epoch.store(epoch, Ordering::Relaxed);
        let mut supervisor = tokio::task::JoinSet::new();
        supervisor.spawn(self.clone().supervise(epoch));
        let mut changes = daemon.feed().changes();
        let mut seen = daemon.feed().newest().map_or(Seq::ZERO, |c| c.seq);
        self.reconcile(
            epoch,
            &crate::contexts::read_broker_view(&daemon, "machines").await,
        );
        loop {
            if changes.changed().await.is_err() || daemon.feed().is_closed() {
                break;
            }
            let (touched_machines, touched_access) =
                crate::access_sync::touched_views(&daemon, &mut seen);
            if touched_machines {
                self.reconcile(
                    epoch,
                    &crate::contexts::read_broker_view(&daemon, "machines").await,
                );
            }
            if touched_access {
                let snap =
                    crate::access_sync::sync_grants(&self.contexts, &self.access, &daemon, false)
                        .await;
                self.apply_grant_sync(snap, true);
            }
        }
        for principal in self.sockets().keys().cloned().collect::<Vec<_>>() {
            self.close(&principal);
        }
        supervisor.abort_all();
    }

    /// Starts `forge-broker`, answers it, and starts it again when it exits, opening every
    /// running machine's socket again with a new epoch.
    async fn supervise(self: Arc<Self>, epoch: u64) {
        let mut backoff = jiff::SignedDuration::from_millis(250);
        loop {
            match self.clone().serve_once(epoch).await {
                Ok(()) => backoff = jiff::SignedDuration::from_millis(250),
                Err(detail) => {
                    tracing::warn!(broker = %self.executable.display(), %detail, "access.broker_down");
                    self.health.set(false, detail);
                }
            }
            *self.sender.lock().unwrap_or_else(PoisonError::into_inner) = None;
            for principal in self.sockets().keys() {
                self.access.closed(principal);
            }
            self.clock.sleep(backoff).await;
            backoff = backoff
                .saturating_add(backoff)
                .min(jiff::SignedDuration::from_secs(30));
        }
    }

    async fn serve_once(self: Arc<Self>, epoch: u64) -> Result<(), String> {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(process): forged starts the broker process"
        )]
        let mut command = tokio::process::Command::new(&self.executable);
        if let Some(roots) = &self.roots {
            command.arg("--roots").arg(roots);
        }
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true);
        let mut child = crate::spawn_tokio(&mut command)
            .map_err(|e| format!("{} could not start: {e}", self.executable.display()))?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("sw-broker's pipe was not made".into());
        };
        let (sender, mut outbox) = mpsc::unbounded_channel::<ToBroker>();
        let mut writer = tokio::task::JoinSet::new();
        writer.spawn(async move {
            while let Some(message) = outbox.recv().await {
                let Ok(mut line) = serde_json::to_vec(&message) else {
                    continue;
                };
                line.push(b'\n');
                if stdin.write_all(&line).await.is_err() || stdin.flush().await.is_err() {
                    break;
                }
            }
        });
        let mut asks = tokio::task::JoinSet::new();
        let mut lines = BufReader::new(stdout).lines();
        loop {
            let line = tokio::select! {
                next = lines.next_line() => match next {
                    Ok(Some(line)) => line,
                    _ => break,
                },
                Some(_) = asks.join_next(), if !asks.is_empty() => continue,
            };
            let Ok(message) = serde_json::from_str::<FromBroker>(&line) else {
                continue;
            };
            match message {
                FromBroker::Ready { version } => {
                    *self.sender.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(sender.clone());
                    self.health.set(
                        true,
                        format!(
                            "sw-broker runs (protocol {version}) from {}",
                            self.executable.display()
                        ),
                    );
                    tracing::info!(broker = %self.executable.display(), "access.broker_ready");
                    let open: Vec<(String, Socket)> = self
                        .sockets()
                        .iter()
                        .map(|(p, s)| (p.clone(), s.clone()))
                        .collect();
                    for (principal, socket) in open {
                        self.open(epoch, &principal, &socket.channel, socket.generation);
                    }
                    let bundles: Vec<(String, PathBuf)> = self
                        .bundles()
                        .iter()
                        .map(|(p, (s, _))| (p.clone(), s.clone()))
                        .collect();
                    for (principal, socket) in bundles {
                        self.open_bundle(&principal, &socket);
                    }
                }
                FromBroker::Opened { listener, error } => {
                    if let Some(error) = &error {
                        tracing::warn!(%listener, %error, "access.socket_not_opened");
                    }
                    self.heard(&listener, error.map_or(Ok(()), Err));
                }
                FromBroker::Ask {
                    id,
                    principal,
                    epoch: socket,
                    destination,
                    method,
                    path,
                } => {
                    let brokered = self.clone();
                    let sender = sender.clone();
                    asks.spawn(async move {
                        let ctx = brokered.contexts.context_of_ask(
                            &brokered.access,
                            &principal,
                            &destination,
                        );
                        let ask = Ask {
                            principal,
                            epoch: socket,
                            destination,
                            method,
                            path,
                        };
                        let verdict = match brokered.decide_in_context(&ctx, &ask).await {
                            Answer::Allow { base, header } => Verdict::Allow {
                                base,
                                header: [header.0, header.1],
                                limits: None,
                            },
                            Answer::Refuse { reason, message } => Verdict::Refuse {
                                reason: reason.to_string(),
                                message,
                            },
                        };
                        let _ = sender.send(ToBroker::Answer { id, verdict });
                    });
                }
                FromBroker::Refused {
                    principal,
                    epoch: socket,
                    destination,
                    method,
                    path,
                    reason,
                } => {
                    let ask = Ask {
                        principal,
                        epoch: socket,
                        destination,
                        method,
                        path,
                    };
                    self.access.refused_at_broker(
                        &ask,
                        sw_kernel::Reason::read(reason),
                        "refused by the broker",
                    );
                }
                FromBroker::Used {
                    principal,
                    destination,
                    bytes,
                    ..
                } => self.access.used(&principal, &destination, bytes),
            }
        }
        writer.abort_all();
        asks.abort_all();
        let status = child.wait().await.map_err(|e| e.to_string())?;
        Err(format!("sw-broker exited: {status}"))
    }
}

/// How long a bundle's start waits for its socket to open.
const OPEN_WAIT: Duration = Duration::from_secs(10);

impl sw_extensions::Brokering for Brokered {
    fn declare(
        &self,
        principal: &str,
        channel: &str,
        destinations: &[Value],
    ) -> Result<(), String> {
        let list: Vec<Destination> = destinations
            .iter()
            .map(|d| serde_json::from_value(d.clone()).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        let destinations = Destinations::new(list).map_err(|e| e.to_string())?;
        if let Some(ctx) = crate::contexts::bundle_principal_context(principal) {
            self.bind_principal_context(principal, &ctx);
        }
        self.access.declare_bundle(principal, channel, destinations);
        Ok(())
    }

    fn open<'a>(
        &'a self,
        principal: &'a str,
        socket: &'a Path,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let (heard, answer) = tokio::sync::oneshot::channel();
            self.waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(principal.to_owned())
                .or_default()
                .push(heard);
            self.bundles()
                .entry(principal.to_owned())
                .and_modify(|(p, c)| {
                    *p = socket.to_path_buf();
                    *c = c.saturating_add(1);
                })
                .or_insert_with(|| (socket.to_path_buf(), 1));
            // With no broker running yet, the socket opens when it says it is ready.
            self.open_bundle(principal, socket);
            match tokio::time::timeout(OPEN_WAIT, answer).await {
                Ok(Ok(opened)) => opened,
                Ok(Err(_)) => Err("sw-broker went away".into()),
                Err(_) => Err(format!(
                    "sw-broker did not open {} within {OPEN_WAIT:?}: {}",
                    socket.display(),
                    self.health.detail()
                )),
            }
        })
    }

    fn close(&self, principal: &str) {
        let mut bundles = self.bundles();
        if let Some((_, c)) = bundles.get_mut(principal)
            && *c > 1
        {
            *c -= 1;
            return;
        }
        bundles.remove(principal);
        drop(bundles);
        self.access.end_bundle(principal);
        self.send(ToBroker::Close {
            listener: principal.to_owned(),
        });
    }
}

/// The host's secrets for brokered access, through the accounts store the configuration
/// chose.
pub fn secrets(
    config: &crate::config::Config,
    home: &Path,
    runner: Arc<dyn ProcessRunner>,
) -> Result<HostSecrets, SwdError> {
    Ok(HostSecrets {
        environment: Arc::new(crate::accounts::HostEnvironment::new(home)),
        store: sw_family_accounts::store::open(&crate::accounts::store_choice(config)?, runner),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sw_compute::{ProcessError, SecretReader};
    use sw_family_access::{Credential, GrantRow};
    use sw_family_accounts::store::Store;
    use sw_family_accounts::values::Environment;

    #[derive(Debug)]
    struct Secret;

    impl SecretReader for Secret {
        fn secret<'a>(&'a self, _name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
            Box::pin(async { Ok(b"s3cret".to_vec()) })
        }
    }

    /// The broker's clock, and the time of every grant and Operation the tests make.
    fn at() -> jiff::Timestamp {
        "2026-11-17T09:00:00Z".parse().expect("an instant")
    }

    fn brokered(state: &Path) -> Brokered {
        let destinations = Destinations::new(vec![Destination {
            name: "gitlab".into(),
            base: "https://gitlab.example.com".into(),
            account: "GITLAB_TOKEN".into(),
            credential: Credential::Bearer,
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
        }])
        .expect("a destination");
        let access = Arc::new(Access::new(destinations, Arc::new(Secret), Arc::new(at)));
        access.load(&[]);
        Brokered::new(
            access,
            &AccessFile::default(),
            state,
            Arc::new(sw_compute::SystemClock),
        )
    }

    fn row(machine: &str, channel: &Path, state: &str, generation: u64) -> Value {
        json!({"current": {"machine": machine, "channel": channel.display().to_string(), "observed": state, "resource": {"generation": generation}}})
    }

    fn ask(epoch: &str) -> Ask {
        Ask {
            principal: "machine:docker/a".into(),
            epoch: epoch.into(),
            destination: "gitlab".into(),
            method: "GET".into(),
            path: "/api/v4/user".into(),
        }
    }

    fn epoch_of(b: &Brokered) -> Option<String> {
        b.sockets().get("machine:docker/a").map(|s| s.epoch.clone())
    }

    #[tokio::test]
    async fn a_stop_closes_the_socket_a_start_opens_a_new_one_and_a_delete_ends_the_grants() {
        let dir = tempfile::tempdir().expect("a directory");
        let b = brokered(dir.path());
        let first = b.dirs.root.join("aaaa");
        b.reconcile(7, &[row("docker/a", &first, "running", 10)]);
        let opened = epoch_of(&b).expect("a socket for the running machine");
        b.access.apply(GrantRow {
            key: GrantRow::key_of("machine:docker/a", "gitlab"),
            kind: "grant".into(),
            principal: "machine:docker/a".into(),
            destination: "gitlab".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            channel: Some(first.display().to_string()),
            operation: "op_1".into(),
            at: at(),
        });
        assert!(matches!(
            b.access.decide(&ask(&opened)).await,
            Answer::Allow { .. }
        ));
        // Read again with nothing moved: the same socket.
        b.reconcile(7, &[row("docker/a", &first, "running", 10)]);
        assert_eq!(epoch_of(&b), Some(opened.clone()));
        // A stop closes it, and a request on it is refused.
        b.reconcile(7, &[row("docker/a", &first, "stopped", 11)]);
        assert_eq!(epoch_of(&b), None);
        let refused = b.access.decide(&ask(&opened)).await;
        assert!(
            matches!(&refused, Answer::Refuse { reason, .. } if reason.as_str() == "SW_ACCESS_EPOCH"),
            "{refused:?}"
        );
        // The next start opens a new one; the old epoch stays refused.
        b.reconcile(7, &[row("docker/a", &first, "running", 12)]);
        let again = epoch_of(&b).expect("a new socket");
        assert_ne!(again, opened);
        assert!(matches!(
            b.access.decide(&ask(&again)).await,
            Answer::Allow { .. }
        ));
        assert!(matches!(
            b.access.decide(&ask(&opened)).await,
            Answer::Refuse { .. }
        ));
        // A delete ends the grant: the machine made again under the name has another channel,
        // and its requests are refused though its grant row stands.
        b.reconcile(7, &[]);
        assert_eq!(epoch_of(&b), None);
        let second = b.dirs.root.join("bbbb");
        b.reconcile(7, &[row("docker/a", &second, "running", 20)]);
        let made_again = epoch_of(&b).expect("the new machine's socket");
        let refused = b.access.decide(&ask(&made_again)).await;
        assert!(
            matches!(&refused, Answer::Refuse { reason, .. } if reason.as_str() == "SW_ACCESS_EPOCH"),
            "{refused:?}"
        );
        // A channel outside the daemon's own root is never opened.
        b.reconcile(7, &[row("docker/c", Path::new("/elsewhere"), "running", 1)]);
        assert!(b.sockets().get("machine:docker/c").is_none());
    }

    #[test]
    fn each_operation_gets_its_own_directory() {
        use sw_family_machines::Channels as _;
        let dir = tempfile::tempdir().expect("a directory");
        let dirs = ChannelDirs {
            root: dir.path().join("access"),
        };
        let instance = sw_compute::InstanceId::new("docker").expect("an ID");
        let at = at();
        let one = sw_kernel::OperationId::from_parts(at, 1);
        let two = sw_kernel::OperationId::from_parts(at, 2);
        let a = dirs.directory(&instance, "a", one).expect("a directory");
        assert_eq!(dirs.directory(&instance, "a", one).expect("again"), a);
        assert_ne!(dirs.directory(&instance, "a", two).expect("another"), a);
        assert!(Path::new(&a).is_dir());
        assert!(Path::new(&a).starts_with(&dirs.root));
    }

    #[tokio::test]
    async fn a_secret_is_an_environment_variable_or_an_accounts_store_field() {
        /// A store that holds nothing, on every host.
        #[derive(Debug)]
        struct Empty;
        impl Store for Empty {
            fn name(&self) -> &'static str {
                "empty"
            }
            fn get<'a>(
                &'a self,
                _account: &'a str,
                _fields: &'a [&'a str],
            ) -> EffectFuture<
                'a,
                Result<sw_family_accounts::values::Values, sw_family_accounts::store::StoreError>,
            > {
                Box::pin(async { Ok(sw_family_accounts::values::Values::new()) })
            }
            fn set<'a>(
                &'a self,
                _account: &'a str,
                _values: &'a sw_family_accounts::values::Values,
            ) -> EffectFuture<'a, Result<(), sw_family_accounts::store::StoreError>> {
                Box::pin(async { Ok(()) })
            }
        }
        #[derive(Debug)]
        struct Env;
        impl Environment for Env {
            fn var(&self, name: &str) -> Option<String> {
                (name == "GITLAB_TOKEN").then(|| "from-env".into())
            }
            fn dotenv(&self, _name: &str) -> Option<String> {
                None
            }
        }
        let secrets = HostSecrets {
            environment: Arc::new(Env),
            store: Arc::new(Empty),
        };
        assert_eq!(
            secrets.secret("GITLAB_TOKEN").await.expect("a value"),
            b"from-env"
        );
        assert!(secrets.secret("TRACKER_TOKEN").await.is_err());
        assert!(secrets.secret("tracker/token").await.is_err());
        assert!(secrets.secret("lowercase").await.is_err());
    }

    #[tokio::test]
    async fn broker_isolates_grants_and_secrets_by_context_and_destination() {
        #[derive(Debug)]
        struct EmptyStore;
        impl Store for EmptyStore {
            fn name(&self) -> &'static str {
                "empty"
            }
            fn get<'a>(
                &'a self,
                _account: &'a str,
                _fields: &'a [&'a str],
            ) -> EffectFuture<
                'a,
                Result<sw_family_accounts::values::Values, sw_family_accounts::store::StoreError>,
            > {
                Box::pin(async { Ok(sw_family_accounts::values::Values::new()) })
            }
            fn set<'a>(
                &'a self,
                _account: &'a str,
                _values: &'a sw_family_accounts::values::Values,
            ) -> EffectFuture<'a, Result<(), sw_family_accounts::store::StoreError>> {
                Box::pin(async { Ok(()) })
            }
        }
        #[derive(Debug)]
        struct ScopedEnv;
        impl Environment for ScopedEnv {
            fn var(&self, name: &str) -> Option<String> {
                match name {
                    "SOMEWHERE_CTX_PERSONAL_GITHUB_TOKEN" => Some("personal-secret".into()),
                    "SOMEWHERE_CTX_WORK_GITHUB_TOKEN" => Some("work-secret".into()),
                    _ => None,
                }
            }
            fn dotenv(&self, _name: &str) -> Option<String> {
                None
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let destinations = Destinations::new(vec![Destination {
            name: "github".into(),
            base: "https://api.github.com".into(),
            account: "GITHUB_TOKEN".into(),
            credential: Credential::Bearer,
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
        }])
        .expect("dest");

        let mut contexts = BTreeMap::new();
        contexts.insert(
            "personal".into(),
            ContextConfig {
                destinations: vec!["github".into()],
                accounts_namespace: Some("personal".into()),
                ..ContextConfig::default()
            },
        );
        contexts.insert(
            "work".into(),
            ContextConfig {
                destinations: vec!["github".into()],
                accounts_namespace: Some("work".into()),
                ..ContextConfig::default()
            },
        );

        let secrets = Arc::new(ContextScopedSecrets::new(
            HostSecrets {
                environment: Arc::new(ScopedEnv),
                store: Arc::new(EmptyStore),
            },
            contexts.clone(),
        ));
        let access = Arc::new(Access::new(destinations, secrets, Arc::new(at)));
        access.load(&[]);
        let b = Brokered::new(
            access,
            &AccessFile::default(),
            dir.path(),
            Arc::new(sw_compute::SystemClock),
        )
        .with_contexts(contexts);

        let personal_ctx: ContextId = "personal".parse().unwrap();
        let work_ctx: ContextId = "work".parse().unwrap();

        let p_chan = b.dirs.root.join("p1");
        let w_chan = b.dirs.root.join("w1");
        b.reconcile(
            1,
            &[
                json!({"current": {"machine": "docker/p-vm", "context": "personal", "channel": p_chan.display().to_string(), "observed": "running", "resource": {"generation": 1}}}),
                json!({"current": {"machine": "docker/w-vm", "context": "work", "channel": w_chan.display().to_string(), "observed": "running", "resource": {"generation": 1}}}),
            ],
        );
        let p_epoch = b
            .sockets()
            .get("machine:docker/p-vm")
            .unwrap()
            .epoch
            .clone();
        let w_epoch = b
            .sockets()
            .get("machine:docker/w-vm")
            .unwrap()
            .epoch
            .clone();

        b.bind_grant_context("machine:docker/p-vm", "github", &personal_ctx);
        b.access.apply(GrantRow {
            key: GrantRow::key_in_context(&personal_ctx, "machine:docker/p-vm", "github"),
            kind: "grant".into(),
            principal: "machine:docker/p-vm".into(),
            destination: "github".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            channel: Some(p_chan.display().to_string()),
            operation: "op_p1".into(),
            at: at(),
        });
        b.bind_grant_context("machine:docker/w-vm", "github", &work_ctx);
        b.access.apply(GrantRow {
            key: GrantRow::key_in_context(&work_ctx, "machine:docker/w-vm", "github"),
            kind: "grant".into(),
            principal: "machine:docker/w-vm".into(),
            destination: "github".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            channel: Some(w_chan.display().to_string()),
            operation: "op_w1".into(),
            at: at(),
        });

        let p_ask = Ask {
            principal: "machine:docker/p-vm".into(),
            epoch: p_epoch,
            destination: "github".into(),
            method: "GET".into(),
            path: "/user".into(),
        };
        let w_ask = Ask {
            principal: "machine:docker/w-vm".into(),
            epoch: w_epoch,
            destination: "github".into(),
            method: "GET".into(),
            path: "/user".into(),
        };

        // Each context resolves strictly its own secret for github.com.
        match b.decide_in_context(&personal_ctx, &p_ask).await {
            Answer::Allow { header, .. } => assert_eq!(header.1, "Bearer personal-secret"),
            other => panic!("expected personal allow, got {other:?}"),
        }
        match b.decide_in_context(&work_ctx, &w_ask).await {
            Answer::Allow { header, .. } => assert_eq!(header.1, "Bearer work-secret"),
            other => panic!("expected work allow, got {other:?}"),
        }

        // Cross-context reuse is refused with SW_CONTEXT_BOUNDARY_VIOLATION in both directions.
        let cross1 = b.decide_in_context(&work_ctx, &p_ask).await;
        assert!(
            matches!(&cross1, Answer::Refuse { reason, .. } if reason.as_str() == "SW_CONTEXT_BOUNDARY_VIOLATION"),
            "{cross1:?}"
        );
        let cross2 = b.decide_in_context(&personal_ctx, &w_ask).await;
        assert!(
            matches!(&cross2, Answer::Refuse { reason, .. } if reason.as_str() == "SW_CONTEXT_BOUNDARY_VIOLATION"),
            "{cross2:?}"
        );

        // Broker also derives ask context from reconciled access View grant rows when a
        // machine on a shared provider has no explicit machine-row context binding.
        let shared_chan = b.dirs.root.join("shared1");
        b.reconcile(
            2,
            &[json!({"current": {"machine": "docker/shared-vm", "channel": shared_chan.display().to_string(), "observed": "running", "resource": {"generation": 1}}})],
        );
        let shared_epoch = b
            .sockets()
            .get("machine:docker/shared-vm")
            .unwrap()
            .epoch
            .clone();
        b.contexts.replace_grants_from_rows(&[(
            work_ctx.clone(),
            json!({
                "kind": "grant",
                "state": "active",
                "key": GrantRow::key_in_context(&work_ctx, "machine:docker/shared-vm", "github"),
                "principal": "machine:docker/shared-vm",
                "destination": "github",
            }),
        )]);
        b.access.apply(GrantRow {
            key: GrantRow::key_in_context(&work_ctx, "machine:docker/shared-vm", "github"),
            kind: "grant".into(),
            principal: "machine:docker/shared-vm".into(),
            destination: "github".into(),
            state: "active".into(),
            methods: vec!["GET".into()],
            paths: vec!["/".into()],
            channel: Some(shared_chan.display().to_string()),
            operation: "op_s1".into(),
            at: at(),
        });
        let derived_ctx =
            b.contexts
                .context_of_ask(&b.access, "machine:docker/shared-vm", "github");
        assert_eq!(derived_ctx, work_ctx);
        let shared_ask = Ask {
            principal: "machine:docker/shared-vm".into(),
            epoch: shared_epoch,
            destination: "github".into(),
            method: "GET".into(),
            path: "/user".into(),
        };
        match b.decide_in_context(&derived_ctx, &shared_ask).await {
            Answer::Allow { header, .. } => assert_eq!(header.1, "Bearer work-secret"),
            other => panic!("expected work allow from derived grant context, got {other:?}"),
        }
    }
}
