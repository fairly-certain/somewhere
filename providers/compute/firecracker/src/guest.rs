//! Verb 5, run a command, in a running Firecracker guest (Phase P1 of
//! `provisioning-on-verbs.md`): the kind speaks guest control protocol version 1 directly to
//! `sw-machined`'s Unix socket (`POST /v1/machines/<id>/guest-control`) via
//! `forge-guest-protocol`, executing the argument vector in the running guest as its user
//! without a shell, without waking the machine, and without shelling out to the `forge` CLI.
//! The request's standard input bytes reach the command's. The guest's `~/.local/bin`, where
//! its Forge companion lives, leads the `PATH`.

#[path = "blocking_pool.rs"]
mod blocking_pool;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(crate) use blocking_pool::{BlockingError, blocking};

use serde_json::json;
use sw_compute::{
    ExecControl, ExecIo, ExecSession, Executor, LookupContext, MachineState, OperationContext,
    ProviderError, ProviderRefusal, RunOutput, RunReply, RunRequest, TerminalSize, reason,
};
use sw_guest_protocol::PROTOCOL_VERSION;
use sw_guest_protocol::client::{ClientError, execute_via_runtime};
use sw_guest_protocol::interactive::{InteractiveWriter, open_via_runtime};
use sw_guest_protocol::request::{Request, Window};
use sw_kernel_types::{Disposition, EffectFuture, Observation as KernelObservation};

use crate::client::RuntimeError;
use crate::guest_stream::InteractiveGuestStream;
use crate::instance::{Firecracker, state};
use crate::wire::Observation;

/// The most of each output stream a batch command keeps.
const OUTPUT_CAP: usize = 16 << 20;

/// The runtime socket through which commands reach running guests directly.
#[derive(Debug, Clone)]
pub(crate) struct GuestChannel {
    pub(crate) socket: PathBuf,
}

/// The ticket a machine name refers to, as the guest's `SOMEWHERE_TICKET` names it.
fn ticket(name: &str) -> Option<String> {
    let (project, number) = name.split_once('-')?;
    let fits = !project.is_empty()
        && project.bytes().all(|b| b.is_ascii_alphabetic())
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit());
    fits.then(|| format!("{}-{number}", project.to_ascii_uppercase()))
}

/// Builds the guest-control protocol v1 `Request` for running `request` in `observed` as
/// `user`, with the guest's `~/.local/bin` first on `PATH` and `SOMEWHERE_MACHINE` (and
/// `SOMEWHERE_TICKET` when the name is a ticket) in the environment. `sw-guestd` enriches the
/// minimal default `PATH` with installed guest dev toolchains unless overridden.
pub(crate) fn guest_request(observed: &Observation, user: &str, request: &RunRequest) -> Request {
    let home = format!("/home/{user}");
    let directory = request.dir.under(&home);
    let name = &observed.machine.spec.name;
    let mut env = BTreeMap::from([
        (
            "PATH".to_owned(),
            format!("{home}/.local/bin:/usr/local/bin:/usr/bin:/bin"),
        ),
        ("SOMEWHERE_MACHINE".to_owned(), name.clone()),
    ]);
    let mut public_env = vec!["PATH".to_owned(), "SOMEWHERE_MACHINE".to_owned()];
    if let Some(ticket) = ticket(name) {
        env.insert("SOMEWHERE_TICKET".to_owned(), ticket);
        public_env.push("SOMEWHERE_TICKET".to_owned());
    }
    if let Some(term) = request
        .terminal
        .as_ref()
        .and_then(|t| t.term.as_deref())
        .filter(|t| !t.trim().is_empty())
    {
        env.insert("TERM".to_owned(), term.to_owned());
        public_env.push("TERM".to_owned());
    }
    for (key, value) in &request.env {
        env.insert(key.clone(), value.clone());
    }
    let terminal = request.terminal.as_ref().map(|t| Window {
        rows: t.size.rows,
        columns: t.size.cols,
    });
    Request {
        expected_boot_id: String::new(),
        protocol: PROTOCOL_VERSION,
        method: "exec".to_owned(),
        user: user.to_owned(),
        argv: request.argv.clone(),
        directory,
        environment: Some(env),
        unset_env: Vec::new(),
        sensitive_args: Vec::new(),
        public_env,
        terminal,
    }
}

struct InteractiveGuestControl {
    name: String,
    timeout: jiff::SignedDuration,
    writer: InteractiveWriter,
}

impl ExecControl for InteractiveGuestControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        let writer = self.writer.clone();
        let name = self.name.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            blocking("fc-guest-stdin", move || {
                writer
                    .write_stdin(&bytes)
                    .map_err(|e| map_client_error(&name, timeout, e))
            })
            .await
            .map_err(BlockingError::into_provider_error)?
        })
    }

    fn resize(&self, size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        let writer = self.writer.clone();
        let name = self.name.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            blocking("fc-guest-resize", move || {
                writer
                    .resize(Window {
                        rows: size.rows,
                        columns: size.cols,
                    })
                    .map_err(|e| map_client_error(&name, timeout, e))
            })
            .await
            .map_err(BlockingError::into_provider_error)?
        })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        let writer = self.writer.clone();
        let name = self.name.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            blocking("fc-guest-eof", move || {
                writer
                    .close_stdin()
                    .map_err(|e| map_client_error(&name, timeout, e))
            })
            .await
            .map_err(BlockingError::into_provider_error)?
        })
    }
}

pub(crate) fn map_client_error(
    name: &str,
    timeout: jiff::SignedDuration,
    err: ClientError,
) -> ProviderError {
    match err {
        ClientError::Timeout => ProviderError::Failed {
            reason: reason::SW_PROVIDER_TIMEOUT,
            message: format!("a command in {name} timed out after {timeout}"),
        },
        other => ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("guest control for {name}: {other}"),
        },
    }
}

impl GuestChannel {
    /// Runs `request` in the running machine `observed` directly over `sw-machined`'s
    /// chunked guest-control stream.
    pub(crate) async fn run(
        &self,
        observed: &Observation,
        request: RunRequest,
    ) -> Result<ExecSession, ProviderError> {
        let name = observed.machine.spec.name.clone();
        let Some(user) = observed.machine.guest_user.as_deref() else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                format!("the runtime names no guest user for {name}, so no command can run in it"),
            )
            .resource(name)
            .into());
        };
        if request.argv.first().is_none_or(|a| a.trim().is_empty()) {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                "a guest command names its executable",
            )
            .into());
        }
        let wire_request = guest_request(observed, user, &request);
        let timeout = Duration::try_from(request.timeout).unwrap_or(Duration::ZERO);
        let streaming = request.terminal.is_some() || request.io == ExecIo::Stream;
        let socket = self.socket.clone();
        let machine_id = observed.machine.id.clone();
        if streaming && request.stdin.is_none() {
            let (_ready, reader, writer) = blocking("fc-guest-open", move || {
                open_via_runtime(&socket, &machine_id, wire_request, timeout)
            })
            .await
            .map_err(BlockingError::into_provider_error)?
            .map_err(|e| map_client_error(&name, request.timeout, e))?;
            let abort = writer.clone();
            let stream =
                InteractiveGuestStream::spawn(name.clone(), request.timeout, reader, abort)?;
            return Ok(ExecSession::interactive(
                Box::new(stream),
                Box::new(InteractiveGuestControl {
                    name,
                    timeout: request.timeout,
                    writer,
                }),
            ));
        }
        let credentials = request.credentials;
        let stdin = request.stdin;
        let output = blocking("fc-guest-exec", move || {
            execute_via_runtime(
                &socket,
                &machine_id,
                credentials,
                wire_request,
                stdin,
                OUTPUT_CAP,
                timeout,
            )
        })
        .await
        .map_err(BlockingError::into_provider_error)?
        .map_err(|e| map_client_error(&name, request.timeout, e))?;
        Ok(RunOutput {
            status: output.status,
            stdout: output.stdout,
            stderr: output.stderr,
            truncated: output.truncated,
        }
        .into())
    }
}

/// Whether an observation names a live (non-retired, non-destroyed) machine eligible for exec
/// and workspace lookups.
pub(crate) fn active_observation(obs: &Observation) -> bool {
    obs.retirement.is_none() && obs.state != "destroyed"
}

/// Refreshes `cache` from active observations and returns the active observation for `name`,
/// skipping retired/destroyed predecessors regardless of order.
fn select_active_for_exec(
    cache: &mut std::collections::HashMap<String, String>,
    machines: Vec<Observation>,
    name: &str,
) -> Option<Observation> {
    let mut matched = None;
    for obs in machines {
        if !active_observation(&obs) {
            continue;
        }
        let spec_name = obs.machine.spec.name.clone();
        cache.insert(spec_name.clone(), obs.machine.id.clone());
        if spec_name == name && matched.is_none() {
            matched = Some(obs);
        }
    }
    if matched.is_none() {
        cache.remove(name);
    }
    matched
}

impl Firecracker {
    /// Cached runtime machine ID for `name`, if previously observed by this process.
    pub(crate) fn cached_exec_id(&self, name: &str) -> Option<String> {
        self.exec_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// Records active `machine_name -> runtime_machine_id` mappings from observed machines so
    /// subsequent single-machine lookups and `exec` calls hit `GET /v1/observations?machine=<id>`.
    pub(crate) fn record_exec_ids(&self, observations: &[Observation]) {
        let mut cache = self.exec_ids.lock().unwrap_or_else(PoisonError::into_inner);
        for obs in observations {
            if active_observation(obs) {
                cache.insert(obs.machine.spec.name.clone(), obs.machine.id.clone());
            }
        }
    }

    /// Records a single `machine_name -> runtime_machine_id` mapping (for example right after
    /// `clone_publication` creates a machine).
    pub(crate) fn record_exec_id(&self, name: &str, machine_id: &str) {
        self.exec_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), machine_id.to_owned());
    }

    /// Removes `name` from the `exec_ids` and `guest_versions` caches (for example on machine deletion).
    pub(crate) fn forget_exec_id(&self, name: &str) {
        self.exec_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
        self.guest_versions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    /// Single-machine fast path using `GET /v1/observations?machine=<id>` plus the warm
    /// `clones_cache` snapshot, avoiding a full multi-machine `/v1/observations` + `/v1/captures`
    /// sweep when the machine ID and clone provenance are already known. Falls back to
    /// [`Self::find_with_status`] on any miss, retirement, name change, or capture-backed copy.
    pub(crate) async fn find_single_with_status(
        &self,
        status: &crate::wire::Status,
        name: &str,
        known_id: Option<&str>,
        deadline: Option<jiff::Timestamp>,
    ) -> Result<Option<crate::members::Member>, RuntimeError> {
        let candidate_id = known_id
            .map(str::to_owned)
            .or_else(|| self.cached_exec_id(name));
        if let Some(id) = candidate_id {
            match self.runtime.observation(&id, deadline).await {
                Ok(Some(obs)) if obs.machine.spec.name == name && active_observation(&obs) => {
                    crate::guest_version::record(
                        &self.guest_versions,
                        std::slice::from_ref(&obs),
                        false,
                    );
                    if let Some(clones) = crate::clones_cache::get(
                        &self.cached_clones,
                        &self.configured,
                        std::slice::from_ref(&obs),
                        self.clock.now(),
                    ) && let Ok(Some(member)) =
                        crate::members::single_member(&self.configured, obs, &clones)
                    {
                        return Ok(Some(member));
                    }
                }
                Ok(_) => {
                    self.forget_exec_id(name);
                }
                Err(_) => {}
            }
        }
        self.find_with_status(status, name, deadline).await
    }

    /// Fast single-machine observation for `Executor::run`: uses the cached runtime machine ID
    /// with `GET /v1/observations?machine=<id>` when warm, falling back to `GET /v1/observations`
    /// (without fetching `generation-clones` or `captures`) on a miss or ID change. Retired and
    /// destroyed historical machines are skipped so a recreated machine with the same name is
    /// never shadowed by its retired predecessor.
    pub(crate) async fn find_for_exec(
        &self,
        name: &str,
    ) -> Result<Option<Observation>, RuntimeError> {
        if !self.runtime_known.load(Ordering::Relaxed) {
            self.runtime.known(None).await?;
            self.runtime_known.store(true, Ordering::Relaxed);
        }
        let cached_id = self.cached_exec_id(name);
        if let Some(id) = cached_id
            && let Ok(Some(obs)) = self.runtime.observation(&id, None).await
            && obs.machine.spec.name == name
            && active_observation(&obs)
        {
            crate::guest_version::record(&self.guest_versions, std::slice::from_ref(&obs), false);
            return Ok(Some(obs));
        }
        let observed = self.runtime.observations(None).await?;
        crate::guest_version::record(&self.guest_versions, &observed.machines, true);
        let mut cache = self.exec_ids.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(select_active_for_exec(&mut cache, observed.machines, name))
    }
}

/// Verb 5. The runtime keeps no record of the commands a guest ran, so the lookup answers
/// unknown, and the kernel never runs a command again on its say-so (F147).
impl Executor for Firecracker {
    fn run<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            let machine = request.machine.as_str();
            let unread = |e: RuntimeError| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: e.to_string(),
            };
            let Some(found) = self.find_for_exec(machine).await.map_err(unread)? else {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("{} lists no machine {machine}", self.id),
                )
                .resource(machine)
                .into());
            };
            let state = state(&found.state);
            if state != MachineState::Running {
                return Ok(RunReply::NotRunning { state });
            }
            Ok(RunReply::Ran(self.guest.run(&found, request).await?))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = KernelObservation {
            provider: self.id.to_string(),
            native: json!({
                "machine": request.machine,
                "run": "the runtime keeps no record of the commands a guest ran",
            }),
        };
        Box::pin(async move { Ok(Disposition::Unknown { observation }) })
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;
    use sw_compute::GuestPath;

    use super::*;

    fn observed(name: &str) -> Observation {
        serde_json::from_value(serde_json::json!({
            "machine": {
                "id": "face0000000000000000000000000078",
                "created_at": "2026-11-07T09:00:00Z",
                "architecture": "amd64",
                "guest_user": "dev",
                "spec": {"name": name}
            },
            "state": "running",
            "desired": "running"
        }))
        .unwrap()
    }

    #[test]
    fn a_guest_request_carries_directory_environment_and_argv() {
        let request = RunRequest::home(
            "int-0002",
            ["forge", "stack", "facts", "-o", "json"],
            SignedDuration::from_secs(90),
        )
        .under_home(GuestPath::new("stack/services/api").unwrap());
        let wire = guest_request(&observed("int-0002"), "dev", &request);
        assert_eq!(wire.protocol, PROTOCOL_VERSION);
        assert_eq!(wire.method, "exec");
        assert_eq!(wire.user, "dev");
        assert_eq!(wire.directory, "/home/dev/stack/services/api");
        assert_eq!(wire.argv, ["forge", "stack", "facts", "-o", "json"]);
        assert_eq!(
            wire.public_env,
            ["PATH", "SOMEWHERE_MACHINE", "SOMEWHERE_TICKET"]
        );
        let env = wire.environment.expect("env");
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/home/dev/.local/bin:/usr/local/bin:/usr/bin:/bin")
        );
        assert_eq!(
            env.get("SOMEWHERE_MACHINE").map(String::as_str),
            Some("int-0002")
        );
        assert_eq!(
            env.get("SOMEWHERE_TICKET").map(String::as_str),
            Some("INT-0002")
        );

        let base = guest_request(
            &observed("base"),
            "dev",
            &RunRequest::home("base", ["true"], SignedDuration::from_secs(1)),
        );
        assert_eq!(base.directory, "/home/dev");
        assert!(!base.public_env.contains(&"SOMEWHERE_TICKET".to_owned()));
        assert!(
            !base
                .environment
                .expect("env")
                .contains_key("SOMEWHERE_TICKET")
        );

        let tty = guest_request(
            &observed("int-0002"),
            "dev",
            &RunRequest::home("int-0002", ["bash"], SignedDuration::from_secs(30)).with_terminal(
                sw_compute::Terminal {
                    size: TerminalSize {
                        cols: 120,
                        rows: 40,
                    },
                    term: Some("xterm-256color".into()),
                },
            ),
        );
        assert_eq!(
            tty.terminal,
            Some(Window {
                rows: 40,
                columns: 120,
            })
        );

        let with_env = guest_request(
            &observed("int-0002"),
            "dev",
            &RunRequest::home("int-0002", ["bash"], SignedDuration::from_secs(30))
                .with_env(BTreeMap::from([(
                    "SOMEWHERE_BRANCH".into(),
                    "INT-0002".into(),
                )]))
                .with_credentials(),
        );
        assert_eq!(
            with_env
                .environment
                .as_ref()
                .and_then(|e| e.get("SOMEWHERE_BRANCH"))
                .map(String::as_str),
            Some("INT-0002")
        );
        assert!(!with_env.public_env.contains(&"SOMEWHERE_BRANCH".to_owned()));
        assert!(tty.public_env.contains(&"TERM".to_owned()));
        assert_eq!(
            tty.environment
                .expect("env")
                .get("TERM")
                .map(String::as_str),
            Some("xterm-256color")
        );
    }

    #[test]
    fn select_active_for_exec_ignores_retired_and_destroyed_predecessors() {
        let mut retired_before = observed("int-9001");
        retired_before.machine.id = "a5389996ecdcbdaf1b2735322523ff74".into();
        retired_before.state = "destroyed".into();
        retired_before.desired = "destroyed".into();
        retired_before.retirement = Some(crate::wire::MachineRetirement {
            id: String::new(),
            account_cleanup_id: String::new(),
            reservation_id: String::new(),
            machine: retired_before.machine.clone(),
            actor_uid: 0,
            request_id: "req-retired".into(),
            retired_at: None,
        });

        let mut live = observed("int-9001");
        live.machine.id = "18fb6d37f8c829b3653048bae5cfa7da".into();

        // Active before retired: retired entry must not overwrite the cached active ID.
        let mut cache = std::collections::HashMap::new();
        let chosen = select_active_for_exec(
            &mut cache,
            vec![live.clone(), retired_before.clone()],
            "int-9001",
        )
        .expect("live machine matched");
        assert_eq!(chosen.machine.id, live.machine.id);
        assert_eq!(
            cache.get("int-9001").map(String::as_str),
            Some(live.machine.id.as_str())
        );

        // Retired before active: retired entry must not shadow the active machine.
        let mut cache = std::collections::HashMap::new();
        let chosen = select_active_for_exec(
            &mut cache,
            vec![retired_before.clone(), live.clone()],
            "int-9001",
        )
        .expect("live machine matched");
        assert_eq!(chosen.machine.id, live.machine.id);
        assert_eq!(
            cache.get("int-9001").map(String::as_str),
            Some(live.machine.id.as_str())
        );

        // Only retired remains: stale cache entry is evicted and None is returned.
        assert!(select_active_for_exec(&mut cache, vec![retired_before], "int-9001").is_none());
        assert!(!cache.contains_key("int-9001"));
    }
}
