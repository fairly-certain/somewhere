//! One Firecracker instance: the machines it manages ([`members`](crate::members)), listed
//! from the runtime's records and observations, and their cold start and stop. The instance keeps nothing in memory but
//! the runtime generation it last read. A start is keyed at the runtime by a request ID
//! derived from its attempt (ownership design, O2), so the same attempt asked again is the
//! same launch, and the reconcile read finds that launch in the runtime's history after any
//! restart of the daemon. An empty history proves the request never reached the runtime
//! only as far as [`RequestRetention`] says. A stop has no request ID at the runtime; its
//! reconcile read is the machine's observed state, which a stop converges on.
//!
//! The runtime drives a start or a stop only while the request that asked for it is open.
//! A daemon killed mid-call leaves the launch preparing or the machine stopping, so the
//! reconcile read answers such work absent, and the kernel asks again under the same
//! attempt: the same start request continues its one launch, and a second stop finishes
//! the first.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    Action, Clock, InstanceId, LifecycleAction, MachineState, OperationContext, Platform,
    ProviderError, ProviderRefusal, Resource, ResourceGeneration, ResourceId, TransitionReceipt,
    TransitionRequest, reason,
};
use sw_kernel_types::{Attempt, Observation as KernelObservation};

use crate::client::{Runtime, RuntimeError};
use crate::guest::GuestChannel;
use crate::members::{Member, with_copies};
use crate::reconcile::launch_native;
use crate::wire::{Observation, ObservationExt as _, Status, StatusExt as _};

/// The launch stages in which a start is still under way.
pub(crate) const STARTING: &[&str] = &["planned", "preparing", "prepared", "starting"];

/// The observed states of a machine that keeps RAM state the cold lifecycle must not touch.
const SAVED: &[&str] = &["suspended", "suspending", "resuming"];

/// The instance.
pub(crate) struct Firecracker {
    pub(crate) id: InstanceId,
    pub(crate) runtime: Runtime,
    pub(crate) clock: Arc<dyn Clock>,
    /// The imported machine IDs the configuration names, which the instance manages
    /// besides the published clones the runtime's records name.
    pub(crate) configured: BTreeSet<String>,
    /// How commands reach a running guest over `sw-machined`'s guest-control stream.
    pub(crate) guest: GuestChannel,
    /// The runtime generation this process last read before a start or a reconcile read.
    /// Memory only: a daemon restarted across a runtime upgrade cannot see the change, which
    /// is the case [`RequestRetention`] names as open.
    pub(crate) generation: Mutex<Option<RuntimeGeneration>>,
    /// Cached once `runtime.known()` succeeds so hot `exec` calls avoid a `/v1/status` round-trip.
    pub(crate) runtime_known: AtomicBool,
    /// Best-effort cache of `machine_name -> runtime_machine_id` so `exec` can call the
    /// single-machine `GET /v1/observations?machine=<id>` endpoint instead of sweeping every VM.
    pub(crate) exec_ids: Mutex<HashMap<String, String>>,
    /// Best-effort cache of `machine_name -> observed guest_version` captured from `Observations`
    /// reads without altering `sw_compute::Resource`.
    pub(crate) guest_versions: Mutex<HashMap<String, String>>,
    /// Short-lived cache of `/v1/generation-clones` keyed by the active observed machine IDs.
    pub(crate) cached_clones: crate::clones_cache::ClonesCache,
    /// Per-machine metadata (`forge.context`, `forge.reap_action`, `forge.lease_until`, etc.)
    /// recorded on `allocate` and `restore` (`RestoreInto::New`) so returned resources and
    /// inventory observations preserve caller metadata.
    pub(crate) machine_metadata: Mutex<HashMap<String, crate::metadata::StoredMetadata>>,
    /// Optional durable file backing `machine_metadata` across provider reopens.
    pub(crate) metadata_path: Option<std::path::PathBuf>,
    /// Durable atomic-replace hook injected by the composition root when `metadata_path` is set.
    pub(crate) metadata_persist: Option<crate::MetadataPersist>,
    /// The warm protocol v2 session of each running machine its workspace calls share.
    pub(crate) workspace: Arc<crate::pool::MuxPool>,
}

/// One generation of the runtime: the protocol it speaks and its registry's schema, as
/// `/v1/status` reports them. An upgrade that changes how long the launch history keeps a
/// request ID moves at least one of them, the assumption [`RequestRetention`] rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeGeneration {
    pub protocol: u32,
    pub registry_schema: u32,
}

impl RuntimeGeneration {
    pub fn of(status: &Status) -> Self {
        Self {
            protocol: status.protocol,
            registry_schema: status.registry_schema,
        }
    }
}

impl std::fmt::Display for RuntimeGeneration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "protocol {} registry schema {}",
            self.protocol, self.registry_schema
        )
    }
}

/// How long the runtime's launch history keeps a request ID it has seen, which is how far a
/// history with no launch under a request proves that the request never reached the runtime
/// (ownership design, decision 4, open until the runtime's owner answers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestRetention {
    /// The assumption this build makes: the history keeps every request ID for as long as
    /// one runtime generation runs. A history read under the generation that took the
    /// request, holding no launch under it, proves the request never reached the runtime.
    /// A history read after the generation changed proves nothing, so the read is unknown.
    WithinOneGeneration,
}

/// What the launch history's silence about a request proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryAbsence {
    /// The request never reached the runtime: the revision that proves it.
    Proven(String),
    /// The runtime changed generation since this process last read it, so the history may
    /// have dropped the request: no absence can be claimed.
    GenerationChanged {
        before: RuntimeGeneration,
        now: RuntimeGeneration,
    },
}

impl RequestRetention {
    /// The retention this build assumes, until the runtime's owner says otherwise.
    pub const ASSUMED: RequestRetention = RequestRetention::WithinOneGeneration;

    /// What a launch history read through `through` under `now`, holding no launch under
    /// `request`, proves, when this process last read the runtime at `before`.
    pub fn absence(
        self,
        request: &str,
        through: i64,
        before: Option<RuntimeGeneration>,
        now: RuntimeGeneration,
    ) -> HistoryAbsence {
        match self {
            RequestRetention::WithinOneGeneration => match before {
                Some(before) if before != now => HistoryAbsence::GenerationChanged { before, now },
                _ => HistoryAbsence::Proven(format!(
                    "the launch history of runtime {now} through {through} holds no launch under request {request}, and keeps every request ID within one runtime generation"
                )),
            },
        }
    }
}

impl std::fmt::Debug for Firecracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Firecracker")
            .field("id", &self.id)
            .field("runtime", &self.runtime)
            .field("configured", &self.configured.len())
            .field("guest", &self.guest)
            .finish_non_exhaustive()
    }
}

/// The runtime request ID for an attempt (ownership design, O2): 32 lowercase hexadecimal
/// digits of the digest of its Operation and restart number. The kernel presents one
/// attempt for a reconcilable write's whole life, restart zero, so every run, rerun and
/// reconcile read of one Operation names one launch. The fence is not part of it: it moves
/// when a lost worker is fenced, and the attempt stays the same.
pub fn request_id(attempt: &Attempt) -> String {
    let digest = Sha256::digest(format!(
        "forge-provider-firecracker:{}:{}",
        attempt.operation,
        attempt.restart.get()
    ));
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// A machine's Generation: the milliseconds of the newest change the runtime recorded.
pub fn generation(observation: &Observation) -> ResourceGeneration {
    ResourceGeneration(u64::try_from(observation.changed_at().as_millisecond()).unwrap_or(0))
}

/// The lifecycle actions the kind takes on a machine in `state`: a cold start and a stop,
/// except on a machine that keeps its RAM state, which this build neither starts nor stops.
pub fn actions(state: &str) -> BTreeSet<LifecycleAction> {
    if SAVED.contains(&state) {
        BTreeSet::new()
    } else {
        LifecycleAction::both()
    }
}

/// The machine state a runtime observation's word names. The words are the runtime's own
/// (`cli/internal/machined/observations.go`): a machine keeping its RAM state is suspended,
/// one that failed to launch or was retired is broken, and one starting, stopping,
/// suspending, resuming, being destroyed or not answering its control channel (`unknown`) is
/// moving. A word this build does not know is moving too, so no verb acts on it.
pub fn state(word: &str) -> MachineState {
    let native = || {
        if word.is_empty() {
            "unknown".to_owned()
        } else {
            word.to_owned()
        }
    };
    match word {
        "running" => MachineState::Running,
        "stopped" => MachineState::Stopped,
        "suspended" => MachineState::Paused { native: native() },
        "failed" | "destroyed" => MachineState::Broken { native: native() },
        _ => MachineState::Moving { native: native() },
    }
}

/// A managed machine as a resource, with why the instance manages it.
pub fn resource(member: &Member) -> Resource {
    let observation = &member.observation;
    let name = observation.machine.spec.name.clone();
    let mut metadata = std::collections::BTreeMap::new();
    if let Some(version) = observation
        .guest_version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        metadata.insert("sw.guest_version".into(), version.to_owned());
    }
    Resource {
        id: ResourceId(format!("res_firecracker_{name}")),
        name,
        external_id: Some(observation.machine.id.clone()),
        generation: generation(observation),
        state: state(&observation.state),
        platform: Platform {
            os: "linux".into(),
            arch: observation.machine.architecture.clone(),
        },
        memory_mib: (observation.machine.spec.memory_mib > 0)
            .then_some(observation.machine.spec.memory_mib),
        actions: actions(&observation.state),
        idle_since: None,
        provenance: Some(member.provenance.clone()),
        channel: observation.broker_channel.clone(),
        address: observation.address.clone(),
        metadata,
    }
}

/// A failure before any effect: nothing ran.
fn before(action: &Action, error: RuntimeError) -> ProviderError {
    match error {
        RuntimeError::Deadline { .. } => ProviderError::refused(
            reason::SW_PROVIDER_TIMEOUT,
            action.clone(),
            error.to_string(),
        ),
        RuntimeError::Unknown { .. } => ProviderError::refused(
            reason::SW_PROVIDER_CONFIGURATION,
            action.clone(),
            error.to_string(),
        ),
        other => ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: other.to_string(),
        },
    }
}

impl Firecracker {
    /// The machines the instance manages, as the runtime records and observes them now.
    pub(crate) async fn managed(
        &self,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<Member>, RuntimeError> {
        let status = self.runtime.status(deadline).await?;
        self.managed_with_status(&status, deadline).await
    }

    /// Same as [`Self::managed`], reusing an already-fetched `/v1/status` snapshot so callers
    /// that just checked `runtime.known()` do not pay a duplicate `/v1/status` round-trip.
    pub(crate) async fn managed_with_status(
        &self,
        status: &Status,
        deadline: Option<Timestamp>,
    ) -> Result<Vec<Member>, RuntimeError> {
        let observed = self.runtime.observations(deadline).await?;
        crate::guest_version::record(&self.guest_versions, &observed.machines, true);
        self.record_exec_ids(&observed.machines);
        let clones = crate::clones_cache::load(
            &self.cached_clones,
            &self.runtime,
            &self.configured,
            &observed.machines,
            self.clock.now(),
            deadline,
        )
        .await?;
        // The machines made from this instance's captures are its too, once the runtime
        // serves captures.
        let captures = if status.captures().is_ok() {
            self.runtime
                .captures(deadline)
                .await?
                .into_iter()
                .filter(|c| self.ours(c))
                .collect()
        } else {
            Vec::new()
        };
        Ok(with_copies(
            &self.configured,
            observed.machines,
            &clones,
            &captures,
        )?)
    }

    /// The managed machine named `name`, as the runtime observes it now.
    pub(crate) async fn find(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<Member>, RuntimeError> {
        Ok(self
            .managed(deadline)
            .await?
            .into_iter()
            .find(|m| m.observation.machine.spec.name == name))
    }

    /// Same as [`Self::find`], reusing an already-fetched `/v1/status` snapshot.
    pub(crate) async fn find_with_status(
        &self,
        status: &Status,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<Member>, RuntimeError> {
        Ok(self
            .managed_with_status(status, deadline)
            .await?
            .into_iter()
            .find(|m| m.observation.machine.spec.name == name))
    }

    pub(crate) fn observation(&self, native: Value) -> KernelObservation {
        KernelObservation {
            provider: self.id.to_string(),
            native,
        }
    }

    /// A refusal of a write on `name` for `why`, before any effect.
    pub(crate) fn refuse(
        action: &Action,
        reason: sw_kernel_types::Reason,
        name: &str,
        why: String,
    ) -> ProviderError {
        ProviderRefusal::new(reason, why)
            .action(action.clone())
            .resource(name)
            .into()
    }

    /// The effect's failure: an answer the runtime may have acted on is an unknown outcome,
    /// which the reconcile read resolves; a refusal is the runtime's own, and nothing ran.
    pub(crate) fn effect(
        op: &OperationContext,
        action: &Action,
        name: &str,
        error: RuntimeError,
    ) -> ProviderError {
        if error.ambiguous() {
            return ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: error.to_string(),
            };
        }
        match error {
            RuntimeError::Refused { status: 404, .. } => Self::refuse(
                action,
                reason::SW_PROVIDER_TARGET_ABSENT,
                name,
                error.to_string(),
            ),
            other => Self::refuse(action, reason::SW_PROVIDER_FAILED, name, other.to_string()),
        }
    }

    pub(crate) async fn transit(
        &self,
        op: &OperationContext,
        request: TransitionRequest,
    ) -> Result<TransitionReceipt, ProviderError> {
        let lifecycle = request.action;
        let action = lifecycle.action();
        let name = request.resource.as_str();
        let deadline = op.deadline;
        if deadline.is_some_and(|d| self.clock.now() >= d) {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TIMEOUT,
                action,
                "the deadline passed before the runtime was asked",
            ));
        }
        let status = self
            .runtime
            .known(deadline)
            .await
            .map_err(|e| before(&action, e))?;
        self.read_generation(&status);
        let Some(Member {
            observation: found, ..
        }) = self
            .find_single_with_status(&status, name, None, deadline)
            .await
            .map_err(|e| before(&action, e))?
        else {
            return Err(Self::refuse(
                &action,
                reason::SW_PROVIDER_TARGET_ABSENT,
                name,
                format!("{} lists no machine {name}", self.id),
            ));
        };
        let current = generation(&found);
        if let Some(read) = request.generation
            && read != current
        {
            return Err(Self::refuse(
                &action,
                reason::SW_PROVIDER_TARGET_CHANGED,
                name,
                format!("{name} is at Generation {current}, not the {read} the request read"),
            ));
        }
        if SAVED.contains(&found.state.as_str()) {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "{name} is {} and keeps its RAM state; this build starts and stops cold machines only, so resume it with the installed forged",
                    found.state
                ),
            )
            .action(action)
            .resource(name)
            .constraint("lifecycle: cold start and stop; resume and suspend arrive later")
            .into());
        }
        let machine = found.machine.id.clone();
        let (changed, repeated, native) = if lifecycle == LifecycleAction::Start {
            let ours = request_id(&op.attempt);
            let launch = self
                .runtime
                .start(&machine, &ours, deadline)
                .await
                .map_err(|e| Self::effect(op, &action, name, e))?;
            if launch.machine_id != machine {
                return Err(ProviderError::OutcomeUnknown {
                    action,
                    operation: op.attempt.operation,
                    cause: format!("the runtime answered a launch of {}", launch.machine_id),
                });
            }
            let mine = launch.request_id == ours;
            let was_running = found.state == "running";
            (
                mine && !was_running,
                mine && was_running,
                launch_native(&launch),
            )
        } else {
            let _teardown = self.workspace.begin_teardown(&machine);
            // Always use graceful stop (`force: false`) on Firecracker: `sw-machined`'s
            // `force: true` invokes `systemctl stop` (SIGTERM), which Firecracker ignores until
            // systemd's 10 s `TimeoutStopSec` expires, whereas graceful guest shutdown finishes
            // in ~2-4 s.
            let stopped = self
                .runtime
                .stop(&machine, false, deadline)
                .await
                .map_err(|e| Self::effect(op, &action, name, e))?;
            let native = json!({
                "machine_id": stopped.machine_id,
                "launch": stopped.launch.as_ref().map(launch_native),
            });
            (found.state != "stopped", false, native)
        };
        let after = self
            .find_single_with_status(&status, name, Some(&machine), deadline)
            .await
            .map_err(|e| ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: format!("the {action} was answered and the read after it failed: {e}"),
            })?
            .ok_or_else(|| ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: format!("{} no longer lists {name} after the {action}", self.id),
            })?;
        Ok(TransitionReceipt {
            action: lifecycle,
            resource: self.resource_of(&after),
            changed,
            repeated,
            native,
        })
    }
}

impl Firecracker {
    /// Records the runtime generation `status` reports and answers the one this process
    /// read before it, if any.
    pub(crate) fn read_generation(&self, status: &Status) -> Option<RuntimeGeneration> {
        let mut last = self
            .generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        last.replace(RuntimeGeneration::of(status))
    }

    /// The last `guest_version` observed for `name` from `sw-machined` `Observations` reads.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "queried in unit tests and prepared for downstream guest_version consumers"
        )
    )]
    #[expect(
        unreachable_pub,
        reason = "requested Firecracker helper method; Firecracker itself is pub(crate)"
    )]
    pub fn observed_guest_version(&self, name: &str) -> Option<String> {
        crate::guest_version::get(&self.guest_versions, name)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use sw_compute::{
        Clock, HttpRequest, HttpResponse, Inventory, InventoryQuery, Lifecycle, ManualClock,
        ProcessError, UnixHttp,
    };
    use sw_kernel_types::EffectFuture;

    use super::*;

    #[derive(Debug)]
    struct StubRuntime {
        observations: Mutex<Value>,
        stop_forces: Mutex<Vec<bool>>,
    }

    impl UnixHttp for StubRuntime {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            let body = match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/v1/status") => json!({
                    "protocol": 1,
                    "registry_schema": 72,
                    "capabilities": crate::wire::NEEDED,
                }),
                ("GET", "/v1/observations") => self
                    .observations
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ("GET", "/v1/generation-clones") => json!([]),
                ("POST", path) if path.ends_with("/stop") => {
                    let parsed: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap_or(b"{}"))
                            .unwrap_or_else(|_| json!({}));
                    let force = parsed["force"].as_bool().unwrap_or(false);
                    self.stop_forces
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(force);
                    let id = path
                        .trim_start_matches("/v1/machines/")
                        .trim_end_matches("/stop");
                    json!({ "machine_id": id })
                }
                (method, path) => {
                    let message = format!("unexpected request: {method} {path}");
                    return Box::pin(async move {
                        Err(ProcessError::Io {
                            program: "stub".into(),
                            message,
                        })
                    });
                }
            };
            Box::pin(async move {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: body.to_string().into_bytes(),
                })
            })
        }
    }

    fn poll_once<T>(future: impl std::future::Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(future);
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("stub runtime future should resolve immediately"),
        }
    }

    fn obs_json(id: &str, name: &str, state: &str, guest_version: Option<&str>) -> Value {
        let mut obj = json!({
            "machine": {
                "id": id,
                "created_at": "2026-11-07T09:00:00Z",
                "architecture": "amd64",
                "guest_user": "dev",
                "spec": {"name": name}
            },
            "state": state,
            "desired": state
        });
        if let Some(version) = guest_version {
            obj["guest_version"] = json!(version);
        }
        obj
    }

    #[test]
    fn observation_deserializes_with_and_without_guest_version() {
        let with_version: Observation = serde_json::from_value(obs_json(
            "face0000000000000000000000000078",
            "int-0002",
            "running",
            Some("1.2.3"),
        ))
        .expect("observation with guest_version");
        assert_eq!(with_version.guest_version.as_deref(), Some("1.2.3"));

        let without_version: Observation = serde_json::from_value(obs_json(
            "face0000000000000000000000000078",
            "int-0002",
            "stopped",
            None,
        ))
        .expect("observation without guest_version");
        assert_eq!(without_version.guest_version, None);
    }

    #[test]
    fn observations_reads_capture_and_refresh_observed_guest_version() {
        let id_a = "face0000000000000000000000000078";
        let id_b = "face0000000000000000000000000028";
        let clock = Arc::new(ManualClock::new("2026-11-07T16:30:00Z".parse().unwrap()));
        let stub = Arc::new(StubRuntime {
            observations: Mutex::new(json!({
                "started_at": "2026-11-07T16:30:00Z",
                "completed_at": "2026-11-07T16:30:00Z",
                "machines": [
                    obs_json(id_a, "int-0002", "running", Some("1.0.0")),
                    obs_json(id_b, "int-0001", "stopped", None),
                ]
            })),
            stop_forces: Mutex::new(Vec::new()),
        });
        let fc = Firecracker {
            id: InstanceId::new("local").unwrap(),
            runtime: Runtime::new(stub.clone(), PathBuf::from("/fake.sock"), clock.clone()),
            clock: clock as Arc<dyn Clock>,
            configured: BTreeSet::from([id_a.to_owned(), id_b.to_owned()]),
            guest: GuestChannel {
                socket: PathBuf::from("/fake.sock"),
            },
            generation: Mutex::new(None),
            runtime_known: AtomicBool::new(false),
            exec_ids: Mutex::new(HashMap::new()),
            guest_versions: Mutex::new(HashMap::new()),
            cached_clones: crate::clones_cache::ClonesCache::new(),
            machine_metadata: Mutex::new(HashMap::new()),
            metadata_path: None,
            metadata_persist: None,
            workspace: Arc::new(crate::pool::MuxPool::new(
                Box::new(crate::pool::RuntimeDial {
                    socket: PathBuf::from("/fake.sock"),
                }),
                Arc::new(ManualClock::new("2026-11-07T16:30:00Z".parse().unwrap())),
            )),
        };

        assert_eq!(fc.observed_guest_version("int-0002"), None);

        let page = poll_once(fc.observe(InventoryQuery::default())).expect("inventory observe");
        assert_eq!(page.resources.len(), 2);
        assert_eq!(
            fc.observed_guest_version("int-0002").as_deref(),
            Some("1.0.0")
        );
        assert_eq!(fc.observed_guest_version("int-0001"), None);
        assert_eq!(page.resources[0].metadata, BTreeMap::new());

        // Subsequent Observations read reflects upgraded guest_version and clears stopped/retired.
        *stub.observations.lock().unwrap() = json!({
            "started_at": "2026-11-07T16:31:00Z",
            "completed_at": "2026-11-07T16:31:00Z",
            "machines": [
                obs_json(id_a, "int-0002", "running", Some("1.1.0")),
            ]
        });
        let _ = poll_once(fc.managed(None)).expect("managed read");
        assert_eq!(
            fc.observed_guest_version("int-0002").as_deref(),
            Some("1.1.0")
        );

        *stub.observations.lock().unwrap() = json!({
            "started_at": "2026-11-07T16:32:00Z",
            "completed_at": "2026-11-07T16:32:00Z",
            "machines": [
                obs_json(id_a, "int-0002", "stopped", None),
            ]
        });
        let _ = poll_once(fc.managed(None)).expect("managed read after stop");
        assert_eq!(fc.observed_guest_version("int-0002"), None);
    }

    #[test]
    fn stop_always_uses_graceful_stop_to_avoid_ten_second_sigterm_timeout() {
        let id = "face0000000000000000000000000078";
        let clock = Arc::new(ManualClock::new("2026-11-07T16:30:00Z".parse().unwrap()));
        let stub = Arc::new(StubRuntime {
            observations: Mutex::new(json!({
                "started_at": "2026-11-07T16:30:00Z",
                "completed_at": "2026-11-07T16:30:00Z",
                "machines": [obs_json(id, "int-0002", "running", None)]
            })),
            stop_forces: Mutex::new(Vec::new()),
        });
        let fc = Firecracker {
            id: InstanceId::new("local").unwrap(),
            runtime: Runtime::new(stub.clone(), PathBuf::from("/fake.sock"), clock.clone()),
            clock: clock.clone() as Arc<dyn Clock>,
            configured: BTreeSet::from([id.to_owned()]),
            guest: GuestChannel {
                socket: PathBuf::from("/fake.sock"),
            },
            generation: Mutex::new(None),
            runtime_known: AtomicBool::new(false),
            exec_ids: Mutex::new(HashMap::new()),
            guest_versions: Mutex::new(HashMap::new()),
            cached_clones: crate::clones_cache::ClonesCache::new(),
            machine_metadata: Mutex::new(HashMap::new()),
            metadata_path: None,
            metadata_persist: None,
            workspace: Arc::new(crate::pool::MuxPool::new(
                Box::new(crate::pool::RuntimeDial {
                    socket: PathBuf::from("/fake.sock"),
                }),
                clock.clone(),
            )),
        };
        let make_op = |cap: &str, seed: u128| {
            OperationContext::new(
                sw_kernel_types::faults::attempt(
                    sw_kernel_types::OperationId::from_parts(clock.now(), seed),
                    sw_kernel_types::RestartCount::ZERO,
                    1,
                ),
                sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
                    jiff::Timestamp::UNIX_EPOCH,
                    1,
                )),
                sw_kernel_types::CapabilityName::new(cap).unwrap(),
                None,
            )
        };
        let req = TransitionRequest {
            resource: "int-0002".into(),
            action: LifecycleAction::Stop,
            generation: None,
            force: false,
        };
        poll_once(fc.transition(&make_op("machine.stop.v1", 1), req.clone())).expect("stop");
        poll_once(fc.transition(&make_op("machine.delete.v1", 2), req)).expect("delete stop");
        assert_eq!(*stub.stop_forces.lock().unwrap(), vec![false, false]);
    }
}
