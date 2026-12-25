//! The Docker kind on the SDK (provider-kinds-k3.md, "The Docker kind on the SDK"): one
//! implementation of [`sw_sdk::Kind`], whose one lookup answers every write's attempt from
//! the engine, and [`sw_sdk::Exports`] for a capture's bytes. The SDK makes K1's five
//! traits, the process protocol and the manifest from it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationRequest, CaptureRequest, ExecChunk, ExportedCapture,
    ImportedCapture, LifecycleAction, ProviderError, RunReply, RunRequest, TransitionRequest, Verb,
    reason,
};
use sw_kernel_types::Disposition;
use sw_sdk::{
    Allocate, Attempted, CaptureRef, Captured, Delete, Describe, Destination, Done, Effect,
    Exports, Found, Gone, Kind, Lookup, Made, Moved, Narrowing, Output, Page, Query, Ran, Read,
    Reading, Refusal, Restore, Sealed, Setup, Target,
};

use crate::engine::Engine;
use crate::instance::{Docker, unsupported};
use crate::owner::resource_name;
use crate::ready::{STEP_ENGINE, STEP_IMAGE};
use crate::socket::SocketSource;
use crate::{Configuration, DEFAULT_SOCKET, DEFAULT_STOP_GRACE, ENGINE, KIND, VERBS};

/// K1's disposition read back as what the lookup found.
fn found(disposition: Disposition) -> Found {
    match disposition {
        Disposition::Completed { outcome, .. } => Found::completed(Done::Receipt(outcome)),
        Disposition::Pending { retry, .. } => Found::Pending { retry },
        Disposition::Absent { proof, basis, .. } => Found::Absent {
            proof: proof.to_string(),
            basis,
        },
        Disposition::Unknown { observation } => Found::unknown(observation.native.to_string()),
    }
}

fn transition(target: Target, action: LifecycleAction) -> TransitionRequest {
    TransitionRequest {
        resource: target.resource,
        action,
        generation: target.generation,
        force: false,
    }
}

impl Kind for Docker {
    type Config = Configuration;
    const NAME: &'static str = KIND;
    const VERBS: &'static [Verb] = &VERBS;
    const FILE_TRANSFER: bool = true;
    const TTY_ATTACH: bool = true;

    /// An instance narrows the kind's architectures and memory with `arch` and
    /// `max_memory_mib`, reaches its engine's socket at `socket`, and a seal keeps a
    /// capture's image ID. One process runs sixteen calls at once: the four effect classes an
    /// instance's calls take (reads, reconcilable writes, runs, and the idempotent writes of
    /// an export or import) times the kernel's four at once for each class on one instance.
    fn describe() -> Describe {
        let mut describe = Describe::new(crate::constraints());
        describe.narrowing = Narrowing {
            architectures: Some("/arch".into()),
            max_memory_mib: Some("/max_memory_mib".into()),
        };
        describe.destinations = vec![Destination::unix(ENGINE, "/socket", Some(DEFAULT_SOCKET))];
        describe.ready = vec![STEP_ENGINE.to_owned(), STEP_IMAGE.to_owned()];
        describe.sealed = Some(Sealed {
            pointers: vec!["/capture/image".into(), "/image".into()],
            pattern: "^sha256:[0-9a-f]{64}$".into(),
        });
        describe.in_flight = 16;
        describe
    }

    fn configure(config: Configuration, setup: Setup) -> Result<Docker, Refusal> {
        let explicit_socket = config.socket.clone();
        let parsed = crate::parse(&setup.instance, config)?;
        let client = setup.net.unix(ENGINE)?;
        let engine = match explicit_socket {
            Some(_) => Engine::new(
                Arc::new(client),
                parsed
                    .configuration
                    .socket
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)),
                setup.clock.clone(),
            ),
            None => match crate::take_pending_lazy_source() {
                Some(source) => {
                    Engine::new_with_source(Arc::new(client), source, true, setup.clock.clone())
                }
                None => Engine::new_with_source(
                    Arc::new(client),
                    SocketSource::lazy_default(),
                    true,
                    setup.clock.clone(),
                ),
            },
        };
        Ok(Docker {
            id: setup.instance,
            engine,
            owner: parsed.owner,
            image: parsed.configuration.image,
            command: parsed.configuration.command,
            stop_grace: parsed
                .configuration
                .stop_grace_seconds
                .unwrap_or(DEFAULT_STOP_GRACE),
            constraints: parsed.constraints,
            asked: Mutex::default(),
        })
    }

    async fn list(&self, _cx: &Read, query: Query) -> Result<Page, ProviderError> {
        self.listing(query).await
    }

    /// Every lookup reads the engine: a create by its attempt's label under the request's
    /// name, a delete by whether the container still stands at the named Generation, a start
    /// and a stop by the container's state, a capture, a restore and a retire by the images
    /// that carry the attempt's key. A run is unknown: the engine keeps no attempt identity
    /// on an exec.
    async fn lookup(&self, cx: &Lookup, attempted: Attempted) -> Result<Found, ProviderError> {
        let at = cx.at();
        let disposition = match attempted {
            Attempted::Allocate(Allocate {
                name,
                spec,
                purpose,
            }) => {
                let request = AllocationRequest::Create {
                    name,
                    spec,
                    purpose,
                    metadata: Default::default(),
                    ttl_seconds: None,
                    reap_action: None,
                    lease_until: None,
                };
                self.allocation_lookup(at, &request).await?
            }
            Attempted::Delete(Delete { id, generation }) => {
                let request = AllocationRequest::Delete { id, generation };
                self.allocation_lookup(at, &request).await?
            }
            Attempted::Start(target) => {
                self.reconciled(&transition(target, LifecycleAction::Start))
                    .await?
            }
            Attempted::Stop(target) => {
                self.reconciled(&transition(target, LifecycleAction::Stop))
                    .await?
            }
            Attempted::Run(_) => {
                return Ok(Found::unknown(
                    "the engine keeps no attempt identity on an exec",
                ));
            }
            Attempted::Capture(Target {
                resource,
                generation,
                ..
            }) => {
                let request = CaptureRequest::Capture {
                    resource,
                    generation,
                };
                self.capture_lookup_of(at, &request).await?
            }
            Attempted::Restore(Restore { capture, into }) => {
                let request = CaptureRequest::Restore { capture, into };
                self.capture_lookup_of(at, &request).await?
            }
            Attempted::Retire(CaptureRef { capture, resource }) => {
                let request = CaptureRequest::Retire { capture, resource };
                self.capture_lookup_of(at, &request).await?
            }
        };
        Ok(found(disposition))
    }

    async fn allocate(&self, cx: &Effect, request: Allocate) -> Result<Made, ProviderError> {
        if let Some(name) = &request.name
            && let Err(e) = resource_name(name)
        {
            return Err(unsupported(
                &Action::CREATE,
                name,
                "names: a-z, 0-9 and '-'",
                e.to_string(),
            ));
        }
        let detail = json!({"instance": self.id, "name": request.name});
        let request = AllocationRequest::Create {
            name: request.name,
            spec: request.spec,
            purpose: request.purpose,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };
        self.allocation(cx, AllocationPlan { request, detail })
            .await
    }

    async fn delete(&self, cx: &Effect, target: Delete) -> Result<Gone, ProviderError> {
        let detail = json!({"instance": self.id, "id": target.id});
        let request = AllocationRequest::Delete {
            id: target.id,
            generation: target.generation,
        };
        self.allocation(cx, AllocationPlan { request, detail })
            .await
    }

    async fn start(&self, cx: &Effect, target: Target) -> Result<Moved, ProviderError> {
        self.transit(cx, transition(target, LifecycleAction::Start))
            .await
    }

    async fn stop(&self, cx: &Effect, target: Target) -> Result<Moved, ProviderError> {
        self.transit(cx, transition(target, LifecycleAction::Stop))
            .await
    }

    async fn run(
        &self,
        cx: &Effect,
        request: RunRequest,
        output: Output,
    ) -> Result<Ran, ProviderError> {
        let session = match self.run_command(cx, request).await? {
            RunReply::NotRunning { state } => return Ok(Ran::NotRunning { state }),
            RunReply::Ran(session) => session,
        };
        if let Some(attach) = session.attach {
            return Ok(Ran::Attach(attach));
        }
        let mut stream = session.stream;
        while let Some(chunk) = stream.next().await {
            match chunk? {
                ExecChunk::Stdout(bytes) => output.stdout(bytes).await,
                ExecChunk::Stderr(bytes) => output.stderr(bytes).await,
                ExecChunk::Truncated => output.truncated(),
                ExecChunk::Exit(status) => return Ok(Ran::Exited(status)),
            }
        }
        Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: "the command's output ended with no exit status".into(),
        })
    }

    async fn capture(&self, cx: &Effect, target: Target) -> Result<Captured, ProviderError> {
        let request = CaptureRequest::Capture {
            resource: target.resource,
            generation: target.generation,
        };
        self.capture_or_restore(cx, request).await
    }

    async fn restore(&self, cx: &Effect, request: Restore) -> Result<Captured, ProviderError> {
        let request = CaptureRequest::Restore {
            capture: request.capture,
            into: request.into,
        };
        self.capture_or_restore(cx, request).await
    }

    async fn retire(&self, cx: &Effect, capture: CaptureRef) -> Result<Captured, ProviderError> {
        let request = CaptureRequest::Retire {
            capture: capture.capture,
            resource: capture.resource,
        };
        self.capture_or_restore(cx, request).await
    }

    async fn adopt(&self, cx: &Effect, resource: &str) -> Result<(), ProviderError> {
        self.adopted(cx, resource).await
    }

    async fn check(&self, step: &str) -> Result<Reading, ProviderError> {
        self.checked(step).await
    }
}

impl Exports for Docker {
    async fn export(
        &self,
        cx: &Effect,
        capture: &Value,
        into: &std::path::Path,
    ) -> Result<ExportedCapture, ProviderError> {
        self.export_capture(cx, capture, into).await
    }

    async fn import(
        &self,
        cx: &Effect,
        from: &std::path::Path,
    ) -> Result<ImportedCapture, ProviderError> {
        self.import_capture(cx, from).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sw_compute::{HttpRequest, HttpResponse, ManualClock, ProcessError, UnixHttp};
    use sw_kernel_types::EffectFuture;

    use super::*;
    use crate::socket::SocketError;

    #[derive(Debug)]
    struct StubVersionHttp;

    impl UnixHttp for StubVersionHttp {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            Box::pin(async move {
                assert_eq!(request.socket, PathBuf::from(DEFAULT_SOCKET));
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"Version":"29.9.2","ApiVersion":"1.56","MinAPIVersion":"1.44","Os":"linux","Arch":"amd64"}"#
                        .to_vec(),
                })
            })
        }
    }

    #[test]
    fn delegated_engine_bypasses_local_socket_probe_when_default_socket_is_unusable() {
        let probe_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&probe_calls);
        let source = SocketSource::lazy(Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(SocketError::NoUsableSocket {
                rejected: PathBuf::from(DEFAULT_SOCKET),
            })
        }));
        let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let engine = Engine::new_with_source(Arc::new(StubVersionHttp), source, true, clock);
        assert!(engine.is_delegated_to_http());
        assert_eq!(engine.socket(), PathBuf::from(DEFAULT_SOCKET));
        let version = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt")
            .block_on(engine.version(None))
            .expect("delegated engine must not fail on confined filesystem probe");
        assert_eq!(version.api_version, "1.56");
        assert_eq!(
            probe_calls.load(Ordering::SeqCst),
            0,
            "delegated engine must not probe local filesystem sockets"
        );
    }
}
