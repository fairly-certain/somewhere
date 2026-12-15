//! `sw-kind-filed`: a provider bundle's process for the harness rows, which install it
//! beside a `forged-harness`'s configuration (F195). No dist build enables the `harness`
//! feature, so no shipped build has it.
//!
//! Its kind, `filed`, keeps each machine as a file named for it in the configured `dir`,
//! which holds `running <key>` once a start ran under the attempt `key`, and nothing else
//! while the machine is stopped. Each start of the process appends a line to `dir/starts`.
//! The first start of a machine whose name begins `kill` kills its own process with SIGKILL
//! after the file is written and before the start answers, once for each `dir`: a call in
//! flight on a process that ends unasked. A lookup of the attempt reads the file.
//!
//! `sw-kind-filed manifest <dir>` writes its manifest; with no argument it serves the
//! protocol on standard input and output.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
#![cfg_attr(
    not(test),
    allow(
        clippy::disallowed_methods,
        reason = "tests: the kind's machines are files its process writes, and it kills itself with kill(1)"
    )
)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::json;
use sw_compute::{
    Action, Allocation, Constraints, CoverageScope, Factory, Instance, InstanceId, Inventory,
    InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, LookupContext,
    MachineState, OperationContext, PageCoverage, Persistence, Platform, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, TransitionReceipt, TransitionRequest,
    Verb,
};
use sw_kernel::{CoverageStatus, Disposition, EffectFuture, Observation, ProviderClass, SchemaDoc};

/// The bundle's ID.
const BUNDLE: &str = "sw-kind-filed";

fn main() -> ExitCode {
    sw_bundle::main(Ok::<_, String>(factory()), role())
}

/// The filed kind's instance: its directory.
struct Filed {
    id: InstanceId,
    dir: PathBuf,
}

impl Filed {
    /// The machine `name` as its file says, or none when there is no file.
    fn resource(&self, name: &str) -> Option<Resource> {
        let text = std::fs::read_to_string(self.dir.join(name)).ok()?;
        let running = text.starts_with("running");
        Some(Resource {
            id: ResourceId(name.into()),
            name: name.into(),
            external_id: None,
            generation: ResourceGeneration(if running { 2 } else { 1 }),
            state: if running {
                MachineState::Running
            } else {
                MachineState::Stopped
            },
            platform: Platform::default(),
            memory_mib: None,
            actions: [if running {
                LifecycleAction::Stop
            } else {
                LifecycleAction::Start
            }]
            .into(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        })
    }

    fn observation(&self, name: &str) -> Observation {
        Observation {
            provider: self.id.to_string(),
            native: json!({"file": name}),
        }
    }
}

/// The names of the machines in `dir`: every file but the process's own notes.
fn names(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "starts" && n != "killed")
        .collect();
    names.sort();
    names
}

impl Inventory for Filed {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            let resources = names(&self.dir)
                .iter()
                .filter(|n| query.names.is_empty() || query.names.contains(n))
                .filter_map(|n| self.resource(n))
                .collect();
            Ok(InventoryPage {
                resources,
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Lifecycle for Filed {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        Box::pin(async move {
            let name = request.resource.clone();
            let text = match request.action {
                LifecycleAction::Start => format!("running {}", op.key.as_str()),
                _ => String::new(),
            };
            let _ = std::fs::write(self.dir.join(&name), text);
            // The first start of a machine named `kill…` ends the process by SIGKILL after
            // its effect and before its answer.
            let killed = self.dir.join("killed");
            if name.starts_with("kill") && !killed.exists() {
                let _ = std::fs::write(&killed, "");
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", &std::process::id().to_string()])
                    .status();
                std::process::exit(9);
            }
            let resource = self.resource(&name).ok_or_else(|| {
                ProviderError::refused(
                    sw_kernel::reason::Reason::new("SW_FILED_GONE"),
                    Action::START,
                    "the machine's file is gone",
                )
            })?;
            Ok(TransitionReceipt {
                action: request.action,
                resource,
                changed: true,
                repeated: false,
                native: json!({"file": name}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            let name = &request.resource;
            let observation = self.observation(name);
            let ran = std::fs::read_to_string(self.dir.join(name))
                .is_ok_and(|t| t == format!("running {}", at.key.as_str()));
            Ok(match (ran, self.resource(name)) {
                (true, Some(resource)) => Disposition::Completed {
                    outcome: TransitionReceipt {
                        action: request.action,
                        resource,
                        changed: true,
                        repeated: true,
                        native: json!({"file": name}),
                    }
                    .receipt(&self.id),
                    observation,
                },
                _ => Disposition::absent(observation, "the machine's file"),
            })
        })
    }
}

fn factory() -> Factory {
    Factory {
        kind: ProviderKind::new("filed").expect("a kind"),
        schema: SchemaDoc::parse(
            r#"{"type":"object","required":["dir"],"properties":{"dir":{"type":"string"}}}"#,
        )
        .expect("a schema"),
        verbs: [Verb::Inventory, Verb::Start, Verb::Stop].into(),
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(|factory, config, _deps| {
            let dir = PathBuf::from(config.configuration["dir"].as_str().unwrap_or_default());
            // Each process that builds the instance notes its start.
            let mut starts = std::fs::read_to_string(dir.join("starts")).unwrap_or_default();
            starts.push_str(&format!("{}\n", std::process::id()));
            let _ = std::fs::write(dir.join("starts"), starts);
            let filed = Arc::new(Filed {
                id: config.id.clone(),
                dir,
            });
            let mut instance = Instance::new(config.id.clone(), factory);
            instance.inventory = Some(filed.clone());
            instance.lifecycle = Some(filed);
            Ok(instance)
        }),
    }
}

fn role() -> sw_bundle::Role {
    sw_bundle::Role {
        bundle: BUNDLE.into(),
        version: "1".into(),
        publisher: "somewhere".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: Vec::new(),
        ready: Vec::new(),
        economics: false,
        file_transfer: false,
        tty_attach: false,
        sealed: sw_bundle::Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}
