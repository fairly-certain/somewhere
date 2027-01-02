//! Verbs 2 and 8, allocate and delete, for Apple container machines
//! (`provisioning-on-verbs.md`, decision 4):
//!
//! - **Allocate.** Creates a stopped arm64 machine either by copying a stored seed disk
//!   (APFS copy-on-write clone via [`crate::seeds::copy_stored_seed`]) or from the instance's
//!   configured OCI image (`container machine create --no-boot`), then applies an optional
//!   memory limit (`container machine set -n <name> memory=<mib>M`).
//! - **Delete.** Deletes a stopped or broken machine (`container machine delete <name>`) and
//!   clears any stray runtime helpers.
//! - **Reconcile.** Reads `container machine ls --format json`: a create completes once the
//!   machine is listed and the recorded attempt (persisted under `home` when configured,
//!   otherwise in memory) matches; otherwise it returns `Unknown`. A delete completes once the
//!   machine at the requested Generation is gone.

#[path = "create_attempts.rs"]
mod create_attempts;

use std::collections::BTreeSet;

#[cfg(test)]
use create_attempts::create_attempts_path;
use create_attempts::{
    CreateAttemptMatch, attempt_token, create_attempt_key, machine_matches_requested_memory,
};

use serde_json::json;
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, AttemptKey,
    LookupContext, MachineState, OperationContext, Platform, ProviderError, ProviderRefusal,
    Resource, ResourceGeneration, ResourceId, Standing, Verb, reason,
};
use sw_kernel_types::{Disposition, EffectFuture};

use crate::instance::{Apple, before, refuse};
use crate::seeds;

const ID_PREFIX: &str = "res_apple_";

fn named(key: &AttemptKey) -> String {
    format!("machine-{}", &key.as_str()[..12])
}

fn gone(name: &str, id: &ResourceId, generation: ResourceGeneration) -> Resource {
    Resource {
        id: id.clone(),
        name: name.to_owned(),
        external_id: Some(name.to_owned()),
        generation,
        state: MachineState::Broken {
            native: "deleted".into(),
        },
        platform: Platform {
            os: "linux".into(),
            arch: "arm64".into(),
        },
        memory_mib: None,
        actions: BTreeSet::new(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: Default::default(),
    }
}

impl Apple {
    fn create_error(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
        key: &str,
        e: crate::tools::ToolError,
    ) -> ProviderError {
        if e.ambiguous() {
            Self::unknown(op, action, e)
        } else {
            self.rollback_create_attempt(name, Some(key));
            refuse(action, reason::SW_PROVIDER_FAILED, name, e.to_string())
        }
    }

    fn plan_allocation(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        match &request {
            AllocationRequest::Create { name, spec, .. } => {
                let target = name.as_deref().unwrap_or("");
                if self.reserved.contains(target) {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!(
                            "{target} is reserved on {} and cannot be allocated",
                            self.id
                        ),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("create: a name that is not reserved")
                    .into());
                }
                if let Some(arch) = &spec.arch
                    && arch != "arm64"
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("{} runs arm64 only, not {arch}", self.id),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("architectures: arm64")
                    .into());
                }
                if let (Some(max), Some(asked)) = (self.max_memory_mib, spec.memory_mib)
                    && asked > max
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("{asked} MiB exceeds max_memory_mib {max}"),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint(format!("max_memory_mib: {max}"))
                    .into());
                }
                if spec.channel.is_some() {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("{} machines take no broker channel", self.id),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("channel: none")
                    .into());
                }
                if spec.source.is_none() && self.image.is_none() && self.seeds_dir.is_none() {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_CONFIGURATION,
                        format!(
                            "{} has neither a configured image nor a seeds directory",
                            self.id
                        ),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("configuration: image or seeds_dir")
                    .into());
                }
                let detail = json!({
                    "name": name,
                    "source": spec.source,
                    "memory_mib": spec.memory_mib,
                    "cpus": spec.cpus.or(self.cpus),
                });
                Ok(AllocationPlan { request, detail })
            }
            AllocationRequest::Delete { id, generation } => {
                let Some(name) = id.0.strip_prefix(ID_PREFIX).filter(|n| !n.is_empty()) else {
                    return Err(refuse(
                        &Action::DELETE,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        &id.0,
                        format!("{} lists no machine {id}", self.id),
                    ));
                };
                if self.reserved.contains(name) {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("{name} is reserved on {} and cannot be deleted", self.id),
                    )
                    .action(Action::DELETE)
                    .resource(name)
                    .constraint("delete: a machine that is not reserved")
                    .into());
                }
                Ok(AllocationPlan {
                    detail: json!({"id": id, "generation": generation}),
                    request,
                })
            }
        }
    }

    async fn apply_allocation(
        &self,
        op: &OperationContext,
        plan: AllocationPlan,
    ) -> Result<AllocationReceipt, ProviderError> {
        let action = plan.request.action();
        let deadline = op.deadline;
        if deadline.is_some_and(|d| self.tools.now() >= d) {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TIMEOUT,
                action,
                "the deadline passed before the tools were asked",
            ));
        }
        match plan.request {
            AllocationRequest::Create { name, spec, .. } => {
                let name = name.unwrap_or_else(|| named(&op.key));
                let key = create_attempt_key(&op.attempt, &action);
                if let Some(prior) = self.asked(&key)
                    && prior != name
                {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_KEY_CONFLICT,
                        &name,
                        format!(
                            "attempt {} already allocated {prior}",
                            attempt_token(&op.attempt)
                        ),
                    ));
                }
                let existing = self
                    .find(&name, deadline)
                    .await
                    .map_err(|e| before(&action, e))?;
                if let Some(found) = existing {
                    match self.create_attempt_match(&name, &key, &op.attempt)? {
                        CreateAttemptMatch::Matched
                            if machine_matches_requested_memory(&found, spec.memory_mib) =>
                        {
                            return Ok(AllocationReceipt {
                                action,
                                resource: self.resource(&found),
                                repeated: true,
                                native: json!({"machine": name, "repeated": true}),
                            });
                        }
                        CreateAttemptMatch::Incomplete => {
                            return Err(Self::unknown(
                                op,
                                &action,
                                format!(
                                    "{name} exists from an incomplete create attempt whose set_memory and rollback delete both failed"
                                ),
                            ));
                        }
                        CreateAttemptMatch::Matched => {
                            return Err(Self::unknown(
                                op,
                                &action,
                                format!(
                                    "{name} exists with {:?} MiB, not requested {:?} MiB",
                                    found.memory.map(|b| b >> 20),
                                    spec.memory_mib
                                ),
                            ));
                        }
                        CreateAttemptMatch::Unmatched => {}
                    }
                    Verb::Allocate.admit(&name, &Standing::Listed(found.state()))?;
                }
                let cpus = spec.cpus.or(self.cpus);
                let mut native = json!({"machine": name});
                // Fresh Macs run PhasedSeed with default `source = "base"` before any base seed
                // disk has been published. Fall back to the configured OCI image only when no
                // `"base"` publication exists on disk at all (`NotFound`); any existing (even
                // corrupt) `"base"` publication or any explicit non-`"base"` seed fails closed.
                let base_seed_fallback = spec.source.as_deref() == Some("base")
                    && self.image.is_some()
                    && self.seeds_dir.as_deref().is_none_or(|dir| {
                        matches!(
                            std::fs::symlink_metadata(dir.join("base").join("current")),
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound
                        )
                    });
                let seed_source = (!base_seed_fallback)
                    .then_some(spec.source.as_deref())
                    .flatten();
                if let Some(seed_name) = seed_source {
                    let Some(seeds_dir) = self.seeds_dir.as_deref() else {
                        return Err(ProviderRefusal::new(
                            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                            format!("{} has no seeds directory configured", self.id),
                        )
                        .action(action)
                        .resource(name.as_str())
                        .constraint("seeds_dir: configured")
                        .into());
                    };
                    let Some(home) = self.home.as_deref() else {
                        return Err(ProviderRefusal::new(
                            reason::SW_PROVIDER_CONFIGURATION,
                            format!("{} has no host home directory for seed cloning", self.id),
                        )
                        .action(action)
                        .resource(name.as_str())
                        .into());
                    };
                    let (seed, disk) =
                        seeds::stored_seed(seeds_dir, seed_name, self.user.as_deref()).map_err(
                            |why| refuse(&action, reason::SW_PROVIDER_TARGET_ABSENT, &name, why),
                        )?;
                    self.record_create_attempt(&name, &op.attempt)?;
                    self.remember(key.clone(), name.clone());
                    seeds::copy_stored_seed(&self.tools, home, &seed, &disk, &name, cpus, deadline)
                        .await
                        .map_err(|e| self.create_error(op, &action, &name, &key, e))?;
                    native["seed"] = json!(seed.seed);
                    native["seed_version"] = json!(seed.version);
                } else {
                    let Some(image) = self.image.as_deref() else {
                        return Err(ProviderRefusal::new(
                            reason::SW_PROVIDER_CONFIGURATION,
                            format!("{} has no configured OCI image", self.id),
                        )
                        .action(action)
                        .resource(name.as_str())
                        .into());
                    };
                    self.record_create_attempt(&name, &op.attempt)?;
                    self.remember(key.clone(), name.clone());
                    // `container machine create` pulls uncached registry images natively on a
                    // fresh host, whereas `container image inspect` fails on a cold image cache.
                    self.tools
                        .create_machine(&name, image, cpus, deadline)
                        .await
                        .map_err(|e| self.create_error(op, &action, &name, &key, e))?;
                    native["image"] = json!(image);
                    if base_seed_fallback {
                        native["seed_fallback"] = json!("base");
                    }
                }
                if let Some(mib) = spec.memory_mib {
                    if let Err(e) = self.tools.set_memory(&name, mib, deadline).await {
                        if e.ambiguous() {
                            return Err(Self::unknown(op, &action, e));
                        }
                        return match self.tools.delete_machine(&name, None).await {
                            Ok(()) => {
                                self.rollback_create_attempt(&name, Some(&key));
                                Err(refuse(
                                    &action,
                                    reason::SW_PROVIDER_FAILED,
                                    &name,
                                    e.to_string(),
                                ))
                            }
                            Err(del_err) if del_err.not_found() => {
                                self.rollback_create_attempt(&name, Some(&key));
                                Err(refuse(
                                    &action,
                                    reason::SW_PROVIDER_FAILED,
                                    &name,
                                    e.to_string(),
                                ))
                            }
                            Err(del_err) => {
                                self.mark_create_incomplete(&name, &key, &op.attempt);
                                Err(Self::unknown(
                                    op,
                                    &action,
                                    format!(
                                        "set memory failed ({e}) and rollback delete failed ({del_err})"
                                    ),
                                ))
                            }
                        };
                    }
                    native["memory_mib"] = json!(mib);
                }
                let after = self
                    .find(&name, deadline)
                    .await
                    .map_err(|e| Self::unknown(op, &action, format!("read after create: {e}")))?
                    .ok_or_else(|| {
                        Self::unknown(
                            op,
                            &action,
                            format!("{} does not list {name} after create", self.id),
                        )
                    })?;
                Ok(AllocationReceipt {
                    action,
                    resource: self.resource(&after),
                    repeated: false,
                    native,
                })
            }
            AllocationRequest::Delete {
                id,
                generation: read,
            } => {
                let Some(name) = id.0.strip_prefix(ID_PREFIX).filter(|n| !n.is_empty()) else {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        &id.0,
                        format!("{} lists no machine {id}", self.id),
                    ));
                };
                let Some(found) = self
                    .find(name, deadline)
                    .await
                    .map_err(|e| before(&action, e))?
                else {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        name,
                        format!("{} lists no machine {name}", self.id),
                    ));
                };
                let current = crate::instance::generation(&found);
                if current != read {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_CHANGED,
                        name,
                        format!(
                            "{name} is at Generation {current}, not the {read} the request read"
                        ),
                    ));
                }
                let res = self.resource(&found);
                Verb::Delete.admit(name, &Standing::Listed(res.state.clone()))?;
                self.tools
                    .delete_machine(name, deadline)
                    .await
                    .map_err(|e| {
                        if e.ambiguous() {
                            Self::unknown(op, &action, e)
                        } else {
                            refuse(&action, reason::SW_PROVIDER_FAILED, name, e.to_string())
                        }
                    })?;
                self.rollback_create_attempt(name, None);
                if let Ok(pids) = self.tools.helpers(name, None).await
                    && !pids.is_empty()
                {
                    let _ = self.tools.terminate(&pids, None).await;
                }
                Ok(AllocationReceipt {
                    action,
                    resource: res,
                    repeated: false,
                    native: json!({"machine": name, "deleted": true}),
                })
            }
        }
    }

    async fn reconcile_allocation(
        &self,
        at: &LookupContext,
        request: &AllocationRequest,
    ) -> Result<Disposition, ProviderError> {
        let action = request.action();
        let now = self.tools.now();
        match request {
            AllocationRequest::Create { name, spec, .. } => {
                let name = name.clone().unwrap_or_else(|| named(&at.key));
                let found = self
                    .find(&name, None)
                    .await
                    .map_err(|e| before(&action, e))?;
                match found {
                    Some(machine) => self.reconcile_create_found(
                        action,
                        &name,
                        &at.attempt,
                        spec.memory_mib,
                        &machine,
                    ),
                    None => Ok(Disposition::absent_from_state(
                        self.observation(json!({"machine": name, "listed": false, "at": now})),
                        format!("{} did not list {name} at {now}", self.id),
                    )),
                }
            }
            AllocationRequest::Delete {
                id,
                generation: read,
            } => {
                let Some(name) = id.0.strip_prefix(ID_PREFIX).filter(|n| !n.is_empty()) else {
                    return Ok(Disposition::Unknown {
                        observation: self.observation(json!({"id": id, "listed": false})),
                    });
                };
                let found = self
                    .find(name, None)
                    .await
                    .map_err(|e| before(&action, e))?;
                match found {
                    None => {
                        self.rollback_create_attempt(name, None);
                        let native = json!({"machine": name, "deleted": true, "at": now});
                        let receipt = AllocationReceipt {
                            action,
                            resource: gone(name, id, *read),
                            repeated: true,
                            native: native.clone(),
                        };
                        Ok(Disposition::Completed {
                            outcome: receipt.receipt(&self.id),
                            observation: self.observation(native),
                        })
                    }
                    Some(machine) if crate::instance::generation(&machine) != *read => {
                        let native = json!({"machine": name, "replaced": true, "at": now});
                        let receipt = AllocationReceipt {
                            action,
                            resource: gone(name, id, *read),
                            repeated: true,
                            native: native.clone(),
                        };
                        Ok(Disposition::Completed {
                            outcome: receipt.receipt(&self.id),
                            observation: self.observation(native),
                        })
                    }
                    Some(machine) => Ok(Disposition::absent_from_state(
                        self.observation(json!({
                            "machine": name,
                            "state": machine.state().to_string(),
                            "generation": read,
                            "at": now,
                        })),
                        format!("{} still lists {name} at Generation {read}", self.id),
                    )),
                }
            }
        }
    }
}

impl Allocator for Apple {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        self.plan_allocation(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        Box::pin(self.apply_allocation(op, plan))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.reconcile_allocation(at, request))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use sw_compute::{
        Clock, InstanceId, Inventory, InventoryQuery, ManualClock, ProcessError, ProcessOutput,
        ProcessRequest, ProcessRunner, Spec, resource_of,
    };
    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId, RestartCount};

    use super::*;
    use crate::tools::Tools;

    #[derive(Debug)]
    struct FakeSeedRunner {
        home: PathBuf,
        image_cached: bool,
        fail_create: Mutex<bool>,
        fail_set_memory: Mutex<Option<Result<i32, ProcessError>>>,
        fail_delete: Mutex<bool>,
        machines: Mutex<Vec<serde_json::Value>>,
        commands: Mutex<Vec<Vec<String>>>,
    }

    impl FakeSeedRunner {
        fn new(home: PathBuf) -> Arc<Self> {
            Self::with_image_cache(home, true)
        }

        fn with_image_cache(home: PathBuf, image_cached: bool) -> Arc<Self> {
            Arc::new(Self {
                home,
                image_cached,
                fail_create: Mutex::new(false),
                fail_set_memory: Mutex::new(None),
                fail_delete: Mutex::new(false),
                machines: Mutex::new(Vec::new()),
                commands: Mutex::new(Vec::new()),
            })
        }
    }

    impl ProcessRunner for FakeSeedRunner {
        fn run<'a>(
            &'a self,
            request: ProcessRequest,
        ) -> EffectFuture<'a, Result<ProcessOutput, ProcessError>> {
            let mut argv = vec![request.program.to_string_lossy().into_owned()];
            argv.extend(request.args.clone());
            self.commands.lock().unwrap().push(argv.clone());
            let prog = request
                .program
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let args: Vec<&str> = request.args.iter().map(String::as_str).collect();
            let out = match (prog, args.as_slice()) {
                ("container", ["--version"]) => ProcessOutput {
                    status: 0,
                    stdout: b"container CLI version 1.4.1 (build 1)\n".to_vec(),
                    stderr: Vec::new(),
                    truncated: 0,
                },
                ("container", ["image", "inspect", image]) => {
                    if self.image_cached {
                        ProcessOutput {
                            status: 0,
                            stdout: b"{}\n".to_vec(),
                            stderr: Vec::new(),
                            truncated: 0,
                        }
                    } else {
                        ProcessOutput {
                            status: 1,
                            stdout: Vec::new(),
                            stderr: format!("Error: notFound: image {image} not cached")
                                .into_bytes(),
                            truncated: 0,
                        }
                    }
                }
                ("container", ["machine", "ls", "--format", "json"]) => ProcessOutput {
                    status: 0,
                    stdout: serde_json::to_vec(&*self.machines.lock().unwrap()).unwrap(),
                    stderr: Vec::new(),
                    truncated: 0,
                },
                (
                    "container",
                    [
                        "machine",
                        "create",
                        "--no-boot",
                        "--name",
                        name,
                        "--home-mount",
                        "none",
                        ..,
                    ],
                ) => {
                    if *self.fail_create.lock().unwrap() {
                        return Box::pin(async move {
                            Ok(ProcessOutput {
                                status: 1,
                                stdout: Vec::new(),
                                stderr: b"simulated create failure".to_vec(),
                                truncated: 0,
                            })
                        });
                    }
                    let image = *args.last().unwrap();
                    let dir = crate::seeds::machine_directory(&self.home, name).unwrap();
                    std::fs::create_dir_all(&dir).unwrap();
                    let rootfs = dir.join("rootfs.ext4");
                    std::fs::write(&rootfs, b"empty").unwrap();
                    std::fs::write(
                        dir.join("config.json"),
                        serde_json::to_vec(&json!({
                            "configuration": {
                                "id": name,
                                "image": {
                                    "reference": image,
                                    "descriptor": {"digest": "sha256:abc123"}
                                },
                                "platform": {"os": "linux", "architecture": "arm64"}
                            }
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    std::fs::write(
                        dir.join("boot-config.json"),
                        serde_json::to_vec(&json!({
                            "homeMount": "none",
                            "virtualization": false,
                            "kernelPath": ""
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    std::fs::write(
                        dir.join("rootfs.json"),
                        serde_json::to_vec(&json!({
                            "source": rootfs.to_string_lossy(),
                            "destination": "/"
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    self.machines.lock().unwrap().push(json!({
                        "id": name,
                        "status": "stopped",
                        "createdDate": "2026-11-21T10:00:00Z",
                        "memory": 8_589_934_592_u64
                    }));
                    ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    }
                }
                ("container", ["machine", "set", "-n", name, mem]) => {
                    if let Some(failure) = self.fail_set_memory.lock().unwrap().clone() {
                        return match failure {
                            Ok(status) => Box::pin(async move {
                                Ok(ProcessOutput {
                                    status,
                                    stdout: Vec::new(),
                                    stderr: b"simulated set_memory failure".to_vec(),
                                    truncated: 0,
                                })
                            }),
                            Err(err) => Box::pin(async move { Err(err) }),
                        };
                    }
                    if let Some(mib) = mem
                        .strip_prefix("memory=")
                        .and_then(|s| s.strip_suffix('M'))
                        .and_then(|s| s.parse::<u64>().ok())
                        && let Some(m) = self
                            .machines
                            .lock()
                            .unwrap()
                            .iter_mut()
                            .find(|m| m["id"] == *name)
                    {
                        m["memory"] = json!(mib << 20);
                    }
                    ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    }
                }
                ("container", ["machine", "delete", name]) => {
                    if *self.fail_delete.lock().unwrap() {
                        return Box::pin(async move {
                            Ok(ProcessOutput {
                                status: 1,
                                stdout: Vec::new(),
                                stderr: b"simulated delete failure".to_vec(),
                                truncated: 0,
                            })
                        });
                    }
                    self.machines.lock().unwrap().retain(|m| m["id"] != *name);
                    ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    }
                }
                ("cp", ["-c", "--", src, dst]) => {
                    let bytes = std::fs::read(Path::new(src)).unwrap();
                    std::fs::write(Path::new(dst), bytes).unwrap();
                    ProcessOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: 0,
                    }
                }
                ("ps", ["-axo", "pid=,command="]) => ProcessOutput {
                    status: 0,
                    stdout: b"    1 /sbin/launchd\n".to_vec(),
                    stderr: Vec::new(),
                    truncated: 0,
                },
                _ => ProcessOutput {
                    status: 1,
                    stdout: Vec::new(),
                    stderr: format!("unexpected command {argv:?}").into_bytes(),
                    truncated: 0,
                },
            };
            Box::pin(async move { Ok(out) })
        }
    }

    fn op_with_restart(clock: &ManualClock, seed: u128, restart: u32) -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(clock.now(), seed),
                RestartCount::new(restart),
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.create.v1").unwrap(),
            None,
        )
    }

    fn op(clock: &ManualClock, seed: u128) -> OperationContext {
        op_with_restart(clock, seed, 0)
    }

    fn block<T>(fut: impl std::future::Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(fut);
        match fut
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("unexpected pending future"),
        }
    }

    #[test]
    fn allocate_from_stored_seed_retains_copied_origin() {
        let dir = tempfile::tempdir().unwrap();
        let seeds_dir = dir.path().join("seeds");
        let seed_ver = seeds_dir.join("base-seed/versions/20261121t100000-m");
        std::fs::create_dir_all(&seed_ver).unwrap();
        std::fs::write(seeds_dir.join("base-seed/current"), "20261121t100000-m\n").unwrap();
        std::fs::write(seed_ver.join("rootfs.ext4"), b"seed-rootfs-bytes").unwrap();
        std::fs::write(
            seed_ver.join("manifest.json"),
            serde_json::to_vec(&json!({
                "version": "20261121t100000-m",
                "seed": "base-seed",
                "image": "local/dev-base:1",
                "image_digest": "sha256:abc123",
                "username": "example",
                "runtime": "1.4.1",
                "created": "2026-11-21T10:00:00Z",
                "bytes": 17
            }))
            .unwrap(),
        )
        .unwrap();

        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::new(dir.path().to_path_buf());
        let provider = Apple {
            id: InstanceId::new("mac").unwrap(),
            tools: Tools::new(
                runner.clone(),
                clock.clone(),
                PathBuf::from("/usr/local/bin/container"),
            ),
            reserved: BTreeSet::from(["base-seed".to_owned()]),
            image: Some("local/dev-base:1".into()),
            cpus: Some(4),
            max_memory_mib: Some(16384),
            user: Some("example".into()),
            home: Some(dir.path().to_path_buf()),
            seeds_dir: Some(seeds_dir),
            asked: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        };

        let create_req = AllocationRequest::Create {
            name: Some("int-99".into()),
            spec: Spec {
                source: Some("base-seed".into()),
                memory_mib: Some(12288),
                ..Spec::default()
            },
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };
        let plan = provider.plan(create_req.clone()).unwrap();
        let create_op = op(&clock, 1);
        let receipt = block(provider.apply(&create_op, plan)).unwrap();
        assert_eq!(receipt.resource.name, "int-99");
        assert_eq!(receipt.resource.memory_mib, Some(12288));

        let machine_dir = crate::seeds::machine_directory(dir.path(), "int-99").unwrap();
        assert_eq!(
            std::fs::read(machine_dir.join("rootfs.ext4")).unwrap(),
            b"seed-rootfs-bytes"
        );
        assert!(machine_dir.join("forge-seed.json").exists());

        let origin = std::collections::BTreeMap::from([
            ("sw.seed.source".into(), "base-seed".into()),
            ("sw.seed.version".into(), "20261121t100000-m".into()),
        ]);
        assert_eq!(receipt.resource.metadata, origin);

        // The copied disk's origin is independent of which seed is published now.
        std::fs::write(
            provider
                .seeds_dir
                .as_ref()
                .unwrap()
                .join("base-seed/current"),
            "20261122t100000-m\n",
        )
        .unwrap();
        let listed = block(provider.observe(InventoryQuery::default())).unwrap();
        assert_eq!(listed.resources[0].metadata, origin);
        let reconciled = block(provider.reconcile(&create_op.lookup(), &create_req)).unwrap();
        let Disposition::Completed { outcome, .. } = reconciled else {
            panic!("expected a completed allocation, got {reconciled:?}");
        };
        assert_eq!(resource_of(&outcome).unwrap().metadata, origin);

        std::fs::write(machine_dir.join("forge-seed.json"), b"corrupt").unwrap();
        let listed = block(provider.observe(InventoryQuery::default())).unwrap();
        assert_eq!(listed.resources[0].name, "int-99");
        assert!(listed.resources[0].metadata.is_empty());

        let del_req = AllocationRequest::Delete {
            id: receipt.resource.id.clone(),
            generation: receipt.resource.generation,
        };
        let del_plan = provider.plan(del_req.clone()).unwrap();
        let del_op = op(&clock, 2);
        block(provider.apply(&del_op, del_plan)).unwrap();
        let rec = block(provider.reconcile(&del_op.lookup(), &del_req)).unwrap();
        assert!(matches!(rec, Disposition::Completed { .. }), "{rec:?}");
    }

    fn test_provider(
        runner: Arc<FakeSeedRunner>,
        clock: Arc<ManualClock>,
        home: PathBuf,
        seeds_dir: Option<PathBuf>,
        image: Option<&str>,
    ) -> Apple {
        Apple {
            id: InstanceId::new("mac").unwrap(),
            tools: Tools::new(runner, clock, PathBuf::from("/usr/local/bin/container")),
            reserved: BTreeSet::from(["base".to_owned()]),
            image: image.map(str::to_owned),
            cpus: Some(4),
            max_memory_mib: Some(16384),
            user: Some("example".into()),
            home: Some(home),
            seeds_dir,
            asked: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    fn create_request(name: &str, source: Option<&str>) -> AllocationRequest {
        AllocationRequest::Create {
            name: Some(name.into()),
            spec: Spec {
                source: source.map(str::to_owned),
                ..Spec::default()
            },
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        }
    }

    #[test]
    fn allocate_base_source_falls_back_to_oci_image_when_unpublished() {
        let dir = tempfile::tempdir().unwrap();
        // Brand-new Mac: `seeds_dir` does not even exist yet and the OCI image is not cached locally.
        let seeds_dir = dir.path().join("apple-seeds");
        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::with_image_cache(dir.path().to_path_buf(), false);
        let provider = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            Some(seeds_dir),
            Some("ubuntu:24.04"),
        );

        let req = create_request("dev-1", Some("base"));
        let plan = provider.plan(req).unwrap();
        let receipt = block(provider.apply(&op(&clock, 10), plan)).unwrap();
        assert_eq!(receipt.resource.name, "dev-1");
        assert_eq!(receipt.native["image"], json!("ubuntu:24.04"));
        assert_eq!(receipt.native["seed_fallback"], json!("base"));

        let cmds = runner.commands.lock().unwrap();
        assert!(
            cmds.iter().any(|argv| {
                argv.iter().any(|a| a == "create")
                    && argv.iter().any(|a| a == "dev-1")
                    && argv.last().map(String::as_str) == Some("ubuntu:24.04")
            }),
            "expected container machine create with ubuntu:24.04, got {cmds:?}"
        );
        assert!(
            !cmds
                .iter()
                .any(|argv| argv.get(1).map(String::as_str) == Some("image")),
            "cold-cache OCI fallback must not fail preflight on image inspect: {cmds:?}"
        );
    }

    #[test]
    fn allocate_base_source_fails_closed_when_published_base_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let seeds_dir = dir.path().join("apple-seeds");
        std::fs::create_dir_all(seeds_dir.join("base")).unwrap();
        // Corrupt published base: `current` exists on disk but points to an absent/corrupt version.
        std::fs::write(seeds_dir.join("base/current"), "20261121t100000-corrupt\n").unwrap();

        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::new(dir.path().to_path_buf());
        let provider = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            Some(seeds_dir.clone()),
            Some("ubuntu:24.04"),
        );

        let req = create_request("dev-corrupt", Some("base"));
        let plan = provider.plan(req).unwrap();
        let err = block(provider.apply(&op(&clock, 11), plan)).expect_err("corrupt base refused");
        assert_eq!(err.reason(), reason::SW_PROVIDER_TARGET_ABSENT, "{err:?}");
        assert!(
            !runner
                .commands
                .lock()
                .unwrap()
                .iter()
                .any(|argv| argv.iter().any(|a| a == "create")),
            "must never fall back to create_machine over a corrupt base publication"
        );

        // A dangling symlink at `base/current` also exists on disk and must fail closed.
        std::fs::remove_file(seeds_dir.join("base/current")).unwrap();
        std::os::unix::fs::symlink(
            seeds_dir.join("base/does-not-exist"),
            seeds_dir.join("base/current"),
        )
        .unwrap();
        let req2 = create_request("dev-dangling", Some("base"));
        let plan2 = provider.plan(req2).unwrap();
        let err2 =
            block(provider.apply(&op(&clock, 12), plan2)).expect_err("dangling base refused");
        assert_eq!(err2.reason(), reason::SW_PROVIDER_TARGET_ABSENT, "{err2:?}");
    }

    #[test]
    fn allocate_custom_seed_never_falls_back_to_oci_image() {
        let dir = tempfile::tempdir().unwrap();
        let seeds_dir = dir.path().join("apple-seeds");
        std::fs::create_dir_all(&seeds_dir).unwrap();

        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::new(dir.path().to_path_buf());
        let provider = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            Some(seeds_dir),
            Some("ubuntu:24.04"),
        );

        let req = create_request("dev-custom", Some("custom-seed"));
        let plan = provider.plan(req).unwrap();
        let err = block(provider.apply(&op(&clock, 13), plan)).expect_err("missing custom seed");
        assert_eq!(err.reason(), reason::SW_PROVIDER_TARGET_ABSENT, "{err:?}");
        assert!(
            !runner
                .commands
                .lock()
                .unwrap()
                .iter()
                .any(|argv| argv.iter().any(|a| a == "create")),
            "must never fall back to create_machine for an explicit non-base seed"
        );
    }

    #[test]
    fn allocate_base_source_without_image_refuses_when_unpublished() {
        let dir = tempfile::tempdir().unwrap();
        let seeds_dir = dir.path().join("apple-seeds");
        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::new(dir.path().to_path_buf());
        let provider = test_provider(
            runner,
            clock.clone(),
            dir.path().to_path_buf(),
            Some(seeds_dir),
            None,
        );

        let req = create_request("dev-no-img", Some("base"));
        let plan = provider.plan(req).unwrap();
        let err = block(provider.apply(&op(&clock, 14), plan))
            .expect_err("missing base without configured image");
        assert_eq!(err.reason(), reason::SW_PROVIDER_TARGET_ABSENT, "{err:?}");
    }

    #[test]
    fn reconcile_create_requires_matching_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::new(dir.path().to_path_buf());
        let provider = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            None,
            Some("ubuntu:24.04"),
        );

        let req = create_request("dup-1", None);
        let plan = provider.plan(req.clone()).unwrap();
        let create_op = op(&clock, 100);
        let receipt = block(provider.apply(&create_op, plan)).unwrap();
        assert_eq!(receipt.resource.name, "dup-1");

        // Same attempt reconciles as Completed.
        let same = block(provider.reconcile(&create_op.lookup(), &req)).unwrap();
        let Disposition::Completed { outcome, .. } = same else {
            panic!("expected Completed for matching attempt, got {same:?}");
        };
        assert_eq!(resource_of(&outcome).unwrap().name, "dup-1");

        // Different attempt must NOT adopt the existing machine.
        let other_op = op(&clock, 200);
        let other = block(provider.reconcile(&other_op.lookup(), &req)).unwrap();
        let Disposition::Unknown { observation } = other else {
            panic!("expected Unknown for different attempt, got {other:?}");
        };
        assert_eq!(observation.native["machine"], json!("dup-1"));
        assert_eq!(observation.native["state"], json!("stopped"));
        assert!(
            observation.native["reason"]
                .as_str()
                .is_some_and(|s| s.contains(&attempt_token(&other_op.attempt))),
            "expected reason mentioning attempt token, got {}",
            observation.native
        );

        // Same OperationId with a different restart count must NOT adopt (persisted).
        let restart_op = op_with_restart(&clock, 100, 1);
        let restart_rec = block(provider.reconcile(&restart_op.lookup(), &req)).unwrap();
        assert!(
            matches!(restart_rec, Disposition::Unknown { .. }),
            "expected Unknown for different restart count, got {restart_rec:?}"
        );

        // Restarted provider sharing `home` recovers the matching attempt.
        let restarted = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            None,
            Some("ubuntu:24.04"),
        );
        let recovered = block(restarted.reconcile(&create_op.lookup(), &req)).unwrap();
        let Disposition::Completed { outcome, .. } = recovered else {
            panic!("expected Completed after restart with shared home, got {recovered:?}");
        };
        assert_eq!(resource_of(&outcome).unwrap().name, "dup-1");

        // Restarted provider sharing `home` still rejects a different attempt and different restart.
        let restarted_other = block(restarted.reconcile(&other_op.lookup(), &req)).unwrap();
        assert!(
            matches!(restarted_other, Disposition::Unknown { .. }),
            "expected Unknown for different attempt after restart, got {restarted_other:?}"
        );
        let restarted_restart = block(restarted.reconcile(&restart_op.lookup(), &req)).unwrap();
        assert!(
            matches!(restarted_restart, Disposition::Unknown { .. }),
            "expected Unknown for different restart count after restart, got {restarted_restart:?}"
        );

        // In-memory mode (`home: None`) also rejects same OperationId with different restart count.
        let mem_provider = Apple {
            id: InstanceId::new("mac").unwrap(),
            tools: Tools::new(
                runner.clone(),
                clock.clone(),
                PathBuf::from("/usr/local/bin/container"),
            ),
            reserved: BTreeSet::from(["base".to_owned()]),
            image: Some("ubuntu:24.04".into()),
            cpus: Some(4),
            max_memory_mib: Some(16384),
            user: Some("example".into()),
            home: None,
            seeds_dir: None,
            asked: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        };
        let mem_req = create_request("mem-1", None);
        let mem_op = op(&clock, 300);
        let mem_plan = mem_provider.plan(mem_req.clone()).unwrap();
        block(mem_provider.apply(&mem_op, mem_plan)).unwrap();
        let mem_same = block(mem_provider.reconcile(&mem_op.lookup(), &mem_req)).unwrap();
        assert!(
            matches!(mem_same, Disposition::Completed { .. }),
            "expected Completed for matching in-memory attempt, got {mem_same:?}"
        );
        let mem_restart_op = op_with_restart(&clock, 300, 1);
        let mem_restart =
            block(mem_provider.reconcile(&mem_restart_op.lookup(), &mem_req)).unwrap();
        assert!(
            matches!(mem_restart, Disposition::Unknown { .. }),
            "expected Unknown for different restart count in memory, got {mem_restart:?}"
        );

        // Fresh provider without `home` or in-memory state returns Unknown.
        let fresh_no_home = Apple {
            id: InstanceId::new("mac").unwrap(),
            tools: Tools::new(
                runner.clone(),
                clock.clone(),
                PathBuf::from("/usr/local/bin/container"),
            ),
            reserved: BTreeSet::from(["base".to_owned()]),
            image: Some("ubuntu:24.04".into()),
            cpus: Some(4),
            max_memory_mib: Some(16384),
            user: Some("example".into()),
            home: None,
            seeds_dir: None,
            asked: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        };
        let without_state = block(fresh_no_home.reconcile(&create_op.lookup(), &req)).unwrap();
        assert!(
            matches!(without_state, Disposition::Unknown { .. }),
            "expected Unknown when attempt is not recorded, got {without_state:?}"
        );

        // Failed create_machine clears its claim so an unrelated machine with the same name is NOT adopted.
        let fail_req = create_request("fail-1", None);
        let fail_op = op(&clock, 400);
        *runner.fail_create.lock().unwrap() = true;
        let fail_plan = provider.plan(fail_req.clone()).unwrap();
        assert!(block(provider.apply(&fail_op, fail_plan)).is_err());
        *runner.fail_create.lock().unwrap() = false;
        assert!(
            !create_attempts_path(dir.path(), "fail-1").unwrap().exists(),
            "failed create must remove attempt marker file"
        );
        runner.machines.lock().unwrap().push(json!({
            "id": "fail-1",
            "status": "stopped",
            "createdDate": "2026-11-21T11:00:00Z",
            "memory": 8_589_934_592_u64
        }));
        let fail_rec = block(provider.reconcile(&fail_op.lookup(), &fail_req)).unwrap();
        assert!(
            matches!(fail_rec, Disposition::Unknown { .. }),
            "expected Unknown for unrelated machine after failed create, got {fail_rec:?}"
        );

        // Delete reconciliation when absent clears the attempt claim.
        let attempt_file = create_attempts_path(dir.path(), "dup-1").unwrap();
        assert!(attempt_file.exists());
        runner
            .machines
            .lock()
            .unwrap()
            .retain(|m| m["id"] != "dup-1");
        let del_req = AllocationRequest::Delete {
            id: receipt.resource.id.clone(),
            generation: receipt.resource.generation,
        };
        let del_op = op(&clock, 500);
        let del_rec = block(provider.reconcile(&del_op.lookup(), &del_req)).unwrap();
        assert!(
            matches!(del_rec, Disposition::Completed { .. }),
            "expected Completed for absent delete reconcile, got {del_rec:?}"
        );
        assert!(
            !attempt_file.exists(),
            "delete reconciliation when absent must clear attempt marker file"
        );
    }

    #[test]
    fn create_attempts_path_rejects_bad_names_and_symlink_parents() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["", ".", "..", "a/b", "a\\b", "foo..bar", "bad\0name"] {
            assert!(
                create_attempts_path(dir.path(), bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(create_attempts_path(dir.path(), "valid-1").is_ok());

        // Symlinked intermediate directory inside `home` must be rejected.
        let real = dir.path().join("real-target");
        std::fs::create_dir_all(&real).unwrap();
        let lib = dir.path().join("Library");
        std::os::unix::fs::symlink(&real, &lib).unwrap();
        assert!(
            create_attempts_path(dir.path(), "valid-1").is_err(),
            "expected symlink parent inside home to be rejected"
        );
    }

    #[test]
    fn allocate_rolls_back_vm_when_set_memory_fails() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let runner = FakeSeedRunner::new(dir.path().to_path_buf());
        let provider = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            None,
            Some("ubuntu:24.04"),
        );

        let req = |name: &str| AllocationRequest::Create {
            name: Some(name.into()),
            spec: Spec {
                memory_mib: Some(8192),
                ..Spec::default()
            },
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };

        // 1. Non-ambiguous set_memory failure deletes newly created VM and clears attempt marker.
        *runner.fail_set_memory.lock().unwrap() = Some(Ok(1));
        let r1 = req("mem-rollback-1");
        let plan1 = provider.plan(r1.clone()).unwrap();
        let op1 = op(&clock, 600);
        let err1 = block(provider.apply(&op1, plan1)).expect_err("set_memory failed");
        assert_eq!(err1.reason(), reason::SW_PROVIDER_FAILED, "{err1:?}");
        assert!(
            runner.machines.lock().unwrap().is_empty(),
            "newly created VM must be deleted when set_memory fails"
        );
        assert!(
            !create_attempts_path(dir.path(), "mem-rollback-1")
                .unwrap()
                .exists(),
            "attempt marker must be removed after successful rollback delete"
        );

        // 2. If rollback delete also fails, return OutcomeUnknown and retain the attempt marker.
        *runner.fail_delete.lock().unwrap() = true;
        let r2 = req("mem-rollback-2");
        let plan2 = provider.plan(r2.clone()).unwrap();
        let op2 = op(&clock, 601);
        let err2 = block(provider.apply(&op2, plan2)).expect_err("set_memory + delete failed");
        assert!(
            matches!(err2, ProviderError::OutcomeUnknown { .. }),
            "expected OutcomeUnknown when rollback delete fails, got {err2:?}"
        );
        assert!(
            create_attempts_path(dir.path(), "mem-rollback-2")
                .unwrap()
                .exists(),
            "attempt marker must remain when rollback delete fails"
        );
        assert!(
            runner
                .machines
                .lock()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "mem-rollback-2"),
            "machine stayed listed after failed rollback delete"
        );
        // Subsequent reconciliation (in-process and after restart) must NOT report Completed.
        let rec2 = block(provider.reconcile(&op2.lookup(), &r2)).unwrap();
        assert!(
            matches!(rec2, Disposition::Unknown { .. }),
            "failed set_memory + failed rollback delete must not reconcile as Completed, got {rec2:?}"
        );
        let restarted = test_provider(
            runner.clone(),
            clock.clone(),
            dir.path().to_path_buf(),
            None,
            Some("ubuntu:24.04"),
        );
        let rec2_restarted = block(restarted.reconcile(&op2.lookup(), &r2)).unwrap();
        assert!(
            matches!(rec2_restarted, Disposition::Unknown { .. }),
            "restarted provider must not reconcile incomplete create as Completed, got {rec2_restarted:?}"
        );
        // Even a retry of apply() must not adopt the incomplete VM as repeated: true.
        let retry2 = block(provider.apply(&op2, provider.plan(r2.clone()).unwrap()));
        assert!(
            matches!(retry2, Err(ProviderError::OutcomeUnknown { .. })),
            "retry of apply must not return repeated receipt for incomplete VM, got {retry2:?}"
        );
        *runner.fail_delete.lock().unwrap() = false;
        runner.machines.lock().unwrap().clear();

        // 2b. Even if the VM exists with the matching attempt token (e.g. crash before set_memory),
        //     mismatched memory_mib must NOT reconcile as Completed.
        let r_mismatch = AllocationRequest::Create {
            name: Some("mem-mismatch-2b".into()),
            spec: Spec {
                memory_mib: Some(12288),
                ..Spec::default()
            },
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };
        let op_mismatch = op(&clock, 603);
        provider
            .record_create_attempt("mem-mismatch-2b", &op_mismatch.attempt)
            .unwrap();
        runner.machines.lock().unwrap().push(json!({
            "id": "mem-mismatch-2b",
            "status": "stopped",
            "createdDate": "2026-11-21T10:00:00Z",
            "memory": 8_589_934_592_u64
        }));
        let rec_mismatch = block(provider.reconcile(&op_mismatch.lookup(), &r_mismatch)).unwrap();
        assert!(
            matches!(rec_mismatch, Disposition::Unknown { .. }),
            "mismatched memory_mib must not reconcile as Completed, got {rec_mismatch:?}"
        );
        runner.machines.lock().unwrap().clear();

        // 3. Ambiguous set_memory error returns OutcomeUnknown without deleting the VM.
        *runner.fail_set_memory.lock().unwrap() = Some(Err(ProcessError::Timeout {
            program: "/usr/local/bin/container".into(),
            timeout: jiff::SignedDuration::from_secs(30),
        }));
        let r3 = req("mem-ambig-3");
        let plan3 = provider.plan(r3.clone()).unwrap();
        let op3 = op(&clock, 602);
        let err3 = block(provider.apply(&op3, plan3)).expect_err("ambiguous set_memory");
        assert!(
            matches!(err3, ProviderError::OutcomeUnknown { .. }),
            "expected OutcomeUnknown on ambiguous set_memory, got {err3:?}"
        );
        assert!(
            runner
                .machines
                .lock()
                .unwrap()
                .iter()
                .any(|m| m["id"] == "mem-ambig-3"),
            "must not delete VM when set_memory outcome is ambiguous"
        );
        assert!(
            create_attempts_path(dir.path(), "mem-ambig-3")
                .unwrap()
                .exists(),
            "attempt marker must remain when set_memory outcome is ambiguous"
        );
    }
}
