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
//!   machine is listed; a delete completes once the machine at the requested Generation is gone.

use std::collections::BTreeSet;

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
                let key = Self::key(op, &action);
                if let Some(prior) = self.asked(&key)
                    && prior != name
                {
                    return Err(refuse(
                        &action,
                        reason::SW_PROVIDER_KEY_CONFLICT,
                        &name,
                        format!("attempt {} already allocated {prior}", op.attempt.operation),
                    ));
                }
                let existing = self
                    .find(&name, deadline)
                    .await
                    .map_err(|e| before(&action, e))?;
                if let Some(found) = existing {
                    if self.asked(&key).as_deref() == Some(name.as_str()) {
                        return Ok(AllocationReceipt {
                            action,
                            resource: self.resource(&found),
                            repeated: true,
                            native: json!({"machine": name, "repeated": true}),
                        });
                    }
                    Verb::Allocate.admit(&name, &Standing::Listed(found.state()))?;
                }
                self.remember(key, name.clone());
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
                let seed_source = if base_seed_fallback {
                    None
                } else {
                    spec.source.as_deref()
                };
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
                    seeds::copy_stored_seed(&self.tools, home, &seed, &disk, &name, cpus, deadline)
                        .await
                        .map_err(|e| {
                            if e.ambiguous() {
                                Self::unknown(op, &action, e)
                            } else {
                                refuse(&action, reason::SW_PROVIDER_FAILED, &name, e.to_string())
                            }
                        })?;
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
                    // `container machine create` pulls uncached registry images natively on a
                    // fresh host, whereas `container image inspect` fails on a cold image cache.
                    self.tools
                        .create_machine(&name, image, cpus, deadline)
                        .await
                        .map_err(|e| {
                            if e.ambiguous() {
                                Self::unknown(op, &action, e)
                            } else {
                                refuse(&action, reason::SW_PROVIDER_FAILED, &name, e.to_string())
                            }
                        })?;
                    native["image"] = json!(image);
                    if base_seed_fallback {
                        native["seed_fallback"] = json!("base");
                    }
                }
                if let Some(mib) = spec.memory_mib {
                    self.tools
                        .set_memory(&name, mib, deadline)
                        .await
                        .map_err(|e| {
                            if e.ambiguous() {
                                Self::unknown(op, &action, e)
                            } else {
                                refuse(&action, reason::SW_PROVIDER_FAILED, &name, e.to_string())
                            }
                        })?;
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
            AllocationRequest::Create { name, .. } => {
                let name = name.clone().unwrap_or_else(|| named(&at.key));
                let found = self
                    .find(&name, None)
                    .await
                    .map_err(|e| before(&action, e))?;
                match found {
                    Some(machine) => {
                        let native = json!({"machine": name, "state": machine.state().to_string(), "at": now});
                        let receipt = AllocationReceipt {
                            action,
                            resource: self.resource(&machine),
                            repeated: true,
                            native: native.clone(),
                        };
                        Ok(Disposition::Completed {
                            outcome: receipt.receipt(&self.id),
                            observation: self.observation(native),
                        })
                    }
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

    fn op(clock: &ManualClock, seed: u128) -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(clock.now(), seed),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.create.v1").unwrap(),
            None,
        )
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
}
