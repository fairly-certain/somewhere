//! What the proxy knows of the host's machines (machine-web-proxy-plan.md, contract items 4
//! and 5): each local provider instance's inventory for a machine's state and address, and its
//! executor for the routes file. Both are the provider-neutral traits every kind implements,
//! so Firecracker, Apple, Docker and bundle kinds are served alike.

use std::net::IpAddr;
use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::{
    Executor, InstanceId, Inventory, InventoryQuery, MachineState, OperationContext, RunReply,
    RunRequest,
};
use sw_kernel::EffectFuture;

use super::routes;

/// One machine a local instance lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub(crate) name: String,
    /// The index of the instance that lists it, in configuration order.
    pub(crate) instance: usize,
    /// The provider instance ID (e.g. `local`, `docker`).
    pub(crate) provider_instance: String,
    /// Machine resource identity + generation (`<id>:<generation>`), invalidating stale pins on recreate.
    pub(crate) generation: Option<String>,
    /// Optional realm label for `<machine>.<realm>.sw.localhost` host matching.
    pub(crate) realm: Option<String>,
    pub(crate) running: bool,
    /// The provider's word for its state.
    pub(crate) state: String,
    /// Whether this instance's provider uses `Isolation::Process`, permitting loopback targets
    /// and host-local per-enrolment routes files.
    pub(crate) allow_loopback: bool,
    /// Optional per-enrolment routes file read directly from disk when `allow_loopback` is true.
    pub(crate) routes_file: Option<std::path::PathBuf>,
    pub(crate) address: Option<IpAddr>,
}

/// Every machine the host's instances list, and whether every instance answered.
#[derive(Debug, Clone, Default)]
pub(crate) struct Listing {
    pub(crate) machines: Vec<Listed>,
    /// The instances that did not answer, with why. Their machines are missing from
    /// `machines`, so a caller does not read their absence as a deletion.
    pub(crate) failed: Vec<String>,
}

/// Lists the host's machines. It never starts one.
pub(crate) trait Machines: Send + Sync {
    fn list(&self) -> EffectFuture<'_, Listing>;
}

/// Reads a running machine's routes file. A machine without the file answers empty bytes.
pub(crate) trait ReadRoutes: Sync {
    fn read<'a>(&'a self, machine: &'a Listed) -> EffectFuture<'a, Result<Vec<u8>, String>>;
}

/// One local instance's inventory and executor.
#[derive(Clone)]
struct Entry {
    id: InstanceId,
    inventory: Arc<dyn Inventory>,
    executor: Option<Arc<dyn Executor>>,
    allow_loopback: bool,
}

/// The local instances that keep an inventory, in configuration order.
#[derive(Clone, Default)]
pub(crate) struct Instances {
    entries: Vec<Entry>,
    fallback_routes_path: Option<String>,
}

impl std::fmt::Debug for Instances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.entries.iter().map(|e| e.id.as_str()))
            .finish()
    }
}

impl Instances {
    /// The local instances of `instances` that keep an inventory, with an optional legacy
    /// fallback guest routes path supplied by the composition root. Remote cloud instances
    /// are excluded: `<machine>.localhost` proxies only host-routable local machines, and
    /// remote inventory APIs must not run on the local HTTP request path.
    pub(crate) fn of<'a>(
        instances: impl Iterator<Item = &'a sw_compute::Instance>,
        fallback_routes_path: Option<&str>,
    ) -> Self {
        Self {
            entries: instances
                .filter(|i| crate::host_pressure::is_local_instance(i))
                .filter_map(|i| {
                    Some(Entry {
                        id: i.id.clone(),
                        inventory: i.inventory.clone()?,
                        executor: i.executor.clone(),
                        allow_loopback: i.constraints.isolation == sw_compute::Isolation::Process,
                    })
                })
                .collect(),
            fallback_routes_path: fallback_routes_path.map(str::to_owned),
        }
    }

    /// The routes reader inside the Operation `op`.
    pub(crate) fn reader<'a>(&'a self, op: &'a OperationContext) -> InOperation<'a> {
        InOperation {
            instances: self,
            op,
        }
    }
}

/// An address as a kind reports it: a bare IP address, or one with a prefix length.
fn address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    text.split_once('/').map_or(text, |(ip, _)| ip).parse().ok()
}

impl Machines for Instances {
    fn list(&self) -> EffectFuture<'_, Listing> {
        Box::pin(async move {
            let results = futures_util::future::join_all(self.entries.iter().enumerate().map(
                |(index, entry)| async move {
                    (
                        index,
                        &entry.id,
                        entry.allow_loopback,
                        entry.inventory.observe(InventoryQuery::default()).await,
                    )
                },
            ))
            .await;
            let mut listing = Listing::default();
            for (index, id, allow_loopback, observed) in results {
                match observed {
                    Ok(page) => {
                        if !page.complete() {
                            let detail = page
                                .coverage
                                .iter()
                                .filter(|c| {
                                    c.status != sw_kernel::CoverageStatus::Checked || !c.complete
                                })
                                .filter_map(|c| c.detail.as_deref())
                                .collect::<Vec<_>>()
                                .join("; ");
                            let detail = if detail.is_empty() {
                                "incomplete inventory coverage".to_owned()
                            } else {
                                detail
                            };
                            listing.failed.push(format!("{id}: {detail}"));
                        }
                        listing.machines.extend(page.resources.into_iter().map(|r| {
                            Listed {
                                running: r.state == MachineState::Running,
                                state: r.state.word().to_owned(),
                                address: r.address.as_deref().and_then(address),
                                generation: Some(format!("{}:{}", r.id, r.generation)),
                                realm: r
                                    .metadata
                                    .get("realm")
                                    .map(String::as_str)
                                    .map(str::trim)
                                    .filter(|s| routes::machine_name(s))
                                    .map(str::to_owned),
                                provider_instance: id.as_str().to_owned(),
                                name: r.name,
                                instance: index,
                                allow_loopback,
                                routes_file: if allow_loopback {
                                    r.metadata.get("routes_file").map(std::path::PathBuf::from)
                                } else {
                                    None
                                },
                            }
                        }));
                    }
                    Err(error) => listing.failed.push(format!("{id}: {error}")),
                }
            }
            listing
        })
    }
}

/// Reads routes files through the instances' executors, inside one Operation.
#[derive(Debug)]
pub(crate) struct InOperation<'a> {
    instances: &'a Instances,
    op: &'a OperationContext,
}

/// The command that prints the neutral routes file (falling back to a legacy path when
/// configured), or nothing when neither exists.
fn read_command(fallback: Option<&str>) -> Vec<String> {
    let script = match fallback {
        Some(legacy) => format!(
            "f=\"$HOME/{}\"; if [ -f \"$f\" ]; then head -c {} \"$f\"; elif [ -f \"$HOME/{}\" ]; then head -c {} \"$HOME/{}\"; fi",
            routes::GUEST_PATH,
            routes::MAX_FILE_BYTES,
            legacy,
            routes::MAX_FILE_BYTES,
            legacy
        ),
        None => format!(
            "f=\"$HOME/{}\"; if [ -f \"$f\" ]; then head -c {} \"$f\"; fi",
            routes::GUEST_PATH,
            routes::MAX_FILE_BYTES
        ),
    };
    vec!["sh".into(), "-c".into(), script]
}

/// Reads a host-local per-enrolment routes file directly from disk without following symlinks,
/// rejecting non-regular files, and bounding reads to [`routes::MAX_FILE_BYTES`].
pub(super) fn read_local_routes_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "read-only O_NOFOLLOW open of per-enrolment hostdir routes file"
    )]
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("reading {} failed: {error}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|error| format!("reading {} failed: {error}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "reading {} failed: routes file must be a regular file",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(routes::MAX_FILE_BYTES as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("reading {} failed: {error}", path.display()))?;
    Ok(bytes)
}

impl ReadRoutes for InOperation<'_> {
    fn read<'a>(&'a self, machine: &'a Listed) -> EffectFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            if machine.allow_loopback {
                return match machine.routes_file.as_deref() {
                    Some(path) => read_local_routes_file(path),
                    None => Ok(Vec::new()),
                };
            }
            let entry = self
                .instances
                .entries
                .get(machine.instance)
                .ok_or_else(|| format!("no instance lists {}", machine.name))?;
            let executor = entry
                .executor
                .as_ref()
                .ok_or_else(|| format!("the {} instance runs no commands in a guest", entry.id))?;
            let request = RunRequest::home(
                machine.name.clone(),
                read_command(self.instances.fallback_routes_path.as_deref()),
                SignedDuration::from_secs(15),
            );
            match executor.run(self.op, request).await {
                Ok(RunReply::Ran(session)) => {
                    let output = session.output().await.map_err(|e| e.to_string())?;
                    if output.succeeded() {
                        Ok(output.stdout)
                    } else {
                        Err(format!(
                            "reading ~/{} failed: {}",
                            routes::GUEST_PATH,
                            output.last_error_line()
                        ))
                    }
                }
                Ok(RunReply::NotRunning { state }) => Err(format!("it is {}", state.word())),
                Err(error) => Err(error.to_string()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_reads_bare_or_with_its_prefix_length() {
        assert_eq!(address("172.16.0.2"), "172.16.0.2".parse().ok());
        assert_eq!(address(" 172.16.0.2/24 "), "172.16.0.2".parse().ok());
        assert_eq!(address("fd00::2"), "fd00::2".parse().ok());
        assert_eq!(address("not an address"), None);
    }

    #[test]
    fn the_read_command_prints_the_routes_file_capped() {
        let command = read_command(None);
        assert_eq!(command[..2], ["sh".to_owned(), "-c".to_owned()]);
        assert!(command[2].contains("$HOME/.config/somewhere/routes"));
        assert!(command[2].contains("head -c 16384"));
        let with_legacy = read_command(Some(".config/legacy/routes"));
        assert!(with_legacy[2].contains("$HOME/.config/somewhere/routes"));
        assert!(with_legacy[2].contains("$HOME/.config/legacy/routes"));
    }

    #[test]
    fn instances_of_includes_only_local_host_providers() {
        use std::collections::BTreeSet;

        use sw_compute::{
            Allocation, Constraints, Factory, Instance, InstanceId, InventoryPage, Isolation,
            Persistence, ProviderError, ProviderKind,
        };
        use sw_kernel::{ProviderClass, SchemaDoc};

        struct EmptyInventory;
        impl Inventory for EmptyInventory {
            fn observe(
                &self,
                _query: InventoryQuery,
            ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
                Box::pin(async {
                    Ok(InventoryPage {
                        resources: Vec::new(),
                        coverage: Vec::new(),
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }

        let make = |id: &str, kind: &str, hosts: Vec<String>, channel: bool| {
            let factory = Factory {
                kind: ProviderKind::new(kind).unwrap(),
                schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
                verbs: BTreeSet::new(),
                constraints: Constraints {
                    architectures: vec!["x86_64".into()],
                    isolation: Isolation::Vm,
                    persistence: Persistence::Persistent,
                    max_memory_mib: None,
                    allocation: Allocation::Allocate,
                    hosts,
                    channel,
                },
                class: ProviderClass::EvidenceOnly,
                build: Arc::new(|_, _, _| unreachable!()),
            };
            let mut instance = Instance::new(InstanceId::new(id).unwrap(), &factory);
            instance.inventory = Some(Arc::new(EmptyInventory));
            instance
        };

        let all = [
            make("local", "firecracker", vec!["linux/amd64".into()], true),
            make("docker", "docker", vec!["linux/amd64".into()], true),
            make("lima", "lima", vec!["darwin/arm64".into()], false),
            make("boat", "boat", Vec::new(), false),
            make("boat-forge-dev", "boat", Vec::new(), false),
            make("daytona", "daytona", Vec::new(), false),
            make("exe", "exe", Vec::new(), false),
        ];
        let picked = Instances::of(all.iter(), None);
        let ids: Vec<&str> = picked.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["local", "docker", "lima"]);
    }

    #[tokio::test]
    async fn incomplete_inventory_coverage_is_recorded_in_listing_failed() {
        use std::collections::BTreeSet;

        use sw_compute::{
            Allocation, Constraints, CoverageScope, Factory, Instance, InstanceId, InventoryPage,
            Isolation, PageCoverage, Persistence, ProviderError, ProviderKind,
        };
        use sw_kernel::{CoverageStatus, ProviderClass, SchemaDoc};

        struct DownDocker;
        impl Inventory for DownDocker {
            fn observe(
                &self,
                _query: InventoryQuery,
            ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
                Box::pin(async {
                    Ok(InventoryPage {
                        resources: Vec::new(),
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Unavailable,
                            complete: false,
                            detail: Some("docker daemon unreachable".into()),
                        }],
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }

        let factory = Factory {
            kind: ProviderKind::new("docker").unwrap(),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            verbs: BTreeSet::new(),
            constraints: Constraints {
                architectures: vec!["x86_64".into()],
                isolation: Isolation::Container,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Allocate,
                hosts: vec!["linux/amd64".into()],
                channel: true,
            },
            class: ProviderClass::EvidenceOnly,
            build: Arc::new(|_, _, _| unreachable!()),
        };
        let mut docker = Instance::new(InstanceId::new("docker").unwrap(), &factory);
        docker.inventory = Some(Arc::new(DownDocker));

        let instances = Instances::of([&docker].into_iter(), None);
        let listing = instances.list().await;
        assert!(listing.machines.is_empty());
        assert_eq!(listing.failed.len(), 1);
        assert!(
            listing.failed[0].contains("docker daemon unreachable"),
            "{:?}",
            listing.failed
        );
    }

    #[tokio::test]
    async fn process_isolation_sets_allow_loopback_and_reads_routes_file_without_executor() {
        use std::collections::{BTreeMap, BTreeSet};

        use sw_compute::{
            Allocation, Constraints, Factory, Instance, InstanceId, InventoryPage, Isolation,
            LookupContext, Persistence, Platform, ProviderError, ProviderKind, Resource,
            ResourceGeneration, ResourceId,
        };
        use sw_kernel::{Disposition, ProviderClass, SchemaDoc};

        struct OneResourceInventory {
            name: &'static str,
            routes_file: String,
        }
        impl Inventory for OneResourceInventory {
            fn observe(
                &self,
                _query: InventoryQuery,
            ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
                let mut metadata = BTreeMap::new();
                metadata.insert("routes_file".into(), self.routes_file.clone());
                let resource = Resource {
                    id: ResourceId(format!("res_{}", self.name)),
                    name: self.name.into(),
                    external_id: None,
                    generation: ResourceGeneration(1),
                    state: MachineState::Running,
                    platform: Platform::default(),
                    memory_mib: None,
                    actions: BTreeSet::new(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: Some("127.0.0.1".into()),
                    metadata,
                };
                Box::pin(async move {
                    Ok(InventoryPage {
                        resources: vec![resource],
                        coverage: Vec::new(),
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }

        struct PanicExecutor;
        impl Executor for PanicExecutor {
            fn run<'a>(
                &'a self,
                _op: &'a OperationContext,
                _request: RunRequest,
            ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
                panic!("executor must not run for allow_loopback process instances");
            }
            fn reconcile<'a>(
                &'a self,
                _at: &'a LookupContext,
                _request: &'a RunRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                panic!("executor must not reconcile for allow_loopback process instances");
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let routes_path = dir.path().join("routes");
        std::fs::write(&routes_path, b"web 3000\n").unwrap();
        let symlink_path = dir.path().join("routes-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&routes_path, &symlink_path).unwrap();

        let make_instance = |id: &str, name: &'static str, isolation: Isolation| {
            let factory = Factory {
                kind: ProviderKind::new("docker").unwrap(),
                schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
                verbs: BTreeSet::new(),
                constraints: Constraints {
                    architectures: vec!["x86_64".into()],
                    isolation,
                    persistence: Persistence::Persistent,
                    max_memory_mib: None,
                    allocation: Allocation::Enroll,
                    hosts: vec!["linux/amd64".into()],
                    channel: true,
                },
                class: ProviderClass::EvidenceOnly,
                build: Arc::new(|_, _, _| unreachable!()),
            };
            let mut instance = Instance::new(InstanceId::new(id).unwrap(), &factory);
            instance.inventory = Some(Arc::new(OneResourceInventory {
                name,
                routes_file: routes_path.display().to_string(),
            }));
            instance.executor = Some(Arc::new(PanicExecutor));
            instance
        };

        let host_svc = make_instance("host-svc", "svc", Isolation::Process);
        let guest_vm = make_instance("guest-vm", "vm", Isolation::Vm);
        let instances = Instances::of([&host_svc, &guest_vm].into_iter(), None);
        let listing = instances.list().await;
        assert_eq!(listing.machines.len(), 2);

        let svc = listing.machines.iter().find(|m| m.name == "svc").unwrap();
        assert!(svc.allow_loopback);
        assert_eq!(svc.routes_file.as_deref(), Some(routes_path.as_path()));

        let vm = listing.machines.iter().find(|m| m.name == "vm").unwrap();
        assert!(!vm.allow_loopback);
        assert!(vm.routes_file.is_none());

        let at = jiff::Timestamp::UNIX_EPOCH;
        let fence: sw_kernel::Fence = serde_json::from_value(serde_json::json!(1)).unwrap();
        let identity = sw_kernel::DaemonIdentity::alone(sw_kernel::DaemonId::from_parts(at, 0));
        let attempt = sw_kernel::Attempt {
            operation: sw_kernel::OperationId::from_parts(at, 1),
            restart: sw_kernel::RestartCount::ZERO,
            fence,
        };
        let capability = sw_kernel::CapabilityName::new("ingress.observe.v1").unwrap();
        let op = OperationContext::new(attempt, identity, capability, None);
        let reader = instances.reader(&op);

        assert_eq!(reader.read(svc).await.unwrap(), b"web 3000\n");

        let mut none_svc = svc.clone();
        none_svc.routes_file = None;
        assert_eq!(reader.read(&none_svc).await.unwrap(), b"");

        let mut missing_svc = svc.clone();
        missing_svc.routes_file = Some(dir.path().join("does-not-exist"));
        assert_eq!(reader.read(&missing_svc).await.unwrap(), b"");

        let oversized_path = dir.path().join("oversized-routes");
        std::fs::write(&oversized_path, vec![b'a'; routes::MAX_FILE_BYTES + 256]).unwrap();
        let mut oversized_svc = svc.clone();
        oversized_svc.routes_file = Some(oversized_path);
        assert_eq!(
            reader.read(&oversized_svc).await.unwrap().len(),
            routes::MAX_FILE_BYTES
        );

        #[cfg(unix)]
        {
            let mut link_svc = svc.clone();
            link_svc.routes_file = Some(symlink_path);
            let err = reader
                .read(&link_svc)
                .await
                .expect_err("symlink routes_file must be refused");
            assert!(err.contains("failed"), "{err}");
        }
    }
}
