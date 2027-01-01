//! The instances the family runs on and how a write's arguments name one: each instance's
//! kind and traits, the host's own, the Lease on a machine by its one name, and the target a
//! machine name resolves to. Moved from `handlers.rs` unchanged.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compose::FamilyDaemonSlot;
use sw_compute::{
    Captures, Cost, DataLocality, Economics, Executor, FileTransfer, InstanceId, Inventory,
    InventoryPage, InventoryQuery, Isolation, Lifecycle, OperationContext, Preview, ProviderError,
    ProviderKind, Ready,
};
use sw_kernel_types::{Code, EffectError, ProviderClass};

use crate::freshness::{InventoryFlightKey, InventoryFreshness, PollDecision};
use crate::reason;
use crate::row::{MachineName, MachineRow};
use crate::tombstone::ResurrectionAlert;

/// One instance the family runs on: its kind and the traits it serves.
#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) kind: ProviderKind,
    pub(crate) emulator_path: Option<PathBuf>,
    /// The instance's provider class, which every write on its machines inherits.
    pub(crate) class: ProviderClass,
    /// How strongly the instance isolates its machines (scopes host service slots for `Process`).
    pub(crate) isolation: Isolation,
    pub(crate) inventory: Option<Arc<dyn Inventory>>,
    pub(crate) lifecycle: Option<Arc<dyn Lifecycle>>,
    /// How the family runs the instance's machine lifecycle: from its verbs, through the
    /// program it brings, or not at all.
    pub(crate) provisioning: crate::provisioning::Provisioning,
    pub(crate) ready: Option<Arc<dyn Ready>>,
    /// Runs commands in a running machine that hosts a managed guest, never starting one:
    /// the instance's executor where the composition root names it in `managed_guests`.
    pub(crate) guest: Option<Arc<dyn Executor>>,
    /// How the family learns the instance's machines' idleness.
    pub(crate) idleness: Idleness,
    /// Captures a stopped machine, restores one, and writes a capture's bytes to a file and
    /// loads them back: checkpoint's and checkpoint export's verbs.
    pub(crate) captures: Option<Arc<dyn Captures>>,
    /// Runs a command in any running machine of the instance: a fork's identity stage.
    pub(crate) executor: Option<Arc<dyn Executor>>,
    /// Verified file transfer channel (native adapter or executor fallback).
    pub(crate) file_transfer: Option<Arc<dyn FileTransfer>>,
    /// Resolves HTTP(S) preview endpoints and in-memory auth headers for `machine.forward.v1`.
    pub(crate) preview: Option<Arc<dyn Preview>>,
    /// Its machines are given D2's broker channel, so a fork of a machine that hosts a managed
    /// guest copies no credential: brokered access holds them on the host.
    pub(crate) channel: bool,
    /// The verbs that make a machine from a capture where the instance's program makes the
    /// others (track D on Firecracker).
    pub(crate) restores: Option<crate::provisioning::Verbs>,
    pub(crate) data_locality: Option<DataLocality>,
    pub(crate) cost: Option<Cost>,
    pub(crate) economics: Option<Arc<dyn Economics>>,
}

/// How the family learns an instance's machines' idleness, which the idle sweep acts on.
#[derive(Clone)]
pub(crate) enum Idleness {
    /// As the instance's inventory reports it, or not at all.
    Reported,
    /// By the busy probe the family runs in each running machine at every inventory read.
    Probed(Arc<crate::idle::Probe>),
}

impl Served {
    /// The instance's inventory read under the attempt `op` of the effect that reads it,
    /// with each running machine's idleness measured when the family probes the instance.
    pub(crate) async fn observe(
        &self,
        op: &OperationContext,
        inventory: &Arc<dyn Inventory>,
        query: InventoryQuery,
    ) -> Result<InventoryPage, ProviderError> {
        let mut page = inventory.observe(query).await?;
        if let Idleness::Probed(probe) = &self.idleness {
            probe.measure(op, &mut page).await;
        }
        Ok(page)
    }
}

/// The instances the family runs on, by ID, and the host's own, which a bare machine name
/// and a read without an `instance` argument mean.
pub(crate) struct Instances {
    pub(crate) host: InstanceId,
    /// The host's name, which every row carries.
    pub(crate) host_name: String,
    pub(crate) by_id: BTreeMap<InstanceId, Served>,
    pub(crate) daemon: FamilyDaemonSlot,
    pub(crate) freshness: Arc<InventoryFreshness>,
    /// Optional host-configured target `sw-guestd` version for computing `guest_update_available`.
    pub(crate) target_guestd_version: Option<String>,
    /// Optional host-configured target release commit for computing `guest_update_pending`.
    pub(crate) target_guestd_commit: Option<String>,
    /// Persistent per-machine guest version tracking store (`guest-versions.json`).
    pub(crate) guest_versions: Arc<crate::guest_versions::GuestVersionsStore>,
    /// Host release directory used for inline lazy wake-time guest convergence.
    pub(crate) host_release_dir: Option<PathBuf>,
    /// Optional trust roots override for verifying signed host release manifests.
    pub(crate) trust_roots: Option<Value>,
    /// Optional path to append `guest.upgrade.rolled_back` NDJSON evidence packets.
    pub(crate) evidence_path: Option<PathBuf>,
    /// Whether `machine.start.v1` runs inline lazy wake-time guest convergence before ready.
    pub(crate) lazy_wake_convergence: bool,
    /// Durable owning Context IDs, staged pending alias removals, and load health (`machine-contexts.json`).
    pub(crate) machine_contexts: Mutex<crate::handlers::contexts::MachineContextsState>,
    /// Durable persistence path for `machine_contexts` (loaded synchronously on open).
    pub(crate) machine_contexts_path: Option<PathBuf>,
    /// Optional provider context-access policy matching the `machines` View orphan-reclaim rules.
    pub(crate) provider_access: Option<Arc<dyn crate::ProviderAccessPolicy>>,
}

/// One reconciled inventory observation for `inventory.observe.v1`.
#[derive(Debug)]
pub(crate) struct ObservedInventory {
    pub(crate) rows: Vec<MachineRow>,
    pub(crate) coverage: Value,
    pub(crate) decision: PollDecision,
    pub(crate) resurrected: Vec<ResurrectionAlert>,
}

/// What a machine Lease is held on: the machine's one name, the `machines` View's when it
/// lists the machine under another spelling, else the name its instance gives it, so a
/// Lease, the owner it creates and the resource fold agree before and after the View lists
/// a machine (finding F44).
pub(crate) fn machine_lease_on(instances: &Arc<Instances>) -> sw_kernel_types::LeaseOn {
    sw_kernel_types::LeaseOn::Derived(derive_canonical_machine(instances))
}

/// The machine's canonical resource identity for policy Decisions and saved approvals (finding
/// F44): matches [`machine_lease_on`] so capabilities without an owned machine Lease (such as
/// `machine.exec.v1` and `machine.service.*`) derive the exact same canonical
/// `<instance>/<name>` resource scope for `<instance>/<name>`, `<kind>/<name>`, and bare
/// `<name>`. The instance, never the kind, is the machine's identity.
pub(crate) fn machine_resource(o: &mut sw_verb::Options, instances: &Arc<Instances>) {
    o.bind_machine = Some(crate::resolve::machine_binding(instances));
    o.resource = Some(sw_kernel_types::ResourceAt::Derived(
        derive_canonical_machine(instances),
    ));
}

pub(crate) fn derive_canonical_machine(instances: &Arc<Instances>) -> sw_kernel_types::DeriveLease {
    let instances = instances.clone();
    sw_kernel_types::DeriveLease(Arc::new(
        move |arguments: &Value, machines: &dyn sw_kernel_types::MachineNames| {
            instances.machine_scope(arguments, machines)
        },
    ))
}

/// An exclusive Lease on the machine a write's arguments name, by its one name.
pub(crate) fn machine_lease(
    instances: &Arc<Instances>,
    ttl: jiff::SignedDuration,
) -> sw_kernel_types::LeaseDecl {
    sw_kernel_types::LeaseDecl::on(
        sw_kernel_types::ResourceKind::Resource,
        sw_kernel_types::Mode::ExclusiveWrite,
        machine_lease_on(instances),
        ttl,
    )
}

pub(crate) fn refused(reason: sw_kernel_types::Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

/// Builds the receipt for `machine.checkpoint.v1`, surfacing the provider's capture ID on
/// `output["machine"]["capture"]` without disturbing existing checkpoint seal or row fields.
pub(crate) fn checkpoint_receipt(
    instances: &Instances,
    id: &InstanceId,
    kind: &ProviderKind,
    done: &sw_compute::CaptureReceipt,
) -> sw_kernel_types::Receipt {
    with_capture(
        super::machine_receipt(
            instances,
            id,
            kind,
            &done.resource,
            false,
            &done.native,
            |row| {
                format!(
                    "{} was captured while {}; the checkpoint seals the journal cursor the capture covers.",
                    row.machine, done.resource.state
                )
            },
        ),
        &done.capture.0,
    )
}

/// Inserts the provider's capture ID onto `receipt.output["machine"]["capture"]` without
/// disturbing existing checkpoint seal or row fields.
pub(crate) fn with_capture(
    mut receipt: sw_kernel_types::Receipt,
    capture: &str,
) -> sw_kernel_types::Receipt {
    if let Some(machine) = receipt
        .output
        .get_mut("machine")
        .and_then(Value::as_object_mut)
    {
        machine.insert("capture".into(), json!(capture));
    }
    receipt
}

/// Inputs to [`Instances::post_delete`], unifying post-deletion cleanup between
/// `machine.delete.v1` and `machine.reap.v1`.
pub(crate) struct PostDelete<'a> {
    pub(crate) instance: &'a InstanceId,
    pub(crate) machine: &'a str,
    pub(crate) qualified: &'a str,
    pub(crate) aliases: &'a [String],
    pub(crate) external_id: Option<&'a str>,
    pub(crate) generation: Option<u64>,
    pub(crate) now: Timestamp,
    pub(crate) record_tombstone: bool,
}

/// Collects context/tombstone alias strings (`resource.id` plus optional `external_id`).
pub(crate) fn resource_aliases(resource: &sw_compute::Resource) -> Vec<String> {
    let mut aliases = vec![resource.id.0.clone()];
    if let Some(ext) = &resource.external_id {
        aliases.push(ext.clone());
    }
    aliases
}

impl Instances {
    /// Runs the unified post-deletion cleanup pipeline (context purge, guest-version removal,
    /// and optional deletion tombstone recording) shared by `machine.delete.v1` and
    /// `machine.reap.v1`.
    pub(crate) async fn post_delete(&self, done: PostDelete<'_>) -> Result<(), EffectError> {
        self.purge_machine_contexts(done.instance, done.machine, done.qualified, done.aliases)
            .await?;
        self.remove_guest_version(done.instance, done.qualified);
        if done.record_tombstone {
            let mut refs: Vec<&str> = vec![done.qualified];
            refs.extend(done.aliases.iter().map(String::as_str));
            self.freshness.tombstones.record_deleted_incarnation(
                done.instance.as_str(),
                done.machine,
                &refs,
                done.external_id,
                done.generation,
                done.now,
            );
        }
        Ok(())
    }

    pub(crate) fn new(
        host: InstanceId,
        host_name: String,
        by_id: BTreeMap<InstanceId, Served>,
        daemon: FamilyDaemonSlot,
        freshness: Arc<InventoryFreshness>,
        guest: &crate::guest_release::GuestUpgradeOptions,
        machine_contexts_path: Option<PathBuf>,
    ) -> Self {
        let versions_path = guest.guest_versions_path.clone().or_else(|| {
            machine_contexts_path
                .as_ref()
                .and_then(|p| p.parent())
                .map(|dir| dir.join(crate::guest_versions::GUEST_VERSIONS_FILENAME))
        });
        let boot_now = daemon
            .get()
            .map(sw_compose::FamilyDaemon::now)
            .filter(|t| *t != Timestamp::UNIX_EPOCH)
            .unwrap_or_else(|| sw_compute::Clock::now(&sw_compute::SystemClock));
        let manifest_meta = guest.host_release_dir.as_deref().and_then(|dir| {
            crate::guest_wake::load_host_release(dir, guest.trust_roots.as_ref(), boot_now).ok()
        });
        let target_guestd_version = guest
            .target_guestd_version
            .clone()
            .or_else(|| manifest_meta.as_ref().map(|m| m.manifest.version.clone()));
        let target_guestd_commit = manifest_meta.map(|m| m.commit);
        let machine_contexts =
            Mutex::new(Self::load_machine_contexts(machine_contexts_path.as_ref()));
        Self {
            host,
            host_name,
            by_id,
            daemon,
            freshness,
            target_guestd_version,
            target_guestd_commit,
            guest_versions: Arc::new(crate::guest_versions::GuestVersionsStore::open_tolerant(
                versions_path,
            )),
            host_release_dir: guest.host_release_dir.clone(),
            trust_roots: guest.trust_roots.clone(),
            evidence_path: guest.evidence_path.clone(),
            lazy_wake_convergence: guest.lazy_wake_convergence,
            machine_contexts,
            machine_contexts_path,
            provider_access: None,
        }
    }

    pub(crate) fn with_provider_access(
        mut self,
        provider_access: Option<Arc<dyn crate::ProviderAccessPolicy>>,
    ) -> Self {
        self.provider_access = provider_access;
        self
    }

    /// The instance an `instance` argument names, or the host's own.
    pub(crate) fn named(
        &self,
        instance: Option<&str>,
    ) -> Result<(InstanceId, &Served), EffectError> {
        let id = match instance {
            Some(text) => InstanceId::new(text)
                .map_err(|e| refused(reason::SW_MACHINE_INSTANCE_UNKNOWN, e.to_string()))?,
            None => self.host.clone(),
        };
        let served = self.by_id.get(&id).ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("this daemon has no provider instance {id}"),
            )
        })?;
        Ok((id, served))
    }

    /// The class of the instance a write's `arguments` name, by which the kernel reads its
    /// lookups: evidence only when the arguments name no instance this daemon has, since
    /// such a write never reached a provider.
    pub(crate) fn class_of(&self, arguments: &Value) -> ProviderClass {
        let member = |name: &str| arguments.get(name).and_then(Value::as_str);
        let Some(machine) = member("machine") else {
            return ProviderClass::EvidenceOnly;
        };
        self.target(machine, member("instance"))
            .map_or(ProviderClass::EvidenceOnly, |(_, served, _)| {
                served.class.clone()
            })
    }

    /// The one name a machine has for its whole life, as the `machines` View's rows name it:
    /// `<instance>/<name>` on the instance the arguments name (finding F44). A machine being
    /// created has no row yet, and a bare name kept as written would give it a second
    /// identity, and a second owner, once a read lists it.
    pub(crate) fn canonical(&self, machine: &str, instance: Option<&str>) -> Option<String> {
        let (id, _, name) = self.target(machine, instance).ok()?;
        Some(crate::row::canonical_ref(id.as_str(), &name.name))
    }

    /// Resolve service slots, policy and the machine Lease with the effect's own
    /// precedence, including an explicit instance paired with a legacy kind alias.
    pub(crate) fn machine_scope(
        &self,
        arguments: &Value,
        machines: &dyn sw_kernel_types::MachineNames,
    ) -> Option<String> {
        let named = arguments
            .get("machine")?
            .as_str()
            .filter(|m| !m.is_empty())?;
        let instance = arguments.get("instance").and_then(Value::as_str);
        Some(
            self.canonical(named, instance)
                .unwrap_or_else(|| machines.machine(named)),
        )
    }

    /// The instance and machine a write names: an explicit `instance` argument routes only to
    /// that instance; else a qualifier naming an instance's ID routes to it, and one naming a
    /// kind routes to the instance of that kind that has the machine; else the bare name's one
    /// owner, and a name no instance lists is the host's own. Two machines answering a name is
    /// refused with both refs, never resolved to the first: see [`crate::resolve::resolve`].
    pub(crate) fn target(
        &self,
        machine: &str,
        instance: Option<&str>,
    ) -> Result<(InstanceId, &Served, MachineName), EffectError> {
        let name = MachineName::parse(machine)
            .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))?;
        let id = self.freshness.with_owners(&name.name, |lists| {
            crate::resolve::resolve(
                self.by_id
                    .iter()
                    .map(|(id, served)| (id.as_str(), served.kind.as_str())),
                &name,
                instance,
                self.host.as_str(),
                lists,
            )
        })?;
        let (id, served) = self.named(Some(id))?;
        Ok((id, served, name))
    }

    pub(crate) fn clock(&self) -> Arc<dyn sw_compute::Clock> {
        Arc::new(sw_compute::SystemClock)
    }

    /// Existing durable keys pair the instance ID with a kind/name alias. Keep that
    /// on-disk spelling when the public machine ref becomes instance/name.
    pub(crate) fn storage_alias(&self, instance: &InstanceId, machine: &str) -> String {
        let Some(served) = self.by_id.get(instance) else {
            return machine.to_owned();
        };
        let bare = machine.split_once('/').map_or(machine, |(_, name)| name);
        format!("{}/{bare}", served.kind)
    }

    pub(crate) fn record_guestd_version(
        &self,
        instance: &InstanceId,
        qualified_machine: &str,
        version: &str,
    ) {
        self.record_guestd_version_with_commit(instance, qualified_machine, version, None);
    }

    pub(crate) fn record_guestd_version_with_commit(
        &self,
        instance: &InstanceId,
        qualified_machine: &str,
        version: &str,
        commit: Option<&str>,
    ) {
        let trimmed = version.trim();
        if trimmed.is_empty() || trimmed == "unknown" {
            return;
        }
        let rec = crate::guest_versions::GuestVersionRecord {
            guestd_version: Some(trimmed.to_owned()),
            guestd_commit: commit
                .map(str::trim)
                .filter(|c| !c.is_empty() && *c != "unknown")
                .map(str::to_owned),
            observed_at: Some(self.effective_now().to_string()),
            ..Default::default()
        };
        let key = crate::guest_versions::GuestVersionsStore::key(
            instance,
            &self.storage_alias(instance, qualified_machine),
        );
        if let Err(err) = self.guest_versions.merge_upsert(&key, rec) {
            tracing::warn!(instance = %instance, machine = %qualified_machine, error = %err, "failed to persist guestd version");
        }
    }

    pub(crate) fn record_guest_version_record(
        &self,
        instance: &InstanceId,
        qualified_machine: &str,
        record: crate::guest_versions::GuestVersionRecord,
    ) {
        let key = crate::guest_versions::GuestVersionsStore::key(
            instance,
            &self.storage_alias(instance, qualified_machine),
        );
        if let Err(err) = self.guest_versions.upsert(&key, record) {
            tracing::warn!(instance = %instance, machine = %qualified_machine, error = %err, "failed to persist guest version record");
        }
    }

    pub(crate) fn remove_guest_version(&self, instance: &InstanceId, qualified_machine: &str) {
        let key = crate::guest_versions::GuestVersionsStore::key(
            instance,
            &self.storage_alias(instance, qualified_machine),
        );
        if let Err(err) = self.guest_versions.remove(&key) {
            tracing::warn!(instance = %instance, machine = %qualified_machine, error = %err, "failed to remove guest version record");
        }
    }

    fn effective_now(&self) -> Timestamp {
        let t = self.now();
        if t == Timestamp::UNIX_EPOCH {
            self.clock().now()
        } else {
            t
        }
    }

    fn effective_targets(&self) -> (Option<String>, Option<String>) {
        if let Some(dir) = self.host_release_dir.as_deref()
            && let Ok(rel) = crate::guest_wake::load_host_release(
                dir,
                self.trust_roots.as_ref(),
                self.effective_now(),
            )
        {
            return (Some(rel.manifest.version), Some(rel.commit));
        }
        (
            self.target_guestd_version.clone(),
            self.target_guestd_commit.clone(),
        )
    }

    pub(crate) fn enrich_guestd_version(&self, row: &mut MachineRow) {
        let key = crate::guest_versions::GuestVersionsStore::key_str(
            &row.provider_instance,
            &format!("{}/{}", row.fleet.provider, row.fleet.name),
        );
        let stored = self.guest_versions.get(&key);
        if let Some(rec) = &stored {
            if row.guestd_version.is_none() {
                row.guestd_version = rec.guestd_version.clone();
            }
            if row.guestd_commit.is_none() {
                row.guestd_commit = rec.guestd_commit.clone();
            }
            if row.guest_control_protocol.is_none() {
                row.guest_control_protocol = rec.guest_control_protocol;
            }
            if row.guest_sw_commit.is_none() {
                row.guest_sw_commit = rec.guest_sw_commit.clone();
            }
            if row.guest_arch.is_none() {
                row.guest_arch = rec.guest_arch.clone();
            }
        }
        let (target_ver, target_commit) = self.effective_targets();
        let probe_rec = crate::guest_versions::GuestVersionRecord {
            guestd_version: row.guestd_version.clone(),
            guestd_commit: row.guestd_commit.clone(),
            guest_control_protocol: row.guest_control_protocol,
            guest_sw_commit: row.guest_sw_commit.clone(),
            guest_arch: row.guest_arch.clone(),
            observed_at: None,
        };
        row.guest_update_pending =
            probe_rec.is_lagging(target_ver.as_deref(), target_commit.as_deref());
        // Only running VMs advertise `guest_update_available` (which drives `issues` rows);
        // sleeping VMs expose `guest_update_pending` calmly without raising an issue.
        if row.observed.eq_ignore_ascii_case("running")
            && row.guestd_version.is_some()
            && (target_ver.is_some() || target_commit.is_some())
        {
            row.guest_update_available = Some(row.guest_update_pending);
        }
    }

    pub(super) fn now(&self) -> Timestamp {
        self.daemon
            .get()
            .map_or(Timestamp::UNIX_EPOCH, sw_compose::FamilyDaemon::now)
    }

    pub(super) async fn observe_coalesced(
        &self,
        op: &OperationContext,
        id: &InstanceId,
        served: &Served,
        inventory: &Arc<dyn Inventory>,
        generation: u64,
        query: InventoryQuery,
    ) -> Result<InventoryPage, ProviderError> {
        self.observe_coalesced_with_flight(op, id, served, inventory, generation, query)
            .await
            .map(|(_, page)| page)
    }

    pub(super) async fn observe_coalesced_with_flight(
        &self,
        op: &OperationContext,
        id: &InstanceId,
        served: &Served,
        inventory: &Arc<dyn Inventory>,
        generation: u64,
        query: InventoryQuery,
    ) -> Result<(u64, InventoryPage), ProviderError> {
        let key = InventoryFlightKey::of_generation(id.as_str(), generation, &query);
        self.freshness
            .singleflight
            .run_identified(key, || {
                let query = query.clone();
                let inventory = inventory.clone();
                async move { served.observe(op, &inventory, query).await }
            })
            .await
    }

    /// Every machine of the instance `id` as the machines View's rows, from a complete read
    /// of its inventory under the attempt `op`, with the provider's coverage.
    pub(crate) async fn listing(
        &self,
        op: &OperationContext,
        id: &InstanceId,
    ) -> Result<(Vec<MachineRow>, Value), EffectError> {
        self.listing_inner(op, id, true).await
    }

    /// Same as [`Self::listing`], but skips synchronous `Idleness::Probed` (`BUSY_PROBE`) guest
    /// round-trips across unrelated running machines (for example during post-delete refresh).
    pub(crate) async fn listing_unprobed(
        &self,
        op: &OperationContext,
        id: &InstanceId,
    ) -> Result<(Vec<MachineRow>, Value), EffectError> {
        self.listing_inner(op, id, false).await
    }

    async fn listing_inner(
        &self,
        op: &OperationContext,
        id: &InstanceId,
        probe_idleness: bool,
    ) -> Result<(Vec<MachineRow>, Value), EffectError> {
        let served = self.by_id.get(id).ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("this daemon has no provider instance {id}"),
            )
        })?;
        let inventory = served.inventory.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("the {id} instance keeps no inventory"),
            )
        })?;
        let page = if probe_idleness {
            let obs_gen = self.freshness.generation(id.as_str());
            self.observe_coalesced(
                op,
                id,
                served,
                &inventory,
                obs_gen,
                InventoryQuery::default(),
            )
            .await?
        } else {
            inventory.observe(InventoryQuery::default()).await?
        };
        if !page.complete() {
            let detail = page
                .coverage
                .iter()
                .filter_map(|c| c.detail.clone())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(EffectError {
                retryable: true,
                ..refused(
                    sw_compute::reason::SW_PROVIDER_READ_FAILED,
                    format!("the {id} instance's inventory is incomplete: {detail}"),
                )
            });
        }
        let now = self.now();
        let mut rows: Vec<MachineRow> = page
            .resources
            .iter()
            .map(|r| {
                MachineRow::of(&self.host_name, served.kind.as_str(), id, r)
                    .with_preview_capable(served.preview.is_some())
            })
            .collect();
        if op.capability.as_str() == sw_names::MACHINE_DELETE_V1
            && let Some((del_instance, del_machine)) = self
                .freshness
                .activity
                .in_flight_delete_for(op.attempt.operation)
            && del_instance == id.as_str()
        {
            rows.retain(|r| r.fleet.name != del_machine && r.resource.id != del_machine);
        }
        let mut reconciled = self
            .freshness
            .tombstones
            .reconcile_rows(id.as_str(), rows, now);
        for row in &mut reconciled.rows {
            self.enrich_guestd_version(row);
            self.enrich_machine_context(id, row)?;
        }
        served
            .observe_emulators(
                op,
                id,
                &self.host_name,
                &mut reconciled.rows,
                probe_idleness,
            )
            .await;
        Ok((reconciled.rows, json!(page.coverage)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freshness::FreshnessHandles;

    fn served(kind: &str) -> Served {
        Served {
            emulator_path: None,
            kind: ProviderKind::new(kind).expect("kind"),
            class: ProviderClass::EvidenceOnly,
            isolation: Isolation::Container,
            inventory: None,
            lifecycle: None,
            provisioning: crate::provisioning::Provisioning::None,
            ready: None,
            guest: None,
            idleness: Idleness::Reported,
            captures: None,
            executor: None,
            file_transfer: None,
            preview: None,
            channel: false,
            restores: None,
            data_locality: None,
            cost: None,
            economics: None,
        }
    }

    /// Two instances of one kind: a write that names its instance (as `fleet.converge.v1`'s
    /// `guest.upgrade.v1` does from the selected `machines` row) targets exactly that one, not
    /// the first instance of the kind its machine name is qualified with, and a bare or
    /// kind-qualified name resolves to the one instance that lists it, or is refused when two
    /// do.
    #[test]
    fn a_named_instance_is_targeted_exactly_among_two_of_one_kind() {
        let by_id: BTreeMap<InstanceId, Served> = ["fc-a", "fc-b"]
            .into_iter()
            .map(|id| (InstanceId::new(id).expect("id"), served("firecracker")))
            .collect();
        let instances = std::sync::Arc::new(Instances::new(
            InstanceId::new("fc-a").expect("id"),
            "local".into(),
            by_id,
            sw_core::Composer::new().family_daemon(),
            Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            &crate::GuestUpgradeOptions::default(),
            None,
        ));
        struct Stale;
        impl sw_kernel_types::MachineNames for Stale {
            fn machine(&self, _: &str) -> String {
                "fc-a/sb".into()
            }
        }
        let slot =
            crate::service_verbs::slot_lease(&instances, jiff::SignedDuration::from_secs(30));
        for named in ["sb", "firecracker/sb", "fc-b/sb"] {
            let args = serde_json::json!({"instance":"fc-b","machine":named,"slot":"web"});
            assert_eq!(
                slot.resource_in(&args, &Stale).as_deref(),
                Some("slot:fc-b/sb#web")
            );
        }
        let (id, _, name) = instances
            .target("firecracker/sb", Some("fc-b"))
            .expect("target");
        assert_eq!(id.as_str(), "fc-b");
        assert_eq!(name.name, "sb");
        assert_eq!(
            instances
                .canonical("firecracker/sb", Some("fc-b"))
                .as_deref(),
            Some("fc-b/sb"),
            "the canonical ref names the instance, never the kind"
        );
        // No instance lists `sb` yet, so a name qualified by a kind two instances share must
        // name one of them rather than silently take the first.
        let ambiguous = instances
            .target("firecracker/sb", None)
            .map(|(id, _, _)| id)
            .expect_err("a kind with two instances cannot pick one");
        assert_eq!(ambiguous.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
        assert!(ambiguous.message.contains("fc-a/sb"), "{ambiguous:?}");
        assert!(ambiguous.message.contains("fc-b/sb"), "{ambiguous:?}");
        // Once one instance lists the name, the kind resolves to it alone.
        let list = |id| {
            let row = MachineRow::creating("local", "firecracker", id, "sb");
            instances
                .freshness
                .record_poll(id, &[row], false, &InventoryPage::default(), 1, false);
        };
        list("fc-b");
        let (listed, _, _) = instances.target("firecracker/sb", None).expect("target");
        assert_eq!(listed.as_str(), "fc-b");
        assert_eq!(
            instances.canonical("sb", None).as_deref(),
            Some("fc-b/sb"),
            "a bare name resolves to the one instance that lists it"
        );
        let now = jiff::Timestamp::UNIX_EPOCH;
        let activity = sw_compose::OperationActivity {
            operation: sw_kernel_types::OperationId::from_parts(now, 1),
            capability: sw_kernel_types::CapabilityName::new(sw_names::MACHINE_DELETE_V1).unwrap(),
            target_machine: Some("firecracker/sb".into()),
            phase: sw_compose::ActivityPhase::Begun,
            at: now,
        };
        sw_compose::ActivitySink::on_operation_activity(instances.as_ref(), &activity);
        assert_eq!(
            instances
                .freshness
                .activity
                .in_flight_delete_for(activity.operation),
            Some(("fc-b".to_owned(), "sb".to_owned()))
        );
        // A bare name both instances list is refused with both refs.
        list("fc-a");
        let both = instances
            .target("sb", None)
            .map(|(id, _, _)| id)
            .expect_err("both instances list it");
        assert_eq!(both.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
        assert!(both.message.contains("fc-a/sb"), "{both:?}");
        assert!(both.message.contains("fc-b/sb"), "{both:?}");
    }
}
