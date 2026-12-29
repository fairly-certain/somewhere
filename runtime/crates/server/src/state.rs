//! Shared daemon state, startup recovery, supervisor reconciliation, and observations.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::de::DeserializeOwned;
use sw_compute::Clock;
use sw_machined_core::wire::{LaunchAttempt, Machine, Observation, Observations, Progress};
use sw_machined_drivers::{
    BROKER_VSOCK_PORT, BrokerRelayManager, BrokerRelaySpec, HOST_MEMORY_RESERVE_BYTES, HostDrivers,
    VMM_OVERHEAD_MIB, current_host_boot_id, jail_root_path,
};
use sw_machined_guest::MAX_GUEST_CONCURRENCY;
use sw_machined_store::RegistryStore;
use tokio::sync::{Notify, Semaphore};
use tracing::{info, warn};

use crate::error::{ServerError, ServerResult};

/// Shared state passed to every Axum route handler and the 5-second supervisor loop.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<RegistryStore>,
    pub drivers: Arc<HostDrivers>,
    pub relays: Arc<BrokerRelayManager>,
    pub clock: Arc<dyn Clock>,
    pub guest_slots: Arc<Semaphore>,
    pub closing: Arc<AtomicBool>,
    pub in_flight: Arc<AtomicUsize>,
    pub drained: Arc<Notify>,
    pub state_dir: PathBuf,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("state_dir", &self.state_dir)
            .field("closing", &self.closing.load(Ordering::Relaxed))
            .field("in_flight", &self.in_flight.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Creates a new `AppState` sharing `store` and `drivers`.
    pub fn new(store: Arc<RegistryStore>, drivers: Arc<HostDrivers>, state_dir: PathBuf) -> Self {
        let clock = Arc::clone(store.clock());
        let relays = Arc::clone(&drivers.relays);
        Self {
            store,
            drivers,
            relays,
            clock,
            guest_slots: Arc::new(Semaphore::new(MAX_GUEST_CONCURRENCY)),
            closing: Arc::new(AtomicBool::new(false)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            drained: Arc::new(Notify::new()),
            state_dir,
        }
    }

    /// Returns a host boot UUID on Linux, or a stable synthetic UUID for non-Linux fake runs.
    pub fn host_boot_id(&self) -> String {
        current_host_boot_id().unwrap_or_else(|_| "00000000-0000-0000-0000-000000000001".to_owned())
    }

    /// Runs crash-recovery sweeps after opening the registry before serving requests.
    pub fn recover_on_startup(&self) -> ServerResult<()> {
        if self.store.is_read_only() {
            return Ok(());
        }
        let (failed_imports, verified_imports) = self.store.recover_artifact_imports()?;
        if !failed_imports.is_empty() {
            info!(
                count = failed_imports.len(),
                "marked interrupted artifact imports failed"
            );
        }
        for imp in verified_imports {
            let artifact_dir = self
                .state_dir
                .join("artifacts")
                .join(&imp.description.kind)
                .join(&imp.description.manifest_sha256);
            if !artifact_dir.is_dir() {
                warn!(
                    import_id = %imp.id,
                    path = %artifact_dir.display(),
                    "verified artifact import is missing extracted directory on disk"
                );
                let _ = self
                    .store
                    .fail_artifact_import(&imp.id, "artifact-files-missing");
                continue;
            }
            if let Err(err) = self.store.complete_artifact_import(&imp.id) {
                warn!(import_id = %imp.id, error = %err, "could not finalize verified artifact import");
            }
        }
        // Recover interrupted storage pool initialization if still in 'preparing'.
        if let Some(mut pool) = self.store.get_storage_pool()?
            && pool.stage == "preparing"
        {
            pool.stage = "failed".to_owned();
            pool.error_code = Some("interrupted-storage-preparation".to_owned());
            pool.updated_at = self.clock.now();
            let _ = self.store.upsert_storage_pool(&pool);
        }
        Ok(())
    }

    /// Observes unfinished launch attempts and advances settled/inactive stages.
    pub fn reconcile_launches(&self) -> ServerResult<()> {
        let unfinished = self.store.list_unfinished_launches()?;
        for mut attempt in unfinished {
            let Ok(process) = self.drivers.launcher.observe_attempt(&attempt) else {
                // Keep state unchanged when observation fails; never guess inactive.
                continue;
            };
            let prev_stage = attempt.stage.clone();
            let prev_ready = attempt.process.control_ready;
            let prev_inactive = attempt.process.inactive;
            let prev_error = attempt.error_code.clone();
            attempt.process = process;
            if attempt.process.inactive {
                match attempt.stage.as_str() {
                    "planned" | "preparing" | "prepared" | "starting" => {
                        attempt.stage = "failed".to_owned();
                        if attempt.error_code.is_none() {
                            attempt.error_code = Some(
                                attempt
                                    .process
                                    .reason
                                    .clone()
                                    .unwrap_or_else(|| "launch-inactive".to_owned()),
                            );
                        }
                    }
                    "running" | "stopping" => {
                        attempt.stage = if attempt.desired == "stopped" {
                            "stopped".to_owned()
                        } else {
                            "exited".to_owned()
                        };
                    }
                    _ => {}
                }
            } else if attempt.process.control_ready && attempt.stage == "starting" {
                attempt.stage = "running".to_owned();
            }
            if attempt.stage != prev_stage
                || attempt.process.control_ready != prev_ready
                || attempt.process.inactive != prev_inactive
                || attempt.error_code != prev_error
            {
                attempt.updated_at = self.clock.now();
                if let Err(err) = self.store.update_launch_attempt(&attempt, None) {
                    warn!(attempt_id = %attempt.id, error = %err, "failed to persist reconciled launch");
                }
            }
        }
        Ok(())
    }

    /// Synchronizes active broker relays with running machines that have bound channels.
    pub fn sync_broker_relays(&self) -> ServerResult<()> {
        let bindings = self.store.list_broker_channels()?;
        if bindings.is_empty() {
            return Ok(self.relays.sync_relays(&[])?);
        }
        let unfinished = self.store.list_unfinished_launches()?;
        let staging_dir = self.state_dir.join("broker-relays");
        let mut wanted = Vec::new();
        for attempt in unfinished {
            if !matches!(attempt.stage.as_str(), "starting" | "running" | "prepared") {
                continue;
            }
            let Some(binding) = bindings.get(&attempt.machine_id) else {
                continue;
            };
            let Ok(Some(identity)) = self.store.get_host_identity(&attempt.machine_id) else {
                continue;
            };
            let jail_root = attempt
                .plan
                .as_ref()
                .and_then(|p| p.jail_root.as_deref())
                .map(PathBuf::from)
                .unwrap_or_else(|| jail_root_path(&self.state_dir, &attempt.id));
            if !jail_root.is_dir() {
                continue;
            }
            wanted.push(BrokerRelaySpec {
                attempt_id: attempt.id,
                machine_id: attempt.machine_id,
                jail_root,
                staging_dir: staging_dir.clone(),
                channel_dir: PathBuf::from(&binding.directory),
                actor_uid: binding.actor_uid,
                vm_uid: identity.uid,
                vm_gid: identity.gid,
                port: BROKER_VSOCK_PORT,
            });
        }
        self.relays.sync_relays(&wanted)?;
        Ok(())
    }

    /// Generic helper reading all JSON `record` blobs from a schema-72 table.
    pub fn list_table_records<T: DeserializeOwned>(
        &self,
        table: &'static str,
        order_by: &'static str,
    ) -> ServerResult<Vec<T>> {
        let sql = format!("SELECT record FROM {table} ORDER BY {order_by}");
        self.store
            .with_reader(|conn| {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                let mut out = Vec::new();
                for row in rows {
                    let raw = row?;
                    out.push(serde_json::from_slice(&raw)?);
                }
                Ok(out)
            })
            .map_err(ServerError::from)
    }

    /// Reads the latest JSON `record` for a specific `machine_id` from a table.
    pub fn latest_machine_record<T: DeserializeOwned>(
        &self,
        table: &'static str,
        machine_id: &str,
    ) -> ServerResult<Option<T>> {
        let sql =
            format!("SELECT record FROM {table} WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1");
        self.store
            .with_reader(|conn| {
                let mut stmt = conn.prepare(&sql)?;
                let mut rows = stmt.query_map([machine_id], |r| r.get::<_, Vec<u8>>(0))?;
                match rows.next() {
                    Some(Ok(b)) => Ok(Some(serde_json::from_slice(&b)?)),
                    Some(Err(e)) => Err(e.into()),
                    None => Ok(None),
                }
            })
            .map_err(ServerError::from)
    }

    /// Observes every machine known to the registry (or a single machine when filtered).
    pub fn observe_machines(&self, machine_filter: Option<&str>) -> ServerResult<Observations> {
        let started_at = self.clock.now();
        let machines = match machine_filter {
            Some(id) => match self.store.get_machine(id)? {
                Some(m) => vec![m],
                None => Vec::new(),
            },
            None => self.store.list_machines()?,
        };
        let mut observed = Vec::with_capacity(machines.len());
        for machine in machines {
            observed.push(self.observe_one(&machine)?);
        }
        let completed_at = self.clock.now();
        Ok(Observations {
            started_at,
            completed_at,
            machines: observed,
        })
    }

    /// Builds a complete [`Observation`] for one machine.
    pub fn observe_one(&self, machine: &Machine) -> ServerResult<Observation> {
        let mid = &machine.id;
        let root_disk = self.store.get_root_disk_for_machine(mid)?;
        let retirement = self.store.get_machine_retirement(mid)?;
        let lease = self.store.get_network_lease_for_machine(mid)?;
        let channel = self.store.get_broker_channel(mid)?;
        let latest_launch: Option<LaunchAttempt> = self.store.latest_launch_for_machine(mid)?;

        let mut state = if retirement.is_some() {
            "destroyed".to_owned()
        } else {
            "stopped".to_owned()
        };
        let mut desired = if retirement.is_some() {
            "destroyed".to_owned()
        } else {
            "stopped".to_owned()
        };
        let mut source = "registry".to_owned();
        let mut reason = None;
        let mut attempt_id = None;
        let mut attempt_mode = None;
        let mut stage = None;
        let mut attempt_started_at = None;
        let mut journal_updated_at = None;
        let mut error_code = None;
        let mut control_ready = false;
        let mut guest_version = None;
        let mut memory_current_bytes = None;

        if let Some(launch) = latest_launch {
            attempt_id = Some(launch.id.clone());
            attempt_mode = (!launch.mode.is_empty()).then(|| launch.mode.clone());
            stage = Some(launch.stage.clone());
            attempt_started_at = Some(launch.created_at);
            journal_updated_at = Some(launch.updated_at);
            error_code = launch.error_code.clone();
            desired = launch.desired.clone();

            if retirement.is_none() {
                if let Ok(proc_obs) = self.drivers.launcher.observe_attempt(&launch) {
                    source = "live".to_owned();
                    control_ready = proc_obs.control_ready;
                    guest_version = proc_obs.guest_version.clone();
                    memory_current_bytes = proc_obs.memory_current_bytes;
                    reason = proc_obs.reason.clone();
                    state = if proc_obs.inactive {
                        match launch.stage.as_str() {
                            "planned" | "preparing" | "prepared" | "starting" => {
                                "starting".to_owned()
                            }
                            "failed" => "failed".to_owned(),
                            _ => "stopped".to_owned(),
                        }
                    } else if proc_obs.reason.as_deref() == Some("paused") {
                        "suspended".to_owned()
                    } else {
                        "running".to_owned()
                    };
                } else {
                    state = match launch.stage.as_str() {
                        "running" => "running".to_owned(),
                        "starting" | "preparing" | "prepared" | "planned" => "starting".to_owned(),
                        "stopping" => "stopping".to_owned(),
                        "failed" => "failed".to_owned(),
                        _ => "stopped".to_owned(),
                    };
                }
            }
        }

        let suspension = self
            .latest_machine_record::<sw_machined_core::wire::SuspensionRecord>(
                "machine_suspensions",
                mid,
            )?
            .map(|s| Progress {
                id: s.id,
                stage: s.stage,
                updated_at: s.updated_at,
                attempt_id: Some(s.source.id),
                capture_id: (!s.capture_id.is_empty()).then_some(s.capture_id),
                checkpoint_id: None,
                error_code: s.error_code,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            });
        let resume = self
            .latest_machine_record::<sw_machined_core::wire::ResumeRecord>("machine_resumes", mid)?
            .map(|r| Progress {
                id: r.id,
                stage: r.stage,
                updated_at: r.updated_at,
                attempt_id: Some(r.attempt_id),
                capture_id: None,
                checkpoint_id: None,
                error_code: r.error_code,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            });
        let capture_restore = self
            .latest_machine_record::<sw_machined_core::wire::CaptureRestore>(
                "capture_restores",
                mid,
            )?
            .map(|r| Progress {
                id: r.id,
                stage: r.stage,
                updated_at: r.updated_at,
                attempt_id: None,
                capture_id: Some(r.capture_id),
                checkpoint_id: None,
                error_code: r.error_code,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            });
        let root_checkpoint = self
            .latest_machine_record::<sw_machined_core::wire::RootCheckpointRecord>(
                "root_checkpoints",
                mid,
            )?
            .map(|c| Progress {
                id: c.id,
                stage: c.stage,
                updated_at: c.updated_at,
                attempt_id: None,
                capture_id: None,
                checkpoint_id: None,
                error_code: c.error_code,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            });
        let root_restore = self
            .latest_machine_record::<sw_machined_core::wire::RootRestoreRecord>(
                "root_restores",
                mid,
            )?
            .map(|r| Progress {
                id: r.id,
                stage: r.stage,
                updated_at: r.updated_at,
                attempt_id: None,
                capture_id: None,
                checkpoint_id: Some(r.source.id),
                error_code: r.error_code,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            });
        let destruction_reservation = self
            .latest_machine_record::<sw_machined_core::wire::DestructionReservationRecord>(
                "machine_destruction_reservations",
                mid,
            )?
            .map(|d| Progress {
                id: d.id,
                stage: d.stage,
                updated_at: d.updated_at,
                attempt_id: None,
                capture_id: None,
                checkpoint_id: None,
                error_code: None,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            });
        let memory_limit_bytes = (u64::from(machine.spec.memory_mib) + VMM_OVERHEAD_MIB) << 20;
        let _ = HOST_MEMORY_RESERVE_BYTES;

        Ok(Observation {
            machine: machine.clone(),
            root_disk,
            state,
            desired,
            source,
            reason,
            address: lease.map(|l| l.address),
            attempt_id,
            attempt_mode,
            stage,
            attempt_started_at,
            journal_updated_at,
            error_code,
            control_ready,
            guest_version,
            memory_limit_bytes,
            journal_reservation_bytes: 0,
            snapshot_reservation_bytes: 0,
            memory_current_bytes,
            suspension,
            resume,
            retirement,
            account_cleanup: self.cleanup_progress("machine_account_cleanups", mid)?,
            storage_cleanup: self.cleanup_progress("machine_storage_cleanups", mid)?,
            network_cleanup: self.cleanup_progress("machine_network_cleanups", mid)?,
            file_cleanup: self.cleanup_progress("machine_file_cleanups", mid)?,
            process_retirement: self.cleanup_progress("machine_process_retirements", mid)?,
            physical_state: None,
            destruction_reservation,
            root_restore,
            root_checkpoint,
            capture_restore,
            broker_channel: channel.map(|c| c.directory),
            admitted_restore: None,
        })
    }

    fn cleanup_progress(
        &self,
        table: &'static str,
        machine_id: &str,
    ) -> ServerResult<Option<Progress>> {
        Ok(self
            .latest_machine_record::<sw_machined_core::wire::CleanupRecord>(table, machine_id)?
            .map(|c| Progress {
                id: c.id,
                stage: c.stage,
                updated_at: c.updated_at,
                attempt_id: None,
                capture_id: None,
                checkpoint_id: None,
                error_code: c.error_code,
                saved_bytes: None,
                saved_physical_bytes: None,
                reviewed_objects: None,
                completed_launches: None,
                total_launches: None,
            }))
    }
}
