//! Deterministic in-memory fake storage and identity drivers.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::wire::{HostIdentityRecord, StoragePoolRecord};

use crate::traits::{
    AccountCleanupEvidence, IdentityDriver, PoolObservation, StorageDriver, StorageInspection,
    TEMPLATE_SNAPSHOT_NAME, ZvolInfo, identity_name_for_machine, normalize_snapshot_tag,
};

pub use crate::fake_vm::{FakeLaunchDriver, FakeNetworkDriver};

#[derive(Debug, Default)]
struct FakeStorageState {
    next_guid: u64,
    pools: BTreeMap<String, PoolObservation>,
    datasets: BTreeMap<String, ZvolInfo>,
    snapshots: BTreeMap<String, String>,
}

impl FakeStorageState {
    fn alloc_guid(&mut self) -> String {
        self.next_guid += 1;
        format!("{}", 10_000 + self.next_guid)
    }
}

/// In-memory fake implementation of [`StorageDriver`].
#[derive(Debug, Clone, Default)]
pub struct FakeStorageDriver {
    state: Arc<Mutex<FakeStorageState>>,
}

impl StorageDriver for FakeStorageDriver {
    fn inspect_pool(&self, pool: &str, _store: &StoragePoolRecord) -> CoreResult<PoolObservation> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.pools.get(pool).cloned().ok_or_else(|| {
            CoreError::invalid("SW_ZFS_NOT_IMPORTED", format!("pool {pool} missing"))
        })
    }

    fn init_pool(&self, pool: &str, store: &StoragePoolRecord) -> CoreResult<PoolObservation> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if let Some(obs) = guard.pools.get(pool) {
            return Ok(obs.clone());
        }
        let size = u64::from(store.request.capacity_gib) << 30;
        let obs = PoolObservation {
            guid: guard.alloc_guid(),
            size_bytes: size,
            allocated_bytes: 0,
            free_bytes: size,
            health: "ONLINE".to_owned(),
            auto_trim: "on".to_owned(),
            backing_disk_bytes: size,
            reclaimable_bytes: size,
        };
        guard.pools.insert(pool.to_owned(), obs.clone());
        Ok(obs)
    }

    fn ensure_datasets(
        &self,
        pool: &str,
        _store: &StoragePoolRecord,
    ) -> CoreResult<BTreeMap<String, String>> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if !guard.pools.contains_key(pool) {
            return Err(CoreError::invalid(
                "SW_ZFS_NOT_IMPORTED",
                "pool not initialized",
            ));
        }
        let mut out = BTreeMap::new();
        for role in ["images", "machines", "states"] {
            let key = format!("{pool}/{role}");
            let guid = if let Some(ds) = guard.datasets.get(&key) {
                ds.guid.clone()
            } else {
                let g = guard.alloc_guid();
                guard.datasets.insert(
                    key,
                    ZvolInfo {
                        dataset: format!("{pool}/{role}"),
                        guid: g.clone(),
                        origin_guid: String::new(),
                        snapshot_guid: None,
                        bytes: 0,
                    },
                );
                g
            };
            out.insert(role.to_owned(), guid);
        }
        Ok(out)
    }

    fn create_template(
        &self,
        pool: &str,
        _store_id: &str,
        template_id: &str,
        _image_sha256: &str,
        image_path: &Path,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        if image_path.as_os_str().is_empty() || bytes == 0 {
            return Err(CoreError::invalid(
                "SW_ZFS_IMAGE",
                "template image path and capacity are required",
            ));
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let dataset = format!("{pool}/images/{template_id}");
        let guid = guard.alloc_guid();
        let snap_guid = guard.alloc_guid();
        guard.snapshots.insert(
            format!("{dataset}@{TEMPLATE_SNAPSHOT_NAME}"),
            snap_guid.clone(),
        );
        let info = ZvolInfo {
            dataset: dataset.clone(),
            guid,
            origin_guid: String::new(),
            snapshot_guid: Some(snap_guid),
            bytes,
        };
        guard.datasets.insert(dataset, info.clone());
        Ok(info)
    }

    fn destroy_template(&self, pool: &str, template_id: &str) -> CoreResult<()> {
        self.destroy_zvol(pool, &format!("{pool}/images/{template_id}"))
    }

    fn create_zvol(
        &self,
        pool: &str,
        _store_id: &str,
        _machine_id: &str,
        vol_id: &str,
        _role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let dataset = format!("{pool}/machines/{vol_id}");
        let info = ZvolInfo {
            dataset: dataset.clone(),
            guid: guard.alloc_guid(),
            origin_guid: String::new(),
            snapshot_guid: None,
            bytes,
        };
        guard.datasets.insert(dataset, info.clone());
        Ok(info)
    }

    fn clone_zvol(
        &self,
        pool: &str,
        source_snapshot: &str,
        _store_id: &str,
        _machine_id: &str,
        vol_id: &str,
        _role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let origin_guid = guard
            .snapshots
            .get(source_snapshot)
            .cloned()
            .ok_or_else(|| CoreError::invalid("SW_ZFS_MISSING", "source snapshot not found"))?;
        let dataset = format!("{pool}/machines/{vol_id}");
        let info = ZvolInfo {
            dataset: dataset.clone(),
            guid: guard.alloc_guid(),
            origin_guid,
            snapshot_guid: None,
            bytes,
        };
        guard.datasets.insert(dataset, info.clone());
        Ok(info)
    }

    fn snapshot_zvol(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if !dataset.starts_with(&format!("{pool}/")) || !guard.datasets.contains_key(dataset) {
            return Err(CoreError::invalid("SW_ZFS_MISSING", "dataset not found"));
        }
        let guid = guard.alloc_guid();
        let tag = normalize_snapshot_tag(snapshot_id);
        guard
            .snapshots
            .insert(format!("{dataset}@{tag}"), guid.clone());
        Ok(guid)
    }

    fn rollback_zvol(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<()> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let key = format!("{dataset}@{}", normalize_snapshot_tag(snapshot_id));
        if !dataset.starts_with(&format!("{pool}/")) || !guard.snapshots.contains_key(&key) {
            return Err(CoreError::invalid("SW_ZFS_MISSING", "snapshot not found"));
        }
        Ok(())
    }

    fn destroy_snapshot(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let key = format!("{dataset}@{}", normalize_snapshot_tag(snapshot_id));
        if !dataset.starts_with(&format!("{pool}/")) || guard.snapshots.remove(&key).is_none() {
            return Err(CoreError::invalid("SW_ZFS_MISSING", "snapshot not found"));
        }
        Ok(())
    }

    fn destroy_dataset(&self, pool: &str, dataset: &str) -> CoreResult<()> {
        self.destroy_zvol(pool, dataset)
    }

    fn list_snapshots(&self, pool: &str, dataset: &str) -> CoreResult<Vec<String>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if !dataset.starts_with(&format!("{pool}/")) {
            return Err(CoreError::invalid("SW_ZFS_ARG", "dataset outside pool"));
        }
        let prefix = format!("{dataset}@");
        Ok(guard
            .snapshots
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect())
    }

    fn snapshot_exists(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<bool> {
        let target = format!("{dataset}@{}", normalize_snapshot_tag(snapshot_id));
        Ok(self
            .list_snapshots(pool, dataset)?
            .iter()
            .any(|s| s == &target))
    }

    fn destroy_zvol(&self, _pool: &str, dataset: &str) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.datasets.remove(dataset);
        let prefix = format!("{dataset}@");
        guard.snapshots.retain(|k, _| !k.starts_with(&prefix));
        Ok(())
    }

    fn get_guid(&self, dataset: &str) -> CoreResult<String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if let Some(ds) = guard.datasets.get(dataset) {
            return Ok(ds.guid.clone());
        }
        if let Some(g) = guard.snapshots.get(dataset) {
            return Ok(g.clone());
        }
        Err(CoreError::invalid(
            "SW_ZFS_MISSING",
            format!("unknown dataset {dataset}"),
        ))
    }

    fn inspect_persistent_storage(
        &self,
        pool: &str,
        _store: &StoragePoolRecord,
        inspection: &StorageInspection,
    ) -> CoreResult<()> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        for vol in &inspection.volumes {
            let key = format!("{pool}/machines/{}", vol.id);
            let Some(ds) = guard.datasets.get(&key) else {
                return Err(CoreError::invalid(
                    "SW_ZFS_STORAGE",
                    format!("missing {key}"),
                ));
            };
            if ds.guid != vol.guid || ds.bytes != vol.bytes {
                return Err(CoreError::invalid(
                    "SW_ZFS_STORAGE",
                    format!("mismatch on {key}"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct FakeIdentityState {
    next_uid: u32,
    accounts: BTreeMap<String, (u32, u32)>,
}

impl Default for FakeIdentityState {
    fn default() -> Self {
        Self {
            next_uid: 200_000,
            accounts: BTreeMap::new(),
        }
    }
}

/// In-memory fake implementation of [`IdentityDriver`].
#[derive(Debug, Clone, Default)]
pub struct FakeIdentityDriver {
    state: Arc<Mutex<FakeIdentityState>>,
}

impl IdentityDriver for FakeIdentityDriver {
    fn allocate_identity(
        &self,
        machine_id: &str,
        preferred_uid: Option<u32>,
    ) -> CoreResult<(String, u32, u32)> {
        let name = identity_name_for_machine(machine_id)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let uid = match preferred_uid {
            Some(p) if p > 0 && !guard.accounts.values().any(|(u, _)| *u == p) => p,
            _ => {
                let u = guard.next_uid;
                guard.next_uid += 1;
                u
            }
        };
        Ok((name, uid, uid))
    }

    fn inspect_identity(&self, identity: &HostIdentityRecord) -> CoreResult<Option<(u32, u32)>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        Ok(guard.accounts.get(&identity.name).copied())
    }

    fn ensure_identity(&self, identity: &HostIdentityRecord) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard
            .accounts
            .insert(identity.name.clone(), (identity.uid, identity.gid));
        Ok(())
    }

    fn review_cleanup(&self, identity: &HostIdentityRecord) -> CoreResult<AccountCleanupEvidence> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let mut ev = AccountCleanupEvidence {
            machine_id: identity.machine_id.clone(),
            name: identity.name.clone(),
            uid: identity.uid,
            gid: identity.gid,
            ..AccountCleanupEvidence::default()
        };
        if let Some(&(uid, gid)) = guard.accounts.get(&identity.name) {
            ev.uid = uid;
            ev.gid = gid;
            ev.user_sha256 = sha256_hex(format!("{}:x:{uid}:{gid}", identity.name).as_bytes());
            ev.shadow_sha256 = sha256_hex(format!("{}:!", identity.name).as_bytes());
            ev.group_sha256 = sha256_hex(format!("{}:x:{gid}:", identity.name).as_bytes());
            ev.group_shadow_sha256 = sha256_hex(format!("{}:!::", identity.name).as_bytes());
        }
        Ok(ev)
    }

    fn remove_identity(
        &self,
        identity: &HostIdentityRecord,
        _reviewed: &AccountCleanupEvidence,
    ) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.accounts.remove(&identity.name);
        Ok(())
    }
}
