//! [`StorageDriver`] trait implementation for [`ZfsStorageDriver`].

use std::collections::BTreeMap;
use std::path::Path;

#[cfg(target_os = "linux")]
use sw_machined_core::error::CoreError;
use sw_machined_core::error::CoreResult;
use sw_machined_core::wire::StoragePoolRecord;

use crate::storage::ZfsStorageDriver;
#[cfg(target_os = "linux")]
use crate::storage_parse::{
    check_image_source, check_persistent_rows, validate_dataset_target, validate_snapshot_id,
};
#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;
#[cfg(target_os = "linux")]
use crate::traits::{
    DISK_IMAGE_PROPERTY, DISK_MACHINE_PROPERTY, DISK_RESOURCE_PROPERTY, STORAGE_OWNER_PROPERTY,
    STORAGE_ROLE_PROPERTY, TEMPLATE_SNAPSHOT_NAME, normalize_snapshot_tag, parse_zfs_number,
    valid_hex_id, valid_pool_name, valid_sha256,
};
use crate::traits::{PoolObservation, StorageDriver, StorageInspection, ZvolInfo};

#[cfg(target_os = "linux")]
impl StorageDriver for ZfsStorageDriver {
    fn inspect_pool(&self, pool: &str, store: &StoragePoolRecord) -> CoreResult<PoolObservation> {
        self.inspect_pool_impl(pool, store)
    }
    fn init_pool(&self, pool: &str, store: &StoragePoolRecord) -> CoreResult<PoolObservation> {
        self.init_pool_impl(pool, store)
    }
    fn ensure_datasets(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
    ) -> CoreResult<BTreeMap<String, String>> {
        self.ensure_datasets_impl(pool, store)
    }
    fn create_template(
        &self,
        pool: &str,
        store_id: &str,
        template_id: &str,
        image_sha256: &str,
        image_path: &Path,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        if !valid_pool_name(pool) || !valid_hex_id(template_id) || !valid_sha256(image_sha256) {
            return Err(CoreError::invalid(
                "SW_ZFS_ARG",
                "invalid template arguments",
            ));
        }
        let _ = check_image_source(image_path, bytes)?;
        let dataset = format!("{pool}/images/{template_id}");
        let size = bytes.to_string();
        let owner_prop = format!("{STORAGE_OWNER_PROPERTY}={store_id}");
        let role_prop = format!("{STORAGE_ROLE_PROPERTY}=image");
        let res_prop = format!("{DISK_RESOURCE_PROPERTY}={template_id}");
        let img_prop = format!("{DISK_IMAGE_PROPERTY}={image_sha256}");
        self.run_sbin(
            "zfs",
            &[
                "create",
                "-s",
                "-V",
                &size,
                "-o",
                "volmode=dev",
                "-o",
                "snapdev=hidden",
                "-o",
                "sync=standard",
                "-o",
                &owner_prop,
                "-o",
                &role_prop,
                "-o",
                &res_prop,
                "-o",
                &img_prop,
                &dataset,
            ],
        )?;
        if let Err(err) = self.populate_template_zvol(pool, &dataset, image_path, bytes) {
            let _ = self.run_sbin("zfs", &["destroy", "-r", &dataset]);
            return Err(err);
        }
        let guid = self.get_guid_impl(&dataset)?;
        let snap_guid = self.snapshot_zvol_impl(pool, &dataset, TEMPLATE_SNAPSHOT_NAME)?;
        Ok(ZvolInfo {
            dataset,
            guid,
            origin_guid: String::new(),
            snapshot_guid: Some(snap_guid),
            bytes,
        })
    }
    fn destroy_template(&self, pool: &str, template_id: &str) -> CoreResult<()> {
        if !valid_pool_name(pool) || !valid_hex_id(template_id) {
            return Err(CoreError::invalid("SW_ZFS_ARG", "invalid template id"));
        }
        self.destroy_dataset(pool, &format!("{pool}/images/{template_id}"))
    }
    fn create_zvol(
        &self,
        pool: &str,
        store_id: &str,
        machine_id: &str,
        vol_id: &str,
        role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        if !valid_pool_name(pool) || !valid_hex_id(store_id) || !valid_hex_id(vol_id) {
            return Err(CoreError::invalid(
                "SW_ZFS_ARG",
                "invalid ZFS volume arguments",
            ));
        }
        let dataset = format!("{pool}/machines/{vol_id}");
        let size = bytes.to_string();
        let owner_prop = format!("{STORAGE_OWNER_PROPERTY}={store_id}");
        let role_prop = format!("{STORAGE_ROLE_PROPERTY}={role}");
        let res_prop = format!("{DISK_RESOURCE_PROPERTY}={vol_id}");
        let mach_prop = format!("{DISK_MACHINE_PROPERTY}={machine_id}");
        self.run_sbin(
            "zfs",
            &[
                "create",
                "-s",
                "-V",
                &size,
                "-o",
                "volmode=dev",
                "-o",
                "snapdev=hidden",
                "-o",
                "sync=standard",
                "-o",
                "refreservation=0",
                "-o",
                &owner_prop,
                "-o",
                &role_prop,
                "-o",
                &res_prop,
                "-o",
                &mach_prop,
                &dataset,
            ],
        )?;
        let props = self.properties(&dataset, &["guid", "volsize"])?;
        Ok(ZvolInfo {
            dataset,
            guid: props["guid"].0.clone(),
            origin_guid: String::new(),
            snapshot_guid: None,
            bytes: parse_zfs_number(&props["volsize"].0)?,
        })
    }
    fn clone_zvol(
        &self,
        pool: &str,
        source_snapshot: &str,
        store_id: &str,
        machine_id: &str,
        vol_id: &str,
        role: &str,
        bytes: u64,
    ) -> CoreResult<ZvolInfo> {
        if !valid_pool_name(pool)
            || !source_snapshot.starts_with(&format!("{pool}/"))
            || !source_snapshot.contains('@')
            || !valid_hex_id(vol_id)
        {
            return Err(CoreError::invalid(
                "SW_ZFS_ARG",
                "invalid ZFS clone arguments",
            ));
        }
        let dataset = format!("{pool}/machines/{vol_id}");
        let owner_prop = format!("{STORAGE_OWNER_PROPERTY}={store_id}");
        let role_prop = format!("{STORAGE_ROLE_PROPERTY}={role}");
        let res_prop = format!("{DISK_RESOURCE_PROPERTY}={vol_id}");
        let mach_prop = format!("{DISK_MACHINE_PROPERTY}={machine_id}");
        self.run_sbin(
            "zfs",
            &[
                "clone",
                "-o",
                "volmode=dev",
                "-o",
                "snapdev=hidden",
                "-o",
                "sync=standard",
                "-o",
                "refreservation=0",
                "-o",
                &owner_prop,
                "-o",
                &role_prop,
                "-o",
                &res_prop,
                "-o",
                &mach_prop,
                source_snapshot,
                &dataset,
            ],
        )?;
        let props = self.properties(&dataset, &["guid", "volsize"])?;
        let current = parse_zfs_number(&props["volsize"].0)?;
        if bytes > current {
            self.run_sbin("zfs", &["set", &format!("volsize={bytes}"), &dataset])?;
        }
        let origin_guid = self.get_guid_impl(source_snapshot)?;
        Ok(ZvolInfo {
            dataset,
            guid: props["guid"].0.clone(),
            origin_guid,
            snapshot_guid: None,
            bytes: current.max(bytes),
        })
    }
    fn snapshot_zvol(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<String> {
        self.snapshot_zvol_impl(pool, dataset, snapshot_id)
    }
    fn rollback_zvol(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<()> {
        validate_dataset_target(pool, dataset)?;
        validate_snapshot_id(snapshot_id)?;
        let tag = normalize_snapshot_tag(snapshot_id);
        // Never pass -r: rollback must fail if a newer snapshot exists.
        self.run_sbin("zfs", &["rollback", &format!("{dataset}@{tag}")])?;
        Ok(())
    }
    fn destroy_snapshot(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<()> {
        validate_dataset_target(pool, dataset)?;
        validate_snapshot_id(snapshot_id)?;
        let tag = normalize_snapshot_tag(snapshot_id);
        self.run_sbin("zfs", &["destroy", &format!("{dataset}@{tag}")])?;
        Ok(())
    }
    fn destroy_dataset(&self, pool: &str, dataset: &str) -> CoreResult<()> {
        validate_dataset_target(pool, dataset)?;
        self.run_sbin("zfs", &["destroy", "-r", dataset])?;
        Ok(())
    }
    fn list_snapshots(&self, pool: &str, dataset: &str) -> CoreResult<Vec<String>> {
        self.list_snapshots_impl(pool, dataset)
    }
    fn snapshot_exists(&self, pool: &str, dataset: &str, snapshot_id: &str) -> CoreResult<bool> {
        validate_snapshot_id(snapshot_id)?;
        let target = format!("{dataset}@{}", normalize_snapshot_tag(snapshot_id));
        Ok(self
            .list_snapshots_impl(pool, dataset)?
            .iter()
            .any(|s| s == &target))
    }
    fn destroy_zvol(&self, pool: &str, dataset: &str) -> CoreResult<()> {
        self.destroy_dataset(pool, dataset)
    }
    fn get_guid(&self, dataset: &str) -> CoreResult<String> {
        self.get_guid_impl(dataset)
    }
    fn inspect_persistent_storage(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
        inspection: &StorageInspection,
    ) -> CoreResult<()> {
        if !valid_pool_name(pool) {
            return Err(CoreError::invalid("SW_ZFS_POOL", "invalid ZFS pool name"));
        }
        let fields = format!(
            "name,guid,volsize,{STORAGE_OWNER_PROPERTY},{DISK_RESOURCE_PROPERTY},{STORAGE_ROLE_PROPERTY},{DISK_MACHINE_PROPERTY}"
        );
        let out = self.run_sbin(
            "zfs",
            &[
                "list", "-H", "-p", "-r", "-t", "volume", "-o", &fields, pool,
            ],
        )?;
        check_persistent_rows(pool, store, inspection, &out)
    }
}

#[cfg(not(target_os = "linux"))]
impl StorageDriver for ZfsStorageDriver {
    fn inspect_pool(&self, _: &str, _: &StoragePoolRecord) -> CoreResult<PoolObservation> {
        unsupported_linux()
    }
    fn init_pool(&self, _: &str, _: &StoragePoolRecord) -> CoreResult<PoolObservation> {
        unsupported_linux()
    }
    fn ensure_datasets(
        &self,
        _: &str,
        _: &StoragePoolRecord,
    ) -> CoreResult<BTreeMap<String, String>> {
        unsupported_linux()
    }
    fn create_template(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &Path,
        _: u64,
    ) -> CoreResult<ZvolInfo> {
        unsupported_linux()
    }
    fn destroy_template(&self, _: &str, _: &str) -> CoreResult<()> {
        unsupported_linux()
    }
    fn create_zvol(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: u64,
    ) -> CoreResult<ZvolInfo> {
        unsupported_linux()
    }
    fn clone_zvol(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: u64,
    ) -> CoreResult<ZvolInfo> {
        unsupported_linux()
    }
    fn snapshot_zvol(&self, _: &str, _: &str, _: &str) -> CoreResult<String> {
        unsupported_linux()
    }
    fn rollback_zvol(&self, _: &str, _: &str, _: &str) -> CoreResult<()> {
        unsupported_linux()
    }
    fn destroy_snapshot(&self, _: &str, _: &str, _: &str) -> CoreResult<()> {
        unsupported_linux()
    }
    fn destroy_dataset(&self, _: &str, _: &str) -> CoreResult<()> {
        unsupported_linux()
    }
    fn list_snapshots(&self, _: &str, _: &str) -> CoreResult<Vec<String>> {
        unsupported_linux()
    }
    fn snapshot_exists(&self, _: &str, _: &str, _: &str) -> CoreResult<bool> {
        unsupported_linux()
    }
    fn destroy_zvol(&self, _: &str, _: &str) -> CoreResult<()> {
        unsupported_linux()
    }
    fn get_guid(&self, _: &str) -> CoreResult<String> {
        unsupported_linux()
    }
    fn inspect_persistent_storage(
        &self,
        _: &str,
        _: &StoragePoolRecord,
        _: &StorageInspection,
    ) -> CoreResult<()> {
        unsupported_linux()
    }
}
