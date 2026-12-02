//! Per-machine metadata (`forge.context`, `forge.reap_action`, `forge.lease_until`, etc.)
//! tracked across `allocate`, `restore` (`RestoreInto::New`), `inventory`, and `delete`,
//! and persisted atomically across provider reopens when `metadata_path` is configured.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::PoisonError;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_compute::{ProviderError, ReapAction, Resource, RestoreInto, Spec, reason};
use sw_kernel_types::{Disposition, Observation as KernelObservation};

use crate::instance::{Firecracker, resource};
use crate::members::Member;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) machine_id: Option<String>,
    #[serde(default)]
    pub(crate) metadata: BTreeMap<String, String>,
}

pub(crate) fn load_persisted(path: Option<&Path>) -> HashMap<String, StoredMetadata> {
    let Some(bytes) = path.and_then(|p| std::fs::read(p).ok()) else {
        return HashMap::new();
    };
    let Ok(raw) = serde_json::from_slice::<HashMap<String, Value>>(&bytes) else {
        return HashMap::new();
    };
    raw.into_iter()
        .filter_map(|(name, val)| {
            let entry = serde_json::from_value::<StoredMetadata>(val.clone())
                .ok()
                .or_else(|| {
                    serde_json::from_value::<BTreeMap<String, String>>(val)
                        .ok()
                        .map(|metadata| StoredMetadata {
                            machine_id: None,
                            metadata,
                        })
                })?;
            Some((name, entry))
        })
        .collect()
}

impl Firecracker {
    pub(crate) fn merge_machine_metadata(
        metadata: &BTreeMap<String, String>,
        reap_action: Option<ReapAction>,
        lease_until: Option<Timestamp>,
    ) -> BTreeMap<String, String> {
        let mut merged = metadata.clone();
        if let Some(action) = reap_action {
            merged
                .entry("sw.reap_action".to_owned())
                .or_insert_with(|| action.as_str().to_owned());
        }
        if let Some(until) = lease_until {
            merged
                .entry("sw.lease_until".to_owned())
                .or_insert_with(|| until.to_string());
        }
        merged
    }

    fn persist_metadata_locked(
        &self,
        map: &HashMap<String, StoredMetadata>,
    ) -> Result<(), ProviderError> {
        let Some(path) = &self.metadata_path else {
            return Ok(());
        };
        let Some(persist) = &self.metadata_persist else {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!(
                    "firecracker metadata_path {} is set without a durable persist hook",
                    path.display()
                ),
            });
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!(
                    "firecracker metadata persistence failed (create_dir_all) at {}: {err}",
                    path.display()
                ),
            })?;
        }
        let bytes = serde_json::to_vec(map).map_err(|err| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!(
                "firecracker metadata serialization failed for {}: {err}",
                path.display()
            ),
        })?;
        persist(path, &bytes).map_err(|err| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!(
                "firecracker metadata persistence failed at {}: {err}",
                path.display()
            ),
        })
    }

    fn record_machine_metadata_locked(
        &self,
        map: &mut HashMap<String, StoredMetadata>,
        name: &str,
        machine_id: &str,
        metadata: BTreeMap<String, String>,
    ) -> Result<(), ProviderError> {
        let is_empty = metadata.is_empty();
        let previous = if is_empty {
            map.remove(name)
        } else {
            map.insert(
                name.to_owned(),
                StoredMetadata {
                    machine_id: Some(machine_id.to_owned()),
                    metadata,
                },
            )
        };
        if is_empty && previous.is_none() {
            return Ok(());
        }
        if let Err(err) = self.persist_metadata_locked(map) {
            match previous {
                Some(old) => {
                    map.insert(name.to_owned(), old);
                }
                None => {
                    map.remove(name);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn record_machine_metadata(
        &self,
        name: &str,
        machine_id: &str,
        metadata: BTreeMap<String, String>,
    ) -> Result<(), ProviderError> {
        let mut map = self
            .machine_metadata
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.record_machine_metadata_locked(&mut map, name, machine_id, metadata)
    }

    /// Records metadata for `name` bound to `machine_id` ONLY when no sidecar entry already
    /// bound to `machine_id` exists, holding a single lock across check, update, and persist
    /// so reconciliation never races with or overwrites the original attempt's metadata.
    pub(crate) fn record_machine_metadata_if_missing(
        &self,
        name: &str,
        machine_id: &str,
        metadata: BTreeMap<String, String>,
    ) -> Result<(), ProviderError> {
        let mut map = self
            .machine_metadata
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map
            .get(name)
            .is_some_and(|stored| stored.machine_id.as_deref() == Some(machine_id))
        {
            return Ok(());
        }
        self.record_machine_metadata_locked(&mut map, name, machine_id, metadata)
    }

    pub(crate) fn record_restore_into(
        &self,
        into: &RestoreInto,
        machine_id: &str,
    ) -> Result<(), ProviderError> {
        if let RestoreInto::New {
            name,
            metadata,
            reap_action,
            lease_until,
            ..
        } = into
        {
            self.record_machine_metadata(
                name,
                machine_id,
                Self::merge_machine_metadata(metadata, *reap_action, *lease_until),
            )?;
        }
        Ok(())
    }

    /// Records `RestoreInto::New` metadata bound to `machine_id` ONLY when no sidecar entry
    /// already bound to `machine_id` exists.
    pub(crate) fn record_restore_into_if_missing(
        &self,
        into: &RestoreInto,
        machine_id: &str,
    ) -> Result<(), ProviderError> {
        if let RestoreInto::New {
            name,
            metadata,
            reap_action,
            lease_until,
            ..
        } = into
        {
            self.record_machine_metadata_if_missing(
                name,
                machine_id,
                Self::merge_machine_metadata(metadata, *reap_action, *lease_until),
            )?;
        }
        Ok(())
    }

    pub(crate) fn forget_machine_metadata(&self, name: &str) -> Result<(), ProviderError> {
        let mut map = self
            .machine_metadata
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(previous) = map.remove(name) else {
            return Ok(());
        };
        if let Err(err) = self.persist_metadata_locked(&map) {
            map.insert(name.to_owned(), previous);
            return Err(err);
        }
        Ok(())
    }

    /// Removes persisted metadata for `name` unless it is already bound to `keep_machine_id`,
    /// so deleting/reconciling a dead generation purges stale entries without touching a live
    /// replacement VM's metadata.
    pub(crate) fn forget_machine_metadata_unless_id(
        &self,
        name: &str,
        keep_machine_id: &str,
    ) -> Result<(), ProviderError> {
        let mut map = self
            .machine_metadata
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map
            .get(name)
            .is_none_or(|stored| stored.machine_id.as_deref() == Some(keep_machine_id))
        {
            return Ok(());
        }
        let Some(previous) = map.remove(name) else {
            return Ok(());
        };
        if let Err(err) = self.persist_metadata_locked(&map) {
            map.insert(name.to_owned(), previous);
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn resource_of(&self, member: &Member) -> Resource {
        let mut res = resource(member);
        let observed_version = res.metadata.get("sw.guest_version").cloned();
        if let Some(stored) = self
            .machine_metadata
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&res.name)
            .cloned()
            && stored.machine_id.as_deref() == Some(member.observation.machine.id.as_str())
        {
            res.metadata = stored.metadata;
            if let Some(version) = observed_version {
                res.metadata.insert("sw.guest_version".into(), version);
            }
        }
        res
    }

    /// Validates that a reconciled `member` matches the clone's `machine_id` and requested broker
    /// channel before completing a `Create` or `RestoreInto::New` reconciliation.
    pub(crate) fn check_reconciled_clone(
        &self,
        member: &Member,
        clone_id: &str,
        clone_machine_id: &str,
        request_id: &str,
        spec: &Spec,
        native: Value,
    ) -> Option<Disposition> {
        let obs = KernelObservation {
            provider: self.id.to_string(),
            native,
        };
        if member.observation.machine.id != clone_machine_id {
            return Some(Disposition::Unknown { observation: obs });
        }
        if spec.channel.is_some()
            && member.observation.broker_channel.as_deref() != spec.channel.as_deref()
        {
            return Some(Disposition::absent(
                obs,
                format!(
                    "clone {clone_id} under request {request_id} rests without its broker channel bound"
                ),
            ));
        }
        None
    }
}
