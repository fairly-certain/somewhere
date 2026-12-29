//! Pure ZFS output parsers and topology verification helpers.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::wire::StoragePoolRecord;

use crate::traits::{PoolObservation, StorageInspection, parse_zfs_number, valid_pool_name};

/// Parses `zpool list -H -p -o name,guid,size,alloc,free,health,autotrim` output for `pool`.
pub(crate) fn parse_pool_list(pool: &str, output: &str) -> CoreResult<Option<PoolObservation>> {
    let mut found: Option<PoolObservation> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "no pools available" {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 7 {
            return Err(CoreError::invalid(
                "SW_ZFS_PARSE",
                "invalid ZFS pool list line",
            ));
        }
        if fields[0] != pool {
            continue;
        }
        if found.is_some() {
            return Err(CoreError::invalid(
                "SW_ZFS_PARSE",
                "duplicate pool observation",
            ));
        }
        let guid = parse_zfs_number(fields[1])?;
        if guid == 0 {
            return Err(CoreError::invalid("SW_ZFS_PARSE", "invalid pool GUID"));
        }
        let size = parse_zfs_number(fields[2])?;
        let allocated = parse_zfs_number(fields[3])?;
        let free = parse_zfs_number(fields[4])?;
        if allocated > size || free > size || fields[5] != "ONLINE" {
            return Err(CoreError::invalid(
                "SW_ZFS_HEALTH",
                format!("owned pool {pool} is not healthy: {}", fields[5]),
            ));
        }
        if fields[6] != "on" && fields[6] != "off" {
            return Err(CoreError::invalid(
                "SW_ZFS_PARSE",
                "invalid ZFS autotrim observation",
            ));
        }
        found = Some(PoolObservation {
            guid: fields[1].to_owned(),
            size_bytes: size,
            allocated_bytes: allocated,
            free_bytes: free,
            health: fields[5].to_owned(),
            auto_trim: fields[6].to_owned(),
            backing_disk_bytes: 0,
            reclaimable_bytes: 0,
        });
    }
    Ok(found)
}

/// Parses `zfs get -H -p -o property,value,source` output into a map.
pub(crate) fn parse_properties(
    output: &str,
    expected: &[&str],
) -> CoreResult<BTreeMap<String, (String, String)>> {
    let mut map = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 3 {
            return Err(CoreError::invalid(
                "SW_ZFS_PARSE",
                "invalid ZFS property observation",
            ));
        }
        if map
            .insert(
                fields[0].to_owned(),
                (fields[1].to_owned(), fields[2].to_owned()),
            )
            .is_some()
        {
            return Err(CoreError::invalid(
                "SW_ZFS_PARSE",
                "duplicate ZFS property observation",
            ));
        }
    }
    for name in expected {
        if !map.contains_key(*name) {
            return Err(CoreError::invalid(
                "SW_ZFS_PARSE",
                format!("missing ZFS property {name}"),
            ));
        }
    }
    Ok(map)
}

/// Ensures `zpool status -P` reports a single ONLINE file-backed vdev at `expected_path`.
pub(crate) fn verify_single_backing(
    pool: &str,
    status: &str,
    expected_path: &str,
) -> CoreResult<()> {
    let mut in_config = false;
    let mut rows: Vec<Vec<&str>> = Vec::new();
    for raw in status.lines() {
        let line = raw.trim();
        if line == "config:" {
            in_config = true;
            continue;
        }
        if line.starts_with("errors:") {
            break;
        }
        if !in_config || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first().copied() == Some("NAME") {
            continue;
        }
        rows.push(fields);
    }
    let valid = rows.len() == 2
        && rows[0].len() == 5
        && rows[1].len() == 5
        && rows[0][0] == pool
        && rows[1][0] == expected_path
        && rows[0][1] == "ONLINE"
        && rows[1][1] == "ONLINE";
    if !valid {
        return Err(CoreError::invalid(
            "SW_ZFS_TOPOLOGY",
            format!("pool {pool} does not use its registered backing file {expected_path}"),
        ));
    }
    Ok(())
}

/// Validates that `dataset` lies strictly beneath the managed `pool/`.
pub(crate) fn validate_dataset_target(pool: &str, dataset: &str) -> CoreResult<()> {
    if !valid_pool_name(pool)
        || !dataset.starts_with(&format!("{pool}/"))
        || dataset.contains('@')
        || dataset.contains("..")
        || dataset.chars().any(char::is_whitespace)
    {
        return Err(CoreError::invalid(
            "SW_ZFS_ARG",
            "dataset target is outside the managed pool or invalid",
        ));
    }
    Ok(())
}

/// Validates that `snapshot_id` is a safe single snapshot tag without separators.
pub(crate) fn validate_snapshot_id(snapshot_id: &str) -> CoreResult<()> {
    let valid = !snapshot_id.is_empty()
        && snapshot_id.len() <= 128
        && snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(CoreError::invalid(
            "SW_ZFS_ARG",
            "invalid ZFS snapshot identifier",
        ));
    }
    Ok(())
}

/// Validates that `image_path` is an absolute, non-empty regular file fitting within `bytes`.
pub(crate) fn check_image_source(image_path: &Path, bytes: u64) -> CoreResult<u64> {
    if !image_path.is_absolute() || bytes == 0 {
        return Err(CoreError::invalid(
            "SW_ZFS_IMAGE",
            "template image path must be absolute and target capacity non-zero",
        ));
    }
    let meta = fs::metadata(image_path).map_err(|err| {
        CoreError::fs(
            "SW_ZFS_IMAGE",
            format!("stat {}: {err}", image_path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(CoreError::invalid(
            "SW_ZFS_IMAGE",
            format!(
                "template image {} is not a regular file",
                image_path.display()
            ),
        ));
    }
    let len = meta.len();
    if len == 0 {
        return Err(CoreError::invalid(
            "SW_ZFS_IMAGE",
            format!("template image {} is empty", image_path.display()),
        ));
    }
    if len > bytes {
        return Err(CoreError::invalid(
            "SW_ZFS_IMAGE",
            format!(
                "template image {} ({len} bytes) exceeds zvol size ({bytes} bytes)",
                image_path.display()
            ),
        ));
    }
    Ok(len)
}

/// Parses `zfs list -H -p -t snapshot -o name` output ordered by `createtxg`.
pub(crate) fn parse_snapshot_list(output: &str, dataset: &str) -> Vec<String> {
    let prefix = format!("{dataset}@");
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(&prefix))
        .map(str::to_owned)
        .collect()
}

/// Validates `zfs list` volume rows against the expected persistent storage layout.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn check_persistent_rows(
    pool: &str,
    store: &StoragePoolRecord,
    inspection: &StorageInspection,
    output: &str,
) -> CoreResult<()> {
    let mut matched = 0usize;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: Vec<&str> = line.split('\t').collect();
        if row.len() != 7 {
            return Err(CoreError::invalid(
                "SW_ZFS_STORAGE",
                "invalid ZFS volume inventory row",
            ));
        }
        let Some(want) = inspection
            .volumes
            .iter()
            .find(|v| format!("{pool}/machines/{}", v.id) == row[0])
        else {
            if row[6] == inspection.machine_id {
                return Err(CoreError::invalid(
                    "SW_ZFS_STORAGE",
                    format!(
                        "unexpected volume {} tagged for machine {}",
                        row[0], inspection.machine_id
                    ),
                ));
            }
            continue;
        };
        let volsize = parse_zfs_number(row[2])?;
        if row[1] != want.guid
            || volsize != want.bytes
            || row[3] != store.id
            || row[4] != want.id
            || row[5] != want.role
            || row[6] != inspection.machine_id
        {
            return Err(CoreError::invalid(
                "SW_ZFS_STORAGE",
                format!("volume {} differs from its recorded identity", row[0]),
            ));
        }
        matched += 1;
    }
    if matched != inspection.volumes.len() {
        return Err(CoreError::invalid(
            "SW_ZFS_STORAGE",
            "persistent storage layout is missing one or more volumes",
        ));
    }
    Ok(())
}
