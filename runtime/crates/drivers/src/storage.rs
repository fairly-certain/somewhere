//! Native Linux ZFS storage driver (`zpool`, `zfs`, `dd`, `udevadm`, `lsblk`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::process::{CommandRunner, CommandSpec};
use sw_machined_core::wire::StoragePoolRecord;

use crate::storage_parse::{
    check_image_source, parse_pool_list, parse_properties, parse_snapshot_list,
    validate_dataset_target, validate_snapshot_id, verify_single_backing,
};
use crate::traits::{
    PoolObservation, STORAGE_OWNER_PROPERTY, STORAGE_ROLE_PROPERTY, first_stderr_reason,
    normalize_snapshot_tag, parse_zfs_number, valid_hex_id, valid_pool_name,
};

const ZFS_CMD_TIMEOUT: Duration = Duration::from_secs(120);
const UDEV_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const IMAGE_COPY_TIMEOUT: Duration = Duration::from_secs(600);

/// ZFS storage driver delegating host commands through [`CommandRunner`].
#[derive(Debug, Clone)]
pub struct ZfsStorageDriver {
    state_dir: PathBuf,
    runner: Arc<dyn CommandRunner>,
}

impl ZfsStorageDriver {
    /// Creates a new ZFS driver rooted at `state_dir` using `runner`.
    pub fn new(state_dir: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            state_dir: state_dir.into(),
            runner,
        }
    }

    /// Returns the state directory configured for this driver.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Parses `zpool list -H -p` output for `pool`.
    pub fn parse_pool_list(pool: &str, output: &str) -> CoreResult<Option<PoolObservation>> {
        parse_pool_list(pool, output)
    }

    /// Parses `zfs get -H -p` output into a property map.
    pub fn parse_properties(
        output: &str,
        expected: &[&str],
    ) -> CoreResult<BTreeMap<String, (String, String)>> {
        parse_properties(output, expected)
    }

    fn run_cmd(&self, path: &str, args: &[&str], timeout: Duration) -> CoreResult<String> {
        let mut spec = CommandSpec::new(path)
            .args(args.iter().copied())
            .env("LC_ALL", "C")
            .timeout(timeout);
        if path.ends_with("/zpool") {
            spec = spec
                .env_remove("ZPOOL_VDEV_NAME_FOLLOW_LINKS")
                .env_remove("ZPOOL_VDEV_NAME_GUID");
        }
        let out = self.runner.run(&spec)?;
        if !out.success {
            let sub = args.first().copied().unwrap_or("");
            let reason = first_stderr_reason(&out.stderr);
            let msg = if reason.is_empty() {
                format!("{path} {sub} exited with {}", out.code)
            } else {
                format!("{path} {sub} exited with {}: {reason}", out.code)
            };
            return Err(CoreError::process("SW_ZFS_FAILED", msg));
        }
        String::from_utf8(out.stdout)
            .map_err(|err| CoreError::process("SW_ZFS_OUTPUT", format!("{path} utf8: {err}")))
    }

    pub(crate) fn run_sbin(&self, tool: &str, args: &[&str]) -> CoreResult<String> {
        self.run_cmd(&format!("/usr/sbin/{tool}"), args, ZFS_CMD_TIMEOUT)
    }

    fn backing_path(&self, store: &StoragePoolRecord) -> CoreResult<PathBuf> {
        if !valid_hex_id(&store.id) {
            return Err(CoreError::invalid(
                "SW_STORAGE_ID",
                "invalid storage pool identity",
            ));
        }
        let dir = self.state_dir.join("storage");
        let s = dir.to_string_lossy();
        if !dir.is_absolute()
            || s.chars().any(char::is_whitespace)
            || s.contains('\\')
            || s == "/var/lib/incus"
            || s.starts_with("/var/lib/incus/")
        {
            return Err(CoreError::invalid(
                "SW_STORAGE_PATH",
                "owned storage requires an absolute state path outside Incus without whitespace",
            ));
        }
        Ok(dir.join(format!("pool-{}.img", store.id)))
    }

    pub(crate) fn properties(
        &self,
        dataset: &str,
        names: &[&str],
    ) -> CoreResult<BTreeMap<String, (String, String)>> {
        let joined = names.join(",");
        let out = self.run_sbin(
            "zfs",
            &[
                "get",
                "-H",
                "-p",
                "-o",
                "property,value,source",
                &joined,
                dataset,
            ],
        )?;
        parse_properties(&out, names)
    }

    fn dataset_exists(&self, pool: &str, name: &str) -> CoreResult<bool> {
        let out = self.run_sbin("zfs", &["list", "-H", "-o", "name", "-r", pool])?;
        Ok(out.lines().any(|line| line.trim() == name))
    }

    /// Ensures udev device nodes are settled after creating/cloning a zvol.
    pub fn settle_devices(&self, zvol_dev: &str) -> CoreResult<()> {
        let _ = self.run_cmd(
            "/usr/sbin/udevadm",
            &["settle", "--timeout=5"],
            UDEV_CMD_TIMEOUT,
        );
        let _ = self.run_sbin("lsblk", &["-dn", "-o", "NAME,SIZE", zvol_dev]);
        Ok(())
    }

    /// Streams a verified non-empty image file into `/dev/zvol/<dataset>` with a 600s timeout.
    pub fn populate_template_zvol(
        &self,
        pool: &str,
        dataset: &str,
        image_path: &Path,
        bytes: u64,
    ) -> CoreResult<u64> {
        validate_dataset_target(pool, dataset)?;
        let written = check_image_source(image_path, bytes)?;
        let zvol_dev = format!("/dev/zvol/{dataset}");
        let if_arg = format!("if={}", image_path.display());
        let of_arg = format!("of={zvol_dev}");
        self.run_cmd(
            "/usr/bin/dd",
            &[&if_arg, &of_arg, "bs=4M", "conv=fsync", "status=none"],
            IMAGE_COPY_TIMEOUT,
        )?;
        Ok(written)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn inspect_pool_impl(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
    ) -> CoreResult<PoolObservation> {
        if !valid_pool_name(pool) {
            return Err(CoreError::invalid("SW_ZFS_POOL", "invalid ZFS pool name"));
        }
        let backing = self.backing_path(store)?;
        let out = self.run_sbin(
            "zpool",
            &[
                "list",
                "-H",
                "-p",
                "-o",
                "name,guid,size,alloc,free,health,autotrim",
            ],
        )?;
        let Some(mut obs) = parse_pool_list(pool, &out)? else {
            return Err(CoreError::invalid(
                "SW_ZFS_NOT_IMPORTED",
                format!("pool {pool} is not imported"),
            ));
        };
        if let Some(expected) = store.guid.as_deref().filter(|g| !g.is_empty())
            && obs.guid != expected
        {
            return Err(CoreError::invalid(
                "SW_ZFS_GUID_MISMATCH",
                "pool GUID differs from its recorded identity",
            ));
        }
        let props = self.properties(
            pool,
            &[
                STORAGE_OWNER_PROPERTY,
                "canmount",
                "mountpoint",
                "compression",
                "sync",
                "exec",
                "setuid",
                "devices",
                "readonly",
            ],
        )?;
        if props[STORAGE_OWNER_PROPERTY].0 != store.id || props[STORAGE_OWNER_PROPERTY].1 != "local"
        {
            return Err(CoreError::invalid(
                "SW_ZFS_OWNER",
                "pool belongs to another owner",
            ));
        }
        for (key, want) in [
            ("canmount", "off"),
            ("mountpoint", "none"),
            ("compression", "lz4"),
            ("sync", "standard"),
            ("exec", "off"),
            ("setuid", "off"),
            ("devices", "off"),
            ("readonly", "off"),
        ] {
            if props[key].0 != want {
                return Err(CoreError::invalid(
                    "SW_ZFS_PROPERTY",
                    format!("owned pool has unexpected {key}={}", props[key].0),
                ));
            }
        }
        let status = self.run_sbin("zpool", &["status", "-P", pool])?;
        verify_single_backing(pool, &status, &backing.to_string_lossy())?;
        if store.backing.bytes > obs.allocated_bytes {
            obs.backing_disk_bytes = store.backing.bytes;
            obs.reclaimable_bytes = store.backing.bytes - obs.allocated_bytes;
        }
        Ok(obs)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn init_pool_impl(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
    ) -> CoreResult<PoolObservation> {
        if let Ok(obs) = self.inspect_pool_impl(pool, store) {
            return Ok(obs);
        }
        let backing = self.backing_path(store)?;
        let backing_str = backing.to_string_lossy();
        if let Some(guid) = store.guid.as_deref().filter(|g| !g.is_empty()) {
            let _ = parse_zfs_number(guid)?;
            self.run_sbin(
                "zpool",
                &[
                    "import",
                    "-N",
                    "-o",
                    "cachefile=none",
                    "-d",
                    &backing_str,
                    guid,
                ],
            )?;
        } else {
            let owner_prop = format!("{STORAGE_OWNER_PROPERTY}={}", store.id);
            let create_res = self.run_sbin(
                "zpool",
                &[
                    "create",
                    "-m",
                    "none",
                    "-o",
                    "cachefile=none",
                    "-o",
                    "ashift=12",
                    "-o",
                    "autotrim=on",
                    "-O",
                    &owner_prop,
                    "-O",
                    "canmount=off",
                    "-O",
                    "compression=lz4",
                    "-O",
                    "sync=standard",
                    "-O",
                    "exec=off",
                    "-O",
                    "setuid=off",
                    "-O",
                    "devices=off",
                    "-O",
                    "readonly=off",
                    pool,
                    &backing_str,
                ],
            );
            if let Err(create_err) = create_res {
                self.run_sbin(
                    "zpool",
                    &[
                        "import",
                        "-N",
                        "-o",
                        "cachefile=none",
                        "-d",
                        &backing_str,
                        pool,
                    ],
                )
                .map_err(|e| {
                    CoreError::process(
                        "SW_ZFS_INIT",
                        format!("zpool create and import failed: {create_err}; {e}"),
                    )
                })?;
            }
        }
        self.inspect_pool_impl(pool, store)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn ensure_datasets_impl(
        &self,
        pool: &str,
        store: &StoragePoolRecord,
    ) -> CoreResult<BTreeMap<String, String>> {
        if !valid_pool_name(pool) {
            return Err(CoreError::invalid("SW_ZFS_POOL", "invalid ZFS pool name"));
        }
        let mut datasets = BTreeMap::new();
        let states_mount = self.state_dir.join("storage").join("states");
        let states_str = states_mount.to_string_lossy();
        let owner_prop = format!("{STORAGE_OWNER_PROPERTY}={}", store.id);
        let quota_arg = format!("quota={}", u64::from(store.request.state_quota_gib) << 30);

        for role in ["images", "machines", "states"] {
            let name = format!("{pool}/{role}");
            let (canmount, mountpoint) = if role == "states" {
                ("on", states_str.as_ref())
            } else {
                ("off", "none")
            };
            if !self.dataset_exists(pool, &name)? {
                let role_prop = format!("{STORAGE_ROLE_PROPERTY}={role}");
                let cm_prop = format!("canmount={canmount}");
                let mp_prop = format!("mountpoint={mountpoint}");
                let mut args = vec![
                    "create",
                    "-o",
                    &owner_prop,
                    "-o",
                    &role_prop,
                    "-o",
                    &cm_prop,
                    "-o",
                    &mp_prop,
                ];
                if role == "states" {
                    args.extend(["-o", &quota_arg]);
                }
                args.push(&name);
                self.run_sbin("zfs", &args)?;
            }
            let props = self.properties(&name, &["guid", "mounted"])?;
            let guid = props["guid"].0.clone();
            if parse_zfs_number(&guid)? == 0 {
                return Err(CoreError::invalid(
                    "SW_ZFS_GUID",
                    format!("invalid dataset GUID for {name}"),
                ));
            }
            if role == "states" && props["mounted"].0 != "yes" {
                self.run_sbin("zfs", &["mount", &name])?;
            }
            datasets.insert(role.to_owned(), guid);
        }
        self.run_sbin("zpool", &["sync", pool])?;
        Ok(datasets)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn get_guid_impl(&self, dataset: &str) -> CoreResult<String> {
        let props = self.properties(dataset, &["guid"])?;
        let guid = props["guid"].0.clone();
        if parse_zfs_number(&guid)? == 0 {
            return Err(CoreError::invalid(
                "SW_ZFS_GUID",
                format!("invalid GUID for {dataset}"),
            ));
        }
        Ok(guid)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn snapshot_zvol_impl(
        &self,
        pool: &str,
        dataset: &str,
        snapshot_id: &str,
    ) -> CoreResult<String> {
        validate_dataset_target(pool, dataset)?;
        validate_snapshot_id(snapshot_id)?;
        let tag = normalize_snapshot_tag(snapshot_id);
        let snap = format!("{dataset}@{tag}");
        self.run_sbin("zfs", &["snapshot", &snap])?;
        self.get_guid_impl(&snap)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn list_snapshots_impl(&self, pool: &str, dataset: &str) -> CoreResult<Vec<String>> {
        validate_dataset_target(pool, dataset)?;
        let out = self.run_sbin(
            "zfs",
            &[
                "list",
                "-H",
                "-p",
                "-t",
                "snapshot",
                "-o",
                "name",
                "-s",
                "createtxg",
                "-d",
                "1",
                dataset,
            ],
        )?;
        Ok(parse_snapshot_list(&out, dataset))
    }
}
