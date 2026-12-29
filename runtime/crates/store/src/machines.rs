//! Machines, name reservations, vsock/MAC allocation, host/guest identities, and broker channels.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension as _, params};
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{
    BrokerChannelRecord, DefineMachineRequest, GuestIdentityBootRecord, GuestInstanceIdentity,
    HostIdentityRecord, Machine, MachineReceipt,
};

use crate::db::RegistryStore;
use crate::error::{
    StoreError, StoreResult, decode_json, encode_json, format_timestamp, is_hex_id, optional_row,
    parse_timestamp,
};

/// Maximum vsock CID accepted by `machines.vsock_cid CHECK (BETWEEN 3 AND 4294967294)`.
pub const MAX_VSOCK_CID: u32 = 0xffff_fffe;

/// Derives the deterministic locally administered unicast MAC from a vsock CID.
///
/// Matches Go's `fmt.Sprintf("02:fc:%02x:%02x:%02x:%02x", ...)`.
pub fn derive_machine_mac(cid: u32) -> String {
    let [b0, b1, b2, b3] = cid.to_be_bytes();
    format!("02:fc:{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}")
}

fn valid_channel_path(directory: &str) -> bool {
    if directory.len() < 2 || directory.len() > 200 {
        return false;
    }
    if directory.contains('\0') || directory.contains('\n') {
        return false;
    }
    let path = std::path::Path::new(directory);
    if !path.is_absolute() || (directory.ends_with('/') && directory.len() > 1) {
        return false;
    }
    path.components().all(|c| {
        !matches!(
            c,
            std::path::Component::CurDir | std::path::Component::ParentDir
        )
    })
}

fn scan_machine_row(id: String, record: Vec<u8>, gen_id: Option<String>) -> StoreResult<Machine> {
    let mut machine: Machine = decode_json(&record)?;
    if machine.id.is_empty() {
        machine.id = id;
    }
    if machine.spec.generation_id.is_none() {
        machine.spec.generation_id = gen_id;
    }
    Ok(machine)
}

/// Optional artifact-derived metadata attached when defining a machine.
#[derive(Debug, Clone, Default)]
pub struct MachineInputs {
    pub architecture: String,
    pub guest_user: Option<String>,
    pub guest_protocol: i32,
    pub runtime_version: String,
    pub kernel_release: String,
}

impl RegistryStore {
    /// Atomically defines a machine (idempotent on `(owner_uid, request_id)`),
    /// allocates its `vsock_cid` + deterministic MAC, and claims its `machine_names` entry.
    pub fn define_machine(
        &self,
        request: &DefineMachineRequest,
        owner_uid: u32,
        inputs: &MachineInputs,
    ) -> StoreResult<MachineReceipt> {
        let spec_bytes = encode_json(&request.spec)?;
        let now = self.clock().now();
        self.with_write_tx(|tx| {
            let existing = tx
                .query_row(
                    "SELECT id, record, generation_id FROM machines WHERE owner_uid=?1 AND request_id=?2",
                    params![owner_uid, request.request_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Option<String>>(2)?)),
                )
                .optional()?;
            if let Some((id, raw, gen_id)) = existing {
                let machine = scan_machine_row(id, raw, gen_id)?;
                if machine.spec != request.spec {
                    return Err(StoreError::conflict(
                        "machine-definition-conflict",
                        "request_id already used with a different machine spec",
                    ));
                }
                return Ok(MachineReceipt {
                    machine,
                    already_present: true,
                });
            }

            let next_cid: i64 = tx.query_row(
                "SELECT next_vsock_cid FROM machine_identity_allocator WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            if next_cid < 3 || next_cid > i64::from(MAX_VSOCK_CID) {
                return Err(StoreError::conflict(
                    "vsock-cid-exhausted",
                    "guest CID range is exhausted",
                ));
            }
            let cid = u32::try_from(next_cid).map_err(|_| {
                StoreError::conflict("vsock-cid-exhausted", "guest CID range is exhausted")
            })?;
            let id = random_hex_id();
            let mac = derive_machine_mac(cid);
            let machine = Machine {
                id: id.clone(),
                request_id: request.request_id.clone(),
                owner_uid,
                created_at: now,
                state: "defined".to_owned(),
                spec: request.spec.clone(),
                architecture: inputs.architecture.clone(),
                guest_user: inputs.guest_user.clone(),
                guest_protocol: inputs.guest_protocol,
                runtime_version: inputs.runtime_version.clone(),
                kernel_release: inputs.kernel_release.clone(),
                vsock_cid: cid,
                mac: mac.clone(),
            };
            let record_bytes = encode_json(&machine)?;
            tx.execute(
                "INSERT INTO machines(id, name, owner_uid, request_id, spec, record, vsock_cid, mac, \
                 image_digest, kernel_digest, vmm_digest, generation_id) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    id,
                    request.spec.name,
                    owner_uid,
                    request.request_id,
                    spec_bytes,
                    record_bytes,
                    cid,
                    mac,
                    request.spec.image_sha256,
                    request.spec.kernel_sha256,
                    request.spec.vmm_sha256,
                    request.spec.generation_id,
                ],
            )?;
            tx.execute(
                "INSERT INTO machine_names(name, machine_id) VALUES(?1, ?2)",
                params![request.spec.name, id],
            )?;
            tx.execute(
                "UPDATE machine_identity_allocator SET next_vsock_cid=?1 WHERE singleton=1",
                [next_cid + 1],
            )?;
            Ok(MachineReceipt {
                machine,
                already_present: false,
            })
        })
    }

    /// Reads one machine by ID.
    pub fn get_machine(&self, id: &str) -> StoreResult<Option<Machine>> {
        self.with_reader(|conn| {
            let row = optional_row(conn.query_row(
                "SELECT id, record, generation_id FROM machines WHERE id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            ))?;
            row.map(|(id, raw, gen_id)| scan_machine_row(id, raw, gen_id))
                .transpose()
        })
    }

    /// Reads one machine by `(owner_uid, request_id)`.
    pub fn get_machine_by_request(
        &self,
        owner_uid: u32,
        request_id: &str,
    ) -> StoreResult<Option<Machine>> {
        self.with_reader(|conn| {
            let row = optional_row(conn.query_row(
                "SELECT id, record, generation_id FROM machines WHERE owner_uid=?1 AND request_id=?2",
                params![owner_uid, request_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Option<String>>(2)?)),
            ))?;
            row.map(|(id, raw, gen_id)| scan_machine_row(id, raw, gen_id))
                .transpose()
        })
    }

    /// Reads one machine by its reserved `machine_names` entry.
    pub fn get_machine_by_name(&self, name: &str) -> StoreResult<Option<Machine>> {
        self.with_reader(|conn| {
            let row = optional_row(conn.query_row(
                "SELECT m.id, m.record, m.generation_id FROM machine_names n \
                 JOIN machines m ON m.id=n.machine_id WHERE n.name=?1",
                [name],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            ))?;
            row.map(|(id, raw, gen_id)| scan_machine_row(id, raw, gen_id))
                .transpose()
        })
    }

    /// Lists all defined machines ordered by ID.
    pub fn list_machines(&self) -> StoreResult<Vec<Machine>> {
        self.with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT id, record, generation_id FROM machines ORDER BY id")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, raw, gen_id) = row?;
                out.push(scan_machine_row(id, raw, gen_id)?);
            }
            Ok(out)
        })
    }

    /// Lists unretired machines ordered by ID.
    pub fn list_live_machines(&self) -> StoreResult<Vec<Machine>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT m.id, m.record, m.generation_id FROM machines m \
                 WHERE NOT EXISTS(SELECT 1 FROM machine_retirements t WHERE t.machine_id=m.id) \
                 ORDER BY m.id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (id, raw, gen_id) = row?;
                out.push(scan_machine_row(id, raw, gen_id)?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `host_identities` record and optionally holds its UID/GID allocation.
    pub fn upsert_host_identity(
        &self,
        identity: &HostIdentityRecord,
        hold_allocation: bool,
    ) -> StoreResult<()> {
        let record = encode_json(identity)?;
        let (uid, gid) = if identity.uid > 0 && identity.gid > 0 {
            (Some(identity.uid), Some(identity.gid))
        } else {
            (None, None)
        };
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO host_identities(machine_id, account_name, uid, gid, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(machine_id) DO UPDATE SET uid=excluded.uid, gid=excluded.gid, record=excluded.record",
                params![identity.machine_id, identity.name, uid, gid, record],
            )?;
            if hold_allocation
                && let (Some(u), Some(g)) = (uid, gid)
            {
                tx.execute(
                    "INSERT INTO host_identity_allocations(machine_id, uid, gid, state) \
                     VALUES(?1, ?2, ?3, 'held') \
                     ON CONFLICT(machine_id) DO UPDATE SET uid=excluded.uid, gid=excluded.gid, state='held'",
                    params![identity.machine_id, u, g],
                )?;
            }
            Ok(())
        })
    }

    /// Marks a machine's `host_identity_allocations` row as `released`.
    pub fn release_host_identity(&self, machine_id: &str) -> StoreResult<bool> {
        self.with_write_tx(|tx| {
            let n = tx.execute(
                "UPDATE host_identity_allocations SET state='released' WHERE machine_id=?1",
                [machine_id],
            )?;
            Ok(n > 0)
        })
    }

    /// Fetches a machine's `host_identities` record.
    pub fn get_host_identity(&self, machine_id: &str) -> StoreResult<Option<HostIdentityRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM host_identities WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `host_identities` ordered by `machine_id`.
    pub fn list_host_identities(&self) -> StoreResult<Vec<HostIdentityRecord>> {
        self.with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT record FROM host_identities ORDER BY machine_id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Binds a broker channel directory to a machine (owner-only caller check recommended).
    pub fn upsert_broker_channel(
        &self,
        machine_id: &str,
        actor_uid: u32,
        directory: &str,
    ) -> StoreResult<BrokerChannelRecord> {
        if !is_hex_id(machine_id) || !valid_channel_path(directory) {
            return Err(StoreError::invalid(
                "broker-channel-invalid",
                "a broker channel requires a 32-hex machine ID and a clean absolute directory path <= 200 bytes",
            ));
        }
        let now = self.clock().now();
        let stamp = format_timestamp(now);
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO machine_broker_channels(machine_id, actor_uid, directory, updated_at) \
                 VALUES(?1, ?2, ?3, ?4) \
                 ON CONFLICT(machine_id) DO UPDATE SET actor_uid=excluded.actor_uid, directory=excluded.directory, updated_at=excluded.updated_at",
                params![machine_id, actor_uid, directory, stamp],
            )?;
            Ok(BrokerChannelRecord {
                machine_id: machine_id.to_owned(),
                actor_uid,
                directory: directory.to_owned(),
                updated_at: now,
            })
        })
    }

    /// Removes a machine's broker channel binding.
    pub fn clear_broker_channel(&self, machine_id: &str) -> StoreResult<bool> {
        self.with_write_tx(|tx| {
            let n = tx.execute(
                "DELETE FROM machine_broker_channels WHERE machine_id=?1",
                [machine_id],
            )?;
            Ok(n > 0)
        })
    }

    /// Gets one broker channel binding by `machine_id`.
    pub fn get_broker_channel(&self, machine_id: &str) -> StoreResult<Option<BrokerChannelRecord>> {
        self.with_reader(|conn| {
            let row = optional_row(conn.query_row(
                "SELECT machine_id, actor_uid, directory, updated_at FROM machine_broker_channels WHERE machine_id=?1",
                [machine_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u32>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            ))?;
            row.map(|(mid, uid, dir, at)| {
                if !valid_channel_path(&dir) {
                    return Err(StoreError::invalid(
                        "broker-channel-corrupt",
                        "broker channel directory is invalid",
                    ));
                }
                Ok(BrokerChannelRecord {
                    machine_id: mid,
                    actor_uid: uid,
                    directory: dir,
                    updated_at: parse_timestamp(&at)?,
                })
            })
            .transpose()
        })
    }

    /// Lists all broker channel bindings keyed by `machine_id`.
    pub fn list_broker_channels(&self) -> StoreResult<BTreeMap<String, BrokerChannelRecord>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT machine_id, actor_uid, directory, updated_at FROM machine_broker_channels ORDER BY machine_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            let mut out = BTreeMap::new();
            for row in rows {
                let (mid, uid, dir, at) = row?;
                if !valid_channel_path(&dir) {
                    return Err(StoreError::invalid(
                        "broker-channel-corrupt",
                        "broker channel directory is invalid",
                    ));
                }
                out.insert(
                    mid.clone(),
                    BrokerChannelRecord {
                        machine_id: mid,
                        actor_uid: uid,
                        directory: dir,
                        updated_at: parse_timestamp(&at)?,
                    },
                );
            }
            Ok(out)
        })
    }

    /// Stores a `guest_instance_identities` record.
    pub fn put_guest_instance_identity(
        &self,
        identity: &GuestInstanceIdentity,
        ed25519_digest: &str,
    ) -> StoreResult<()> {
        let record = encode_json(identity)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO guest_instance_identities(machine_id, root_id, guest_machine_id, ed25519_digest, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    identity.binding.machine_id,
                    identity.binding.root_id,
                    identity.guest_machine_id,
                    ed25519_digest,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads a `guest_instance_identities` record by `machine_id`.
    pub fn get_guest_instance_identity(
        &self,
        machine_id: &str,
    ) -> StoreResult<Option<GuestInstanceIdentity>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM guest_instance_identities WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `guest_identity_boots` record.
    pub fn upsert_guest_identity_boot(
        &self,
        boot: &GuestIdentityBootRecord,
        identity_machine_id: Option<&str>,
    ) -> StoreResult<()> {
        let record = encode_json(boot)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO guest_identity_boots(attempt_id, machine_id, root_id, stage, identity_machine_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(attempt_id) DO UPDATE SET stage=excluded.stage, identity_machine_id=excluded.identity_machine_id, record=excluded.record",
                params![
                    boot.attempt_id,
                    boot.binding.instance.machine_id,
                    boot.binding.instance.root_id,
                    boot.stage,
                    identity_machine_id,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Reads a `guest_identity_boots` record by `attempt_id`.
    pub fn get_guest_identity_boot(
        &self,
        attempt_id: &str,
    ) -> StoreResult<Option<GuestIdentityBootRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM guest_identity_boots WHERE attempt_id=?1",
                [attempt_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }
}
