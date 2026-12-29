//! Batched single-snapshot loader for machine observations.

use std::collections::HashMap;

use rusqlite::Transaction;
use serde::de::DeserializeOwned;
use sw_machined_core::wire::{
    BrokerChannelRecord, CaptureRestore, CleanupRecord, DestructionReservationRecord,
    LaunchAttempt, Machine, MachineRetirement, NetworkLeaseRecord, ResumeRecord,
    RootCheckpointRecord, RootDiskRecord, RootRestoreRecord, SuspensionRecord,
};

use crate::db::RegistryStore;
use crate::error::{StoreResult, decode_json, optional_row};
use crate::machines::{scan_broker_channel, scan_machine_row};

/// All registry rows needed to assemble a machine's observation from one read snapshot.
#[derive(Debug, Clone)]
pub struct MachineObservationRows {
    pub machine: Machine,
    pub root_disk: Option<RootDiskRecord>,
    pub retirement: Option<MachineRetirement>,
    pub network_lease: Option<NetworkLeaseRecord>,
    pub broker_channel: Option<BrokerChannelRecord>,
    pub latest_launch: Option<LaunchAttempt>,
    pub suspension: Option<SuspensionRecord>,
    pub resume: Option<ResumeRecord>,
    pub capture_restore: Option<CaptureRestore>,
    pub root_checkpoint: Option<RootCheckpointRecord>,
    pub root_restore: Option<RootRestoreRecord>,
    pub destruction_reservation: Option<DestructionReservationRecord>,
    pub account_cleanup: Option<CleanupRecord>,
    pub storage_cleanup: Option<CleanupRecord>,
    pub network_cleanup: Option<CleanupRecord>,
    pub file_cleanup: Option<CleanupRecord>,
    pub process_retirement: Option<CleanupRecord>,
}

impl MachineObservationRows {
    /// Returns an observation row set with only `machine` populated and all secondary rows `None`.
    pub fn empty(machine: Machine) -> Self {
        Self {
            machine,
            root_disk: None,
            retirement: None,
            network_lease: None,
            broker_channel: None,
            latest_launch: None,
            suspension: None,
            resume: None,
            capture_restore: None,
            root_checkpoint: None,
            root_restore: None,
            destruction_reservation: None,
            account_cleanup: None,
            storage_cleanup: None,
            network_cleanup: None,
            file_cleanup: None,
            process_retirement: None,
        }
    }
}

fn load_optional_record<T: DeserializeOwned>(
    tx: &Transaction<'_>,
    sql: &'static str,
    machine_id: &str,
) -> StoreResult<Option<T>> {
    let mut stmt = tx.prepare_cached(sql)?;
    let raw: Option<Vec<u8>> = optional_row(stmt.query_row([machine_id], |r| r.get(0)))?;
    raw.map(|b| decode_json(&b)).transpose()
}

fn load_map_records<T: DeserializeOwned>(
    tx: &Transaction<'_>,
    sql: &'static str,
) -> StoreResult<HashMap<String, T>> {
    let mut stmt = tx.prepare_cached(sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        let (mid, raw) = row?;
        out.insert(mid, decode_json(&raw)?);
    }
    Ok(out)
}

fn load_single_snapshot(
    tx: &Transaction<'_>,
    machine_id: &str,
) -> StoreResult<Vec<MachineObservationRows>> {
    let machine_row = {
        let mut stmt =
            tx.prepare_cached("SELECT id, record, generation_id FROM machines WHERE id=?1")?;
        optional_row(stmt.query_row([machine_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        }))?
    };
    let Some((id, raw, gen_id)) = machine_row else {
        return Ok(Vec::new());
    };
    let machine = scan_machine_row(id, raw, gen_id)?;
    let mid = &machine.id;

    let broker_channel = {
        let mut stmt = tx.prepare_cached(
            "SELECT machine_id, actor_uid, directory, updated_at \
             FROM machine_broker_channels WHERE machine_id=?1",
        )?;
        let row = optional_row(stmt.query_row([mid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        }))?;
        row.map(|(m, uid, dir, at)| scan_broker_channel(m, uid, dir, at))
            .transpose()?
    };

    Ok(vec![MachineObservationRows {
        root_disk: load_optional_record(
            tx,
            "SELECT record FROM root_disks WHERE machine_id=?1",
            mid,
        )?,
        retirement: load_optional_record(
            tx,
            "SELECT record FROM machine_retirements WHERE machine_id=?1",
            mid,
        )?,
        network_lease: load_optional_record(
            tx,
            "SELECT record FROM network_leases WHERE machine_id=?1",
            mid,
        )?,
        broker_channel,
        latest_launch: load_optional_record(
            tx,
            "SELECT record FROM launch_attempts WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        suspension: load_optional_record(
            tx,
            "SELECT record FROM machine_suspensions WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        resume: load_optional_record(
            tx,
            "SELECT record FROM machine_resumes WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        capture_restore: load_optional_record(
            tx,
            "SELECT record FROM capture_restores WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        root_checkpoint: load_optional_record(
            tx,
            "SELECT record FROM root_checkpoints WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        root_restore: load_optional_record(
            tx,
            "SELECT record FROM root_restores WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        destruction_reservation: load_optional_record(
            tx,
            "SELECT record FROM machine_destruction_reservations WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
            mid,
        )?,
        account_cleanup: load_optional_record(
            tx,
            "SELECT record FROM machine_account_cleanups WHERE machine_id=?1",
            mid,
        )?,
        storage_cleanup: load_optional_record(
            tx,
            "SELECT record FROM machine_storage_cleanups WHERE machine_id=?1",
            mid,
        )?,
        network_cleanup: load_optional_record(
            tx,
            "SELECT record FROM machine_network_cleanups WHERE machine_id=?1",
            mid,
        )?,
        file_cleanup: load_optional_record(
            tx,
            "SELECT record FROM machine_file_cleanups WHERE machine_id=?1",
            mid,
        )?,
        process_retirement: load_optional_record(
            tx,
            "SELECT record FROM machine_process_retirements WHERE machine_id=?1",
            mid,
        )?,
        machine,
    }])
}

fn load_all_snapshot(tx: &Transaction<'_>) -> StoreResult<Vec<MachineObservationRows>> {
    let machines = {
        let mut stmt =
            tx.prepare_cached("SELECT id, record, generation_id FROM machines ORDER BY id")?;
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
        out
    };
    if machines.is_empty() {
        return Ok(Vec::new());
    }

    let mut root_disks: HashMap<String, RootDiskRecord> =
        load_map_records(tx, "SELECT machine_id, record FROM root_disks")?;
    let mut retirements: HashMap<String, MachineRetirement> =
        load_map_records(tx, "SELECT machine_id, record FROM machine_retirements")?;
    let mut network_leases: HashMap<String, NetworkLeaseRecord> =
        load_map_records(tx, "SELECT machine_id, record FROM network_leases")?;

    let mut broker_channels: HashMap<String, BrokerChannelRecord> = {
        let mut stmt = tx.prepare_cached(
            "SELECT machine_id, actor_uid, directory, updated_at FROM machine_broker_channels",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (mid, uid, dir, at) = row?;
            let rec = scan_broker_channel(mid, uid, dir, at)?;
            out.insert(rec.machine_id.clone(), rec);
        }
        out
    };

    let mut latest_launches: HashMap<String, LaunchAttempt> = load_map_records(
        tx,
        "SELECT t.machine_id, t.record FROM launch_attempts t \
         JOIN (SELECT MAX(rowid) AS rid FROM launch_attempts GROUP BY machine_id) latest \
         ON t.rowid = latest.rid",
    )?;
    let mut suspensions: HashMap<String, SuspensionRecord> = load_map_records(
        tx,
        "SELECT t.machine_id, t.record FROM machine_suspensions t \
         JOIN (SELECT MAX(rowid) AS rid FROM machine_suspensions GROUP BY machine_id) latest \
         ON t.rowid = latest.rid",
    )?;
    let mut resumes: HashMap<String, ResumeRecord> = load_map_records(
        tx,
        "SELECT t.machine_id, t.record FROM machine_resumes t \
         JOIN (SELECT MAX(rowid) AS rid FROM machine_resumes GROUP BY machine_id) latest \
         ON t.rowid = latest.rid",
    )?;
    let mut capture_restores: HashMap<String, CaptureRestore> = load_map_records(
        tx,
        "SELECT t.machine_id, t.record FROM capture_restores t \
         JOIN (SELECT MAX(rowid) AS rid FROM capture_restores GROUP BY machine_id) latest \
         ON t.rowid = latest.rid",
    )?;
    let mut root_checkpoints: HashMap<String, RootCheckpointRecord> = load_map_records(
        tx,
        "SELECT t.machine_id, t.record FROM root_checkpoints t \
         JOIN (SELECT MAX(rowid) AS rid FROM root_checkpoints GROUP BY machine_id) latest \
         ON t.rowid = latest.rid",
    )?;
    let mut root_restores: HashMap<String, RootRestoreRecord> = load_map_records(
        tx,
        "SELECT t.machine_id, t.record FROM root_restores t \
         JOIN (SELECT MAX(rowid) AS rid FROM root_restores GROUP BY machine_id) latest \
         ON t.rowid = latest.rid",
    )?;
    let mut destruction_reservations: HashMap<String, DestructionReservationRecord> =
        load_map_records(
            tx,
            "SELECT t.machine_id, t.record FROM machine_destruction_reservations t \
             JOIN (SELECT MAX(rowid) AS rid FROM machine_destruction_reservations GROUP BY machine_id) latest \
             ON t.rowid = latest.rid",
        )?;

    let mut account_cleanups: HashMap<String, CleanupRecord> = load_map_records(
        tx,
        "SELECT machine_id, record FROM machine_account_cleanups",
    )?;
    let mut storage_cleanups: HashMap<String, CleanupRecord> = load_map_records(
        tx,
        "SELECT machine_id, record FROM machine_storage_cleanups",
    )?;
    let mut network_cleanups: HashMap<String, CleanupRecord> = load_map_records(
        tx,
        "SELECT machine_id, record FROM machine_network_cleanups",
    )?;
    let mut file_cleanups: HashMap<String, CleanupRecord> =
        load_map_records(tx, "SELECT machine_id, record FROM machine_file_cleanups")?;
    let mut process_retirements: HashMap<String, CleanupRecord> = load_map_records(
        tx,
        "SELECT machine_id, record FROM machine_process_retirements",
    )?;

    let mut out = Vec::with_capacity(machines.len());
    for machine in machines {
        let mid = &machine.id;
        out.push(MachineObservationRows {
            root_disk: root_disks.remove(mid),
            retirement: retirements.remove(mid),
            network_lease: network_leases.remove(mid),
            broker_channel: broker_channels.remove(mid),
            latest_launch: latest_launches.remove(mid),
            suspension: suspensions.remove(mid),
            resume: resumes.remove(mid),
            capture_restore: capture_restores.remove(mid),
            root_checkpoint: root_checkpoints.remove(mid),
            root_restore: root_restores.remove(mid),
            destruction_reservation: destruction_reservations.remove(mid),
            account_cleanup: account_cleanups.remove(mid),
            storage_cleanup: storage_cleanups.remove(mid),
            network_cleanup: network_cleanups.remove(mid),
            file_cleanup: file_cleanups.remove(mid),
            process_retirement: process_retirements.remove(mid),
            machine,
        });
    }
    Ok(out)
}

impl RegistryStore {
    /// Loads observation rows for all machines (or one machine when `machine_filter` is `Some`)
    /// from a single consistent `DEFERRED` SQLite read snapshot using cached prepared statements.
    pub fn load_observation_rows(
        &self,
        machine_filter: Option<&str>,
    ) -> StoreResult<Vec<MachineObservationRows>> {
        self.with_read_tx(|tx| match machine_filter {
            Some(mid) => load_single_snapshot(tx, mid),
            None => load_all_snapshot(tx),
        })
    }
}
