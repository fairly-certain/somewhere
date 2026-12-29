//! Network topology, atomic slot allocator, leases, services, firewall, and resolver.

use rusqlite::{OptionalExtension as _, params};
use serde_json::Value;
use sw_machined_core::wire::{
    NetworkFirewallRecord, NetworkInventoryRecord, NetworkLeaseRecord, NetworkResolverRecord,
    NetworkServicesRecord, NetworkTopologyRecord,
};

use crate::db::RegistryStore;
use crate::error::{StoreError, StoreResult, decode_json, encode_json, optional_row};

impl RegistryStore {
    /// Reads the singleton `network_topology` record, if configured.
    pub fn get_network_topology(&self) -> StoreResult<Option<NetworkTopologyRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM network_topology WHERE singleton=1",
                [],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates the singleton `network_topology` record.
    pub fn upsert_network_topology(&self, topology: &NetworkTopologyRecord) -> StoreResult<()> {
        let record = encode_json(topology)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO network_topology(singleton, network_id, next_slot, record) \
                 VALUES(1, ?1, 2, ?2) \
                 ON CONFLICT(singleton) DO UPDATE SET record=excluded.record",
                params![topology.id, record],
            )?;
            Ok(())
        })
    }

    /// Atomically allocates and advances `network_topology.next_slot` (2..=255).
    pub fn allocate_network_slot(&self) -> StoreResult<u8> {
        self.with_write_tx(|tx| {
            let next: i64 = tx
                .query_row(
                    "SELECT next_slot FROM network_topology WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| StoreError::not_found("network_topology", "singleton"))?;
            if !(2..=255).contains(&next) {
                return Err(StoreError::conflict(
                    "network-slots-exhausted",
                    "network subnet host slot range is exhausted",
                ));
            }
            if next < 255 {
                tx.execute(
                    "UPDATE network_topology SET next_slot=?1 WHERE singleton=1",
                    [next + 1],
                )?;
            }
            u8::try_from(next).map_err(|_| {
                StoreError::conflict("network-slots-exhausted", "invalid network slot value")
            })
        })
    }

    /// Inserts a `network_leases` row and its `network_lease_allocations` row atomically.
    pub fn create_network_lease(&self, lease: &NetworkLeaseRecord) -> StoreResult<()> {
        let record = encode_json(lease)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO network_leases(id, machine_id, network_id, identity_id, address, mac, tap, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    lease.id,
                    lease.machine_id,
                    lease.network_id,
                    lease.machine_id,
                    lease.address,
                    lease.mac,
                    lease.tap,
                    record,
                ],
            )?;
            tx.execute(
                "INSERT INTO network_lease_allocations(lease_id, machine_id, address, state) \
                 VALUES(?1, ?2, ?3, 'active')",
                params![lease.id, lease.machine_id, lease.address],
            )?;
            Ok(())
        })
    }

    /// Updates a `network_leases` record JSON payload.
    pub fn update_network_lease(&self, lease: &NetworkLeaseRecord) -> StoreResult<bool> {
        let record = encode_json(lease)?;
        self.with_write_tx(|tx| {
            let n = tx.execute(
                "UPDATE network_leases SET record=?1 WHERE id=?2",
                params![record, lease.id],
            )?;
            Ok(n > 0)
        })
    }

    /// Sets the `network_lease_allocations.state` (`active`, `retiring`, or `released`).
    pub fn set_network_lease_state(&self, lease_id: &str, state: &str) -> StoreResult<bool> {
        if !matches!(state, "active" | "retiring" | "released") {
            return Err(StoreError::invalid(
                "invalid-lease-state",
                format!("invalid lease allocation state {state:?}"),
            ));
        }
        self.with_write_tx(|tx| {
            let n = tx.execute(
                "UPDATE network_lease_allocations SET state=?1 WHERE lease_id=?2",
                params![state, lease_id],
            )?;
            Ok(n > 0)
        })
    }

    /// Reads one `network_leases` record by `machine_id`.
    pub fn get_network_lease_for_machine(
        &self,
        machine_id: &str,
    ) -> StoreResult<Option<NetworkLeaseRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM network_leases WHERE machine_id=?1",
                [machine_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `network_leases`, optionally excluding `released` allocations.
    pub fn list_network_leases(&self, active_only: bool) -> StoreResult<Vec<NetworkLeaseRecord>> {
        self.with_reader(|conn| {
            let sql = if active_only {
                "SELECT n.record FROM network_leases n \
                 JOIN network_lease_allocations a ON a.lease_id=n.id \
                 WHERE a.state<>'released' ORDER BY n.machine_id"
            } else {
                "SELECT record FROM network_leases ORDER BY machine_id"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a `network_services` record.
    pub fn upsert_network_services(&self, service: &NetworkServicesRecord) -> StoreResult<()> {
        let record = encode_json(service)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO network_services(network_id, record) VALUES(?1, ?2) \
                 ON CONFLICT(network_id) DO UPDATE SET record=excluded.record",
                params![service.network_id, record],
            )?;
            Ok(())
        })
    }

    /// Reads `network_services` for a network ID.
    pub fn get_network_services(
        &self,
        network_id: &str,
    ) -> StoreResult<Option<NetworkServicesRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM network_services WHERE network_id=?1",
                [network_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Stores a `network_firewall_generations` plan (idempotent on `(network_id, sha256)`).
    pub fn put_firewall_generation(
        &self,
        network_id: &str,
        sha256: &str,
        plan: &Value,
    ) -> StoreResult<()> {
        let plan_bytes = encode_json(plan)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO network_firewall_generations(network_id, sha256, plan) \
                 VALUES(?1, ?2, ?3) ON CONFLICT(network_id, sha256) DO NOTHING",
                params![network_id, sha256, plan_bytes],
            )?;
            Ok(())
        })
    }

    /// Reads one `network_firewall_generations` plan.
    pub fn get_firewall_generation(
        &self,
        network_id: &str,
        sha256: &str,
    ) -> StoreResult<Option<Value>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT plan FROM network_firewall_generations WHERE network_id=?1 AND sha256=?2",
                params![network_id, sha256],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates `network_firewall`.
    pub fn upsert_network_firewall(&self, firewall: &NetworkFirewallRecord) -> StoreResult<()> {
        let record = encode_json(firewall)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO network_firewall(network_id, desired_sha256, record) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(network_id) DO UPDATE SET desired_sha256=excluded.desired_sha256, record=excluded.record",
                params![firewall.network_id, firewall.desired_sha256, record],
            )?;
            Ok(())
        })
    }

    /// Reads `network_firewall` for a network ID.
    pub fn get_network_firewall(
        &self,
        network_id: &str,
    ) -> StoreResult<Option<NetworkFirewallRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM network_firewall WHERE network_id=?1",
                [network_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates `network_resolver`.
    pub fn upsert_network_resolver(&self, resolver: &NetworkResolverRecord) -> StoreResult<()> {
        let record = encode_json(resolver)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO network_resolver(network_id, record) VALUES(?1, ?2) \
                 ON CONFLICT(network_id) DO UPDATE SET record=excluded.record",
                params![resolver.plan.network_id, record],
            )?;
            Ok(())
        })
    }

    /// Reads `network_resolver` for a network ID.
    pub fn get_network_resolver(
        &self,
        network_id: &str,
    ) -> StoreResult<Option<NetworkResolverRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM network_resolver WHERE network_id=?1",
                [network_id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Reads the combined `NetworkInventoryRecord` in a single read snapshot.
    pub fn network_inventory(&self) -> StoreResult<NetworkInventoryRecord> {
        self.with_read_tx(|tx| {
            let topo_raw: Option<Vec<u8>> = optional_row(tx.query_row(
                "SELECT record FROM network_topology WHERE singleton=1",
                [],
                |r| r.get(0),
            ))?;
            let topology: Option<NetworkTopologyRecord> =
                topo_raw.map(|b| decode_json(&b)).transpose()?;
            let mut inv = NetworkInventoryRecord {
                topology: topology.clone(),
                ..NetworkInventoryRecord::default()
            };
            if let Some(ref topo) = topology {
                let svc_raw: Option<Vec<u8>> = optional_row(tx.query_row(
                    "SELECT record FROM network_services WHERE network_id=?1",
                    [&topo.id],
                    |r| r.get(0),
                ))?;
                inv.service = svc_raw.map(|b| decode_json(&b)).transpose()?;

                let fw_raw: Option<Vec<u8>> = optional_row(tx.query_row(
                    "SELECT record FROM network_firewall WHERE network_id=?1",
                    [&topo.id],
                    |r| r.get(0),
                ))?;
                inv.firewall = fw_raw.map(|b| decode_json(&b)).transpose()?;

                let res_raw: Option<Vec<u8>> = optional_row(tx.query_row(
                    "SELECT record FROM network_resolver WHERE network_id=?1",
                    [&topo.id],
                    |r| r.get(0),
                ))?;
                inv.resolver = res_raw.map(|b| decode_json(&b)).transpose()?;
            }
            {
                let mut stmt =
                    tx.prepare("SELECT record FROM network_leases ORDER BY machine_id")?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    inv.leases.push(decode_json(&row?)?);
                }
            }
            {
                let mut stmt = tx.prepare(
                    "SELECT n.record FROM network_leases n \
                     JOIN network_lease_allocations a ON a.lease_id=n.id \
                     WHERE a.state<>'released' ORDER BY n.machine_id",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
                for row in rows {
                    inv.active_leases.push(decode_json(&row?)?);
                }
            }
            Ok(inv)
        })
    }
}
