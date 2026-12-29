//! In-memory fake implementations of `NetworkDriver`, `LaunchDriver`, and `SnapshotDriver`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use sw_compute::{Clock as _, SystemClock};
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::wire::{
    BootLogRecord, ExitStatusRecord, LaunchAttempt, LaunchProcess, NetworkLeaseRecord,
    NetworkRequest, NetworkResolverObservation, NetworkResolverPlan, NetworkServiceObservation,
    NetworkTopologyRecord,
};

use crate::network_plan;
use crate::traits::{
    BOOT_LOG_LIMIT_BYTES, LaunchDriver, NetworkDriver, NetworkFirewallPlan, NetworkPlan,
    NetworkServicePlan, NetworkSnapshot, SnapshotArtifacts, SnapshotCompatibility, SnapshotDriver,
    SnapshotFile,
};

#[derive(Debug, Default)]
struct FakeNetworkState {
    next_index: u32,
    bridges: BTreeMap<String, u32>,
    taps: BTreeSet<String>,
    firewall_sha: Option<String>,
}

/// In-memory fake implementation of [`NetworkDriver`].
#[derive(Debug, Clone, Default)]
pub struct FakeNetworkDriver {
    state: Arc<Mutex<FakeNetworkState>>,
}

impl NetworkDriver for FakeNetworkDriver {
    fn snapshot_network(&self) -> CoreResult<NetworkSnapshot> {
        Ok(NetworkSnapshot {
            host_boot_id: "00000000-0000-0000-0000-000000000001".to_owned(),
            mtu_limit: 1500,
            links: Vec::new(),
            prefixes: Vec::new(),
        })
    }

    fn plan_bridge(
        &self,
        request: &NetworkRequest,
        topology: Option<&NetworkTopologyRecord>,
        snapshot: &NetworkSnapshot,
    ) -> CoreResult<NetworkPlan> {
        network_plan::compute_bridge_plan(request, topology, snapshot)
    }

    fn init_bridge(
        &self,
        topology: &NetworkTopologyRecord,
        _leases: &[NetworkLeaseRecord],
    ) -> CoreResult<u32> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if let Some(&idx) = guard.bridges.get(&topology.bridge) {
            return Ok(idx);
        }
        guard.next_index += 1;
        let idx = guard.next_index;
        guard.bridges.insert(topology.bridge.clone(), idx);
        Ok(idx)
    }

    fn inspect_bridge(
        &self,
        topology: &NetworkTopologyRecord,
        _leases: &[NetworkLeaseRecord],
    ) -> CoreResult<()> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if !guard.bridges.contains_key(&topology.bridge) {
            return Err(CoreError::invalid(
                "SW_NETWORK_BRIDGE",
                "bridge not initialized",
            ));
        }
        Ok(())
    }

    fn attach_tap(
        &self,
        _topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<u32> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.next_index += 1;
        guard.taps.insert(lease.tap.clone());
        Ok(guard.next_index)
    }

    fn detach_tap(
        &self,
        _topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.taps.remove(&lease.tap);
        Ok(())
    }

    fn plan_firewall(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkFirewallPlan> {
        network_plan::build_nft_plan(topology, leases)
    }

    fn apply_firewall(
        &self,
        plan: &NetworkFirewallPlan,
        _known: &[NetworkFirewallPlan],
    ) -> CoreResult<String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.firewall_sha = Some(plan.policy_sha256.clone());
        Ok(plan.policy_sha256.clone())
    }

    fn plan_dnsmasq(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
        generation: &str,
    ) -> CoreResult<NetworkServicePlan> {
        network_plan::build_dnsmasq_plan(
            Path::new("/var/lib/sw-machined"),
            topology,
            leases,
            generation,
        )
    }

    fn sync_dnsmasq(&self, plan: &NetworkServicePlan) -> CoreResult<NetworkServiceObservation> {
        Ok(NetworkServiceObservation {
            invocation_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            pid: 4242,
            config_sha256: plan.config_sha256.clone(),
        })
    }

    fn plan_resolver(
        &self,
        topology: &NetworkTopologyRecord,
        dns: &NetworkServicePlan,
    ) -> CoreResult<NetworkResolverPlan> {
        Ok(NetworkResolverPlan {
            network_id: topology.id.clone(),
            host_boot_id: topology.host_boot_id.clone(),
            bridge: topology.bridge.clone(),
            bridge_index: topology.bridge_index as i32,
            gateway: topology.gateway.clone(),
            domain: dns.domain.clone(),
            dns_generation: dns.generation.clone(),
        })
    }

    fn sync_resolver(
        &self,
        plan: &NetworkResolverPlan,
        _topology: &NetworkTopologyRecord,
        _leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkResolverObservation> {
        Ok(NetworkResolverObservation {
            service_owner: "systemd-resolve".to_owned(),
            resolver_mode: "split-dns".to_owned(),
            dns_generation: plan.dns_generation.clone(),
        })
    }
}

#[derive(Debug, Default)]
struct FakeVmEntry {
    prepared: bool,
    running: bool,
    paused: bool,
    pid: u32,
    boot_log: Vec<u8>,
    exit_code: Option<String>,
}

#[derive(Debug, Default)]
struct FakeLaunchState {
    next_pid: u32,
    vms: BTreeMap<String, FakeVmEntry>,
    captures: BTreeMap<String, SnapshotArtifacts>,
}

/// In-memory fake implementation of [`LaunchDriver`] and [`SnapshotDriver`].
#[derive(Debug, Clone, Default)]
pub struct FakeLaunchDriver {
    state: Arc<Mutex<FakeLaunchState>>,
}

impl LaunchDriver for FakeLaunchDriver {
    fn prepare_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.vms.entry(attempt.id.clone()).or_default().prepared = true;
        Ok(())
    }

    fn start_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.next_pid += 1;
        let pid = 10_000 + guard.next_pid;
        let entry = guard.vms.entry(attempt.id.clone()).or_default();
        if !entry.prepared {
            return Err(CoreError::invalid(
                "SW_LAUNCH_STATE",
                "attempt not prepared",
            ));
        }
        entry.running = true;
        entry.paused = false;
        entry.pid = pid;
        entry.boot_log = format!("fake boot {}\n", attempt.id).into_bytes();
        Ok(())
    }

    fn request_guest_shutdown(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        self.stop_attempt(attempt, false)
    }

    fn stop_attempt(&self, attempt: &LaunchAttempt, force: bool) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        if let Some(entry) = guard.vms.get_mut(&attempt.id) {
            entry.running = false;
            entry.paused = false;
            entry.exit_code = Some(if force { "killed" } else { "exited" }.to_owned());
        }
        Ok(())
    }

    fn observe_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<LaunchProcess> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        match guard.vms.get(&attempt.id) {
            Some(entry) if entry.running => Ok(LaunchProcess {
                control_ready: !entry.paused,
                inactive: false,
                reason: entry.paused.then(|| "paused".to_owned()),
                invocation_id: Some(attempt.id.clone()),
                pid: Some(entry.pid),
                guest_boot_id: Some(format!("boot-{}", &attempt.id[..8.min(attempt.id.len())])),
                guest_version: Some("fake-1".to_owned()),
                guest_protocol: Some(1),
                memory_current_bytes: Some(256 << 20),
            }),
            _ => Ok(LaunchProcess {
                inactive: true,
                reason: Some("unit-inactive".to_owned()),
                ..LaunchProcess::default()
            }),
        }
    }

    fn read_boot_log(&self, attempt: &LaunchAttempt) -> CoreResult<BootLogRecord> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let data = guard
            .vms
            .get(&attempt.id)
            .map(|e| e.boot_log.clone())
            .unwrap_or_default();
        Ok(BootLogRecord {
            attempt_id: attempt.id.clone(),
            machine_id: attempt.machine_id.clone(),
            available: !data.is_empty(),
            limit_bytes: BOOT_LOG_LIMIT_BYTES,
            truncated: false,
            capture_state: if data.is_empty() {
                "unavailable"
            } else {
                "finished"
            }
            .to_owned(),
            data,
        })
    }

    fn read_exit_status(&self, attempt: &LaunchAttempt) -> CoreResult<ExitStatusRecord> {
        let guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let code = guard.vms.get(&attempt.id).and_then(|e| e.exit_code.clone());
        Ok(ExitStatusRecord {
            attempt_id: attempt.id.clone(),
            machine_id: attempt.machine_id.clone(),
            available: code.is_some(),
            host_boot_id: code.as_ref().map(|_| attempt.host_boot_id.clone()),
            invocation_id: code.as_ref().map(|_| attempt.id.clone()),
            result: code.as_ref().map(|_| "success".to_owned()),
            code,
            status: Some("0".to_owned()),
        })
    }

    fn cleanup_attempt(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.vms.remove(&attempt.id);
        Ok(())
    }
}

impl SnapshotDriver for FakeLaunchDriver {
    fn pause_vm(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let entry = guard
            .vms
            .get_mut(&attempt.id)
            .ok_or_else(|| CoreError::invalid("SW_SNAPSHOT_STATE", "VM attempt not found"))?;
        entry.paused = true;
        Ok(())
    }

    fn create_snapshot(
        &self,
        attempt: &LaunchAttempt,
        capture_id: &str,
        suspension_id: &str,
    ) -> CoreResult<SnapshotArtifacts> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let entry = guard
            .vms
            .get_mut(&attempt.id)
            .ok_or_else(|| CoreError::invalid("SW_SNAPSHOT_STATE", "VM attempt not found"))?;
        entry.paused = true;
        let mem_bytes = attempt
            .plan
            .as_ref()
            .map(|p| u64::from(p.spec.memory_mib) << 20)
            .unwrap_or(512 << 20);
        let artifacts = SnapshotArtifacts {
            id: capture_id.to_owned(),
            suspension_id: suspension_id.to_owned(),
            machine_id: attempt.machine_id.clone(),
            source_attempt_id: attempt.id.clone(),
            host_boot_id: attempt.host_boot_id.clone(),
            compatibility: SnapshotCompatibility {
                architecture: std::env::consts::ARCH.to_owned(),
                host_kernel: "fake".to_owned(),
                cpu_sha256: sha256_hex(b"fake-cpu"),
                vmm_sha256: sha256_hex(b"fake-vmm"),
                kernel_sha256: sha256_hex(b"fake-kernel"),
                memory_bytes: mem_bytes,
            },
            memory: SnapshotFile {
                path: format!("/fake/memory/{capture_id}/memory"),
                bytes: mem_bytes,
                sha256: sha256_hex(format!("mem-{capture_id}").as_bytes()),
            },
            state: SnapshotFile {
                path: format!("/fake/memory/{capture_id}/state"),
                bytes: 4096,
                sha256: sha256_hex(format!("state-{capture_id}").as_bytes()),
            },
            captured_at: SystemClock.now().to_string(),
        };
        guard
            .captures
            .insert(capture_id.to_owned(), artifacts.clone());
        Ok(artifacts)
    }

    fn load_snapshot(
        &self,
        attempt: &LaunchAttempt,
        _generation_id: &str,
        _memory_path: &Path,
        _state_path: &Path,
    ) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.next_pid += 1;
        let pid = 10_000 + guard.next_pid;
        let entry = guard.vms.entry(attempt.id.clone()).or_default();
        entry.prepared = true;
        entry.running = true;
        entry.paused = true;
        entry.pid = pid;
        Ok(())
    }

    fn resume_vm(&self, attempt: &LaunchAttempt) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        let entry = guard
            .vms
            .get_mut(&attempt.id)
            .ok_or_else(|| CoreError::invalid("SW_SNAPSHOT_STATE", "VM attempt not found"))?;
        entry.paused = false;
        entry.running = true;
        Ok(())
    }

    fn sync_guest_clock(&self, _attempt: &LaunchAttempt) -> CoreResult<()> {
        Ok(())
    }

    fn remove_memory_capture(&self, capture_id: &str, _attempt_id: Option<&str>) -> CoreResult<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("SW_FAKE", "lock poisoned"))?;
        guard.captures.remove(capture_id);
        Ok(())
    }
}
