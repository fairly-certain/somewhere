//! Native Linux networking driver (`ip`, `sysctl`, `nft`, `dnsmasq`, `resolvectl`, `systemctl`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sw_machined_core::error::{CoreError, CoreResult};
use sw_machined_core::fs::{ensure_dir, write_atomic};
use sw_machined_core::process::{CommandOutput, CommandRunner, CommandSpec};
use sw_machined_core::wire::{
    NetworkLeaseRecord, NetworkRequest, NetworkResolverObservation, NetworkResolverPlan,
    NetworkServiceObservation, NetworkTopologyRecord,
};

use crate::network_plan;
#[cfg(not(target_os = "linux"))]
use crate::traits::unsupported_linux;
use crate::traits::{
    LAUNCH_UNIT_DIRECTORY, NetworkBlocker, NetworkDriver, NetworkFirewallPlan, NetworkLink,
    NetworkPlan, NetworkServicePlan, NetworkSnapshot, current_host_boot_id, first_stderr_reason,
};

/// Native host networking driver backed by iproute2, nftables, dnsmasq, and systemd-resolved.
#[derive(Debug, Clone)]
pub struct NativeNetworkDriver {
    state_dir: PathBuf,
    runner: Arc<dyn CommandRunner>,
}

impl NativeNetworkDriver {
    /// Creates a new networking driver rooted at `state_dir` using `runner`.
    pub fn new(state_dir: impl Into<PathBuf>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            state_dir: state_dir.into(),
            runner,
        }
    }

    /// Builds the declarative `nftables` JSON batch for `topology` and `leases`.
    pub fn build_nft_plan(
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkFirewallPlan> {
        network_plan::build_nft_plan(topology, leases)
    }

    /// Builds the deterministic `dnsmasq` config and systemd unit for `topology`.
    pub fn build_dnsmasq_plan(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
        generation: &str,
    ) -> CoreResult<NetworkServicePlan> {
        network_plan::build_dnsmasq_plan(&self.state_dir, topology, leases, generation)
    }

    /// Computes a deterministic subnet, gateway, and MTU plan avoiding occupied prefixes.
    pub fn compute_bridge_plan(
        request: &NetworkRequest,
        topology: Option<&NetworkTopologyRecord>,
        snapshot: &NetworkSnapshot,
    ) -> CoreResult<NetworkPlan> {
        network_plan::compute_bridge_plan(request, topology, snapshot)
    }

    /// Parses `ip -json -details link show` output into [`NetworkLink`] records.
    pub fn parse_links_json(raw: &[u8]) -> CoreResult<Vec<NetworkLink>> {
        network_plan::parse_links_json(raw)
    }

    fn run_cmd(
        &self,
        path: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> CoreResult<CommandOutput> {
        let mut spec = CommandSpec::new(path)
            .args(args.iter().copied())
            .env("LC_ALL", "C")
            .timeout(Duration::from_secs(30));
        if let Some(bytes) = stdin {
            spec = spec.stdin(bytes.to_vec());
        }
        let out = self.runner.run(&spec)?;
        if !out.success {
            let reason = first_stderr_reason(&out.stderr);
            let msg = if reason.is_empty() {
                format!("{path} exited with {}", out.code)
            } else {
                format!("{path} exited with {}: {reason}", out.code)
            };
            return Err(CoreError::process("SW_NETWORK_CMD", msg));
        }
        Ok(out)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn snapshot_impl(&self) -> CoreResult<NetworkSnapshot> {
        let boot_id = current_host_boot_id()?;
        let raw_links =
            self.run_cmd("/usr/sbin/ip", &["-json", "-details", "link", "show"], None)?;
        let links = network_plan::parse_links_json(&raw_links.stdout)?;
        let mut mtu_limit = 1500u32;
        for link in &links {
            if link.up && link.name != "lo" && link.mtu > 0 {
                mtu_limit = mtu_limit.min(link.mtu);
            }
        }
        let raw_routes = self.run_cmd(
            "/usr/sbin/ip",
            &["-json", "-4", "route", "show", "table", "all"],
            None,
        )?;
        let routes: Vec<Value> = serde_json::from_slice(&raw_routes.stdout)?;
        let mut prefixes = Vec::new();
        for route in routes {
            let dst = route
                .get("dst")
                .and_then(Value::as_str)
                .unwrap_or("default");
            let prefix = if dst == "default" || dst.is_empty() {
                "0.0.0.0/0".to_owned()
            } else if dst.contains('/') {
                dst.to_owned()
            } else {
                format!("{dst}/32")
            };
            prefixes.push(NetworkBlocker {
                prefix,
                source: "route".to_owned(),
                interface: route
                    .get("dev")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
        }
        Ok(NetworkSnapshot {
            host_boot_id: boot_id,
            mtu_limit,
            links,
            prefixes,
        })
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn init_bridge_impl(
        &self,
        topology: &NetworkTopologyRecord,
        _leases: &[NetworkLeaseRecord],
    ) -> CoreResult<u32> {
        let mtu_s = topology.spec.mtu.to_string();
        let raw_links =
            self.run_cmd("/usr/sbin/ip", &["-json", "-details", "link", "show"], None)?;
        let links = network_plan::parse_links_json(&raw_links.stdout)?;
        if !links.iter().any(|l| l.name == topology.bridge) {
            self.run_cmd(
                "/usr/sbin/ip",
                &[
                    "link",
                    "add",
                    "name",
                    &topology.bridge,
                    "address",
                    &topology.bridge_mac,
                    "mtu",
                    &mtu_s,
                    "type",
                    "bridge",
                ],
                None,
            )?;
        }
        let alias = format!("forge:{}:bridge", topology.id);
        let cidr = format!("{}/24", topology.gateway);
        self.run_cmd(
            "/usr/sbin/ip",
            &["link", "set", "dev", &topology.bridge, "alias", &alias],
            None,
        )?;
        let _ = self.run_cmd(
            "/usr/sbin/sysctl",
            &[
                "-w",
                &format!("net.ipv6.conf.{}.disable_ipv6=1", topology.bridge),
            ],
            None,
        );
        let _ = self.run_cmd(
            "/usr/sbin/ip",
            &["-4", "address", "replace", &cidr, "dev", &topology.bridge],
            None,
        );
        self.run_cmd(
            "/usr/sbin/ip",
            &["link", "set", "dev", &topology.bridge, "mtu", &mtu_s, "up"],
            None,
        )?;
        let updated = self.run_cmd("/usr/sbin/ip", &["-json", "-details", "link", "show"], None)?;
        let after = network_plan::parse_links_json(&updated.stdout)?;
        after
            .iter()
            .find(|l| l.name == topology.bridge)
            .map(|l| l.index)
            .ok_or_else(|| CoreError::invalid("SW_NETWORK_BRIDGE", "bridge missing after init"))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn attach_tap_impl(
        &self,
        topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<u32> {
        let uid_s = lease.uid.to_string();
        let gid_s = lease.gid.to_string();
        let mtu_s = topology.spec.mtu.to_string();
        let alias = format!("forge:{}:{}", topology.id, lease.id);
        let _ = self.run_cmd(
            "/usr/sbin/ip",
            &[
                "tuntap", "add", "dev", &lease.tap, "mode", "tap", "user", &uid_s, "group", &gid_s,
            ],
            None,
        )?;
        let _ = self.run_cmd(
            "/usr/sbin/sysctl",
            &["-w", &format!("net.ipv6.conf.{}.disable_ipv6=1", lease.tap)],
            None,
        );
        self.run_cmd(
            "/usr/sbin/ip",
            &[
                "link",
                "set",
                "dev",
                &lease.tap,
                "alias",
                &alias,
                "mtu",
                &mtu_s,
                "master",
                &topology.bridge,
                "up",
            ],
            None,
        )?;
        let updated = self.run_cmd("/usr/sbin/ip", &["-json", "-details", "link", "show"], None)?;
        let after = network_plan::parse_links_json(&updated.stdout)?;
        after
            .iter()
            .find(|l| l.name == lease.tap)
            .map(|l| l.index)
            .ok_or_else(|| CoreError::invalid("SW_NETWORK_TAP", "TAP missing after attach"))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn apply_firewall_impl(
        &self,
        plan: &NetworkFirewallPlan,
        _known: &[NetworkFirewallPlan],
    ) -> CoreResult<String> {
        let fwd = self.run_cmd("/usr/sbin/sysctl", &["-n", "net.ipv4.ip_forward"], None)?;
        if String::from_utf8_lossy(&fwd.stdout).trim() != "1" {
            return Err(CoreError::invalid(
                "SW_NETWORK_FORWARDING",
                "host IPv4 forwarding (net.ipv4.ip_forward=1) is required",
            ));
        }
        let batch = plan.nft_json.as_bytes();
        self.run_cmd(
            "/usr/sbin/nft",
            &["--check", "--json", "--file", "-"],
            Some(batch),
        )?;
        self.run_cmd("/usr/sbin/nft", &["--json", "--file", "-"], Some(batch))?;
        Ok(plan.policy_sha256.clone())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn sync_dnsmasq_impl(
        &self,
        plan: &NetworkServicePlan,
    ) -> CoreResult<NetworkServiceObservation> {
        self.run_cmd(
            "/usr/sbin/dnsmasq",
            &["--test", "--conf-file=-"],
            Some(plan.config.as_bytes()),
        )?;
        let dir = self.state_dir.join("network").join(&plan.network_id);
        ensure_dir(&dir, 0o700)?;
        write_atomic(
            &dir.join("dnsmasq.conf"),
            plan.config.as_bytes(),
            0o400,
            0o700,
        )?;
        let unit_path = PathBuf::from(LAUNCH_UNIT_DIRECTORY).join(&plan.unit_name);
        write_atomic(&unit_path, plan.unit.as_bytes(), 0o600, 0o755)?;
        self.run_cmd("/usr/bin/systemctl", &["daemon-reload"], None)?;
        let _ = self.run_cmd(
            "/usr/bin/systemctl",
            &["reset-failed", "--", &plan.unit_name],
            None,
        );
        self.run_cmd(
            "/usr/bin/systemctl",
            &["restart", "--", &plan.unit_name],
            None,
        )?;
        let show = self.run_cmd(
            "/usr/bin/systemctl",
            &[
                "show",
                "--no-pager",
                "--property=MainPID,InvocationID",
                "--",
                &plan.unit_name,
            ],
            None,
        )?;
        let text = String::from_utf8_lossy(&show.stdout);
        let mut pid = 0u32;
        let mut invocation_id = String::new();
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("MainPID=") {
                pid = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("InvocationID=") {
                invocation_id = v.trim().to_owned();
            }
        }
        Ok(NetworkServiceObservation {
            invocation_id,
            pid,
            config_sha256: plan.config_sha256.clone(),
        })
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn sync_resolver_impl(
        &self,
        plan: &NetworkResolverPlan,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkResolverObservation> {
        self.inspect_bridge(topology, leases)?;
        let dns_arg = format!("~{}", plan.domain);
        self.run_cmd(
            "/usr/bin/resolvectl",
            &["dns", &plan.bridge, &plan.gateway],
            None,
        )?;
        self.run_cmd(
            "/usr/bin/resolvectl",
            &["domain", &plan.bridge, &dns_arg],
            None,
        )?;
        Ok(NetworkResolverObservation {
            service_owner: "systemd-resolve".to_owned(),
            resolver_mode: "split-dns".to_owned(),
            dns_generation: plan.dns_generation.clone(),
        })
    }
}

#[cfg(target_os = "linux")]
impl NetworkDriver for NativeNetworkDriver {
    fn snapshot_network(&self) -> CoreResult<NetworkSnapshot> {
        self.snapshot_impl()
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
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<u32> {
        self.init_bridge_impl(topology, leases)
    }
    fn inspect_bridge(
        &self,
        topology: &NetworkTopologyRecord,
        _leases: &[NetworkLeaseRecord],
    ) -> CoreResult<()> {
        let raw = self.run_cmd("/usr/sbin/ip", &["-json", "-details", "link", "show"], None)?;
        let links = network_plan::parse_links_json(&raw.stdout)?;
        let Some(bridge) = links.iter().find(|l| l.name == topology.bridge) else {
            return Err(CoreError::invalid(
                "SW_NETWORK_BRIDGE",
                format!("bridge {} does not exist", topology.bridge),
            ));
        };
        if bridge.kind != "bridge" || !bridge.up {
            return Err(CoreError::invalid(
                "SW_NETWORK_BRIDGE",
                format!("bridge {} is not up or wrong kind", topology.bridge),
            ));
        }
        Ok(())
    }
    fn attach_tap(
        &self,
        topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<u32> {
        self.attach_tap_impl(topology, lease)
    }
    fn detach_tap(
        &self,
        _topology: &NetworkTopologyRecord,
        lease: &NetworkLeaseRecord,
    ) -> CoreResult<()> {
        self.run_cmd("/usr/sbin/ip", &["link", "del", "dev", &lease.tap], None)?;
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
        known: &[NetworkFirewallPlan],
    ) -> CoreResult<String> {
        self.apply_firewall_impl(plan, known)
    }
    fn plan_dnsmasq(
        &self,
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
        generation: &str,
    ) -> CoreResult<NetworkServicePlan> {
        network_plan::build_dnsmasq_plan(&self.state_dir, topology, leases, generation)
    }
    fn sync_dnsmasq(&self, plan: &NetworkServicePlan) -> CoreResult<NetworkServiceObservation> {
        self.sync_dnsmasq_impl(plan)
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
        topology: &NetworkTopologyRecord,
        leases: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkResolverObservation> {
        self.sync_resolver_impl(plan, topology, leases)
    }
}

#[cfg(not(target_os = "linux"))]
impl NetworkDriver for NativeNetworkDriver {
    fn snapshot_network(&self) -> CoreResult<NetworkSnapshot> {
        unsupported_linux()
    }
    fn plan_bridge(
        &self,
        _: &NetworkRequest,
        _: Option<&NetworkTopologyRecord>,
        _: &NetworkSnapshot,
    ) -> CoreResult<NetworkPlan> {
        unsupported_linux()
    }
    fn init_bridge(&self, _: &NetworkTopologyRecord, _: &[NetworkLeaseRecord]) -> CoreResult<u32> {
        unsupported_linux()
    }
    fn inspect_bridge(
        &self,
        _: &NetworkTopologyRecord,
        _: &[NetworkLeaseRecord],
    ) -> CoreResult<()> {
        unsupported_linux()
    }
    fn attach_tap(&self, _: &NetworkTopologyRecord, _: &NetworkLeaseRecord) -> CoreResult<u32> {
        unsupported_linux()
    }
    fn detach_tap(&self, _: &NetworkTopologyRecord, _: &NetworkLeaseRecord) -> CoreResult<()> {
        unsupported_linux()
    }
    fn plan_firewall(
        &self,
        _: &NetworkTopologyRecord,
        _: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkFirewallPlan> {
        unsupported_linux()
    }
    fn apply_firewall(
        &self,
        _: &NetworkFirewallPlan,
        _: &[NetworkFirewallPlan],
    ) -> CoreResult<String> {
        unsupported_linux()
    }
    fn plan_dnsmasq(
        &self,
        _: &NetworkTopologyRecord,
        _: &[NetworkLeaseRecord],
        _: &str,
    ) -> CoreResult<NetworkServicePlan> {
        unsupported_linux()
    }
    fn sync_dnsmasq(&self, _: &NetworkServicePlan) -> CoreResult<NetworkServiceObservation> {
        unsupported_linux()
    }
    fn plan_resolver(
        &self,
        _: &NetworkTopologyRecord,
        _: &NetworkServicePlan,
    ) -> CoreResult<NetworkResolverPlan> {
        unsupported_linux()
    }
    fn sync_resolver(
        &self,
        _: &NetworkResolverPlan,
        _: &NetworkTopologyRecord,
        _: &[NetworkLeaseRecord],
    ) -> CoreResult<NetworkResolverObservation> {
        unsupported_linux()
    }
}
