package machined

import (
	"context"
	"encoding/json"
	"fmt"
)

// LaunchNetwork retains the checked reservation and shared policy used by one
// boot. Global policy may advance before activation without changing this NIC.
type LaunchNetwork struct {
	Leases   []NetworkLease      `json:"leases" yaml:"leases"`
	Topology NetworkTopology     `json:"topology" yaml:"topology"`
	Lease    NetworkLease        `json:"lease" yaml:"lease"`
	DNS      NetworkServicePlan  `json:"dns" yaml:"dns"`
	Firewall NetworkFirewallPlan `json:"firewall" yaml:"firewall"`
}

func (r *Registry) reviewLaunchNetwork(ctx context.Context, plan LaunchReview) (*LaunchNetwork, error) {
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return nil, err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" {
		return nil, ErrNetworkUnavailable
	}
	topology := *inventory.Topology
	var lease *NetworkLease
	for _, candidate := range inventory.ActiveLeases {
		if candidate.MachineID == plan.MachineID {
			value := candidate
			lease = &value
			break
		}
	}
	if lease == nil || lease.Stage != "topology-ready" || lease.HostBootID != topology.HostBootID || lease.UID != plan.Identity.UID || lease.GID != plan.Identity.GID {
		return nil, ErrNetworkUnavailable
	}
	machine, err := r.Machine(ctx, plan.MachineID)
	if err != nil {
		return nil, err
	}
	if lease.MAC != machine.MAC {
		return nil, ErrNetworkConflict
	}
	if err := r.network.InspectBridge(ctx, topology, inventory.Leases); err != nil {
		return nil, err
	}
	if err := r.network.InspectTap(ctx, topology, *lease); err != nil {
		return nil, err
	}
	dns, err := renderNetworkService(r.directory, topology, inventory.ActiveLeases)
	if err != nil {
		return nil, err
	}
	firewall, err := renderNetworkFirewall(topology, inventory.ActiveLeases)
	if err != nil {
		return nil, err
	}
	if inventory.Service == nil || inventory.Service.Stage != "ready" || inventory.Service.HostBootID != topology.HostBootID || inventory.Service.ConfigSHA256 != dns.ConfigSHA256 || inventory.Service.Observation.ConfigSHA256 != dns.ConfigSHA256 {
		return nil, ErrNetworkUnavailable
	}
	if inventory.Firewall == nil || inventory.Firewall.Stage != "ready" || inventory.Firewall.HostBootID != topology.HostBootID || inventory.Firewall.DesiredSHA256 != firewall.PolicySHA256 || inventory.Firewall.ObservedSHA256 != firewall.PolicySHA256 {
		return nil, ErrNetworkUnavailable
	}
	observedDNS, err := r.networkServices.Inspect(ctx, dns)
	if err != nil || observedDNS.ConfigSHA256 != dns.ConfigSHA256 || observedDNS.PID == 0 || !importIDPattern.MatchString(observedDNS.InvocationID) {
		return nil, fmt.Errorf("%w: DNS service is not ready", ErrNetworkUnavailable)
	}
	observedPolicy, err := r.firewall.Inspect(ctx, firewall)
	if err != nil || observedPolicy != firewall.PolicySHA256 {
		return nil, fmt.Errorf("%w: firewall is not ready", ErrNetworkUnavailable)
	}
	route, err := resolverPlan(topology, dns)
	if err != nil {
		return nil, err
	}
	if inventory.Resolver == nil || inventory.Resolver.Stage != "ready" || inventory.Resolver.Plan != route || inventory.Resolver.Observation.DNSGeneration != route.DNSGeneration {
		return nil, ErrNetworkUnavailable
	}
	observedRoute, err := r.resolver.Inspect(ctx, route, topology, inventory.Leases)
	if err != nil || observedRoute.DNSGeneration != route.DNSGeneration {
		return nil, fmt.Errorf("%w: host DNS routing is unavailable", ErrNetworkUnavailable)
	}
	return &LaunchNetwork{Leases: inventory.Leases, Topology: topology, Lease: *lease, DNS: dns, Firewall: firewall}, nil
}
func bindLaunchNetwork(plan *LaunchReview, network *LaunchNetwork) {
	plan.Network = network
	if network == nil {
		delete(plan.BootConfig, "network-interfaces")
		return
	}
	plan.Outstanding = []string{"native KVM, ZFS and jailed networked boot qualification", "guest DHCP, DNS, NAT, Docker and VPN qualification", "full application and source-conversion qualification", "suspension and host reboot recovery qualification", "native private boot capture qualification"}
	plan.BootConfig["network-interfaces"] = []map[string]any{{"iface_id": "eth0", "host_dev_name": network.Lease.Tap, "guest_mac": network.Lease.MAC, "mtu": network.Topology.Spec.MTU}}
}
func sameLaunchNIC(a, b *LaunchNetwork) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := a.Topology, b.Topology
	l, m := a.Lease, b.Lease
	return x.ID == y.ID && x.HostBootID == y.HostBootID && x.Spec == y.Spec && x.Bridge == y.Bridge && x.BridgeMAC == y.BridgeMAC && x.BridgeIndex == y.BridgeIndex && l.ID == m.ID && l.MachineID == m.MachineID && l.NetworkID == m.NetworkID && l.HostBootID == m.HostBootID && l.MAC == m.MAC && l.Address == m.Address && l.Tap == m.Tap && l.TapIndex == m.TapIndex && l.UID == m.UID && l.GID == m.GID
}

func canonicalLaunchJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(data)
}
