package machined

import (
	"errors"
)

func validateLaunchNIC(attempt LaunchAttempt) error {
	network := attempt.Plan.Network
	interfaces, present := attempt.Plan.BootConfig["network-interfaces"]
	if network == nil {
		if present {
			return errors.New("networkless attempt contains a NIC")
		}
		return nil
	}
	if network.Topology.Stage != "topology-ready" || network.Lease.Stage != "topology-ready" || network.DNS.NetworkID != network.Topology.ID || network.Firewall.NetworkID != network.Topology.ID || network.DNS.HostBootID != attempt.HostBootID || network.Firewall.HostBootID != attempt.HostBootID {
		return ErrLaunchConflict
	}
	if validateLeaseSpec(network.Topology, network.Lease) != nil || network.Topology.HostBootID != attempt.HostBootID || network.Lease.HostBootID != attempt.HostBootID || network.Lease.MachineID != attempt.MachineID || network.Lease.UID != attempt.Plan.Identity.UID || network.Lease.GID != attempt.Plan.Identity.GID || network.Lease.TapIndex == 0 {
		return ErrLaunchConflict
	}
	expected := []map[string]any{{"iface_id": "eth0", "host_dev_name": network.Lease.Tap, "guest_mac": network.Lease.MAC, "mtu": network.Topology.Spec.MTU}}
	// JSON round trips change numeric and slice representations. Compare the
	// encoded contract rather than Go's in-memory container choices.
	if !present || canonicalLaunchJSON(interfaces) != canonicalLaunchJSON(expected) {
		return ErrLaunchConflict
	}
	return nil
}
