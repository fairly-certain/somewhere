package machined

import (
	"context"
	"time"
)

const resumeNetworkCapability = "resume-network-recovery"

// Lease identity must survive restoration. Only per-boot observations and
// preparation progress may change. Future fields remain part of the binding.
func resumeLeaseBinding(lease NetworkLease) NetworkLease {
	lease.HostBootID, lease.Stage, lease.ErrorCode = "", "", ""
	lease.TapIndex = 0
	lease.UpdatedAt = time.Time{}
	return lease
}

// Admission holds network/identity/storage and this machine's saved-state owner.
// Shared host setup must already have recovered the registered topology. A new
// unclaimed resume may rebuild its own TAP for a later host boot; generic
// preparation stays excluded by the held suspension. Same-boot damage is not
// permission to replace a link. The existing lease owner journals each effect.
func (r *Registry) prepareResumeNetwork(ctx context.Context, saved MachineSuspension, actor uint32) error {
	previous := saved.Source.Plan.Network
	if previous == nil {
		return ErrResume
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return err
	}
	topology := inventory.Topology
	if topology == nil || topology.Stage != "topology-ready" || topology.ID != previous.Topology.ID || topology.Spec != previous.Topology.Spec || topology.Bridge != previous.Topology.Bridge || topology.BridgeMAC != previous.Topology.BridgeMAC || topology.Gateway != previous.Topology.Gateway {
		return ErrNetworkConflict
	}
	var current *NetworkLease
	for _, lease := range inventory.ActiveLeases {
		if lease.MachineID == saved.Machine.ID {
			value := lease
			current = &value
			break
		}
	}
	if current == nil || resumeLeaseBinding(*current) != resumeLeaseBinding(previous.Lease) {
		return ErrNetworkConflict
	}
	if current.Stage != "reserved" && current.Stage != "tap-created" && current.Stage != "topology-ready" {
		return ErrNetworkConflict
	}
	if topology.HostBootID == previous.Topology.HostBootID {
		return nil
	}
	// A lost TAP-creation reply may already have rebound the lease's boot ID.
	// The captured epoch, not the lease's latest progress, authorises this retry.
	_, err = r.prepareNetworkLeaseLocked(ctx, saved.Machine.ID, actor, saved.ID)
	return err
}
