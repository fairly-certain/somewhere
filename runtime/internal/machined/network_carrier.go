package machined

import (
	"context"
	"time"
)

func (r *Registry) prepareNetworkCarrier(ctx context.Context, topology NetworkTopology, leases []NetworkLease) (NetworkTopology, error) {
	if topology.Stage == "bridge-ready" {
		index, err := r.network.CreateCarrier(ctx, topology, leases)
		if err != nil {
			return r.networkFailure(ctx, topology, "carrier-creation-incomplete", err)
		}
		if index == 0 || index == topology.BridgeIndex {
			return r.networkFailure(ctx, topology, "carrier-identity-missing", ErrNetworkConflict)
		}
		topology.CarrierIndex, topology.Stage, topology.ErrorCode, topology.UpdatedAt = index, "carrier-created", "", time.Now().UTC()
		if err := r.saveNetwork(ctx, topology, false); err != nil {
			return NetworkTopology{}, err
		}
	}
	if topology.Stage != "carrier-created" || topology.CarrierIndex == 0 {
		return NetworkTopology{}, ErrNetworkConflict
	}
	if err := r.network.ConfigureCarrier(ctx, topology, leases); err != nil {
		return r.networkFailure(ctx, topology, "carrier-configuration-incomplete", err)
	}
	if err := r.network.InspectBridge(ctx, topology, leases); err != nil {
		return r.networkFailure(ctx, topology, "carrier-observation-failed", err)
	}
	topology.Stage, topology.ErrorCode, topology.UpdatedAt = "topology-ready", "", time.Now().UTC()
	return topology, r.saveNetwork(ctx, topology, false)
}
