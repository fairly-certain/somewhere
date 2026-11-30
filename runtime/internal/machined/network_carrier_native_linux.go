package machined

import (
	"context"
	"errors"
	"os"
	"strconv"
)

func ownedCarrier(topology NetworkTopology, links []networkLink, configured bool) (networkLink, error) {
	if err := validateTopology(topology); err != nil {
		return networkLink{}, err
	}
	name := carrierName(topology)
	var carrier networkLink
	for _, link := range links {
		if link.Master == name {
			return networkLink{}, ErrNetworkConflict
		}
		if link.Name == name {
			carrier = link
		}
	}
	if carrier.Index == 0 {
		return networkLink{}, os.ErrNotExist
	}
	if carrier.Index == topology.BridgeIndex || carrier.Kind != "dummy" || carrier.MAC != carrierMAC(topology) || carrier.MTU != topology.Spec.MTU || len(carrier.Addresses) != 0 || topology.CarrierIndex != 0 && carrier.Index != topology.CarrierIndex || carrier.Master != "" && carrier.Master != networkBridge {
		return networkLink{}, ErrNetworkConflict
	}
	if topology.CarrierIndex == 0 && (topology.Stage != "bridge-ready" || carrier.Up || carrier.Master != "") {
		return networkLink{}, ErrNetworkConflict
	}
	if carrier.Alias != carrierAlias(topology) {
		// Marking follows durable index publication. An unmarked creation can be
		// recovered only within the pending phases and before any attachment/up.
		if configured || carrier.Alias != "" || carrier.Up || carrier.Master != "" || topology.Stage != "bridge-ready" && topology.Stage != "carrier-created" {
			return networkLink{}, ErrNetworkConflict
		}
	}
	if configured && (topology.CarrierIndex == 0 || carrier.Alias != carrierAlias(topology) || carrier.Master != networkBridge || !carrier.Up || !carrier.Carrier) {
		return networkLink{}, ErrNetworkConflict
	}
	return carrier, nil
}

func (n nativeNetwork) CreateCarrier(ctx context.Context, topology NetworkTopology, leases []NetworkLease) (uint32, error) {
	if err := checkNetworkEpoch(topology); err != nil {
		return 0, err
	}
	if topology.Stage != "bridge-ready" || topology.BridgeIndex == 0 || topology.CarrierIndex != 0 {
		return 0, ErrNetworkConflict
	}
	links, err := n.links(ctx)
	if err != nil {
		return 0, err
	}
	if _, err := ownedBridge(topology, links, leases, true); err != nil {
		return 0, err
	}
	carrier, err := ownedCarrier(topology, links, false)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := n.ip(ctx, "link", "add", "name", carrierName(topology), "address", carrierMAC(topology), "mtu", strconv.FormatUint(uint64(topology.Spec.MTU), 10), "type", "dummy"); err != nil {
			return 0, err
		}
		links, err = n.links(ctx)
		if err != nil {
			return 0, err
		}
		if _, err := ownedBridge(topology, links, leases, true); err != nil {
			return 0, err
		}
		carrier, err = ownedCarrier(topology, links, false)
	}
	return carrier.Index, err
}

func (n nativeNetwork) ConfigureCarrier(ctx context.Context, topology NetworkTopology, leases []NetworkLease) error {
	if err := checkNetworkEpoch(topology); err != nil {
		return err
	}
	if topology.Stage != "carrier-created" || topology.CarrierIndex == 0 {
		return ErrNetworkConflict
	}
	links, err := n.links(ctx)
	if err != nil {
		return err
	}
	if _, err := ownedBridge(topology, links, leases, true); err != nil {
		return err
	}
	carrier, err := ownedCarrier(topology, links, false)
	if err != nil {
		return err
	}
	if carrier.Alias == "" {
		if _, err := n.ip(ctx, "link", "set", "dev", carrierName(topology), "alias", carrierAlias(topology)); err != nil {
			return err
		}
	}
	if err := n.disableIPv6(ctx, carrierName(topology)); err != nil {
		return err
	}
	_, err = n.ip(ctx, "link", "set", "dev", carrierName(topology), "master", networkBridge, "up")
	return err
}
