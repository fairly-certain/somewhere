package machined

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

func bridgeAlias(topology NetworkTopology) string { return "forge:" + topology.ID + ":bridge" }

// Linux does not install IFLA_IFALIAS during link creation. Before the
// recorded index permits marking the link, only an otherwise unused creation
// with the intent's random MAC and exact MTU can be recovered without a marker.
func unmarkedBridge(topology NetworkTopology, links []networkLink) (networkLink, error) {
	if err := validateTopology(topology); err != nil {
		return networkLink{}, err
	}
	if topology.Stage != "planned" && topology.Stage != "bridge-created" || topology.Stage == "planned" && topology.BridgeIndex != 0 || topology.Stage == "bridge-created" && topology.BridgeIndex == 0 {
		return networkLink{}, ErrNetworkConflict
	}
	var candidate networkLink
	for _, link := range links {
		if link.Master == networkBridge {
			return networkLink{}, ErrNetworkConflict
		}
		if link.Name == networkBridge {
			candidate = link
		}
	}
	if candidate.Index == 0 || candidate.Kind != "bridge" || candidate.Alias != "" || candidate.MAC != topology.BridgeMAC || candidate.MTU != topology.Spec.MTU || candidate.Up || candidate.Master != "" || len(candidate.Addresses) != 0 || topology.BridgeIndex != 0 && candidate.Index != topology.BridgeIndex {
		return networkLink{}, ErrNetworkConflict
	}
	return candidate, nil
}

func planNetwork(request NetworkRequest, topology *NetworkTopology, snapshot networkSnapshot) (NetworkPlan, error) {
	if !bootIDPattern.MatchString(snapshot.HostBootID) {
		return NetworkPlan{}, ErrNetworkUnavailable
	}
	ownedBridge := false
	for _, link := range snapshot.Links {
		if link.Name != networkBridge {
			continue
		}
		if topology == nil {
			return NetworkPlan{}, fmt.Errorf("%w: bridge name is occupied by another resource", ErrNetworkConflict)
		}
		if link.Kind != "bridge" || link.Alias != bridgeAlias(*topology) || link.MAC != topology.BridgeMAC {
			if _, err := unmarkedBridge(*topology, snapshot.Links); err != nil || topology.HostBootID != snapshot.HostBootID {
				return NetworkPlan{}, fmt.Errorf("%w: bridge name is occupied by another resource", ErrNetworkConflict)
			}
		}
		if topology.HostBootID == snapshot.HostBootID && topology.BridgeIndex != 0 && link.Index != topology.BridgeIndex {
			return NetworkPlan{}, fmt.Errorf("%w: bridge kernel identity changed", ErrNetworkConflict)
		}
		ownedBridge = true
	}
	checked := []NetworkBlocker{}
	for _, entry := range snapshot.Prefixes {
		prefix, err := netip.ParsePrefix(entry.Prefix)
		if err != nil || !prefix.Addr().Is4() {
			return NetworkPlan{}, errors.New("invalid observed IPv4 prefix")
		}
		// A default route, including a VPN's two /1 expansions, selects egress.
		// It is not a reservation of every private subnet below that route.
		if entry.Source == "route" && prefix.Bits() <= 1 {
			continue
		}
		if ownedBridge && entry.Interface == networkBridge && (entry.Source == "route" || entry.Source == "address") {
			continue
		}
		entry.Prefix = prefix.Masked().String()
		checked = append(checked, entry)
	}
	available := func(candidate netip.Prefix) bool {
		for _, entry := range checked {
			prefix, _ := netip.ParsePrefix(entry.Prefix)
			if candidate.Overlaps(prefix) {
				return false
			}
		}
		return true
	}
	if request.Subnet == "" {
		// Prefer uncommon /24s before traversing the remaining private ranges.
		for second := 31; second >= 16 && request.Subnet == ""; second-- {
			candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, byte(second), 240, 0}), 24)
			if available(candidate) {
				request.Subnet = candidate.String()
			}
		}
		for third := 240; third < 256 && request.Subnet == ""; third++ {
			candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(third), 0}), 24)
			if available(candidate) {
				request.Subnet = candidate.String()
			}
		}
		if request.Subnet == "" {
			return NetworkPlan{}, fmt.Errorf("%w: no preferred private subnet is free; select an explicit non-conflicting /24", ErrNetworkUnavailable)
		}
	} else {
		candidate, _ := netip.ParsePrefix(request.Subnet)
		if !available(candidate) {
			return NetworkPlan{}, fmt.Errorf("%w: selected subnet overlaps a host, Docker or VPN prefix", ErrNetworkConflict)
		}
	}
	limit := snapshot.MTULimit
	if limit < 576 || limit > 65535 {
		return NetworkPlan{}, ErrNetworkUnavailable
	}
	if request.MTU == 0 {
		request.MTU = min(uint32(1400), limit)
	}
	if request.MTU > limit {
		return NetworkPlan{}, fmt.Errorf("%w: MTU exceeds the observed uplink limit", ErrNetworkRequest)
	}
	gateway, err := networkAddress(request.Subnet, 1)
	if err != nil {
		return NetworkPlan{}, err
	}
	return NetworkPlan{Spec: request, Gateway: gateway, Bridge: networkBridge, Configured: topology != nil, HostBootID: snapshot.HostBootID, CheckedPrefixes: checked, Outstanding: []string{"shared DHCP/DNS setup and qualification", "owned firewall setup and native packet qualification", "guest network setup and VMM interface wiring", "native network, VPN and application qualification"}}, nil
}

func validateTopology(topology NetworkTopology) error {
	if !importIDPattern.MatchString(topology.ID) || topology.Bridge != networkBridge || !bootIDPattern.MatchString(topology.HostBootID) || validateNetworkRequest(topology.Spec) != nil || topology.Spec.Subnet == "" || topology.Spec.MTU == 0 {
		return ErrNetworkConflict
	}
	gateway, err := networkAddress(topology.Spec.Subnet, 1)
	if err != nil || gateway != topology.Gateway || topology.BridgeMAC != "02:fd:"+topology.ID[:2]+":"+topology.ID[2:4]+":"+topology.ID[4:6]+":"+topology.ID[6:8] {
		return ErrNetworkConflict
	}
	return nil
}

func validateLeaseSpec(topology NetworkTopology, lease NetworkLease) error {
	if err := validateTopology(topology); err != nil {
		return err
	}
	if !importIDPattern.MatchString(lease.ID) || !importIDPattern.MatchString(lease.MachineID) || topology.BridgeIndex == 0 || lease.NetworkID != topology.ID || lease.Tap != "fg"+lease.ID[:12] || lease.UID == 0 || lease.GID == 0 || !machineNamePattern.MatchString(lease.Name) {
		return ErrNetworkConflict
	}
	ip, err := netip.ParseAddr(lease.Address)
	prefix, _ := netip.ParsePrefix(topology.Spec.Subnet)
	if err != nil || !ip.Is4() || !prefix.Contains(ip) || ip == prefix.Addr() || lease.Address == topology.Gateway || ip.As4()[3] == 255 {
		return ErrNetworkConflict
	}
	_, err = hostTapMAC(lease)
	return err
}

func hostTapMAC(lease NetworkLease) (string, error) {
	mac, err := net.ParseMAC(lease.MAC)
	if err != nil || len(mac) != 6 || mac[0] != 2 || mac[1] != 0xfc {
		return "", ErrNetworkConflict
	}
	mac[1] = 0xfe
	return mac.String(), nil
}
