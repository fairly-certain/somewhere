package machined

// These identities belong to the topology, independently of guest leases.
// The dummy port keeps resolved's per-link DNS scope alive with no running VMM.
func carrierName(topology NetworkTopology) string { return "fa" + topology.ID[:12] }

func carrierMAC(topology NetworkTopology) string {
	return "02:fb:" + topology.ID[:2] + ":" + topology.ID[2:4] + ":" + topology.ID[4:6] + ":" + topology.ID[6:8]
}

func carrierAlias(topology NetworkTopology) string { return "forge:" + topology.ID + ":carrier" }
