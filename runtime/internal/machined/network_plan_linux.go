package machined

func tapAlias(topology NetworkTopology, lease NetworkLease) string {
	return "forge:" + topology.ID + ":" + lease.ID
}
