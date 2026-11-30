package gcp

import "github.com/fairly-certain/somewhere/clients/cli/pkg/contract"

// Infrastructure converts the gateway's Google Cloud state to the app contract.
// Apps see Forge's state names; the provider's own name is kept for display.
func (s Status) Infrastructure() contract.Infrastructure {
	out := contract.Infrastructure{Provider: contract.InfrastructureProviderGcp, Project: s.Project, Zone: s.Zone, State: infrastructureState(s.State)}
	if s.Instance != nil {
		out.ProviderState = &s.Instance.Status
		machine := base(s.Instance.MachineType)
		out.MachineType = &machine
	}
	if s.Disk != nil {
		out.Disk = &contract.Disk{Name: s.Disk.Name, ID: s.Disk.ID}
	}
	return out
}

func infrastructureState(state string) contract.InfrastructureState {
	switch state {
	case "absent":
		return contract.InfrastructureStateAbsent
	case "disk-retained":
		return contract.InfrastructureStateDiskRetained
	case "PROVISIONING", "STAGING", "REPAIRING":
		return contract.InfrastructureStateStarting
	case "RUNNING":
		return contract.InfrastructureStateRunning
	case "STOPPING", "SUSPENDING":
		return contract.InfrastructureStateStopping
	case "TERMINATED", "STOPPED", "SUSPENDED":
		return contract.InfrastructureStateStopped
	}
	return contract.InfrastructureStateUnknown
}
