package cli

import (
	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

func fleetSnapshotContract(s dashboard.FleetSnapshot) contract.Fleet {
	out := contract.Fleet{ContractVersion: contract.ContractVersionV9, GeneratedAt: s.GeneratedAt, Hosts: []contract.FleetHost{}}
	for _, h := range s.Hosts {
		out.Hosts = append(out.Hosts, fleetHostContract(h))
	}
	return out
}

func fleetHostContract(h dashboard.FleetHost) contract.FleetHost {
	out := contract.FleetHost{Name: h.Name, Local: h.Local, Status: fleetHostStatus(h), CollectedAt: h.CollectedAt, Machines: []contract.Machine{}}
	out.Resources = fleetHostResourcesContract(h.Resources)
	out.Backend = optionalString(h.Backend)
	out.SwVersion = optionalString(h.SwVersion)
	out.Warning = optionalString(h.Warning)
	out.Error = optionalString(h.Error)
	out.Hint = optionalString(h.Hint)
	for _, m := range h.Machines {
		out.Machines = append(out.Machines, fleetMachineContract(m, h.Name))
	}
	return out
}

func fleetHostStatus(h dashboard.FleetHost) contract.HostStatus {
	switch status := contract.HostStatus(h.Status); {
	case status.Valid():
		return status
	case h.Error != "":
		return contract.HostStatusProvider
	}
	return contract.HostStatusOk
}

func fleetMachineContract(m dashboard.FleetMachine, host string) contract.Machine {
	out := contract.Machine{
		Name: m.Target(), Host: host, State: fleetMachineState(m.State),
		CanWake: m.CanWake(), CanSleep: m.CanSleep(), SwDrift: m.SwDrift, Stuck: m.Stuck,
	}
	if string(out.State) != m.State {
		out.ProviderState = optionalString(m.State)
	}
	out.Resources = fleetMachineResourcesContract(m.Resources)
	out.CloneSource = fleetCloneSourceContract(m.CloneSource)
	out.BaseSummary = fleetBaseSummaryContract(m.BaseSummary)
	out.Provider = optionalString(m.Provider)
	out.Title = optionalString(m.Title)
	out.Ticket = optionalString(m.Ticket)
	out.Idle = optionalString(m.Idle)
	out.IdleReason = optionalString(m.IdleReason)
	out.StuckFor = optionalString(m.StuckFor)
	out.SSH = optionalString(m.SSH)
	out.FrontendURL = optionalString(m.FrontendURL)
	out.MisURL = optionalString(m.MISURL)
	if h := m.Health; h != nil {
		health := contract.MachineHealth{API: optionalString(h.API), Frontend: optionalString(h.Frontend), Branch: optionalString(h.Branch), Error: optionalString(h.Error)}
		if h.MemoryTotalMB > 0 {
			health.MemoryUsedMb, health.MemoryTotalMb = &h.MemoryUsedMB, &h.MemoryTotalMB
		}
		out.Health = &health
	}
	return out
}

func fleetMachineState(state string) contract.MachineState {
	switch s := contract.MachineState(state); s {
	case contract.MachineStateRunning, contract.MachineStateStopped, contract.MachineStateStarting,
		contract.MachineStateStopping, contract.MachineStateSnapshot:
		return s
	case contract.MachineStateUnknown:
	}
	return contract.MachineStateUnknown
}

func fleetBaseSummaryContract(s *guestinfo.BaseSummary) *contract.BaseSummary {
	if s == nil {
		return nil
	}
	return &contract.BaseSummary{
		GenerationID: s.GenerationID, SourceKind: s.SourceKind, State: s.State,
		LastSuccessfulCheck: s.LastSuccessfulCheck,
		OperationID:         optionalString(s.OperationID), RefreshOutcome: optionalString(s.RefreshOutcome),
		Parent: optionalString(s.Parent), RefreshedAt: s.RefreshedAt, RepositoryCount: s.RepositoryCount,
		Changed: s.Changed, Unavailable: s.Unavailable,
		CheckedAt: s.CheckedAt, ExpiresAt: s.ExpiresAt, SwVersion: optionalString(s.SwVersion),
		DatabasePolicy: optionalString(s.DatabasePolicy),
		DataLoadedAt:   s.DataLoadedAt, DataCapturedAt: s.DataCapturedAt,
	}
}

func fleetMachineResourcesContract(r *guestinfo.MachineResources) *contract.MachineResources {
	if r == nil {
		return nil
	}
	return &contract.MachineResources{
		ObservedAt: r.ObservedAt, ConfiguredCpus: r.ConfiguredCPUs, ConfiguredMemoryBytes: r.ConfiguredMemoryBytes,
		LimitBytes: r.LimitBytes, MeasuredMemoryBytes: r.MeasuredMemoryBytes, ReservationBytes: r.ReservationBytes,
		SnapshotReservationBytes: r.SnapshotReservationBytes, SavedStateBytes: r.SavedStateBytes,
		SavedStatePhysicalBytes: r.SavedStatePhysicalBytes, Reason: optionalString(r.Reason), ErrorCode: optionalString(r.ErrorCode),
	}
}

func fleetCloneSourceContract(s *guestinfo.CloneSource) *contract.CloneSource {
	if s == nil {
		return nil
	}
	return &contract.CloneSource{
		PublicationID: s.PublicationID, CandidateID: s.CandidateID, GenerationID: s.GenerationID,
		SealID: s.SealID, BootstrapImageSha256: s.BootstrapImageSHA256,
	}
}

func fleetHostResourcesContract(r *capacity.Report) *contract.HostResources {
	if r == nil {
		return nil
	}
	result := &contract.HostResources{TotalMib: r.TotalMiB, AvailableMib: r.AvailableMiB, Warning: optionalString(r.Warning), RuntimeError: optionalString(r.RuntimeError)}
	if r.StorageTotal > 0 {
		result.StorageTotal, result.StorageUsed = &r.StorageTotal, &r.StorageUsed
	}
	if t := r.Runtime; t != nil {
		result.Runtime = &contract.RuntimeResources{
			ObservedAt: t.ObservedAt, MachineCount: t.MachineCount, ConfiguredCpus: t.ConfiguredCPUs,
			ConfiguredMemoryBytes: t.ConfiguredMemoryBytes, MeasuredMemoryBytes: t.MeasuredMemoryBytes,
			UnknownMemoryCount: t.UnknownMemoryCount, ReservationBytes: t.ReservationBytes,
			SavedStateBytes: t.SavedStateBytes, SavedStatePhysicalBytes: t.SavedStatePhysicalBytes,
			UnknownSavedStateCount: t.UnknownSavedStateCount,
		}
	}
	return result
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
