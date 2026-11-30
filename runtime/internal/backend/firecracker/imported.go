package firecracker

import (
	"fmt"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// Imported membership is an explicit host configuration choice, not a name
// pattern. Runtime ownership and lifecycle guards still authorise every action.
func (b Backend) addImportedMachines(observed machined.MachineObservations, result *applicationInventory) error {
	for _, id := range b.options.ImportedMachineIDs {
		if !validID(id) {
			return fmt.Errorf("invalid imported Firecracker machine ID %q", id)
		}
	}
	for _, o := range observed.Machines {
		m := o.Machine
		if !slices.Contains(b.options.ImportedMachineIDs, m.ID) || o.Retirement != nil {
			continue
		}
		if m.Spec.Purpose != "" || m.Spec.GenerationID != "" || m.GuestUser == "" {
			return fmt.Errorf("imported machine %s is protected or incomplete", m.ID)
		}
		if _, found := result.Targets[m.Spec.Name]; found {
			return fmt.Errorf("duplicate imported machine %s", m.Spec.Name)
		}
		state := o.State
		if state == "" {
			state = "unknown"
		}
		instance := backend.Instance{ID: m.ID, Name: m.Spec.Name, State: state, Distro: "ubuntu", Arch: m.Architecture, Username: m.GuestUser, Address: o.Address, Resources: machineResources(o, observed.CompletedAt)}
		result.Instances = append(result.Instances, instance)
		result.Targets[instance.Name] = applicationTarget{Instance: instance, Observation: o, Imported: true}
	}
	return nil
}
