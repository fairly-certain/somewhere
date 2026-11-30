package firecracker

import (
	"context"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// A completed restore has its own root and activated identity. Its original
// backup remains provenance, rather than a published base or clone origin.
func (b Backend) addRestoredMachines(ctx context.Context, r runner.Runner, observed machined.MachineObservations, result *applicationInventory) error {
	var restores []machined.PortableRestore
	if err := b.read(ctx, r, "application-restores", &restores); err != nil {
		return err
	}
	members := map[string]*machined.PortableRestore{}
	for i := range restores {
		item := &restores[i]
		if item.Stage != "ready" {
			continue
		}
		if !validID(item.ID) || item.Machine == nil || item.Root == nil || item.Identity == nil || !validID(item.Machine.ID) || item.Machine.Spec.Purpose != machined.PortableRestorePurpose || item.Machine.Spec.Name != item.Name || item.Root.MachineID != item.Machine.ID || item.Root.Stage != "ready" || item.Identity.Binding != (machined.GuestInstanceBinding{MachineID: item.Machine.ID, RootID: item.Root.ID, RootGUID: item.Root.GUID, Name: item.Name}) {
			return fmt.Errorf("inconsistent restored application machine %s", item.ID)
		}
		if _, exists := members[item.Machine.ID]; exists {
			return fmt.Errorf("duplicate restored application machine %s", item.Machine.ID)
		}
		members[item.Machine.ID] = item
	}
	for _, o := range observed.Machines {
		item, found := members[o.Machine.ID]
		if !found || o.Retirement != nil {
			continue
		}
		m := o.Machine
		if m != *item.Machine {
			return fmt.Errorf("inconsistent restored application observation %s", m.ID)
		}
		if _, exists := result.Targets[m.Spec.Name]; exists {
			return fmt.Errorf("duplicate application machine name %s", m.Spec.Name)
		}
		state := o.State
		if state == "" {
			state = "unknown"
		}
		instance := backend.Instance{ID: m.ID, Name: m.Spec.Name, State: state, Distro: "ubuntu", Arch: m.Architecture, Username: m.GuestUser, Address: o.Address, Resources: machineResources(o, observed.CompletedAt)}
		result.Instances = append(result.Instances, instance)
		result.Targets[instance.Name] = applicationTarget{Instance: instance, Observation: o, Restore: item}
	}
	return nil
}

func (t applicationTarget) guestIdentity() (string, *machined.RootDisk, *machined.GuestInstanceIdentity) {
	if t.Imported {
		return "ready", t.Observation.RootDisk, nil
	}
	if t.Restore != nil {
		return t.Restore.Stage, t.Restore.Root, t.Restore.Identity
	}
	return t.Clone.Stage, t.Clone.Root, t.Clone.Identity
}
