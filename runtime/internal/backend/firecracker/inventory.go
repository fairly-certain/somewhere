package firecracker

import (
	"context"
	"fmt"
	"sort"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

type applicationTarget struct {
	Instance    backend.Instance
	Observation machined.MachineObservation
	Clone       machined.GenerationClone
	Restored    *machined.AdmittedRestore
	Imported    bool
}
type applicationInventory struct {
	Instances []backend.Instance
	Targets   map[string]applicationTarget
}

// Membership comes from the typed publication journal, never a name prefix or
// purpose shared with bootstrap clones and qualification guests.
func (b Backend) inventory(ctx context.Context, r runner.Runner) (applicationInventory, error) {
	var observed machined.MachineObservations
	if err := b.read(ctx, r, "observations", &observed); err != nil {
		return applicationInventory{}, err
	}
	var clones []machined.GenerationClone
	if err := b.read(ctx, r, "generation-clones", &clones); err != nil {
		return applicationInventory{}, err
	}
	members := map[string]machined.GenerationClone{}
	for _, c := range clones {
		if !b.managesClone(c) {
			continue
		}
		if (c.PublicationID != "" && (!validID(c.PublicationID) || !validID(c.CandidateID))) || !validID(c.Machine.ID) || c.Machine.Spec.Purpose != machined.GenerationClonePurpose || c.Machine.Spec.GenerationID != "" {
			return applicationInventory{}, fmt.Errorf("inconsistent published application clone %s", c.ID)
		}
		if _, exists := members[c.Machine.ID]; exists {
			return applicationInventory{}, fmt.Errorf("duplicate application clone machine %s", c.Machine.ID)
		}
		members[c.Machine.ID] = c
	}
	result := applicationInventory{Instances: []backend.Instance{}, Targets: map[string]applicationTarget{}}
	for _, item := range observed.Machines {
		c, managed := members[item.Machine.ID]
		if !managed || item.Retirement != nil {
			continue
		}
		if _, exists := result.Targets[item.Machine.Spec.Name]; exists || item.Machine != c.Machine {
			return applicationInventory{}, fmt.Errorf("inconsistent application observation %s", item.Machine.ID)
		}
		state := item.State
		if state == "" {
			state = "unknown"
		}
		if c.Stage != "ready" {
			state = "creating"
		}
		m := item.Machine
		instance := backend.Instance{ID: m.ID, Name: m.Spec.Name, State: state, Distro: "ubuntu", Arch: m.Architecture, Username: m.GuestUser, Address: item.Address, Resources: machineResources(item, observed.CompletedAt), CloneSource: &backend.CloneSource{PublicationID: c.PublicationID, CandidateID: c.CandidateID, GenerationID: c.Source.ID, SealID: c.Source.SealID, BootstrapImageSHA256: c.Source.Machine.Spec.ImageSHA256}}
		result.Instances = append(result.Instances, instance)
		result.Targets[instance.Name] = applicationTarget{Instance: instance, Observation: item, Clone: c}
	}
	if err := b.addImportedMachines(observed, &result); err != nil {
		return applicationInventory{}, err
	}
	if err := b.addRestoredMachines(observed, &result); err != nil {
		return applicationInventory{}, err
	}
	sort.Slice(result.Instances, func(i, j int) bool { return result.Instances[i].Name < result.Instances[j].Name })
	return result, nil
}

// Previously admitted completed portable restores remain visible read-only
// without inventing a clone origin or requiring restore-creation endpoints.
func (b Backend) addRestoredMachines(observed machined.MachineObservations, result *applicationInventory) error {
	for _, o := range observed.Machines {
		restored := o.AdmittedRestore
		if restored == nil || o.Retirement != nil {
			continue
		}
		m := o.Machine
		if !validID(restored.RestoreID) || !validID(m.ID) || m.Spec.Purpose != machined.PortableRestorePurpose || restored.Root == nil || restored.Identity == nil || restored.Root.MachineID != m.ID || restored.Root.Stage != "ready" || restored.Identity.Binding != (machined.GuestInstanceBinding{MachineID: m.ID, RootID: restored.Root.ID, RootGUID: restored.Root.GUID, Name: m.Spec.Name}) {
			return fmt.Errorf("inconsistent restored application machine %s", restored.RestoreID)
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
		result.Targets[instance.Name] = applicationTarget{Instance: instance, Observation: o, Restored: restored}
	}
	return nil
}
func (b Backend) List(ctx context.Context, r runner.Runner) ([]backend.Instance, error) {
	inventory, err := b.inventory(ctx, r)
	if err != nil {
		return nil, err
	}
	var head machined.ApplicationBaseHead
	if err := b.read(ctx, r, "application-base", &head); err != nil {
		return nil, err
	}
	if head.Publication == nil && len(b.options.ImportedBaseGenerations) > 0 {
		g, err := b.importedBase(ctx, r)
		if err != nil {
			return nil, err
		}
		if _, exists := inventory.Targets[Base]; exists {
			return nil, fmt.Errorf("inconsistent imported base alias")
		}
		inventory.Instances = append(inventory.Instances, backend.Instance{ID: g.ID, Name: Base, State: "snapshot", Distro: "ubuntu", Arch: b.options.Arch})
		sort.Slice(inventory.Instances, func(i, j int) bool { return inventory.Instances[i].Name < inventory.Instances[j].Name })
	}
	if head.Publication != nil {
		if !validID(head.Publication.ID) {
			return nil, fmt.Errorf("inconsistent application base alias")
		}
		if _, exists := inventory.Targets[Base]; exists {
			return nil, fmt.Errorf("inconsistent application base alias")
		}
		inventory.Instances = append(inventory.Instances, backend.Instance{ID: head.Publication.ID, Name: Base, State: "snapshot", Distro: "ubuntu", Arch: b.options.Arch})
		sort.Slice(inventory.Instances, func(i, j int) bool { return inventory.Instances[i].Name < inventory.Instances[j].Name })
	}
	return inventory.Instances, nil
}

func (t applicationTarget) guestIdentity() (string, *machined.RootDisk, *machined.GuestInstanceIdentity) {
	if t.Imported {
		return "ready", t.Observation.RootDisk, nil
	}
	if t.Restored != nil {
		return "ready", t.Restored.Root, t.Restored.Identity
	}
	return t.Clone.Stage, t.Clone.Root, t.Clone.Identity
}
