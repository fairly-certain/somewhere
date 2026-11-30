package firecracker

import (
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestExplicitImportedMachineInventoryKeepsStateAndExcludesOtherGuests(t *testing.T) {
	for _, scenario := range []string{"selected", "not selected", "protected", "retired", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			c := declaredClone()
			c.Machine.Spec.Purpose = ""
			o := machined.MachineObservation{Machine: c.Machine, State: "stopped"}
			b := testProvider()
			b.options.ImportedMachineIDs = []string{c.Machine.ID}
			switch scenario {
			case "not selected":
				b.options.ImportedMachineIDs = nil
			case "protected":
				o.Machine.Spec.Purpose = machined.BaseBuilderPurpose
			case "retired":
				o.Retirement = &machined.MachineRetirement{Machine: o.Machine}
			case "unknown":
				o.State = "unknown"
			}
			r := &adapterRunner{replies: map[string]any{"observations": machined.MachineObservations{Machines: []machined.MachineObservation{o}}, "generation-clones": []machined.GenerationClone{}, "application-base": machined.ApplicationBaseHead{}}}
			items, err := b.List(t.Context(), r)
			if scenario == "protected" {
				if err == nil {
					t.Fatal("protected builder was adopted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "not selected" || scenario == "retired" {
				if len(items) != 0 {
					t.Fatal(items)
				}
				return
			}
			if len(items) != 1 || items[0].ID != c.Machine.ID || items[0].State != o.State || items[0].Username != c.Machine.GuestUser || items[0].CloneSource != nil {
				t.Fatal(items)
			}
			if scenario == "selected" {
				receipt, err := b.EnsureCreated(t.Context(), r, backend.CreationRequest{Name: c.Machine.Spec.Name, Existing: &items[0], MemoryMiB: 24576})
				if err != nil || receipt.MemoryMiB != int(c.Machine.Spec.MemoryMiB) {
					t.Fatal("reprovisioning changed imported resources", receipt, err)
				}
			}
		})
	}
}
