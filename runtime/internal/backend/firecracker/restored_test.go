package firecracker

import (
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// Adapter responses model the runtime boundary. Runtime restoration tests own
// the disk copy, separate identity boots and durable ready transition.
func TestRestoredMachineIsUsableWithoutInventingACloneOrigin(t *testing.T) {
	for _, scenario := range []string{"ready", "incomplete", "retired", "changed observation", "changed identity"} {
		t.Run(scenario, func(t *testing.T) {
			m := declaredClone().Machine
			m.Spec.Purpose = machined.PortableRestorePurpose
			root := machined.RootDisk{ID: strings.Repeat("1", 32), MachineID: m.ID, GUID: "123", Stage: "ready"}
			identity := machined.GuestInstanceIdentity{Binding: machined.GuestInstanceBinding{MachineID: m.ID, RootID: root.ID, RootGUID: root.GUID, Name: m.Spec.Name}}
			restored := machined.PortableRestore{ID: strings.Repeat("2", 32), Name: m.Spec.Name, Stage: "ready", Machine: &m, Root: &root, Identity: &identity}
			observed := machined.MachineObservation{Machine: m, RootDisk: &root, State: "running", ControlReady: true}
			switch scenario {
			case "incomplete":
				restored.Stage = "identity-reboot"
			case "retired":
				observed.Retirement = &machined.MachineRetirement{Machine: m}
			case "changed observation":
				observed.Machine.Spec.MemoryMiB++
			case "changed identity":
				identity.Binding.RootGUID = "456"
			}
			r := &adapterRunner{replies: map[string]any{"observations": machined.MachineObservations{Machines: []machined.MachineObservation{observed}}, "generation-clones": []machined.GenerationClone{}, "application-restores": []machined.PortableRestore{restored}, "application-base": machined.ApplicationBaseHead{}}}
			instances, err := testProvider().List(t.Context(), r)
			if scenario == "changed observation" || scenario == "changed identity" {
				if err == nil {
					t.Fatal("inconsistent restored machine was admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario != "ready" {
				if len(instances) != 0 {
					t.Fatal("unfinished or retired restoration became an application", instances)
				}
				return
			}
			if len(instances) != 1 || instances[0].ID != m.ID || instances[0].CloneSource != nil || instances[0].Username != m.GuestUser {
				t.Fatal(instances)
			}
			executed := false
			r.mutation = func(q runner.Command) (any, error) {
				if q.Args[2] != "exec" {
					return nil, errors.New("unexpected restored machine mutation")
				}
				executed = true
				return nil, nil
			}
			if err := testProvider().PrepareSSH(t.Context(), r, backend.Instance{ID: m.ID, Name: m.Spec.Name, Username: m.GuestUser}); err != nil || !executed {
				t.Fatal("restored identity could not prepare SSH", err)
			}
		})
	}
}
